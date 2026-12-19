package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"panel/internal/auth"
	"panel/internal/store"
	"panel/internal/vault"
)

var reTLSDomain = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?$`)

func validateTLSTarget(raw string) (string, bool, error) {
	t := strings.TrimSpace(raw)
	if t == "" {
		return "", false, fmt.Errorf("domain or IP is required")
	}
	if strings.HasPrefix(t, "-") || strings.ContainsAny(t, " \t\r\n;|&$`<>\"'\\/") {
		return "", false, fmt.Errorf("invalid target: %q", raw)
	}
	if ip := net.ParseIP(t); ip != nil {
		return ip.String(), true, nil
	}
	if !reTLSDomain.MatchString(t) || !strings.Contains(t, ".") {
		return "", false, fmt.Errorf("invalid domain or IP: %q", raw)
	}
	return strings.ToLower(t), false, nil
}

func (s *Server) currentPanelTLSStatus() map[string]any {
	en, self, fp := s.tlsInfo()
	var meta vault.CertMeta
	if statusFn := s.tlsStatusFunc(); statusFn != nil {
		meta = statusFn()
	} else {
		meta = vault.CertMeta{
			Source:      "disabled",
			SelfSigned:  self,
			Fingerprint: fp,
			DNSNames:    []string{},
			IPAddresses: []string{},
		}
		if en {
			acmeCrt := filepath.Join(s.st.DataDir, "panel-acme.crt")
			tlsCrt := filepath.Join(s.st.DataDir, "panel-tls.crt")
			if m, err := vault.InspectCertFile(acmeCrt); err == nil {
				meta = m
				meta.Source = "acme"
				meta.SelfSigned = false
			} else if m, err := vault.InspectCertFile(tlsCrt); err == nil {
				meta = m
				meta.Source = "self_signed"
				meta.SelfSigned = true
			}
		}
	}

	acmeCrt := filepath.Join(s.st.DataDir, "panel-acme.crt")
	acmeKey := filepath.Join(s.st.DataDir, "panel-acme.key")
	_, cErr := os.Stat(acmeCrt)
	_, kErr := os.Stat(acmeKey)
	hasACMEFile := cErr == nil && kErr == nil

	timerActive := false
	if runtime.GOOS == "linux" {
		if err := exec.Command("systemctl", "is-active", "--quiet", "panel-acme-renew.timer").Run(); err == nil {
			timerActive = true
		}
	}

	boundID := strings.TrimSpace(s.st.GetSetting("panel_https_cert_id"))
	boundAutoRenew := false
	if boundID != "" {
		var ar int
		if s.st.DB.QueryRow(`SELECT auto_renew FROM certificates WHERE id=?`, boundID).Scan(&ar) == nil && ar == 1 {
			boundAutoRenew = true
		}
	}

	source := meta.Source
	if boundID != "" && source == "acme" {
		source = "custom_db"
	}

	return map[string]any{
		"tls_enabled":             en,
		"source":                  source,
		"self_signed":             meta.SelfSigned,
		"fingerprint":             meta.Fingerprint,
		"subject":                 meta.Subject,
		"issuer":                  meta.Issuer,
		"dns_names":               meta.DNSNames,
		"ip_addresses":            meta.IPAddresses,
		"not_before":              meta.NotBefore,
		"not_after":               meta.NotAfter,
		"days_left":               meta.DaysLeft,
		"has_acme_file":           hasACMEFile,
		"acme_renew_timer_active": timerActive,
		"auto_renew_enabled":      timerActive || boundAutoRenew,
		"panel_https_cert_id":     boundID,
	}
}

// SyncPanelCertFromDB writes a stored DB certificate/key pair into DataDir/panel-acme.{crt,key} for HotReloadCert.
func SyncPanelCertFromDB(st *store.Store, certID string) error {
	id := strings.TrimSpace(certID)
	if id == "" || st == nil {
		return nil
	}
	var cPEM, kEnc string
	if err := st.DB.QueryRow(`SELECT cert_pem, key_pem_enc FROM certificates WHERE id=?`, id).Scan(&cPEM, &kEnc); err != nil {
		return fmt.Errorf("certificate %s not found: %w", id, err)
	}
	kPEM, err := st.Vault.Decrypt(kEnc)
	if err != nil {
		return fmt.Errorf("decrypt certificate key: %w", err)
	}
	acmeCrt := filepath.Join(st.DataDir, "panel-acme.crt")
	acmeKey := filepath.Join(st.DataDir, "panel-acme.key")
	_, err = vault.WriteCertKeyPair(acmeCrt, acmeKey, []byte(strings.TrimSpace(cPEM)+"\n"), []byte(strings.TrimSpace(kPEM)+"\n"))
	return err
}

func (s *Server) onCertReplaced(certID, reason string) {
	dom := certID
	if certID != "" {
		var d string
		if s.st.DB.QueryRow(`SELECT primary_domain FROM certificates WHERE id=?`, certID).Scan(&d) == nil && d != "" {
			dom = d
		}
	}
	_, _ = s.wm.Reload()
	if certID != "" && certID == strings.TrimSpace(s.st.GetSetting("panel_https_cert_id")) {
		if err := SyncPanelCertFromDB(s.st, certID); err == nil {
			s.reloadTLS()
		}
	}
	// Push updated cert PEM/key to all online remote nodes that might host websites using this cert
	if certID != "" {
		var cPEM, kEnc string
		if s.st.DB.QueryRow(`SELECT cert_pem, key_pem_enc FROM certificates WHERE id=?`, certID).Scan(&cPEM, &kEnc) == nil {
			if kPEM, derr := s.st.Vault.Decrypt(kEnc); derr == nil && cPEM != "" && kPEM != "" {
				if nodes, nerr := s.hub.ListNodes(); nerr == nil {
					payload, _ := json.Marshal(map[string]string{
						"cert_id":  certID,
						"cert_pem": cPEM,
						"key_pem":  kPEM,
					})
					for _, n := range nodes {
						if !n.IsLocal && n.Status == "online" {
							_, _ = s.hub.ForwardWithOptions(context.Background(), n.ID, http.MethodPost, "/api/v1/agent/cert-sync",
								map[string]string{"Content-Type": "application/json"}, payload, 15*time.Second)
						}
					}
				}
			}
		}
	}
	s.notifySvc.Broadcast("cert", "[Panel] 证书已自动续期替换: "+dom, fmt.Sprintf("证书 %s (%s) 已更新替换并重新加载生效（原因: %s）。", dom, certID, reason))
	s.st.WriteAudit("system", "acme", "operation", "local", "certs", "cert_replaced", dom, "127.0.0.1", "acme", 200, 0, fmt.Sprintf(`{"cert_id":%q,"reason":%q}`, certID, reason))
}

// NotifyTLSReplaced records and broadcasts when HotReloadCert switches the active panel TLS leaf certificate.
func (s *Server) NotifyTLSReplaced(fp string, selfSigned bool) {
	shortFP := fp
	if len(shortFP) > 16 {
		shortFP = shortFP[:16]
	}
	kind := "ACME/自定义证书"
	if selfSigned {
		kind = "自签名兜底证书"
	}
	s.notifySvc.Broadcast("cert", "[Panel] 面板 HTTPS 证书已热替换", fmt.Sprintf("面板 :18888/:19999 已自动热加载 %s (SHA-256: %s...)", kind, shortFP))
	s.st.WriteAudit("system", "tls", "security", "local", "settings", "tls_hot_reload", shortFP, "127.0.0.1", "hot-reload", 200, 0, fmt.Sprintf(`{"self_signed":%v,"fingerprint":%q}`, selfSigned, fp))
}

func (s *Server) handleAgentCertSync(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CertID  string `json:"cert_id"`
		CertPEM string `json:"cert_pem"`
		KeyPEM  string `json:"key_pem"`
	}
	if err := decodeBody(r, &req); err != nil || !regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`).MatchString(req.CertID) {
		auth.WriteJSON(w, 400, 40001, nil, "invalid cert_id")
		return
	}
	certDir := filepath.Join(s.st.DataDir, "certs", req.CertID)
	if _, err := vault.WriteCertKeyPair(filepath.Join(certDir, "fullchain.pem"), filepath.Join(certDir, "privkey.pem"), []byte(strings.TrimSpace(req.CertPEM)+"\n"), []byte(strings.TrimSpace(req.KeyPEM)+"\n")); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	_, _ = s.wm.Reload()
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleGetPanelTLS(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	auth.WriteJSON(w, 200, 0, s.currentPanelTLSStatus(), "ok")
}

func (s *Server) handleUploadPanelTLS(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	var req struct {
		CertPEM string `json:"cert_pem"`
		KeyPEM  string `json:"key_pem"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	certPEM := strings.TrimSpace(req.CertPEM)
	keyPEM := strings.TrimSpace(req.KeyPEM)
	if certPEM == "" || keyPEM == "" {
		auth.WriteJSON(w, 400, 40001, nil, "cert_pem and key_pem are required")
		return
	}
	acmeCrt := filepath.Join(s.st.DataDir, "panel-acme.crt")
	acmeKey := filepath.Join(s.st.DataDir, "panel-acme.key")
	if _, err := vault.WriteCertKeyPair(acmeCrt, acmeKey, []byte(certPEM+"\n"), []byte(keyPEM+"\n")); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	_ = s.st.SetSetting("panel_https_cert_id", "", false)
	s.reloadTLS()
	auth.WriteJSON(w, 200, 0, s.currentPanelTLSStatus(), "ok")
}

func (s *Server) handleDeletePanelTLSCustom(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	if !auth.RequireConfirm(w, r) {
		return
	}
	if runtime.GOOS == "linux" {
		_ = exec.Command("systemctl", "disable", "--now", "panel-acme-renew.timer").Run()
	}
	_ = os.Remove(filepath.Join(s.st.DataDir, "panel-acme.crt"))
	_ = os.Remove(filepath.Join(s.st.DataDir, "panel-acme.key"))
	_ = s.st.SetSetting("panel_https_cert_id", "", false)
	s.reloadTLS()
	auth.WriteJSON(w, 200, 0, s.currentPanelTLSStatus(), "ok")
}

func (s *Server) handleIssuePanelTLS(w http.ResponseWriter, r *http.Request) {
	if !s.requireAdmin(w, r) {
		return
	}
	var req struct {
		Target  string `json:"target"`
		Mode    string `json:"mode"` // webroot | standalone | renew
		Webroot string `json:"webroot"`
		Email   string `json:"email"`
		Force   bool   `json:"force"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode == "" {
		mode = "webroot"
	}
	if mode != "webroot" && mode != "standalone" && mode != "renew" {
		auth.WriteJSON(w, 400, 40001, nil, "mode must be webroot, standalone, or renew")
		return
	}

	var target string
	var isIP bool
	if mode != "renew" {
		var verr error
		target, isIP, verr = validateTLSTarget(req.Target)
		if verr != nil {
			auth.WriteJSON(w, 400, 40001, nil, verr.Error())
			return
		}
	}

	webroot := strings.TrimSpace(req.Webroot)
	if webroot == "" {
		webroot = "/usr/share/nginx/html"
	}
	if !strings.HasPrefix(webroot, "/") || strings.ContainsAny(webroot, "\t\r\n;|&$`<>\"'\\") {
		auth.WriteJSON(w, 400, 40001, nil, "invalid webroot path")
		return
	}
	webroot = path.Clean(webroot)

	email := strings.TrimSpace(req.Email)
	if email != "" && (strings.ContainsAny(email, " \t\r\n;|&$`<>\"'\\/") || !strings.Contains(email, "@")) {
		auth.WriteJSON(w, 400, 40001, nil, "invalid email")
		return
	}

	title := "面板 HTTPS 证书续期"
	if mode != "renew" {
		title = "签发面板 HTTPS 证书: " + target
	}
	dataDir := s.st.DataDir
	acmeCrt := filepath.Join(dataDir, "panel-acme.crt")
	acmeKey := filepath.Join(dataDir, "panel-acme.key")

	tsk := s.taskMgr.StartAsyncStreamContext("local", "panel_tls", title, func(ctx context.Context, appendLog func(string)) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if runtime.GOOS != "linux" {
			return fmt.Errorf("ACME issuance via acme.sh requires Linux production host")
		}
		homeDir, _ := os.UserHomeDir()
		if homeDir == "" {
			homeDir = "/root"
		}
		acmeHome := filepath.Join(homeDir, ".acme.sh")
		acmeBin := filepath.Join(acmeHome, "acme.sh")
		if mode == "renew" {
			appendLog("[tls] Running acme.sh --cron renewal check ...\n")
			forceArg := ""
			if req.Force {
				forceArg = " --force"
			}
			cmd := exec.CommandContext(ctx, "/bin/sh", "-c", fmt.Sprintf("%s --cron --home %s%s", shellQuoteSingle(acmeBin), shellQuoteSingle(acmeHome), forceArg))
			out, err := cmd.CombinedOutput()
			appendLog(string(out) + "\n")
			if err != nil {
				var ee *exec.ExitError
				if errors.As(err, &ee) && ee.ExitCode() == 2 {
					appendLog("[tls] Certificate not due for renewal yet (exit code 2).\n")
				} else {
					return fmt.Errorf("renew failed: %w", err)
				}
			}
			_ = os.Chmod(acmeKey, 0o600)
			if _, statErr := os.Stat(acmeCrt); statErr == nil {
				_ = s.st.SetSetting("panel_https_cert_id", "", false)
			}
			fp, self := s.reloadTLS()
			appendLog(fmt.Sprintf("[tls] Hot-reloaded TLS cert (self_signed=%v, fp=%s)\n", self, fp))
			return nil
		}

		if _, err := os.Stat(acmeBin); err != nil {
			appendLog("[tls] Installing acme.sh to " + acmeHome + " ...\n")
			acctArg := ""
			if email != "" {
				acctArg = "--accountemail " + shellQuoteSingle(email)
			}
			instCmd := fmt.Sprintf("curl -fsSL https://raw.githubusercontent.com/acmesh-official/acme.sh/master/acme.sh | sh -s -- --install-online --nocron %s", acctArg)
			out, ierr := exec.CommandContext(ctx, "/bin/sh", "-c", instCmd).CombinedOutput()
			appendLog(string(out) + "\n")
			if ierr != nil {
				return fmt.Errorf("install acme.sh: %w", ierr)
			}
		}

		var issueParts []string
		issueParts = append(issueParts, shellQuoteSingle(acmeBin), "--issue", "--server", "letsencrypt", "--keylength", "ec-384", "-d", shellQuoteSingle(target))
		if isIP {
			issueParts = append(issueParts, "--certificate-profile", "shortlived", "--days", "3")
		}
		if mode == "standalone" {
			issueParts = append(issueParts, "--standalone")
		} else {
			if err := os.MkdirAll(webroot, 0o755); err != nil {
				return err
			}
			issueParts = append(issueParts, "-w", shellQuoteSingle(webroot))
		}
		appendLog("[tls] Requesting Let's Encrypt certificate...\n")
		out, err := exec.CommandContext(ctx, "/bin/sh", "-c", strings.Join(issueParts, " ")).CombinedOutput()
		appendLog(string(out) + "\n")
		if err != nil {
			return fmt.Errorf("acme.sh --issue failed: %w", err)
		}

		reloadCmd := "chmod 600 " + shellQuoteSingle(acmeKey)
		installCmd := fmt.Sprintf("%s --install-cert --ecc -d %s --fullchain-file %s --key-file %s --reloadcmd %s",
			shellQuoteSingle(acmeBin), shellQuoteSingle(target), shellQuoteSingle(acmeCrt), shellQuoteSingle(acmeKey), shellQuoteSingle(reloadCmd))
		appendLog("[tls] Installing cert to " + acmeCrt + " ...\n")
		iout, ierr := exec.Command("/bin/sh", "-c", installCmd).CombinedOutput()
		appendLog(string(iout) + "\n")
		if ierr != nil {
			return fmt.Errorf("acme.sh --install-cert failed: %w", ierr)
		}
		_ = os.Chmod(acmeKey, 0o600)

		svcContent := fmt.Sprintf("[Unit]\nDescription=Renew Panel ACME TLS Certificate\nAfter=network-online.target\nWants=network-online.target\n\n[Service]\nType=oneshot\nSuccessExitStatus=0 2\nExecStart=%s --cron --home %s\nExecStartPost=-/bin/chmod 600 %s\n", acmeBin, acmeHome, shellQuoteSingle(acmeKey))
		timerContent := "[Unit]\nDescription=Periodic Panel ACME Certificate Renewal\n\n[Timer]\nOnBootSec=10min\nOnUnitActiveSec=12h\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n"
		_ = os.WriteFile("/etc/systemd/system/panel-acme-renew.service", []byte(svcContent), 0o644)
		_ = os.WriteFile("/etc/systemd/system/panel-acme-renew.timer", []byte(timerContent), 0o644)
		_ = exec.Command("systemctl", "daemon-reload").Run()
		_ = exec.Command("systemctl", "enable", "--now", "panel-acme-renew.timer").Run()

		_ = s.st.SetSetting("panel_https_cert_id", "", false)
		fp, self := s.reloadTLS()
		appendLog(fmt.Sprintf("[tls] Active TLS hot-reloaded (self_signed=%v, sha256=%s)\n", self, fp))
		return nil
	})
	auth.WriteJSON(w, 200, 0, tsk, "ok")
}
