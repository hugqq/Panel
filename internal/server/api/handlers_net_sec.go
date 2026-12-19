package api

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/websocket"
	cryptossh "golang.org/x/crypto/ssh"

	cronmgr "panel/internal/agentcore/cron"
	"panel/internal/agentcore/disk"
	"panel/internal/agentcore/docker"
	"panel/internal/agentcore/forward"
	"panel/internal/agentcore/process"
	sshmgr "panel/internal/agentcore/ssh"
	"panel/internal/auth"
	"panel/internal/provider"
	"panel/internal/server/ai"
	"panel/internal/server/cve"
	"panel/internal/server/nodehub"
	"panel/internal/server/notify"
	"panel/internal/server/storage"
	"panel/internal/store"
	"panel/internal/vault"
	"panel/internal/version"
)

var wsUpgrader = websocket.Upgrader{
	CheckOrigin: auth.CheckSameOrigin,
}

func (s *Server) upgradeWS(w http.ResponseWriter, r *http.Request) (*websocket.Conn, error) {
	up := wsUpgrader
	if s != nil && s.authSvc != nil {
		up.CheckOrigin = s.authSvc.CheckSameOrigin
	}
	return up.Upgrade(w, r, nil)
}

var (
	reAgentToken = regexp.MustCompile(`^[a-zA-Z0-9_-]{8,128}$`)
	reAgentNID   = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)
	reHostSafe   = regexp.MustCompile(`^[a-zA-Z0-9._:-]{1,253}$`)
	reAPIScope   = regexp.MustCompile(`^(\*|read|write|[a-z0-9_-]+(:(read|write))?)$`)
	reSecretLog  = regexp.MustCompile(`(?i)((?:token|password|passwd|secret|api_key|psid_)[=:\s]+)[^\s"'&]+`)
)

func extractHost(hostPort string) string {
	h := strings.TrimSpace(hostPort)
	if h == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		return strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	}
	return strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
}

func formatHostPortURL(host, port string) string {
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return net.JoinHostPort(host, port)
	}
	return host + ":" + port
}

func (s *Server) effectiveWebPort() string {
	if p := strings.TrimSpace(os.Getenv("PANEL_WEB_PORT")); p != "" {
		return p
	}
	if p := strings.TrimSpace(s.st.GetSetting("web_port")); p != "" {
		return p
	}
	return "18888"
}

func (s *Server) effectiveAPIPort() string {
	if p := strings.TrimSpace(os.Getenv("PANEL_API_PORT")); p != "" {
		return p
	}
	if p := strings.TrimSpace(s.st.GetSetting("api_port")); p != "" {
		return p
	}
	return "19999"
}

func redactLogSecrets(s string) string {
	return reSecretLog.ReplaceAllString(s, "${1}[REDACTED]")
}

func redactCmdline(s string) string {
	s = reSecretLog.ReplaceAllString(s, "${1}[REDACTED]")
	reFlags := regexp.MustCompile(`(?i)(--?(?:token|password|passwd|pass|secret|api-key|auth)|-[pa])(\s+|=)[^\s"']+`)
	return reFlags.ReplaceAllString(s, "${1}${2}[REDACTED]")
}

// ==================== AUTH, ENTRANCE & SESSIONS ====================

func (s *Server) setEntranceCookie(w http.ResponseWriter, r *http.Request, code string) {
	http.SetCookie(w, &http.Cookie{
		Name:     auth.EntranceCookieName,
		Value:    code,
		Path:     "/",
		MaxAge:   86400 * 30,
		HttpOnly: true,
		Secure:   s.isHTTPSRequest(r),
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) handleEntrance(w http.ResponseWriter, r *http.Request) {
	if banned, _ := s.authSvc.CheckIPBlacklist(r); banned {
		auth.WriteJSON(w, 403, 40302, nil, "IP blacklisted for 24 hours due to repeated failed logins")
		return
	}
	if !s.authSvc.CheckIPWhitelist(r) {
		auth.WriteJSON(w, 403, 40301, nil, "IP not in whitelist")
		return
	}
	code := strings.Trim(strings.TrimSpace(r.PathValue("code")), "/")
	expected := strings.Trim(strings.TrimSpace(s.st.GetSetting("entrance_code")), "/")
	if expected != "" && subtle.ConstantTimeCompare([]byte(code), []byte(expected)) != 1 {
		s.authSvc.RecordEntranceFail(s.authSvc.ClientIP(r), r.UserAgent())
		w.WriteHeader(http.StatusNotFound)
		return
	}
	s.setEntranceCookie(w, r, code)
	http.Redirect(w, r, "/", http.StatusFound)
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !s.authSvc.CheckCSRF(r) {
		auth.WriteJSON(w, 403, 40305, nil, "CSRF validation failed: cross-origin request blocked")
		return
	}
	if banned, _ := s.authSvc.CheckIPBlacklist(r); banned {
		auth.WriteJSON(w, 403, 40302, nil, "该 IP 累计登录失败 5 次，已被拉黑限制 24 小时")
		return
	}
	if !s.authSvc.CheckIPWhitelist(r) {
		auth.WriteJSON(w, 403, 40301, nil, "IP not in whitelist")
		return
	}
	if !s.authSvc.CheckEntrance(r) {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	res, err := s.authSvc.Login(req.Username, req.Password, s.authSvc.ClientIP(r), r.UserAgent())
	if err != nil {
		if errors.Is(err, auth.ErrIPBanned) {
			auth.WriteJSON(w, 403, 40302, nil, err.Error())
			return
		}
		auth.WriteJSON(w, 401, 40101, nil, err.Error())
		return
	}
	if !res.Require2FA && res.Token != "" {
		http.SetCookie(w, &http.Cookie{
			Name:     auth.SessionCookieName,
			Value:    res.Token,
			Path:     "/",
			HttpOnly: true,
			Secure:   s.isHTTPSRequest(r),
			SameSite: http.SameSiteStrictMode,
			MaxAge:   int(auth.SessionTTL.Seconds()),
		})
	}
	auth.WriteJSON(w, 200, 0, res, "ok")
}

func (s *Server) handleVerify2FA(w http.ResponseWriter, r *http.Request) {
	if !s.authSvc.CheckCSRF(r) {
		auth.WriteJSON(w, 403, 40305, nil, "CSRF validation failed: cross-origin request blocked")
		return
	}
	if banned, _ := s.authSvc.CheckIPBlacklist(r); banned {
		auth.WriteJSON(w, 403, 40302, nil, "该 IP 累计登录失败 5 次，已被拉黑限制 24 小时")
		return
	}
	if !s.authSvc.CheckIPWhitelist(r) {
		auth.WriteJSON(w, 403, 40301, nil, "IP not in whitelist")
		return
	}
	if !s.authSvc.CheckEntrance(r) {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	var req struct {
		MFATicket string `json:"mfa_ticket"`
		Code      string `json:"code"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	res, err := s.authSvc.Verify2FALogin(req.MFATicket, req.Code, s.authSvc.ClientIP(r), r.UserAgent())
	if err != nil {
		if errors.Is(err, auth.ErrIPBanned) {
			auth.WriteJSON(w, 403, 40302, nil, err.Error())
			return
		}
		auth.WriteJSON(w, 401, 40102, nil, err.Error())
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     auth.SessionCookieName,
		Value:    res.Token,
		Path:     "/",
		HttpOnly: true,
		Secure:   s.isHTTPSRequest(r),
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(auth.SessionTTL.Seconds()),
	})
	auth.WriteJSON(w, 200, 0, res, "ok")
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if !s.authSvc.CheckCSRF(r) {
		auth.WriteJSON(w, 403, 40305, nil, "CSRF validation failed: cross-origin request blocked")
		return
	}
	s.authSvc.Logout(r)
	http.SetCookie(w, &http.Cookie{
		Name:     auth.SessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   s.isHTTPSRequest(r),
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
	})
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleAuthMe(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.GetPrincipal(r)
	var totpEnabled int
	_ = s.st.DB.QueryRow(`SELECT totp_enabled FROM users WHERE id=?`, p.UserID).Scan(&totpEnabled)
	role := auth.NormalizeRole(p.Role)
	var settings map[string]string
	if role == "viewer" {
		settings = map[string]string{
			"panel_name":     s.st.GetSetting("panel_name"),
			"theme":          s.st.GetSetting("theme"),
			"network_region": s.st.GetSetting("network_region"),
			"panel_lang":     s.st.GetSetting("panel_lang"),
		}
	} else {
		settings, _ = s.st.GetAllSettings()
	}
	auth.WriteJSON(w, 200, 0, map[string]any{
		"user_id":      p.UserID,
		"username":     p.Username,
		"role":         role,
		"totp_enabled": totpEnabled == 1,
		"settings":     settings,
	}, "ok")
}

func (s *Server) handle2FASetup(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.GetPrincipal(r)
	var enabled int
	_ = s.st.DB.QueryRow(`SELECT totp_enabled FROM users WHERE id=?`, p.UserID).Scan(&enabled)
	if enabled == 1 {
		auth.WriteJSON(w, 400, 40001, nil, "disable existing 2FA before setting up a new secret")
		return
	}
	sec, err := auth.GenerateTOTPSecret()
	if err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	enc, _ := s.st.Vault.Encrypt(sec)
	_, _ = s.st.DB.Exec(`UPDATE users SET totp_pending_secret_enc=? WHERE id=?`, enc, p.UserID)
	uri := auth.TOTPUri("Panel", p.Username, sec)
	qr, _ := vault.QRMatrix(uri)
	auth.WriteJSON(w, 200, 0, map[string]any{
		"secret":    sec,
		"uri":       uri,
		"qr_matrix": qr,
	}, "ok")
}

func (s *Server) handle2FAEnable(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.GetPrincipal(r)
	var req struct {
		Code string `json:"code"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	var pendEnc, curEnc string
	_ = s.st.DB.QueryRow(`SELECT COALESCE(totp_pending_secret_enc,''), COALESCE(totp_secret_enc,'') FROM users WHERE id=?`, p.UserID).Scan(&pendEnc, &curEnc)
	targetEnc := pendEnc
	if targetEnc == "" {
		targetEnc = curEnc
	}
	sec, _ := s.st.Vault.Decrypt(targetEnc)
	okStep, step := auth.VerifyTOTPStep(sec, req.Code, time.Now())
	if !okStep {
		auth.WriteJSON(w, 400, 40001, nil, "invalid 6-digit TOTP code")
		return
	}
	codes := make([]string, 0, 8)
	hashes := make([]string, 0, 8)
	for i := 0; i < 8; i++ {
		rc := strings.ToUpper(vault.RandomHex(4))
		codes = append(codes, rc[:4]+"-"+rc[4:])
		hashes = append(hashes, vault.SHA256Hex(rc[:4]+"-"+rc[4:]))
	}
	hashesJSON, _ := json.Marshal(hashes)
	_, _ = s.st.DB.Exec(`UPDATE users SET totp_enabled=1, totp_secret_enc=?, totp_pending_secret_enc='', totp_recovery_codes_json=?, totp_last_step=? WHERE id=?`,
		targetEnc, string(hashesJSON), step, p.UserID)
	auth.WriteJSON(w, 200, 0, map[string]any{"recovery_codes": codes}, "ok")
}

func (s *Server) handle2FADisable(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.GetPrincipal(r)
	if p.ViaAPITok {
		auth.WriteJSON(w, 403, 40303, nil, "cannot disable 2FA via API token")
		return
	}
	var req struct {
		CurrentPassword string `json:"current_password"`
		Code            string `json:"code"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	var pwHash, totpEnc, recoveryJSON string
	var totpEnabled int
	if err := s.st.DB.QueryRow(`SELECT password_hash, COALESCE(totp_secret_enc,''), COALESCE(totp_recovery_codes_json,'[]'), totp_enabled FROM users WHERE id=?`, p.UserID).
		Scan(&pwHash, &totpEnc, &recoveryJSON, &totpEnabled); err != nil {
		auth.WriteJSON(w, 404, 40404, nil, "user not found")
		return
	}
	if !store.VerifyPassword(req.CurrentPassword, pwHash) {
		auth.WriteJSON(w, 401, 40101, nil, "current password is incorrect")
		return
	}
	if totpEnabled == 1 && totpEnc != "" {
		sec, _ := s.st.Vault.Decrypt(totpEnc)
		cleanCode := strings.TrimSpace(req.Code)
		okCode, _ := auth.VerifyTOTPStep(sec, cleanCode, time.Now())
		if !okCode && cleanCode != "" {
			var hashes []string
			if json.Unmarshal([]byte(recoveryJSON), &hashes) == nil {
				h := vault.SHA256Hex(strings.ToUpper(cleanCode))
				for _, item := range hashes {
					if subtle.ConstantTimeCompare([]byte(item), []byte(h)) == 1 {
						okCode = true
						break
					}
				}
			}
		}
		if !okCode {
			auth.WriteJSON(w, 400, 40001, nil, "valid 2FA code or recovery code is required")
			return
		}
	}
	_, _ = s.st.DB.Exec(`UPDATE users SET totp_enabled=0, totp_secret_enc='', totp_pending_secret_enc='', totp_recovery_codes_json='[]', totp_last_step=0 WHERE id=?`, p.UserID)
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.GetPrincipal(r)
	now := time.Now().Unix()
	rows, err := s.st.DB.Query(`SELECT id, ip, user_agent, last_seen_at, created_at FROM sessions WHERE user_id=? AND expires_at > ? ORDER BY last_seen_at DESC`, p.UserID, now)
	if err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	defer rows.Close()
	list := make([]map[string]any, 0)
	for rows.Next() {
		var id, ip, ua string
		var ls, ca int64
		if rows.Scan(&id, &ip, &ua, &ls, &ca) == nil {
			list = append(list, map[string]any{"id": id, "ip": ip, "user_agent": ua, "last_seen_at": ls, "created_at": ca, "current": id == p.SessionID})
		}
	}
	auth.WriteJSON(w, 200, 0, list, "ok")
}

func (s *Server) handleRevokeSession(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.GetPrincipal(r)
	_, _ = s.st.DB.Exec(`DELETE FROM sessions WHERE id=? AND user_id=?`, r.PathValue("id"), p.UserID)
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleListAPIKeys(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.GetPrincipal(r)
	rows, err := s.st.DB.Query(`SELECT id, user_id, name, token_prefix, scopes_json, allowed_ips_json, expires_at, last_used_at, created_at FROM api_tokens WHERE user_id=? ORDER BY created_at DESC`, p.UserID)
	if err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	defer rows.Close()
	list := make([]map[string]any, 0)
	for rows.Next() {
		var id, uid, nm, pf, sc, ips string
		var exp, lu, ca int64
		if rows.Scan(&id, &uid, &nm, &pf, &sc, &ips, &exp, &lu, &ca) == nil {
			list = append(list, map[string]any{"id": id, "user_id": uid, "name": nm, "token_prefix": pf, "scopes_json": sc, "allowed_ips_json": ips, "expires_at": exp, "last_used_at": lu, "created_at": ca})
		}
	}
	auth.WriteJSON(w, 200, 0, list, "ok")
}

func (s *Server) handleCreateAPIKey(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.GetPrincipal(r)
	if p.ViaAPITok {
		var callerScopes []string
		hasWildcard := json.Unmarshal([]byte(p.TokenScope), &callerScopes) == nil && func() bool {
			for _, sc := range callerScopes {
				if strings.TrimSpace(sc) == "*" {
					return true
				}
			}
			return false
		}()
		if !hasWildcard {
			auth.WriteJSON(w, 403, 40303, nil, "cannot create API keys from a scoped API token")
			return
		}
	}
	var req struct {
		Name          string `json:"name"`
		Scopes        string `json:"scopes"`
		AllowedIPs    string `json:"allowed_ips"`
		ExpiresAt     int64  `json:"expires_at"`
		ExpiresInDays int    `json:"expires_in_days"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" {
		req.Name = "ci-token"
	}
	scopesStr := strings.TrimSpace(req.Scopes)
	if scopesStr == "" {
		scopesStr = `["*"]`
	}
	var parsedScopes []string
	if err := json.Unmarshal([]byte(scopesStr), &parsedScopes); err != nil || len(parsedScopes) == 0 {
		auth.WriteJSON(w, 400, 40001, nil, "scopes must be a non-empty JSON string array")
		return
	}
	for _, sc := range parsedScopes {
		clean := strings.ToLower(strings.TrimSpace(sc))
		if !reAPIScope.MatchString(clean) {
			auth.WriteJSON(w, 400, 40001, nil, "invalid scope entry: "+sc)
			return
		}
	}
	ipsStr := strings.TrimSpace(req.AllowedIPs)
	if ipsStr == "" {
		ipsStr = `[]`
	}
	var parsedIPs []string
	if err := json.Unmarshal([]byte(ipsStr), &parsedIPs); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, "allowed_ips must be a JSON string array")
		return
	}
	for _, entry := range parsedIPs {
		e := strings.TrimSpace(entry)
		if e == "" {
			continue
		}
		if strings.Contains(e, "/") {
			if _, _, err := net.ParseCIDR(e); err != nil {
				auth.WriteJSON(w, 400, 40001, nil, "invalid CIDR in allowed_ips: "+entry)
				return
			}
		} else if net.ParseIP(e) == nil {
			auth.WriteJSON(w, 400, 40001, nil, "invalid IP in allowed_ips: "+entry)
			return
		}
	}
	now := time.Now().Unix()
	expAt := req.ExpiresAt
	if expAt == 0 && req.ExpiresInDays > 0 {
		expAt = now + int64(req.ExpiresInDays)*86400
	}

	raw := "pnl_live_" + vault.RandomHex(16)
	prefix := raw[:16] + "..."
	id := newID("ak")
	_, err := s.st.DB.Exec(`INSERT INTO api_tokens(id, user_id, name, token_prefix, token_hash, scopes_json, allowed_ips_json, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		id, p.UserID, req.Name, prefix, vault.SHA256Hex(raw), scopesStr, ipsStr, expAt, now)
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, map[string]any{"id": id, "token": raw, "prefix": prefix, "expires_at": expAt}, "ok")
}

func (s *Server) handleDeleteAPIKey(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.GetPrincipal(r)
	_, _ = s.st.DB.Exec(`DELETE FROM api_tokens WHERE id=? AND user_id=?`, r.PathValue("id"), p.UserID)
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

// ==================== METRICS ====================

func (s *Server) handleMetricsOverview(w http.ResponseWriter, r *http.Request) {
	auth.WriteJSON(w, 200, 0, s.mc.Overview(), "ok")
}

func (s *Server) handleMetricsHistory(w http.ResponseWriter, r *http.Request) {
	list, err := s.mc.History(r.URL.Query().Get("range"))
	if err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, list, "ok")
}

func (s *Server) handleMetricsWS(w http.ResponseWriter, r *http.Request) {
	conn, err := s.upgradeWS(w, r)
	if err != nil {
		return
	}
	defer conn.Close()
	nodeID := strings.TrimSpace(r.URL.Query().Get("node_id"))
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		for {
			if _, _, rerr := conn.ReadMessage(); rerr != nil {
				return
			}
		}
	}()
	t := time.NewTicker(2 * time.Second)
	defer t.Stop()

	sendOnce := func() bool {
		if nodeID != "" && nodeID != "local" {
			ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
			resp, ferr := s.hub.ForwardWithOptions(ctx, nodeID, http.MethodGet, "/api/v1/metrics/overview", nil, nil, 5*time.Second)
			cancel()
			if ferr != nil || resp.Status >= 400 {
				return true
			}
			var env struct {
				Data struct {
					Latest json.RawMessage `json:"latest"`
				} `json:"data"`
			}
			if json.Unmarshal(resp.Body, &env) == nil && len(env.Data.Latest) > 0 {
				_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
				return conn.WriteMessage(websocket.TextMessage, env.Data.Latest) == nil
			}
			return true
		}
		_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		return conn.WriteJSON(s.mc.Latest()) == nil
	}

	if !sendOnce() {
		return
	}
	for {
		select {
		case <-closed:
			return
		case <-r.Context().Done():
			return
		case <-t.C:
			if !sendOnce() {
				return
			}
		}
	}
}

// ==================== WIREGUARD, FORWARDS, FIREWALL & NODES ====================

func (s *Server) handleWGTopology(w http.ResponseWriter, r *http.Request) {
	_, _ = s.wg.EnsureLocalHubPeer()
	cfg, peers, err := s.wg.Topology()
	if err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, map[string]any{"config": cfg, "peers": peers}, "ok")
}

func (s *Server) handleWGDeploySSH(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Host       string `json:"host"`
		Port       string `json:"port"`
		Username   string `json:"username"`
		AuthType   string `json:"auth_type"` // password | key | both
		Password   string `json:"password"`
		SSHKeyID   string `json:"ssh_key_id"`
		PrivateKey string `json:"private_key"`
		Passphrase string `json:"passphrase"`
		MasterIP   string `json:"master_ip"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	req.Host = strings.TrimSpace(req.Host)
	mode := strings.ToLower(strings.TrimSpace(req.AuthType))
	if mode == "" {
		mode = "password"
	}
	if req.Host == "" {
		auth.WriteJSON(w, 400, 40001, nil, "host is required")
		return
	}
	if (mode == "password" || mode == "both") && req.Password == "" {
		auth.WriteJSON(w, 400, 40001, nil, "password is required for password / both auth")
		return
	}
	if (mode == "key" || mode == "both") && strings.TrimSpace(req.SSHKeyID) == "" && strings.TrimSpace(req.PrivateKey) == "" {
		auth.WriteJSON(w, 400, 40001, nil, "ssh_key_id or private_key is required for key / both auth")
		return
	}
	sshPort, _ := strconv.Atoi(strings.TrimSpace(req.Port))
	if sshPort <= 0 {
		sshPort = 22
	}
	masterHost := strings.TrimSpace(req.MasterIP)
	if masterHost == "" {
		masterHost = extractHost(r.Host)
	}
	tlsEn, tlsSelf, _ := s.tlsInfo()
	scheme := "http"
	curlFlag := "-fsSL"
	if s.isHTTPSRequest(r) || tlsEn {
		scheme = "https"
		if tlsSelf {
			if pin := s.activeCertSPKIPin(); pin != "" {
				curlFlag = "-fsSkL --pinnedpubkey " + pin
			} else {
				curlFlag = "-fsSkL"
			}
		}
	}
	webPort := s.effectiveWebPort()
	tsk := s.taskMgr.StartAsync("local", "wg_deploy", "SSH 一键部署节点 & WireGuard ("+req.Host+")", func() (string, error) {
		nodeID, enrollTok, err := s.hub.CreatePendingNode("node-"+req.Host, req.Host)
		if err != nil {
			return "", err
		}
		cmd := fmt.Sprintf("curl %s '%s://%s/api/v1/agent/install.sh?token=%s&node_id=%s' | sudo bash", curlFlag, scheme, formatHostPortURL(masterHost, webPort), enrollTok, nodeID)
		return s.sshm.RunOneShotWithOpts(sshmgr.CustomDialOpts{
			Host:       req.Host,
			Port:       sshPort,
			Username:   req.Username,
			AuthType:   mode,
			Password:   req.Password,
			SSHKeyID:   req.SSHKeyID,
			PrivateKey: req.PrivateKey,
			Passphrase: req.Passphrase,
		}, cmd)
	})
	auth.WriteJSON(w, 200, 0, tsk, "ok")
}

func (s *Server) handleWGReconcile(w http.ResponseWriter, r *http.Request) {
	_, _ = s.st.DB.Exec(`UPDATE wg_networks SET enabled=1`)
	_, _ = s.wg.EnsureLocalHubPeer()
	if err := s.wg.ReconcileLocal(); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleWGSyncNodes(w http.ResponseWriter, r *http.Request) {
	_, _ = s.wg.EnsureLocalHubPeer()
	hubHost := extractHost(r.Host)
	nodes, err := s.hub.ListNodes()
	if err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	cfg, _, err := s.wg.Topology()
	if err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	results := make([]map[string]any, 0)
	for _, n := range nodes {
		if n.IsLocal {
			continue
		}
		if _, perr := s.wg.EnsureNodePeer(n.ID, n.Name, n.PublicIP); perr != nil {
			results = append(results, map[string]any{"node_id": n.ID, "ok": false, "error": perr.Error()})
			continue
		}
		if n.Status != "online" {
			results = append(results, map[string]any{"node_id": n.ID, "ok": false, "error": "node offline"})
			continue
		}
		iface, rawConf, berr := s.wg.BuildNodeConfig(n.ID, hubHost)
		if berr != nil {
			results = append(results, map[string]any{"node_id": n.ID, "ok": false, "error": berr.Error()})
			continue
		}
		payload, _ := json.Marshal(map[string]any{
			"interface":     iface,
			"config":        rawConf,
			"listen_port":   cfg.ListenPort,
			"auto_firewall": cfg.AutoFirewall,
		})
		resp, ferr := s.hub.ForwardWithOptions(r.Context(), n.ID, http.MethodPost, "/api/v1/agent/wg-apply",
			map[string]string{"Content-Type": "application/json"}, payload, 30*time.Second)
		if ferr != nil || resp.Status >= 400 {
			errMsg := string(resp.Body)
			if ferr != nil {
				errMsg = ferr.Error()
			}
			results = append(results, map[string]any{"node_id": n.ID, "ok": false, "error": errMsg})
			continue
		}
		results = append(results, map[string]any{"node_id": n.ID, "ok": true})
	}
	_ = s.wg.ReconcileLocal()
	auth.WriteJSON(w, 200, 0, results, "ok")
}

func (s *Server) handleAgentWGApply(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Interface    string `json:"interface"`
		Config       string `json:"config"`
		ListenPort   int    `json:"listen_port"`
		AutoFirewall bool   `json:"auto_firewall"`
	}
	if err := decodeBody(r, &req); err != nil || req.Interface == "" || req.Config == "" {
		auth.WriteJSON(w, 400, 40001, nil, "interface and config required")
		return
	}
	if err := s.wg.ApplyRawConfig(req.Interface, req.Config, req.ListenPort, req.AutoFirewall); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleWGAddClient(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
	}
	_ = decodeBody(r, &req)
	_, _ = s.st.DB.Exec(`UPDATE wg_networks SET enabled=1`)
	p, err := s.wg.AddClient(req.Name)
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, p, "ok")
}

func (s *Server) handleWGExportClient(w http.ResponseWriter, r *http.Request) {
	host := extractHost(r.Host)
	conf, err := s.wg.ExportClientConf(r.PathValue("id"), host)
	if err != nil {
		auth.WriteJSON(w, 404, 40404, nil, err.Error())
		return
	}
	qr, _ := vault.QRMatrix(conf)
	auth.WriteJSON(w, 200, 0, map[string]any{"conf": conf, "qr_matrix": qr}, "ok")
}

func (s *Server) handleWGDeletePeer(w http.ResponseWriter, r *http.Request) {
	_, _ = s.st.DB.Exec(`DELETE FROM wg_peers WHERE id=?`, r.PathValue("id"))
	_ = s.wg.ReconcileLocal()
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleListForwards(w http.ResponseWriter, r *http.Request) {
	s.refreshAllForwardStats()
	list, err := s.fw.List()
	if err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, list, "ok")
}

func (s *Server) handleCreateForward(w http.ResponseWriter, r *http.Request) {
	var rule forward.Rule
	if err := decodeBody(r, &rule); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if rule.EntryNodeID == "" {
		if xnid := strings.TrimSpace(r.Header.Get("X-Node-ID")); xnid != "" {
			rule.EntryNodeID = xnid
		} else {
			rule.EntryNodeID = "local"
		}
	}
	if rule.Protocol == "" {
		rule.Protocol = "TCP+UDP"
	}
	created, err := s.fw.Create(rule)
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	s.syncAllForwards()
	auth.WriteJSON(w, 200, 0, created, "ok")
}

func (s *Server) handleToggleForward(w http.ResponseWriter, r *http.Request) {
	if err := s.fw.Toggle(r.PathValue("id")); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	s.syncAllForwards()
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleDeleteForward(w http.ResponseWriter, r *http.Request) {
	if !auth.RequireConfirm(w, r) {
		return
	}
	if err := s.fw.Delete(r.PathValue("id")); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	s.syncAllForwards()
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleFirewallStatus(w http.ResponseWriter, r *http.Request) {
	drv, on, rules, err := s.prov.FirewallStatus()
	if err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	s.fwMu.Lock()
	pending := s.fwPending
	s.fwMu.Unlock()
	auth.WriteJSON(w, 200, 0, map[string]any{
		"driver":          drv,
		"enabled":         on,
		"rules":           rules,
		"pending_confirm": pending,
	}, "ok")
}

func (s *Server) armFirewallRollback(rollback func()) {
	if s.st.GetSetting("fw_protect_15s") != "true" {
		return
	}
	s.fwMu.Lock()
	defer s.fwMu.Unlock()
	if s.fwTimer != nil {
		s.fwTimer.Stop()
	}
	s.fwPending = true
	s.fwRollbackFn = rollback
	s.fwTimer = time.AfterFunc(15*time.Second, func() {
		s.fwMu.Lock()
		pending := s.fwPending
		fn := s.fwRollbackFn
		s.fwPending = false
		s.fwMu.Unlock()
		if pending && fn != nil {
			fn()
		}
	})
}

func (s *Server) handleFirewallToggle(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	_, prevOn, _, _ := s.prov.FirewallStatus()
	if err := s.prov.FirewallSetEnabled(req.Enabled); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if req.Enabled {
		s.armFirewallRollback(func() { _ = s.prov.FirewallSetEnabled(prevOn) })
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleFirewallAddRule(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action string `json:"action"`
		Proto  string `json:"proto"`
		Port   string `json:"port"`
		Source string `json:"source"`
		Note   string `json:"note"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if req.Action == "" {
		req.Action = "ACCEPT"
	}
	if req.Proto == "" {
		req.Proto = "TCP"
	}
	_, _, prevRules, _ := s.prov.FirewallStatus()
	prevIDs := make(map[string]bool, len(prevRules))
	for _, rl := range prevRules {
		prevIDs[rl.ID] = true
	}
	if err := s.prov.FirewallAddRule(req.Action, req.Proto, req.Port, req.Source, req.Note); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	_, _, newRules, _ := s.prov.FirewallStatus()
	var addedIDs []string
	for _, rl := range newRules {
		if !prevIDs[rl.ID] {
			addedIDs = append(addedIDs, rl.ID)
		}
	}
	if len(addedIDs) > 0 {
		s.armFirewallRollback(func() {
			for _, id := range addedIDs {
				_ = s.prov.FirewallDeleteRule(id)
			}
		})
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleFirewallDeleteRule(w http.ResponseWriter, r *http.Request) {
	if !auth.RequireConfirm(w, r) {
		return
	}
	id := r.URL.Query().Get("id")
	var deletedRule *provider.FirewallRule
	if _, _, rules, err := s.prov.FirewallStatus(); err == nil {
		for _, rl := range rules {
			if rl.ID == id {
				cp := rl
				deletedRule = &cp
				break
			}
		}
	}
	if err := s.prov.FirewallDeleteRule(id); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if deletedRule != nil {
		rl := *deletedRule
		s.armFirewallRollback(func() {
			_ = s.prov.FirewallAddRule(rl.Action, rl.Proto, rl.Port, rl.Source, rl.Note)
		})
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleFirewallConfirm(w http.ResponseWriter, r *http.Request) {
	s.fwMu.Lock()
	if s.fwTimer != nil {
		s.fwTimer.Stop()
	}
	s.fwPending = false
	s.fwRollbackFn = nil
	s.fwMu.Unlock()
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleFirewallRollback(w http.ResponseWriter, r *http.Request) {
	s.fwMu.Lock()
	if s.fwTimer != nil {
		s.fwTimer.Stop()
	}
	fn := s.fwRollbackFn
	s.fwPending = false
	s.fwRollbackFn = nil
	s.fwMu.Unlock()
	if fn != nil {
		fn()
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleListeningPorts(w http.ResponseWriter, r *http.Request) {
	ports, _ := s.prov.ListeningPorts()
	auth.WriteJSON(w, 200, 0, ports, "ok")
}

func fillLocalNodeIP(r *http.Request, n *nodehub.NodeInfo) {
	if n.IsLocal {
		n.AgentVersion = version.Version
		if n.PublicIP == "" || n.PublicIP == "127.0.0.1" {
			reqHost := extractHost(r.Host)
			if reqHost != "" && reqHost != "127.0.0.1" && reqHost != "localhost" {
				n.PublicIP = reqHost
			}
		}
	}
}

func (s *Server) handleListNodes(w http.ResponseWriter, r *http.Request) {
	nodes, err := s.hub.ListNodes()
	if err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	for i := range nodes {
		fillLocalNodeIP(r, &nodes[i])
		if cc, cn := s.lookupNodeGeo(nodes[i].PublicIP); cc != "" {
			nodes[i].CountryCode = cc
			nodes[i].CountryName = cn
		}
	}
	auth.WriteJSON(w, 200, 0, nodes, "ok")
}

func (s *Server) handleCreateNode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name     string `json:"name"`
		PublicIP string `json:"public_ip"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	id, tok, err := s.hub.CreatePendingNode(req.Name, req.PublicIP)
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	host := extractHost(r.Host)
	tlsEn, tlsSelf, _ := s.tlsInfo()
	scheme := "http"
	curlFlag := "-fsSL"
	if s.isHTTPSRequest(r) || tlsEn {
		scheme = "https"
		if tlsSelf {
			if pin := s.activeCertSPKIPin(); pin != "" {
				curlFlag = "-fsSkL --pinnedpubkey " + pin
			} else {
				curlFlag = "-fsSkL"
			}
		}
	}
	webPort := s.effectiveWebPort()
	cmd := fmt.Sprintf("curl %s '%s://%s/api/v1/agent/install.sh?token=%s&node_id=%s' | sudo bash", curlFlag, scheme, formatHostPortURL(host, webPort), tok, id)
	auth.WriteJSON(w, 200, 0, map[string]string{"id": id, "enroll_token": tok, "install_cmd": cmd}, "ok")
}

func (s *Server) handleRotateNodeToken(w http.ResponseWriter, r *http.Request) {
	if !auth.RequireConfirm(w, r) {
		return
	}
	id := r.PathValue("id")
	tok, err := s.hub.RotateNodeToken(id)
	if err != nil {
		if errors.Is(err, nodehub.ErrNodeNotFound) {
			auth.WriteJSON(w, 404, 40404, nil, err.Error())
			return
		}
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	host := extractHost(r.Host)
	tlsEn, tlsSelf, _ := s.tlsInfo()
	scheme := "http"
	curlFlag := "-fsSL"
	if s.isHTTPSRequest(r) || tlsEn {
		scheme = "https"
		if tlsSelf {
			if pin := s.activeCertSPKIPin(); pin != "" {
				curlFlag = "-fsSkL --pinnedpubkey " + pin
			} else {
				curlFlag = "-fsSkL"
			}
		}
	}
	webPort := s.effectiveWebPort()
	cmd := fmt.Sprintf("curl %s '%s://%s/api/v1/agent/install.sh?token=%s&node_id=%s' | sudo bash", curlFlag, scheme, formatHostPortURL(host, webPort), tok, id)
	auth.WriteJSON(w, 200, 0, map[string]string{"id": id, "enroll_token": tok, "install_cmd": cmd}, "ok")
}

func (s *Server) handleUpdateNode(w http.ResponseWriter, r *http.Request) {
	var req nodehub.UpdateNodeReq
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	node, err := s.hub.UpdateNodeMeta(r.PathValue("id"), req)
	if err != nil {
		switch {
		case errors.Is(err, nodehub.ErrNodeNotFound):
			auth.WriteJSON(w, 404, 40404, nil, err.Error())
		case errors.Is(err, nodehub.ErrNodeNameExists):
			auth.WriteJSON(w, 409, 40901, nil, err.Error())
		default:
			auth.WriteJSON(w, 400, 40001, nil, err.Error())
		}
		return
	}
	fillLocalNodeIP(r, &node)
	auth.WriteJSON(w, 200, 0, node, "ok")
}

func (s *Server) handleDeleteNode(w http.ResponseWriter, r *http.Request) {
	if !auth.RequireConfirm(w, r) {
		return
	}
	if err := s.hub.DeleteNode(r.PathValue("id")); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func normalizeAgentArch(arch string) string {
	switch strings.ToLower(strings.TrimSpace(arch)) {
	case "":
		return runtime.GOARCH
	case "amd64", "x86_64":
		return "amd64"
	case "arm64", "aarch64":
		return "arm64"
	default:
		return strings.ToLower(strings.TrimSpace(arch))
	}
}

func findAgentBinary(arch string) (string, bool) {
	a := normalizeAgentArch(arch)
	cands := []string{
		fmt.Sprintf("/opt/panel/panel-agent-linux-%s", a),
		fmt.Sprintf("./release/panel-agent-linux-%s", a),
		fmt.Sprintf("./dist/panel-agent-linux-%s", a),
	}
	if a == runtime.GOARCH {
		cands = append(cands, "/opt/panel/panel-agent", "./panel-agent", "./dist/panel-agent", "./bin/panel-agent")
	}
	for _, p := range cands {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, true
		}
	}
	return "", false
}

func fileSHA256Hex(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (s *Server) handleNodesUpgradeAll(w http.ResponseWriter, r *http.Request) {
	host := extractHost(r.Host)
	if !reHostSafe.MatchString(host) {
		host = "127.0.0.1"
	}
	webPort := s.effectiveWebPort()
	tlsEn, tlsSelf, tlsFP := s.tlsInfo()
	scheme := "http"
	if s.isHTTPSRequest(r) || tlsEn {
		scheme = "https"
	}
	nodes, _ := s.hub.ListNodes()
	dlTicket := s.issueAgentDownloadTicket(10 * time.Minute)
	tsk := s.taskMgr.StartAsyncStreamContext("local", "upgrade_agents", "批量升级在线 Agent", func(ctx context.Context, appendLog func(string)) error {
		count := 0
		for _, n := range nodes {
			if err := ctx.Err(); err != nil {
				return err
			}
			if n.IsLocal || n.Status != "online" {
				continue
			}
			arch := normalizeAgentArch(n.Arch)
			binPath, ok := findAgentBinary(arch)
			if !ok {
				appendLog(fmt.Sprintf("[upgrade] skipped %s (%s): missing panel-agent binary for arch=%s\n", n.Name, n.ID, arch))
				continue
			}
			sum, err := fileSHA256Hex(binPath)
			if err != nil {
				appendLog(fmt.Sprintf("[upgrade] skipped %s (%s): %v\n", n.Name, n.ID, err))
				continue
			}
			dlURL := fmt.Sprintf("%s://%s/api/v1/agent/binary?arch=%s&dl_ticket=%s", scheme, formatHostPortURL(host, webPort), url.QueryEscape(arch), url.QueryEscape(dlTicket))
			reqMap := map[string]string{
				"url":    dlURL,
				"sha256": sum,
			}
			if tlsSelf && tlsFP != "" {
				reqMap["tls_sha256"] = tlsFP
			}
			payload, _ := json.Marshal(reqMap)
			appendLog(fmt.Sprintf("[upgrade] pushing arch=%s to %s (%s)...\n", arch, n.Name, n.ID))
			resp, ferr := s.hub.ForwardWithOptions(ctx, n.ID, "POST", "/api/v1/agent/self-upgrade", map[string]string{"Content-Type": "application/json"}, payload, 150*time.Second)
			if ferr != nil || resp.Status >= 400 {
				appendLog(fmt.Sprintf("[upgrade] %s failed: %v %s\n", n.Name, ferr, string(resp.Body)))
			} else {
				appendLog(fmt.Sprintf("[upgrade] %s upgraded (arch=%s, sha256=%s)\n", n.Name, arch, sum[:12]))
				count++
			}
		}
		if count == 0 {
			appendLog("[upgrade] no online remote agents upgraded\n")
		}
		return nil
	})
	auth.WriteJSON(w, 200, 0, tsk, "ok")
}

func (s *Server) handleAgentBinary(w http.ResponseWriter, r *http.Request) {
	if banned, _ := s.authSvc.CheckIPBlacklist(r); banned {
		http.NotFound(w, r)
		return
	}
	if !s.authSvc.CheckIPWhitelist(r) {
		http.NotFound(w, r)
		return
	}
	authorized := s.validAgentDownloadTicket(r.URL.Query().Get("dl_ticket"))
	if !authorized {
		_, authorized = s.hub.VerifyNodeToken(r.URL.Query().Get("node_id"), r.URL.Query().Get("token"))
	}
	if !authorized {
		if tok := strings.TrimSpace(r.Header.Get("X-Enroll-Token")); tok != "" {
			_, authorized = s.hub.VerifyNodeToken(r.URL.Query().Get("node_id"), tok)
		}
	}
	if !authorized {
		if p, ok := s.authSvc.AuthenticateRequest(r); ok && p != nil && p.IsAdmin() {
			authorized = true
		}
	}
	if !authorized {
		http.NotFound(w, r)
		return
	}
	arch := normalizeAgentArch(r.URL.Query().Get("arch"))
	if arch != "amd64" && arch != "arm64" {
		http.NotFound(w, r)
		return
	}
	if p, ok := findAgentBinary(arch); ok {
		serveSafeAttachment(w, r, p, "panel-agent")
		return
	}
	http.NotFound(w, r)
}

func (s *Server) activeCertSPKIPin() string {
	if s == nil || s.st == nil {
		return ""
	}
	for _, fn := range []string{"panel-acme.crt", "panel-tls.crt"} {
		pemData, err := os.ReadFile(filepath.Join(s.st.DataDir, fn))
		if err != nil {
			continue
		}
		for len(pemData) > 0 {
			var block *pem.Block
			block, pemData = pem.Decode(pemData)
			if block == nil {
				break
			}
			if block.Type != "CERTIFICATE" {
				continue
			}
			cert, perr := x509.ParseCertificate(block.Bytes)
			if perr != nil || len(cert.RawSubjectPublicKeyInfo) == 0 {
				continue
			}
			sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
			return "sha256//" + base64.StdEncoding.EncodeToString(sum[:])
		}
	}
	return ""
}

func (s *Server) handleAgentInstallScript(w http.ResponseWriter, r *http.Request) {
	tok := strings.TrimSpace(r.URL.Query().Get("token"))
	nid := strings.TrimSpace(r.URL.Query().Get("node_id"))
	if !reAgentToken.MatchString(tok) || !reAgentNID.MatchString(nid) {
		http.NotFound(w, r)
		return
	}
	if _, ok := s.hub.VerifyNodeToken(nid, tok); !ok {
		http.NotFound(w, r)
		return
	}
	host := extractHost(r.Host)
	if !reHostSafe.MatchString(host) {
		http.Error(w, "invalid host header", http.StatusBadRequest)
		return
	}
	webPort := s.effectiveWebPort()
	apiPort := s.effectiveAPIPort()
	tlsEn, tlsSelf, tlsFP := s.tlsInfo()
	httpScheme := "http"
	wsScheme := "ws"
	curlFlag := "-fsSL"
	tlsFlag := ""
	if s.isHTTPSRequest(r) || tlsEn {
		httpScheme = "https"
		wsScheme = "wss"
		if tlsSelf && tlsFP != "" {
			if pin := s.activeCertSPKIPin(); pin != "" {
				curlFlag = "-fsSkL --pinnedpubkey " + pin
			} else {
				curlFlag = "-fsSkL"
			}
			tlsFlag = " --tls-sha256 " + tlsFP
		}
	}
	var shaAMD64, shaARM64 string
	if p, ok := findAgentBinary("amd64"); ok {
		shaAMD64, _ = fileSHA256Hex(p)
	}
	if p, ok := findAgentBinary("arm64"); ok {
		shaARM64, _ = fileSHA256Hex(p)
	}
	script := fmt.Sprintf(`#!/usr/bin/env bash
set -euo pipefail
ARCH=$(uname -m)
case "$ARCH" in
  x86_64|amd64) GOARCH="amd64"; EXPECTED_SHA="%s" ;;
  aarch64|arm64) GOARCH="arm64"; EXPECTED_SHA="%s" ;;
  *) echo "[Panel] Unsupported arch: $ARCH"; exit 1 ;;
esac
mkdir -p /opt/panel/agent-data /etc/panel-agent
chmod 0700 /etc/panel-agent /opt/panel/agent-data
rm -f /opt/panel/panel-agent.new
curl %s -H "X-Enroll-Token: %s" "%s://%s/api/v1/agent/binary?arch=${GOARCH}&node_id=%s" -o /opt/panel/panel-agent.new
if [ -n "$EXPECTED_SHA" ]; then
  GOT_SHA=$(sha256sum /opt/panel/panel-agent.new | awk '{print $1}')
  if [ "$GOT_SHA" != "$EXPECTED_SHA" ]; then
    echo "[Panel] Agent binary SHA-256 mismatch: expected=$EXPECTED_SHA got=$GOT_SHA" >&2
    rm -f /opt/panel/panel-agent.new
    exit 1
  fi
fi
chmod 0755 /opt/panel/panel-agent.new
mv -f /opt/panel/panel-agent.new /opt/panel/panel-agent
umask 077
cat >/etc/panel-agent/env <<'EOF'
PANEL_ENROLL_TOKEN=%s
EOF
chmod 0600 /etc/panel-agent/env
cat >/etc/systemd/system/panel-agent.service <<'EOF'
[Unit]
Description=Panel Node Agent
After=network-online.target
Wants=network-online.target
[Service]
EnvironmentFile=/etc/panel-agent/env
ExecStart=/opt/panel/panel-agent --master %s://%s/ws/agent --node-id %s --data /opt/panel/agent-data%s
ExecStopPost=/bin/sh -c 'if [ "${SERVICE_RESULT:-}" != "success" ] && [ -f /opt/panel/agent-data/upgrade.pending ] && [ -x /opt/panel/panel-agent.bak ]; then mv -f /opt/panel/panel-agent.bak /opt/panel/panel-agent && rm -f /opt/panel/agent-data/upgrade.pending; fi'
Restart=always
RestartSec=3
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable panel-agent
systemctl restart panel-agent
echo "[Panel] Agent started for node=%s -> master=%s (%s)"
`, shaAMD64, shaARM64, curlFlag, tok, httpScheme, formatHostPortURL(host, webPort), url.QueryEscape(nid), tok, wsScheme, formatHostPortURL(host, apiPort), nid, tlsFlag, nid, formatHostPortURL(host, apiPort), wsScheme)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte(script))
}

// ==================== PROCESSES, SERVICES, DISKS & SWAP ====================

func (s *Server) handleListProcesses(w http.ResponseWriter, r *http.Request) {
	list, err := process.List(r.URL.Query().Get("q"))
	if err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	if p, ok := auth.GetPrincipal(r); ok && p.IsViewer() || strings.EqualFold(r.Header.Get("X-Panel-Role"), "viewer") {
		for i := range list {
			list[i].Cmdline = redactCmdline(list[i].Cmdline)
		}
	}
	auth.WriteJSON(w, 200, 0, list, "ok")
}

func (s *Server) handleKillProcess(w http.ResponseWriter, r *http.Request) {
	pid, err := strconv.Atoi(r.PathValue("pid"))
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, "invalid pid")
		return
	}
	force := r.URL.Query().Get("force") == "1"
	if force && !auth.RequireConfirm(w, r) {
		return
	}
	if err := process.Kill(int32(pid), force); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleListServices(w http.ResponseWriter, r *http.Request) {
	showAll := r.URL.Query().Get("all") == "1" || strings.EqualFold(r.URL.Query().Get("all"), "true")
	q := r.URL.Query().Get("q")
	state := r.URL.Query().Get("state")
	list, err := process.ListSystemdUnits(showAll, q, state)
	if err != nil {
		// Fallback to OSProvider basic list if systemctl filtered call failed
		fallback, _ := s.prov.ListServices()
		auth.WriteJSON(w, 200, 0, fallback, "ok")
		return
	}
	auth.WriteJSON(w, 200, 0, list, "ok")
}

func (s *Server) handleServiceDaemonReload(w http.ResponseWriter, r *http.Request) {
	if err := process.RunServiceAction("", "daemon-reload"); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleServiceAction(w http.ResponseWriter, r *http.Request) {
	if err := process.RunServiceAction(r.PathValue("name"), r.PathValue("action")); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleGetServiceUnit(w http.ResponseWriter, r *http.Request) {
	txt, err := process.GetUnitFile(r.PathValue("name"))
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, map[string]string{"content": txt}, "ok")
}

func (s *Server) handleServiceLogs(w http.ResponseWriter, r *http.Request) {
	unit := r.PathValue("name")
	isViewer := false
	if p, ok := auth.GetPrincipal(r); ok && p.IsViewer() {
		isViewer = true
	} else if strings.EqualFold(r.Header.Get("X-Panel-Role"), "viewer") {
		isViewer = true
	}
	if isViewer && (strings.HasPrefix(strings.ToLower(unit), "panel-server") || strings.HasPrefix(strings.ToLower(unit), "panel-agent")) {
		auth.WriteJSON(w, http.StatusForbidden, 40304, nil, "read-only role does not permit panel service logs")
		return
	}
	lines, _ := strconv.Atoi(r.URL.Query().Get("lines"))
	if lines <= 0 {
		lines = 120
	}
	txt, _ := process.QueryJournal(process.JournalQuery{
		Unit:  unit,
		Lines: lines,
	})
	if isViewer {
		txt = redactLogSecrets(txt)
	}
	auth.WriteJSON(w, 200, 0, map[string]string{"logs": txt}, "ok")
}

func (s *Server) handleQueryJournal(w http.ResponseWriter, r *http.Request) {
	unit := r.URL.Query().Get("unit")
	isViewer := false
	if p, ok := auth.GetPrincipal(r); ok && p.IsViewer() {
		isViewer = true
	} else if strings.EqualFold(r.Header.Get("X-Panel-Role"), "viewer") {
		isViewer = true
	}
	if isViewer && (strings.HasPrefix(strings.ToLower(unit), "panel-server") || strings.HasPrefix(strings.ToLower(unit), "panel-agent")) {
		auth.WriteJSON(w, http.StatusForbidden, 40304, nil, "read-only role does not permit panel service logs")
		return
	}
	lines, _ := strconv.Atoi(r.URL.Query().Get("lines"))
	txt, err := process.QueryJournal(process.JournalQuery{
		Unit:     unit,
		Priority: r.URL.Query().Get("priority"),
		Since:    r.URL.Query().Get("since"),
		Lines:    lines,
		Grep:     r.URL.Query().Get("grep"),
		Reverse:  r.URL.Query().Get("reverse") == "1" || strings.EqualFold(r.URL.Query().Get("reverse"), "true"),
	})
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if isViewer {
		txt = redactLogSecrets(txt)
	}
	auth.WriteJSON(w, 200, 0, map[string]string{"logs": txt}, "ok")
}

func (s *Server) handleCreateCustomService(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name      string `json:"name"`
		WorkDir   string `json:"work_dir"`
		ExecStart string `json:"exec_start"`
		User      string `json:"user"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if err := s.prov.CreateCustomService(req.Name, req.WorkDir, req.ExecStart, req.User); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleDeleteCustomService(w http.ResponseWriter, r *http.Request) {
	if err := s.prov.DeleteCustomService(r.PathValue("name")); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleDiskMounts(w http.ResponseWriter, r *http.Request) {
	mounts, _ := disk.Mounts(s.prov)
	swapOn, swapTotal, swapLabel := s.prov.SwapStatus()
	auth.WriteJSON(w, 200, 0, map[string]any{
		"mounts":      mounts,
		"swap_active": swapOn,
		"swap_bytes":  swapTotal,
		"swap_label":  swapLabel,
	}, "ok")
}

func (s *Server) handleDiskAnalyze(w http.ResponseWriter, r *http.Request) {
	items, err := disk.Analyze(r.URL.Query().Get("path"))
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, items, "ok")
}

func (s *Server) handleDiskSwap(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action string `json:"action"` // create | remove
		SizeGB int    `json:"size_gb"`
	}
	_ = decodeBody(r, &req)
	var out string
	var err error
	if req.Action == "remove" {
		out, err = s.prov.SwapRemove()
	} else {
		out, err = s.prov.SwapCreate(req.SizeGB)
	}
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, map[string]string{"message": out}, "ok")
}

func (s *Server) handleDiskCleanScan(w http.ResponseWriter, r *http.Request) {
	auth.WriteJSON(w, 200, 0, disk.ScanGarbage(s.st.DataDir), "ok")
}

func (s *Server) handleDiskCleanExec(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IDs []string `json:"ids"`
	}
	_ = decodeBody(r, &req)
	freed := disk.ExecuteCleanWithStore(s.st, s.st.DataDir, req.IDs)
	auth.WriteJSON(w, 200, 0, map[string]int64{"freed_bytes": freed}, "ok")
}

// ==================== SSH & WEBSOCKET TERMINALS ====================

func (s *Server) handleListSSHKeys(w http.ResponseWriter, r *http.Request) {
	list, _ := s.sshm.ListKeys()
	auth.WriteJSON(w, 200, 0, list, "ok")
}

func (s *Server) handleGenSSHKey(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name       string `json:"name"`
		Algo       string `json:"algorithm"`
		PrivateKey string `json:"private_key"`
		Passphrase string `json:"passphrase"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	var k sshmgr.KeyItem
	var err error
	if strings.TrimSpace(req.PrivateKey) != "" {
		k, err = s.sshm.ImportKey(req.Name, req.PrivateKey, req.Passphrase)
	} else {
		k, err = s.sshm.GenerateKey(req.Name, req.Algo)
	}
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, k, "ok")
}

func (s *Server) handleAuthorizeSSHKey(w http.ResponseWriter, r *http.Request) {
	if err := s.sshm.AuthorizeKey(r.PathValue("id")); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleDeleteSSHKey(w http.ResponseWriter, r *http.Request) {
	if !auth.RequireConfirm(w, r) {
		return
	}
	_ = s.sshm.DeleteKey(r.PathValue("id"))
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleListSSHHosts(w http.ResponseWriter, r *http.Request) {
	list, _ := s.sshm.ListHosts()
	auth.WriteJSON(w, 200, 0, list, "ok")
}

func (s *Server) handleSaveSSHHost(w http.ResponseWriter, r *http.Request) {
	var req struct {
		sshmgr.HostItem
		Password string `json:"password"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if id := strings.TrimSpace(r.PathValue("id")); id != "" {
		req.HostItem.ID = id
	}
	h, err := s.sshm.SaveHost(req.HostItem, req.Password)
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, h, "ok")
}

func (s *Server) handleDeleteSSHHost(w http.ResponseWriter, r *http.Request) {
	_ = s.sshm.DeleteHost(r.PathValue("id"))
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleListSSHKnownHosts(w http.ResponseWriter, r *http.Request) {
	list, err := s.sshm.ListKnownHosts()
	if err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, list, "ok")
}

func (s *Server) handleDeleteSSHKnownHost(w http.ResponseWriter, r *http.Request) {
	hp, _ := url.PathUnescape(r.PathValue("host"))
	if err := s.sshm.ResetKnownHost(hp); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleGetSSHDConfig(w http.ResponseWriter, r *http.Request) {
	cfg, _ := s.prov.ReadSSHDConfig()
	auth.WriteJSON(w, 200, 0, cfg, "ok")
}

func (s *Server) handlePutSSHDConfig(w http.ResponseWriter, r *http.Request) {
	var cfg provider.SSHDConfig
	if err := decodeBody(r, &cfg); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if err := s.prov.WriteSSHDConfig(cfg); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func bridgeAgentStreamWS(conn *websocket.Conn, st *nodehub.AgentStream, binary bool) {
	defer st.Close()
	go func() {
		mt := websocket.TextMessage
		if binary {
			mt = websocket.BinaryMessage
		}
		for chunk := range st.Recv() {
			if conn.WriteMessage(mt, chunk) != nil {
				_ = st.Close()
				return
			}
		}
		_ = conn.Close()
	}()

	for {
		mt, msg, rerr := conn.ReadMessage()
		if rerr != nil {
			return
		}
		if binary && mt == websocket.TextMessage && strings.HasPrefix(string(msg), "{") {
			var ctrl struct {
				Type string `json:"type"`
				Cols int    `json:"cols"`
				Rows int    `json:"rows"`
			}
			if json.Unmarshal(msg, &ctrl) == nil && ctrl.Type == "resize" && ctrl.Rows > 0 && ctrl.Cols > 0 {
				_ = st.Resize(ctrl.Cols, ctrl.Rows)
				continue
			}
		}
		if binary {
			_ = st.Send(msg)
		}
	}
}

func (s *Server) handleSSHTerminalWS(w http.ResponseWriter, r *http.Request) {
	conn, err := s.upgradeWS(w, r)
	if err != nil {
		return
	}
	defer conn.Close()

	if hostID := strings.TrimSpace(r.URL.Query().Get("host_id")); hostID != "" {
		client, derr := s.sshm.DialHost(hostID)
		if derr != nil {
			_ = conn.WriteMessage(websocket.TextMessage, []byte("SSH dial error: "+derr.Error()+"\r\n"))
			return
		}
		defer client.Close()
		sess, serr := client.NewSession()
		if serr != nil {
			_ = conn.WriteMessage(websocket.TextMessage, []byte("SSH session error: "+serr.Error()+"\r\n"))
			return
		}
		defer sess.Close()
		modes := cryptossh.TerminalModes{cryptossh.ECHO: 1, cryptossh.TTY_OP_ISPEED: 14400, cryptossh.TTY_OP_OSPEED: 14400}
		_ = sess.RequestPty("xterm-256color", 24, 80, modes)
		stdin, _ := sess.StdinPipe()
		stdout, _ := sess.StdoutPipe()
		sess.Stderr = sess.Stdout
		if err := sess.Shell(); err != nil {
			_ = conn.WriteMessage(websocket.TextMessage, []byte("SSH shell error: "+err.Error()+"\r\n"))
			return
		}
		go func() {
			buf := make([]byte, 4096)
			for {
				n, rerr := stdout.Read(buf)
				if n > 0 {
					_ = conn.WriteMessage(websocket.BinaryMessage, buf[:n])
				}
				if rerr != nil {
					_ = conn.Close()
					return
				}
			}
		}()
		for {
			mt, msg, rerr := conn.ReadMessage()
			if rerr != nil {
				return
			}
			if mt == websocket.TextMessage && strings.HasPrefix(string(msg), "{") {
				var ctrl struct {
					Type string `json:"type"`
					Cols int    `json:"cols"`
					Rows int    `json:"rows"`
				}
				if json.Unmarshal(msg, &ctrl) == nil && ctrl.Type == "resize" && ctrl.Rows > 0 && ctrl.Cols > 0 {
					_ = sess.WindowChange(ctrl.Rows, ctrl.Cols)
					continue
				}
			}
			_, _ = stdin.Write(msg)
		}
	}

	if nodeID := strings.TrimSpace(r.URL.Query().Get("node_id")); nodeID != "" && nodeID != "local" {
		st, oerr := s.hub.OpenStream(nodeID, "pty", r.URL.Query().Get("cwd"))
		if oerr != nil {
			_ = conn.WriteMessage(websocket.TextMessage, []byte("remote PTY error: "+oerr.Error()+"\r\n"))
			return
		}
		bridgeAgentStreamWS(conn, st, true)
		return
	}

	ptySess, err := s.prov.SpawnPTYInDir(r.URL.Query().Get("cwd"))
	if err != nil {
		_ = conn.WriteMessage(websocket.TextMessage, []byte("PTY error: "+err.Error()+"\r\n"))
		return
	}
	defer ptySess.Close()
	bridgePTYWS(conn, ptySess)
}

func bridgePTYWS(conn *websocket.Conn, ptySess provider.PTYSession) {
	go func() {
		buf := make([]byte, 4096)
		for {
			n, rerr := ptySess.Read(buf)
			if n > 0 {
				_ = conn.WriteMessage(websocket.BinaryMessage, buf[:n])
			}
			if rerr != nil {
				_ = conn.Close()
				return
			}
		}
	}()

	for {
		mt, msg, rerr := conn.ReadMessage()
		if rerr != nil {
			return
		}
		if mt == websocket.TextMessage && strings.HasPrefix(string(msg), "{") {
			var ctrl struct {
				Type string `json:"type"`
				Cols uint16 `json:"cols"`
				Rows uint16 `json:"rows"`
			}
			if json.Unmarshal(msg, &ctrl) == nil && ctrl.Type == "resize" {
				_ = ptySess.Resize(ctrl.Cols, ctrl.Rows)
				continue
			}
		}
		_, _ = ptySess.Write(msg)
	}
}

func (s *Server) handleDockerLogsWS(w http.ResponseWriter, r *http.Request) {
	conn, err := s.upgradeWS(w, r)
	if err != nil {
		return
	}
	defer conn.Close()
	id, verr := docker.ValidateContainerRef(r.PathValue("id"))
	if verr != nil {
		_ = conn.WriteMessage(websocket.TextMessage, []byte("invalid container id"))
		return
	}
	if nodeID := strings.TrimSpace(r.URL.Query().Get("node_id")); nodeID != "" && nodeID != "local" {
		st, oerr := s.hub.OpenStream(nodeID, "docker_logs", id)
		if oerr != nil {
			_ = conn.WriteMessage(websocket.TextMessage, []byte("remote logs error: "+oerr.Error()))
			return
		}
		bridgeAgentStreamWS(conn, st, false)
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	go func() {
		for {
			if _, _, err := conn.ReadMessage(); err != nil {
				cancel()
				return
			}
		}
	}()

	cmd := exec.CommandContext(ctx, "docker", "logs", "-f", "--tail", "200", id)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		logs, _ := s.dm.ContainerLogs(id, 200)
		_ = conn.WriteMessage(websocket.TextMessage, []byte(logs))
		return
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		_ = conn.WriteMessage(websocket.TextMessage, []byte("logs error: "+err.Error()))
		return
	}
	buf := make([]byte, 4096)
	for {
		n, rerr := stdout.Read(buf)
		if n > 0 {
			safe := strings.ToValidUTF8(string(buf[:n]), "\ufffd")
			if conn.WriteMessage(websocket.TextMessage, []byte(safe)) != nil {
				cancel()
				break
			}
		}
		if rerr != nil {
			break
		}
	}
	_ = cmd.Wait()
}

func (s *Server) handleDockerExecWS(w http.ResponseWriter, r *http.Request) {
	conn, err := s.upgradeWS(w, r)
	if err != nil {
		return
	}
	defer conn.Close()
	id, verr := docker.ValidateContainerRef(r.PathValue("id"))
	if verr != nil {
		_ = conn.WriteMessage(websocket.TextMessage, []byte("invalid container id\r\n"))
		return
	}
	if nodeID := strings.TrimSpace(r.URL.Query().Get("node_id")); nodeID != "" && nodeID != "local" {
		st, oerr := s.hub.OpenStream(nodeID, "docker_exec", id)
		if oerr != nil {
			_ = conn.WriteMessage(websocket.TextMessage, []byte("remote docker exec error: "+oerr.Error()+"\r\n"))
			return
		}
		bridgeAgentStreamWS(conn, st, true)
		return
	}
	ptySess, err := s.prov.SpawnExecPTY("docker", "exec", "-it", id, "/bin/sh", "-c", "command -v bash >/dev/null 2>&1 && exec bash || exec sh")
	if err != nil {
		_ = conn.WriteMessage(websocket.TextMessage, []byte("docker exec error: "+err.Error()+"\r\n"))
		return
	}
	defer ptySess.Close()
	bridgePTYWS(conn, ptySess)
}

// ==================== CRONS, CVE, AI, NOTIFY, AUDITS, SETTINGS ====================

func (s *Server) handleListCrons(w http.ResponseWriter, r *http.Request) {
	if p, ok := auth.GetPrincipal(r); (ok && p.IsViewer()) || strings.EqualFold(r.Header.Get("X-Panel-Role"), "viewer") {
		auth.WriteJSON(w, http.StatusForbidden, 40304, nil, "read-only role does not permit viewing cron jobs")
		return
	}
	list, _ := s.cm.List()
	auth.WriteJSON(w, 200, 0, list, "ok")
}

func (s *Server) handleCreateCron(w http.ResponseWriter, r *http.Request) {
	var j cronmgr.Job
	if err := decodeBody(r, &j); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	created, err := s.cm.Create(j)
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, created, "ok")
}

func (s *Server) handleUpdateCron(w http.ResponseWriter, r *http.Request) {
	var j cronmgr.Job
	if err := decodeBody(r, &j); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	updated, err := s.cm.Update(r.PathValue("id"), j)
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, updated, "ok")
}

func (s *Server) handleRunCron(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	tsk := s.taskMgr.StartAsyncStreamContext("local", "cron_run", "执行计划任务 "+id, func(ctx context.Context, appendLog func(string)) error {
		appendLog("正在执行计划任务 " + id + "...\n")
		rec, err := s.cm.RunNowContext(ctx, id, "manual")
		if err != nil {
			appendLog("执行失败: " + err.Error() + "\n")
			return err
		}
		if rec.OutputLog != "" {
			appendLog(rec.OutputLog + "\n")
		}
		appendLog(fmt.Sprintf("执行完成 status=%s exit=%d duration=%dms\n", rec.Status, rec.ExitCode, rec.DurationMs))
		if rec.Status != "success" {
			return fmt.Errorf("cron exited with code %d", rec.ExitCode)
		}
		return nil
	})
	auth.WriteJSON(w, 200, 0, tsk, "ok")
}

func (s *Server) handleToggleCron(w http.ResponseWriter, r *http.Request) {
	_ = s.cm.Toggle(r.PathValue("id"))
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleDeleteCron(w http.ResponseWriter, r *http.Request) {
	if !auth.RequireConfirm(w, r) {
		return
	}
	_ = s.cm.Delete(r.PathValue("id"))
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleCronRuns(w http.ResponseWriter, r *http.Request) {
	runs, _ := s.cm.ListRuns(r.PathValue("id"))
	auth.WriteJSON(w, 200, 0, runs, "ok")
}

func (s *Server) handleCVEScan(w http.ResponseWriter, r *http.Request) {
	rep, err := s.cveSvc.ScanNow()
	if err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, rep, "ok")
}

func (s *Server) handleCVELatest(w http.ResponseWriter, r *http.Request) {
	auth.WriteJSON(w, 200, 0, s.cveSvc.Latest(), "ok")
}

func (s *Server) handleCVEFix(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Package string `json:"package"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	clean, err := cve.SanitizePackages([]string{req.Package})
	if err != nil || len(clean) == 0 {
		msg := "invalid package name"
		if err != nil {
			msg = err.Error()
		}
		auth.WriteJSON(w, 400, 40001, nil, msg)
		return
	}
	pkg := clean[0]
	tsk := s.taskMgr.StartAsyncStreamContext("local", "cve_fix", "安全升级 "+pkg, func(ctx context.Context, appendLog func(string)) error {
		return s.cveSvc.FixPackageStreamContext(ctx, pkg, appendLog)
	})
	auth.WriteJSON(w, 200, 0, tsk, "ok")
}

func (s *Server) handleCVEFixAll(w http.ResponseWriter, r *http.Request) {
	if !auth.RequireConfirm(w, r) {
		return
	}
	var req struct {
		Packages []string `json:"packages"`
	}
	if err := decodeBody(r, &req); err != nil && !errors.Is(err, io.EOF) {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if len(req.Packages) == 0 {
		for _, f := range s.cveSvc.Latest().OSFindings {
			if f.Scope == "os" && f.Package != "" && f.Upgradable {
				req.Packages = append(req.Packages, f.Package)
			}
		}
	}
	clean, err := cve.SanitizePackages(req.Packages)
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if len(clean) == 0 {
		auth.WriteJSON(w, 400, 40001, nil, "no upgradable OS packages found")
		return
	}
	title := fmt.Sprintf("一键安全升级 (%d 个包)", len(clean))
	tsk := s.taskMgr.StartAsyncStreamContext("local", "cve_fix", title, func(ctx context.Context, appendLog func(string)) error {
		return s.cveSvc.FixPackagesStreamContext(ctx, clean, appendLog)
	})
	uid, uname := s.actor(r)
	s.st.WriteAudit(uid, uname, "operation", "local", "security", "cve_fix_all", fmt.Sprintf("%d packages", len(clean)), s.authSvc.ClientIP(r), r.UserAgent(), 200, 0, "")
	auth.WriteJSON(w, 200, 0, tsk, "ok")
}

func (s *Server) handleCVEFixSecurity(w http.ResponseWriter, r *http.Request) {
	if !auth.RequireConfirm(w, r) {
		return
	}
	tsk := s.taskMgr.StartAsyncStreamContext("local", "cve_fix", "升级全部可更新安全包", func(ctx context.Context, appendLog func(string)) error {
		return s.cveSvc.FixSecurityUpdatesStreamContext(ctx, appendLog)
	})
	uid, uname := s.actor(r)
	s.st.WriteAudit(uid, uname, "operation", "local", "security", "cve_fix_security", "*-security", s.authSvc.ClientIP(r), r.UserAgent(), 200, 0, "")
	auth.WriteJSON(w, 200, 0, tsk, "ok")
}

func (s *Server) handleListAIProviders(w http.ResponseWriter, r *http.Request) {
	list, _ := s.aiSvc.ListProviders()
	auth.WriteJSON(w, 200, 0, list, "ok")
}

func (s *Server) handleSaveAIProvider(w http.ResponseWriter, r *http.Request) {
	var p ai.Provider
	if err := decodeBody(r, &p); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	saved, err := s.aiSvc.SaveProvider(p)
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, saved, "ok")
}

func (s *Server) handleDeleteAIProvider(w http.ResponseWriter, r *http.Request) {
	_ = s.aiSvc.DeleteProvider(r.PathValue("id"))
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleFetchAIModels(w http.ResponseWriter, r *http.Request) {
	models, err := s.aiSvc.FetchModelsContext(r.Context(), r.URL.Query().Get("provider_id"))
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, models, "ok")
}

func (s *Server) handleAIChatStream(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ProviderID string       `json:"provider_id"`
		Scene      string       `json:"scene"`
		Context    string       `json:"context"`
		Messages   []ai.Message `json:"messages"`
	}
	if err := decodeBody(r, &req); err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	s.aiSvc.StreamChatContext(r.Context(), w, req.ProviderID, req.Scene, req.Context, req.Messages)
}

func (s *Server) handleListNotifyChannels(w http.ResponseWriter, r *http.Request) {
	list, _ := s.notifySvc.ListChannels()
	auth.WriteJSON(w, 200, 0, list, "ok")
}

func (s *Server) handleSaveNotifyChannel(w http.ResponseWriter, r *http.Request) {
	var c notify.Channel
	if err := decodeBody(r, &c); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	saved, err := s.notifySvc.SaveChannel(c)
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, saved, "ok")
}

func (s *Server) handleDeleteNotifyChannel(w http.ResponseWriter, r *http.Request) {
	_ = s.notifySvc.DeleteChannel(r.PathValue("id"))
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleTestNotifyChannel(w http.ResponseWriter, r *http.Request) {
	if err := s.notifySvc.SendTest(r.PathValue("id"), "[Panel] 测试告警", "这是一条来自 Panel 的推送通道连通性测试消息。"); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleListAudits(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page, _ := strconv.Atoi(strings.TrimSpace(q.Get("page")))
	pageSize, _ := strconv.Atoi(strings.TrimSpace(q.Get("page_size")))
	fromTS, _ := strconv.ParseInt(strings.TrimSpace(q.Get("from_ts")), 10, 64)
	toTS, _ := strconv.ParseInt(strings.TrimSpace(q.Get("to_ts")), 10, 64)
	items, total, err := s.st.QueryAudits(store.AuditFilter{
		Category: q.Get("category"),
		Module:   q.Get("module"),
		NodeID:   q.Get("node_id"),
		Query:    q.Get("q"),
		FromTS:   fromTS,
		ToTS:     toTS,
		Page:     page,
		PageSize: pageSize,
	})
	if err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, map[string]any{
		"items":     items,
		"total":     total,
		"page":      max(1, page),
		"page_size": clampAuditPageSize(pageSize),
	}, "ok")
}

func clampAuditPageSize(n int) int {
	if n <= 0 {
		return 50
	}
	if n > 200 {
		return 200
	}
	return n
}

func (s *Server) handleListTasks(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(strings.TrimSpace(q.Get("limit")))
	list, _ := s.taskMgr.ListFiltered(q.Get("node_id"), q.Get("status"), q.Get("task_type"), q.Get("q"), limit)
	auth.WriteJSON(w, 200, 0, list, "ok")
}

func (s *Server) handleClearTasks(w http.ResponseWriter, r *http.Request) {
	_ = s.taskMgr.ClearFinished()
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleCancelTask(w http.ResponseWriter, r *http.Request) {
	if err := s.taskMgr.Cancel(r.PathValue("id")); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func isMaskedProxyValue(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "••••••••" || strings.Contains(s, "•••") || strings.Contains(strings.ToUpper(s), "%E2%80%A2%E2%80%A2%E2%80%A2") {
		return true
	}
	if u, err := url.Parse(s); err == nil && u.User != nil {
		if pw, ok := u.User.Password(); ok && (strings.Contains(pw, "••") || pw == "***") {
			return true
		}
		if strings.Contains(u.User.Username(), "••") {
			return true
		}
	}
	return false
}

func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	all, _ := s.st.GetAllSettings()
	if rawProxy, ok := all["outbound_proxy"]; ok && rawProxy != "" && rawProxy != "••••••••" {
		if u, err := url.Parse(rawProxy); err == nil && u.User != nil {
			u.User = url.UserPassword("•••", "•••")
			all["outbound_proxy"] = strings.ReplaceAll(u.String(), "%E2%80%A2", "•")
		}
	}
	auth.WriteJSON(w, 200, 0, all, "ok")
}

var allowedSettingKeys = map[string]bool{
	"panel_name":              true,
	"theme":                   true,
	"panel_lang":              true,
	"network_region":          true,
	"sync_docker_mirrors":     true,
	"outbound_proxy":          true,
	"entrance_code":           true,
	"ip_whitelist":            true,
	"trusted_proxies":         true,
	"panel_https":             true,
	"panel_https_cert_id":     true,
	"block_unmatched_domains": true,
	"fw_protect_15s":          true,
	"metrics_retention_days":  true,
	"audit_retention_days":    true,
	"alert_enabled":           true,
	"alert_cpu_threshold":     true,
	"alert_mem_threshold":     true,
	"alert_disk_threshold":    true,
	"alert_consec_count":      true,
	"alert_cert_days":         true,
	"alert_panel_cert_days":   true,
	"alert_notify_recovery":   true,
	"alert_container_exit":    true,
	"geoip_provider":          true,
}

func (s *Server) handlePutSettings(w http.ResponseWriter, r *http.Request) {
	var kv map[string]string
	if err := decodeBody(r, &kv); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	for k, v := range kv {
		if !allowedSettingKeys[k] {
			auth.WriteJSON(w, 400, 40001, nil, "unsupported setting key: "+k)
			return
		}
		if k == "geoip_provider" {
			norm := normalizeGeoProvider(v)
			if norm == "" {
				auth.WriteJSON(w, 400, 40001, nil, "geoip_provider must be one of: none, ipinfo, ip-api, geojs")
				return
			}
			kv[k] = norm
			s.clearNegativeGeoCache()
		}
		if k == "ip_whitelist" || k == "trusted_proxies" {
			tr := strings.TrimSpace(v)
			if tr != "" {
				var list []string
				if err := json.Unmarshal([]byte(tr), &list); err != nil {
					auth.WriteJSON(w, 400, 40001, nil, k+" must be a JSON string array")
					return
				}
				for _, entry := range list {
					e := strings.TrimSpace(entry)
					if e == "" {
						continue
					}
					if strings.Contains(e, "/") {
						if _, _, cerr := net.ParseCIDR(e); cerr != nil {
							auth.WriteJSON(w, 400, 40001, nil, k+" contains invalid CIDR: "+entry)
							return
						}
					} else if net.ParseIP(e) == nil {
						auth.WriteJSON(w, 400, 40001, nil, k+" contains invalid IP: "+entry)
						return
					}
				}
			}
		}
		if k == "outbound_proxy" && strings.TrimSpace(v) != "" && !isMaskedProxyValue(v) {
			pu, perr := url.Parse(strings.TrimSpace(v))
			scheme := ""
			if pu != nil {
				scheme = strings.ToLower(pu.Scheme)
			}
			if perr != nil || pu.Host == "" || (scheme != "http" && scheme != "https" && scheme != "socks5" && scheme != "socks5h") {
				auth.WriteJSON(w, 400, 40001, nil, "outbound_proxy must be a valid http(s):// or socks5(h):// URL")
				return
			}
		}
	}
	for k, v := range kv {
		if k == "entrance_code" {
			v = strings.Trim(strings.TrimSpace(v), "/")
		}
		if k == "outbound_proxy" {
			if isMaskedProxyValue(v) {
				continue
			}
			_ = s.st.SetSetting(k, strings.TrimSpace(v), strings.TrimSpace(v) != "")
			continue
		}
		_ = s.st.SetSetting(k, v, false)
	}
	if ent, ok := kv["entrance_code"]; ok {
		clean := strings.Trim(strings.TrimSpace(ent), "/")
		if clean != "" {
			s.setEntranceCookie(w, r, clean)
		}
	}
	if certID, ok := kv["panel_https_cert_id"]; ok {
		cleanID := strings.TrimSpace(certID)
		if cleanID != "" {
			if err := SyncPanelCertFromDB(s.st, cleanID); err != nil {
				auth.WriteJSON(w, 400, 40001, nil, err.Error())
				return
			}
			s.reloadTLS()
		}
	}
	if reg, ok := kv["network_region"]; ok && kv["sync_docker_mirrors"] == "true" {
		if reg == "cn" {
			_ = s.dm.WriteDaemonMirrors([]string{"https://docker.1ms.run"})
		} else {
			_ = s.dm.WriteDaemonMirrors(nil)
		}
	}
	_, hasReg := kv["network_region"]
	pv, hasProxy := kv["outbound_proxy"]
	if hasReg || (hasProxy && !isMaskedProxyValue(pv)) {
		if nodes, nerr := s.hub.ListNodes(); nerr == nil {
			for _, n := range nodes {
				if !n.IsLocal && n.Status == "online" {
					go s.syncNodeConfig(n.ID)
				}
			}
		}
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	p, _ := auth.GetPrincipal(r)
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewPassword     string `json:"new_password"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if msg := validatePasswordMsg(req.NewPassword); msg != "" {
		auth.WriteJSON(w, 400, 40001, nil, msg)
		return
	}
	var curHash string
	if err := s.st.DB.QueryRow(`SELECT password_hash FROM users WHERE id=?`, p.UserID).Scan(&curHash); err != nil {
		auth.WriteJSON(w, 404, 40404, nil, "user not found")
		return
	}
	if !store.VerifyPassword(req.CurrentPassword, curHash) {
		auth.WriteJSON(w, 401, 40101, nil, "current password is incorrect")
		return
	}
	_, _ = s.st.DB.Exec(`UPDATE users SET password_hash=?, updated_at=? WHERE id=?`, store.HashPassword(req.NewPassword), time.Now().Unix(), p.UserID)
	_, _ = s.st.DB.Exec(`DELETE FROM sessions WHERE user_id=? AND id != ?`, p.UserID, p.SessionID)
	_ = os.Remove(filepath.Join(s.st.DataDir, "init_admin.txt"))
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleExportMigration(w http.ResponseWriter, r *http.Request) {
	if !auth.RequireConfirm(w, r) {
		return
	}
	var req struct {
		Passphrase string `json:"passphrase"`
	}
	if b, rerr := io.ReadAll(io.LimitReader(r.Body, 4096)); rerr == nil && len(strings.TrimSpace(string(b))) > 0 {
		_ = json.Unmarshal(b, &req)
	}
	passphrase := req.Passphrase
	if passphrase == "" {
		passphrase = r.FormValue("passphrase")
	}
	if len(passphrase) < 8 {
		auth.WriteJSON(w, 400, 40001, nil, "migration export requires a passphrase of at least 8 characters")
		return
	}

	now := time.Now().Unix()
	tmpDir, err := os.MkdirTemp("", "panel-export-*")
	if err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	defer os.RemoveAll(tmpDir)

	dbSnap := filepath.Join(tmpDir, "panel.db")
	if err := s.st.SafeBackup(dbSnap); err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	manifestBytes, _ := json.Marshal(map[string]any{
		"format":         1,
		"app_version":    version.Version,
		"schema_version": store.CurrentSchemaVersion,
		"exported_at":    now,
	})
	manifestPath := filepath.Join(tmpDir, "manifest.json")
	if err := os.WriteFile(manifestPath, manifestBytes, 0o600); err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	rawTarPath := filepath.Join(os.TempDir(), fmt.Sprintf("panel-migration-raw-%d-%s.tar.gz", now, vault.RandomHex(6)))
	defer os.Remove(rawTarPath)
	encPath := filepath.Join(os.TempDir(), fmt.Sprintf("panel-migration-%d-%s.pmig", now, vault.RandomHex(6)))
	defer os.Remove(encPath)

	srcList := []string{dbSnap, manifestPath}
	if kp := vault.KeyFilePath(s.st.DataDir); fileExists(kp) {
		srcList = append(srcList, kp)
	}
	if certsDir := filepath.Join(s.st.DataDir, "certs"); fileExists(certsDir) {
		srcList = append(srcList, certsDir)
	}
	for _, fn := range []string{"panel-acme.crt", "panel-acme.key", "panel-tls.crt", "panel-tls.key"} {
		if fp := filepath.Join(s.st.DataDir, fn); fileExists(fp) {
			srcList = append(srcList, fp)
		}
	}
	if err := s.fm.Compress(srcList, rawTarPath); err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	if err := storage.EncryptFileWithPassphrase(passphrase, rawTarPath, encPath); err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	serveSafeAttachment(w, r, encPath, fmt.Sprintf("panel-migration-%d.pmig", now))
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func copyStreamFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	_, cerr := io.Copy(out, in)
	if err := out.Close(); err != nil && cerr == nil {
		cerr = err
	}
	return cerr
}

func (s *Server) replacePanelDataDir(stageDir, dbSrc string) error {
	dbSchemaVer, err := store.ReadSchemaVersion(dbSrc)
	if err != nil {
		return fmt.Errorf("invalid panel.db schema: %w", err)
	}
	if dbSchemaVer > store.CurrentSchemaVersion {
		return fmt.Errorf("database schema version %d is newer than supported version %d", dbSchemaVer, store.CurrentSchemaVersion)
	}

	stagedDB := filepath.Join(s.st.DataDir, "panel.db.restore.tmp")
	if err := copyStreamFile(dbSrc, stagedDB, 0o600); err != nil {
		_ = os.Remove(stagedDB)
		return err
	}

	bakDir := filepath.Join(s.st.DataDir, "backups", fmt.Sprintf("pre-restore-%d", time.Now().Unix()))
	if err := os.MkdirAll(bakDir, 0o700); err != nil {
		_ = os.Remove(stagedDB)
		return err
	}
	bakDB := filepath.Join(bakDir, "panel.db")
	if err := s.st.SafeBackup(bakDB); err != nil {
		_ = os.Remove(stagedDB)
		return fmt.Errorf("pre-restore backup failed: %w", err)
	}
	liveKeyPath := vault.KeyFilePath(s.st.DataDir)
	bakKeyPath := filepath.Join(bakDir, "master.key")
	hadKey := fileExists(liveKeyPath)
	if hadKey {
		if err := copyStreamFile(liveKeyPath, bakKeyPath, 0o600); err != nil {
			_ = os.Remove(stagedDB)
			return fmt.Errorf("backup master.key failed: %w", err)
		}
	}
	if certsLive := filepath.Join(s.st.DataDir, "certs"); fileExists(certsLive) {
		_ = copyDirTree(certsLive, filepath.Join(bakDir, "certs"))
	}
	for _, fn := range []string{"panel-acme.crt", "panel-acme.key", "panel-tls.crt", "panel-tls.key"} {
		if fp := filepath.Join(s.st.DataDir, fn); fileExists(fp) {
			mode := os.FileMode(0o600)
			if strings.HasSuffix(fn, ".crt") {
				mode = 0o644
			}
			_ = copyStreamFile(fp, filepath.Join(bakDir, fn), mode)
		}
	}

	_ = s.st.Close()
	_ = os.Remove(filepath.Join(s.st.DataDir, "panel.db-wal"))
	_ = os.Remove(filepath.Join(s.st.DataDir, "panel.db-shm"))
	liveDB := filepath.Join(s.st.DataDir, "panel.db")
	if err := os.Rename(stagedDB, liveDB); err != nil {
		_ = os.Remove(stagedDB)
		_ = copyStreamFile(bakDB, liveDB, 0o600)
		return err
	}

	newKeySrc := filepath.Join(stageDir, "master.key")
	if !fileExists(newKeySrc) {
		newKeySrc = filepath.Join(stageDir, "vault.key")
	}
	if fileExists(newKeySrc) {
		if err := copyStreamFile(newKeySrc, liveKeyPath, 0o600); err != nil {
			_ = copyStreamFile(bakDB, liveDB, 0o600)
			if hadKey {
				_ = copyStreamFile(bakKeyPath, liveKeyPath, 0o600)
			}
			return fmt.Errorf("replace master.key failed: %w", err)
		}
	}
	if certsSrc := filepath.Join(stageDir, "certs"); fileExists(certsSrc) {
		_ = filepath.Walk(certsSrc, func(cur string, info os.FileInfo, werr error) error {
			if werr != nil || info.IsDir() {
				return nil
			}
			rel, _ := filepath.Rel(certsSrc, cur)
			return copyStreamFile(cur, filepath.Join(s.st.DataDir, "certs", rel), 0o600)
		})
	}
	for _, fn := range []string{"panel-acme.crt", "panel-acme.key", "panel-tls.crt", "panel-tls.key"} {
		if sp := filepath.Join(stageDir, fn); fileExists(sp) {
			mode := os.FileMode(0o600)
			if strings.HasSuffix(fn, ".crt") {
				mode = 0o644
			}
			_ = copyStreamFile(sp, filepath.Join(s.st.DataDir, fn), mode)
		}
	}
	return nil
}

func (s *Server) handleImportMigration(w http.ResponseWriter, r *http.Request) {
	if !auth.RequireConfirm(w, r) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 512<<20)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if r.MultipartForm != nil {
		defer r.MultipartForm.RemoveAll()
	}
	f, _, err := r.FormFile("bundle")
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	defer f.Close()

	tmpDir, err := os.MkdirTemp("", "panel-migrate-*")
	if err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	defer os.RemoveAll(tmpDir)

	upFile, uerr := os.CreateTemp("", "panel-mig-upload-*")
	if uerr != nil {
		auth.WriteJSON(w, 500, 50001, nil, uerr.Error())
		return
	}
	upPath := upFile.Name()
	defer os.Remove(upPath)
	const maxUploadBytes = int64(512 << 20)
	un, ucerr := io.Copy(upFile, io.LimitReader(f, maxUploadBytes+1))
	_ = upFile.Close()
	if ucerr != nil {
		auth.WriteJSON(w, 400, 40001, nil, ucerr.Error())
		return
	}
	if un > maxUploadBytes {
		auth.WriteJSON(w, 400, 40001, nil, "migration bundle exceeds 512 MiB limit")
		return
	}

	tarPath := upPath
	passphrase := r.FormValue("passphrase")
	if storage.IsPassphraseEncrypted(upPath) {
		if passphrase == "" {
			auth.WriteJSON(w, 400, 40001, nil, "passphrase is required for encrypted migration bundle")
			return
		}
		decPath := upPath + ".tar.gz"
		defer os.Remove(decPath)
		if derr := storage.DecryptFileWithPassphrase(passphrase, upPath, decPath); derr != nil {
			auth.WriteJSON(w, 400, 40001, nil, "invalid passphrase or corrupted migration bundle")
			return
		}
		tarPath = decPath
	} else if r.FormValue("allow_legacy") != "true" {
		auth.WriteJSON(w, 400, 40001, nil, "unencrypted legacy migration bundle requires allow_legacy=true")
		return
	}

	tf, terr := os.Open(tarPath)
	if terr != nil {
		auth.WriteJSON(w, 500, 50001, nil, terr.Error())
		return
	}
	defer tf.Close()

	gz, err := gzip.NewReader(tf)
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, "invalid gzip migration bundle")
		return
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	const maxTotalExtract = int64(1 << 30)
	var totalWritten int64
	hasDB := false
	for {
		hdr, terr := tr.Next()
		if terr == io.EOF {
			break
		}
		if terr != nil {
			auth.WriteJSON(w, 400, 40001, nil, terr.Error())
			return
		}
		if hdr.Typeflag != tar.TypeDir && hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			continue
		}
		clean := filepath.Clean(hdr.Name)
		if clean == "." || strings.HasPrefix(clean, "..") || filepath.IsAbs(clean) {
			continue
		}
		dst := filepath.Join(tmpDir, clean)
		rel, rerr := filepath.Rel(tmpDir, dst)
		if rerr != nil || strings.HasPrefix(rel, "..") {
			continue
		}
		if hdr.Typeflag == tar.TypeDir {
			_ = os.MkdirAll(dst, 0o755)
			continue
		}
		_ = os.MkdirAll(filepath.Dir(dst), 0o755)
		out, oerr := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if oerr != nil {
			auth.WriteJSON(w, 500, 50001, nil, oerr.Error())
			return
		}
		rem := maxTotalExtract - totalWritten
		if rem <= 0 {
			_ = out.Close()
			auth.WriteJSON(w, 400, 40001, nil, "migration bundle exceeds maximum extracted size (1 GiB)")
			return
		}
		n, cerr := io.Copy(out, io.LimitReader(tr, rem+1))
		_ = out.Close()
		if cerr != nil {
			auth.WriteJSON(w, 400, 40001, nil, cerr.Error())
			return
		}
		totalWritten += n
		if totalWritten > maxTotalExtract {
			auth.WriteJSON(w, 400, 40001, nil, "migration bundle exceeds maximum extracted size (1 GiB)")
			return
		}
		if filepath.ToSlash(clean) == "panel.db" {
			hasDB = true
		}
	}
	if !hasDB {
		auth.WriteJSON(w, 400, 40001, nil, "migration bundle missing root panel.db")
		return
	}
	dbSrc := filepath.Join(tmpDir, "panel.db")
	magic := make([]byte, 16)
	if df, derr := os.Open(dbSrc); derr == nil {
		_, _ = io.ReadFull(df, magic)
		_ = df.Close()
	}
	if string(magic) != "SQLite format 3\x00" {
		auth.WriteJSON(w, 400, 40001, nil, "invalid panel.db SQLite header")
		return
	}

	var manifest struct {
		SchemaVersion int `json:"schema_version"`
	}
	if mb, merr := os.ReadFile(filepath.Join(tmpDir, "manifest.json")); merr == nil {
		if jerr := json.Unmarshal(mb, &manifest); jerr != nil {
			auth.WriteJSON(w, 400, 40001, nil, "invalid migration manifest.json")
			return
		}
		if manifest.SchemaVersion > store.CurrentSchemaVersion {
			auth.WriteJSON(w, 400, 40001, nil, fmt.Sprintf("migration bundle schema version %d is newer than supported version %d", manifest.SchemaVersion, store.CurrentSchemaVersion))
			return
		}
	}
	dbVer, verr := store.ReadSchemaVersion(dbSrc)
	if verr != nil {
		auth.WriteJSON(w, 400, 40001, nil, "failed to verify panel.db schema version: "+verr.Error())
		return
	}
	if dbVer > store.CurrentSchemaVersion {
		auth.WriteJSON(w, 400, 40001, nil, fmt.Sprintf("panel.db schema version %d is newer than supported version %d", dbVer, store.CurrentSchemaVersion))
		return
	}
	if manifest.SchemaVersion > 0 && dbVer > 0 && manifest.SchemaVersion != dbVer {
		auth.WriteJSON(w, 400, 40001, nil, fmt.Sprintf("migration manifest schema version %d does not match panel.db version %d", manifest.SchemaVersion, dbVer))
		return
	}

	if err := s.replacePanelDataDir(tmpDir, dbSrc); err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}

	auth.WriteJSON(w, 200, 0, map[string]string{"message": "restored, restarting panel..."}, "ok")
	go func() {
		time.Sleep(600 * time.Millisecond)
		s.exitFn()
	}()
}

func (s *Server) handleGetTuning(w http.ResponseWriter, r *http.Request) {
	bbr := false
	ipForward := false
	tz := "UTC"
	swappiness := 60
	if runtime.GOOS == "linux" {
		if out, err := exec.Command("sysctl", "-n", "net.ipv4.tcp_congestion_control").Output(); err == nil {
			bbr = strings.TrimSpace(string(out)) == "bbr"
		}
		if out, err := exec.Command("sysctl", "-n", "net.ipv4.ip_forward").Output(); err == nil {
			ipForward = strings.TrimSpace(string(out)) == "1"
		}
		if out, err := exec.Command("sysctl", "-n", "vm.swappiness").Output(); err == nil {
			if v, perr := strconv.Atoi(strings.TrimSpace(string(out))); perr == nil {
				swappiness = v
			}
		}
		if out, err := exec.Command("timedatectl", "show", "-p", "Timezone", "--value").Output(); err == nil {
			tz = strings.TrimSpace(string(out))
		}
	}
	auth.WriteJSON(w, 200, 0, map[string]any{"bbr": bbr, "ip_forward": ipForward, "ulimit": true, "timezone": tz, "swappiness": swappiness}, "ok")
}

func (s *Server) handlePutTuning(w http.ResponseWriter, r *http.Request) {
	var req struct {
		BBR        *bool  `json:"bbr"`
		IPForward  *bool  `json:"ip_forward"`
		Ulimit     *bool  `json:"ulimit"`
		Swappiness *int   `json:"swappiness"`
		Timezone   string `json:"timezone"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if runtime.GOOS == "linux" {
		if req.BBR != nil && *req.BBR {
			_ = exec.Command("sysctl", "-w", "net.core.default_qdisc=fq", "net.ipv4.tcp_congestion_control=bbr").Run()
		}
		if req.IPForward != nil {
			v := "0"
			if *req.IPForward {
				v = "1"
			}
			_ = exec.Command("sysctl", "-w", "net.ipv4.ip_forward="+v).Run()
		}
		if req.Ulimit != nil && *req.Ulimit {
			_ = exec.Command("sysctl", "-w", "fs.file-max=1048576").Run()
		}
		if req.Swappiness != nil && *req.Swappiness >= 0 && *req.Swappiness <= 100 {
			_ = exec.Command("sysctl", "-w", fmt.Sprintf("vm.swappiness=%d", *req.Swappiness)).Run()
		}
		if req.Timezone != "" {
			_ = exec.Command("timedatectl", "set-timezone", req.Timezone).Run()
		}
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}
