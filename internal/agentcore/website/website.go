package website

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"panel/internal/server/tasks"
	"panel/internal/store"
	"panel/internal/vault"
)

type Site struct {
	ID               string             `json:"id"`
	NodeID           string             `json:"node_id"`
	Name             string             `json:"name"`
	Domains          []string           `json:"domains"`
	Engine           string             `json:"engine"`
	SiteType         string             `json:"site_type"`
	RootDir          string             `json:"root_dir"`
	ProxyTarget      string             `json:"proxy_target"`
	WebsocketEnabled bool               `json:"websocket_enabled"`
	CertID           string             `json:"cert_id"`
	HTTPSEnabled     bool               `json:"https_enabled"`
	ForceHTTPS       bool               `json:"force_https"`
	Enabled          bool               `json:"enabled"`
	Status           string             `json:"status"`
	Conf             string             `json:"conf,omitempty"`
	VhostPath        string             `json:"vhost_path,omitempty"`
	ExtraConf        string             `json:"extra_conf,omitempty"`
	ExtraConfPath    string             `json:"extra_conf_path,omitempty"`
	MainConfPath     string             `json:"main_conf_path,omitempty"`
	AutoIncluded     bool               `json:"auto_included,omitempty"`
	Options          SiteOptions        `json:"options"`
	Security         SiteSecurityConfig `json:"security"`
}

type Manager struct {
	st      *store.Store
	confDir string
}

func NewManager(st *store.Store) *Manager {
	m := &Manager{st: st}
	m.confDir = m.resolveConfDir()
	return m
}

func (m *Manager) resolveConfDir() string {
	_, cd := m.resolvePaths()
	m.confDir = cd
	return cd
}

func (m *Manager) EngineStatus() (installed bool, engine string, version string) {
	if isMockWebMode() {
		v := m.st.GetSetting("mock_web_engine")
		if v == "" {
			return false, "", ""
		}
		parts := strings.SplitN(v, " ", 2)
		ver := ""
		if len(parts) == 2 {
			ver = parts[1]
		}
		return true, parts[0], ver
	}
	if p, err := exec.LookPath("openresty"); err == nil && p != "" {
		out, _ := exec.Command("openresty", "-v").CombinedOutput()
		v := strings.TrimSpace(strings.TrimPrefix(string(out), "nginx version: "))
		return true, "openresty", v
	}
	if p, err := exec.LookPath("nginx"); err == nil && p != "" {
		out, _ := exec.Command("nginx", "-v").CombinedOutput()
		v := strings.TrimSpace(strings.TrimPrefix(string(out), "nginx version: "))
		return true, "nginx", v
	}
	return false, "", ""
}

func (m *Manager) InstallEngine(engine, version string) (string, error) {
	var b strings.Builder
	err := m.InstallEngineStream(engine, version, func(s string) { b.WriteString(s) })
	return b.String(), err
}

func (m *Manager) InstallEngineStream(engine, version string, logf func(string)) error {
	return m.InstallEngineStreamContext(context.Background(), engine, version, logf)
}

func (m *Manager) InstallEngineStreamContext(ctx context.Context, engine, version string, logf func(string)) error {
	if logf == nil {
		logf = func(string) {}
	}
	if isMockWebMode() {
		_ = m.st.SetSetting("mock_web_engine", engine+" "+version, false)
		logf(fmt.Sprintf("[win-mock] %s %s installed\n", engine, version))
		return nil
	}
	if version != "" && !regexp.MustCompile(`^[a-zA-Z0-9._+-]{1,32}$`).MatchString(version) {
		return fmt.Errorf("invalid web engine version: %q", version)
	}
	prefix := `set -e
if [ -f /etc/os-release ]; then . /etc/os-release; fi
ID_LOW="$(echo "${ID:-debian}" | tr '[:upper:]' '[:lower:]')"
CODENAME="${VERSION_CODENAME:-bookworm}"
`
	if engine == "openresty" {
		script := prefix + fmt.Sprintf(`if command -v apt-get >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  APT="apt-get -o DPkg::Lock::Timeout=120 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold"
  dpkg --configure -a || true
  $APT update
  $APT install -y --no-install-recommends curl gnupg ca-certificates
  if ! curl -fsSL "https://openresty.org/package/debian/dists/${CODENAME}/Release" >/dev/null 2>&1; then
    CODENAME="bookworm"
  fi
  curl -fsSL https://openresty.org/package/pubkey.gpg | gpg --dearmor --yes -o /usr/share/keyrings/openresty.gpg
  echo "deb [signed-by=/usr/share/keyrings/openresty.gpg] https://openresty.org/package/debian ${CODENAME} openresty" > /etc/apt/sources.list.d/openresty.list
  systemctl disable --now nginx 2>/dev/null || true
  $APT update
  $APT install -y "openresty=%s*" || $APT install -y openresty
elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then
  PM=$(command -v dnf || command -v yum)
  $PM install -y curl ca-certificates
  curl -fsSL https://openresty.org/package/rhel/openresty.repo -o /etc/yum.repos.d/openresty.repo || true
  systemctl disable --now nginx 2>/dev/null || true
  $PM install -y openresty
elif command -v apk >/dev/null 2>&1; then
  apk add --no-cache openresty || apk add --no-cache nginx
fi
mkdir -p /usr/local/openresty/nginx/conf/conf.d /etc/nginx/conf.d
systemctl enable --now openresty 2>/dev/null || true
`, version)
		err := tasks.RunShellStreamContext(ctx, script, logf)
		if err == nil {
			m.resolveConfDir()
		}
		return err
	}
	script := prefix + fmt.Sprintf(`if command -v apt-get >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  APT="apt-get -o DPkg::Lock::Timeout=120 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold"
  dpkg --configure -a || true
  $APT update
  $APT install -y --no-install-recommends curl gnupg ca-certificates
  curl -fsSL https://nginx.org/keys/nginx_signing.key | gpg --dearmor --yes -o /usr/share/keyrings/nginx-archive-keyring.gpg
  echo "deb [signed-by=/usr/share/keyrings/nginx-archive-keyring.gpg] https://nginx.org/packages/mainline/debian ${CODENAME} nginx" > /etc/apt/sources.list.d/nginx.list
  printf "Package: *\nPin: origin nginx.org\nPin: release o=nginx\nPin-Priority: 900\n" > /etc/apt/preferences.d/99nginx
  systemctl disable --now openresty 2>/dev/null || true
  $APT update
  $APT install -y --allow-downgrades "nginx=%s*" || $APT install -y nginx
elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then
  PM=$(command -v dnf || command -v yum)
  systemctl disable --now openresty 2>/dev/null || true
  $PM install -y nginx
elif command -v apk >/dev/null 2>&1; then
  apk add --no-cache nginx
fi
mkdir -p /etc/nginx/conf.d
systemctl enable --now nginx 2>/dev/null || true
`, version)
	err := tasks.RunShellStreamContext(ctx, script, logf)
	if err == nil {
		m.resolveConfDir()
	}
	return err
}

func (m *Manager) UninstallEngine() (string, error) {
	var b strings.Builder
	err := m.UninstallEngineStream(func(s string) { b.WriteString(s) })
	return b.String(), err
}

func (m *Manager) UninstallEngineStream(logf func(string)) error {
	return m.UninstallEngineStreamContext(context.Background(), logf)
}

func (m *Manager) UninstallEngineStreamContext(ctx context.Context, logf func(string)) error {
	if logf == nil {
		logf = func(string) {}
	}
	if isMockWebMode() {
		_ = m.st.SetSetting("mock_web_engine", "", false)
		logf("[win-mock] web engine uninstalled\n")
		return nil
	}
	script := `set -e
export DEBIAN_FRONTEND=noninteractive
APT="apt-get -o DPkg::Lock::Timeout=120"
systemctl disable --now nginx openresty 2>/dev/null || true
pkgs=$(dpkg-query -W -f='${Package} ' 'nginx*' 'openresty*' 2>/dev/null || true)
if [ -n "$(echo "$pkgs" | tr -d ' ')" ]; then
  $APT purge -y $pkgs
  $APT autoremove -y
fi
rm -f /etc/apt/sources.list.d/nginx.list /etc/apt/sources.list.d/openresty.list /etc/apt/preferences.d/99nginx
`
	return tasks.RunShellStreamContext(ctx, script, logf)
}

func (m *Manager) SetDefaultBlock(enabled bool) error {
	val := "false"
	if enabled {
		val = "true"
	}
	_ = m.st.SetSetting("block_unmatched_domains", val, false)
	_, _, _, _ = m.ensureMainConfInclude("admin")
	catchPath := filepath.Join(m.resolveConfDir(), "00-panel-default-block.conf")
	if !enabled {
		_ = os.Remove(catchPath)
		_, _ = m.Reload()
		return nil
	}
	confFull := "# Managed by Panel: block unmatched hosts & direct IP SSL handshake\nserver {\n    listen 80 default_server;\n    listen [::]:80 default_server;\n    server_name _;\n    location ^~ /.well-known/acme-challenge/ {\n        root /var/www/panel-acme;\n        default_type text/plain;\n    }\n    return 444;\n}\nserver {\n    listen 443 ssl default_server;\n    listen [::]:443 ssl default_server;\n    server_name _;\n    ssl_reject_handshake on;\n}\n"
	if err := os.WriteFile(catchPath, []byte(confFull), 0o644); err != nil {
		return err
	}
	if _, err := m.Test(); err != nil {
		confHTTPOnly := "# Managed by Panel: block unmatched hosts\nserver {\n    listen 80 default_server;\n    listen [::]:80 default_server;\n    server_name _;\n    return 444;\n}\n"
		_ = os.WriteFile(catchPath, []byte(confHTTPOnly), 0o644)
	}
	_, _ = m.Reload()
	return nil
}

func (m *Manager) CertPaths(certID string) (certPath, keyPath string) {
	if certID == "" {
		return "", ""
	}
	dir := filepath.Join(m.st.DataDir, "certs", certID)
	certPath = filepath.Join(dir, "fullchain.pem")
	keyPath = filepath.Join(dir, "privkey.pem")
	if _, err := os.Stat(certPath); err == nil {
		if _, kerr := os.Stat(keyPath); kerr == nil {
			return certPath, keyPath
		}
	}
	var cPEM, kEnc string
	if err := m.st.DB.QueryRow(`SELECT cert_pem, key_pem_enc FROM certificates WHERE id=?`, certID).Scan(&cPEM, &kEnc); err == nil && cPEM != "" {
		kPEM, _ := m.st.Vault.Decrypt(kEnc)
		_ = os.MkdirAll(dir, 0o700)
		_ = os.WriteFile(certPath, []byte(cPEM), 0o644)
		_ = os.WriteFile(keyPath, []byte(kPEM), 0o600)
		return certPath, keyPath
	}
	return "", ""
}

func (m *Manager) BindCert(siteID, certID string, httpsEnabled, forceHTTPS bool) error {
	var s Site
	var domJSON, vp, optJSON string
	var ws, en int
	err := m.st.DB.QueryRow(`SELECT id, node_id, name, domains_json, engine, site_type, root_dir, proxy_target, websocket_enabled, vhost_path, COALESCE(extra_conf,''), COALESCE(extra_conf_path,''), COALESCE(options_json,'{}'), enabled FROM websites WHERE id=?`, siteID).
		Scan(&s.ID, &s.NodeID, &s.Name, &domJSON, &s.Engine, &s.SiteType, &s.RootDir, &s.ProxyTarget, &ws, &vp, &s.ExtraConf, &s.ExtraConfPath, &optJSON, &en)
	if err != nil {
		return err
	}
	_ = json.Unmarshal([]byte(domJSON), &s.Domains)
	s.WebsocketEnabled = ws == 1
	s.Enabled = en == 1
	s.CertID = certID
	s.HTTPSEnabled = httpsEnabled && certID != ""
	s.ForceHTTPS = forceHTTPS && s.HTTPSEnabled
	s.Options = decodeSiteOptions(optJSON)
	cp, kp := m.CertPaths(certID)
	if s.HTTPSEnabled && cp == "" {
		return fmt.Errorf("certificate %s files not available", certID)
	}
	s.Security = m.LoadSiteSecurity(siteID)
	activeExtraPath := ""
	if strings.TrimSpace(s.ExtraConf) != "" && s.ExtraConfPath != "" {
		activeExtraPath = s.ExtraConfPath
	}
	conf := m.renderVhostWithSecurity(s, cp, kp, activeExtraPath)
	targetVP := vp
	if !s.Enabled {
		targetVP = vp + ".disabled"
	}
	prev, _ := os.ReadFile(targetVP)
	m.snapshotConfigFile(targetVP, string(prev), "admin")
	if err := os.WriteFile(targetVP, []byte(conf), 0o644); err != nil {
		return err
	}
	if s.Enabled {
		if out, err := m.Test(); err != nil {
			_ = os.WriteFile(targetVP, prev, 0o644)
			return fmt.Errorf("nginx -t failed: %s (%w)", out, err)
		}
	}
	var cRef any
	if certID != "" {
		cRef = certID
	}
	httpsInt, forceInt := 0, 0
	if s.HTTPSEnabled {
		httpsInt = 1
	}
	if s.ForceHTTPS {
		forceInt = 1
	}
	_, _ = m.st.DB.Exec(`UPDATE websites SET cert_id=?, https_enabled=?, force_https=?, custom_conf=?, updated_at=? WHERE id=?`,
		cRef, httpsInt, forceInt, conf, time.Now().Unix(), siteID)
	if s.Enabled {
		_, _ = m.Reload()
	}
	return nil
}

func (m *Manager) GetConf(siteID string) (string, string, error) {
	vp, conf, _, _, _, err := m.GetConfDetail(siteID)
	return vp, conf, err
}

func (m *Manager) GetConfDetail(siteID string) (vhostPath, conf, extraPath, extraConf, includeDirective string, err error) {
	err = m.st.DB.QueryRow(`SELECT vhost_path, custom_conf, COALESCE(extra_conf_path,''), COALESCE(extra_conf,'') FROM websites WHERE id=?`, siteID).
		Scan(&vhostPath, &conf, &extraPath, &extraConf)
	if err != nil {
		return "", "", "", "", "", err
	}
	if b, rerr := os.ReadFile(vhostPath); rerr == nil {
		conf = string(b)
	} else if b, rerr := os.ReadFile(vhostPath + ".disabled"); rerr == nil {
		conf = string(b)
	}
	if extraPath == "" {
		_, confDir := m.resolvePaths()
		base := strings.TrimSuffix(filepath.Base(vhostPath), ".conf")
		extraPath = filepath.Join(confDir, "panel-extra", base+".extra.conf")
	}
	if b, rerr := os.ReadFile(extraPath); rerr == nil {
		extraConf = string(b)
	}
	_, confDir := m.resolvePaths()
	return vhostPath, conf, extraPath, extraConf, confIncludeDirective(confDir), nil
}

func (m *Manager) SaveConf(siteID, content, actor string) error {
	return m.SaveConfWithExtra(siteID, content, nil, actor)
}

func (m *Manager) SaveConfWithExtra(siteID, content string, extraContent *string, actor string) error {
	var vp, ep, curExtra string
	var enabled int
	if err := m.st.DB.QueryRow(`SELECT vhost_path, COALESCE(extra_conf_path,''), COALESCE(extra_conf,''), enabled FROM websites WHERE id=?`, siteID).
		Scan(&vp, &ep, &curExtra, &enabled); err != nil {
		return err
	}
	if ep == "" {
		_, confDir := m.resolvePaths()
		base := strings.TrimSuffix(filepath.Base(vp), ".conf")
		ep = filepath.Join(confDir, "panel-extra", base+".extra.conf")
	}
	targetVP := vp
	if enabled == 0 {
		if _, serr := os.Stat(vp + ".disabled"); serr == nil {
			targetVP = vp + ".disabled"
		}
	}

	prev, err := os.ReadFile(targetVP)
	if err == nil {
		m.snapshotConfigFile(vp, string(prev), actor)
	}
	prevExtra, errExtra := os.ReadFile(ep)
	hadPrevExtra := errExtra == nil

	if err := os.WriteFile(targetVP, []byte(content), 0o644); err != nil {
		return err
	}
	nextExtra := curExtra
	if extraContent != nil {
		nextExtra = *extraContent
		if strings.TrimSpace(nextExtra) == "" {
			if hadPrevExtra {
				_ = os.Remove(ep)
			}
		} else {
			if hadPrevExtra {
				m.snapshotConfigFile(ep, string(prevExtra), actor)
			}
			_ = os.MkdirAll(filepath.Dir(ep), 0o755)
			if werr := os.WriteFile(ep, []byte(nextExtra), 0o644); werr != nil {
				if len(prev) > 0 {
					_ = os.WriteFile(targetVP, prev, 0o644)
				}
				return werr
			}
		}
	}

	_, mainChanged, mainPrev, merr := m.ensureMainConfInclude(actor)
	if merr != nil {
		if len(prev) > 0 {
			_ = os.WriteFile(targetVP, prev, 0o644)
		}
		if extraContent != nil {
			if hadPrevExtra {
				_ = os.WriteFile(ep, prevExtra, 0o644)
			} else {
				_ = os.Remove(ep)
			}
		}
		return merr
	}

	if out, terr := m.Test(); terr != nil {
		if len(prev) > 0 {
			_ = os.WriteFile(targetVP, prev, 0o644)
		}
		if extraContent != nil {
			if hadPrevExtra {
				_ = os.WriteFile(ep, prevExtra, 0o644)
			} else {
				_ = os.Remove(ep)
			}
		}
		if mainChanged && len(mainPrev) > 0 {
			mainConf, _ := m.resolvePaths()
			_ = os.WriteFile(mainConf, mainPrev, 0o644)
		}
		return fmt.Errorf("nginx -t failed (reverted): %s (%w)", out, terr)
	}
	_, _ = m.st.DB.Exec(`UPDATE websites SET custom_conf=?, extra_conf=?, extra_conf_path=?, updated_at=? WHERE id=?`,
		content, nextExtra, ep, time.Now().Unix(), siteID)
	_, _ = m.Reload()
	return nil
}

func (m *Manager) List() ([]Site, error) {
	rows, err := m.st.DB.Query(`SELECT id, node_id, name, domains_json, engine, site_type, root_dir, proxy_target, websocket_enabled, COALESCE(cert_id,''), https_enabled, force_https, enabled, status, custom_conf, vhost_path, COALESCE(extra_conf,''), COALESCE(extra_conf_path,''), COALESCE(options_json,'{}'), COALESCE(security_json,'{}') FROM websites ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Site
	for rows.Next() {
		var s Site
		var domJSON, secJSON, optJSON string
		var ws, https, fhttps, en int
		if rows.Scan(&s.ID, &s.NodeID, &s.Name, &domJSON, &s.Engine, &s.SiteType, &s.RootDir, &s.ProxyTarget, &ws, &s.CertID, &https, &fhttps, &en, &s.Status, &s.Conf, &s.VhostPath, &s.ExtraConf, &s.ExtraConfPath, &optJSON, &secJSON) == nil {
			_ = json.Unmarshal([]byte(domJSON), &s.Domains)
			s.WebsocketEnabled = ws == 1
			s.HTTPSEnabled = https == 1
			s.ForceHTTPS = fhttps == 1
			s.Enabled = en == 1
			s.Options = decodeSiteOptions(optJSON)
			s.Security = decodeSiteSecurity(m.st, secJSON, true)
			out = append(out, s)
		}
	}
	return out, nil
}

func (m *Manager) Create(s Site) (Site, error) {
	s.ID = "site_" + vault.RandomHex(6)
	if err := m.normalizeSiteInput(&s); err != nil {
		return s, err
	}
	if boolOrDefault(s.Options.AutoMatchCert, true) && s.CertID == "" {
		if cid, _ := m.matchCertificateForDomains(s.Domains); cid != "" {
			s.CertID = cid
			s.HTTPSEnabled = true
		}
	}
	s.ForceHTTPS = s.ForceHTTPS && s.HTTPSEnabled
	cp, kp := m.CertPaths(s.CertID)
	if s.HTTPSEnabled && cp == "" {
		if s.CertID != "" {
			return s, fmt.Errorf("certificate %s files not available", s.CertID)
		}
		s.HTTPSEnabled = false
		s.ForceHTTPS = false
	}

	mainConf, confDir := m.resolvePaths()
	base := safeConfBaseName(s.Name)
	vhostPath := resolveCollisionFreeVhostPath(confDir, base, s.ID)
	vhostBase := strings.TrimSuffix(filepath.Base(vhostPath), ".conf")
	extraPath := filepath.Join(confDir, "panel-extra", vhostBase+".extra.conf")

	mainConfPath, mainChanged, mainPrev, merr := m.ensureMainConfInclude("admin")
	if merr != nil {
		return s, merr
	}
	if mainConfPath != "" {
		mainConf = mainConfPath
	}

	if !isMockWebMode() {
		_ = os.MkdirAll("/var/www/panel-acme", 0o755)
	}
	if s.SiteType == "static" {
		_ = os.MkdirAll(s.RootDir, 0o755)
	}

	activeExtraPath := ""
	wroteExtra := false
	if strings.TrimSpace(s.ExtraConf) != "" {
		if err := os.MkdirAll(filepath.Dir(extraPath), 0o755); err != nil {
			return s, err
		}
		if err := os.WriteFile(extraPath, []byte(s.ExtraConf), 0o644); err != nil {
			return s, err
		}
		activeExtraPath = extraPath
		wroteExtra = true
	} else {
		s.ExtraConf = ""
	}

	if strings.TrimSpace(s.Conf) == "" {
		s.Conf = m.renderVhostWithSecurity(s, cp, kp, activeExtraPath)
	}
	if err := os.WriteFile(vhostPath, []byte(s.Conf), 0o644); err != nil {
		if wroteExtra {
			_ = os.Remove(extraPath)
		}
		return s, err
	}

	if out, err := m.Test(); err != nil {
		_ = os.Remove(vhostPath)
		if wroteExtra {
			_ = os.Remove(extraPath)
		}
		if mainChanged && len(mainPrev) > 0 {
			_ = os.WriteFile(mainConf, mainPrev, 0o644)
		}
		return s, fmt.Errorf("nginx -t failed (reverted): %s (%w)", out, err)
	}

	domJSON, _ := json.Marshal(s.Domains)
	optJSON, _ := json.Marshal(s.Options)
	ports := []int{s.Options.ListenPort}
	if s.HTTPSEnabled {
		ports = append(ports, 443)
	}
	portsJSON, _ := json.Marshal(ports)

	wsInt, httpsInt, fhttpsInt := 0, 0, 0
	if s.WebsocketEnabled {
		wsInt = 1
	}
	if s.HTTPSEnabled {
		httpsInt = 1
	}
	if s.ForceHTTPS {
		fhttpsInt = 1
	}
	var cRef any
	if s.CertID != "" {
		cRef = s.CertID
	}

	now := time.Now().Unix()
	_, err := m.st.DB.Exec(`INSERT INTO websites(id, node_id, name, domains_json, engine, site_type, listen_ports_json, root_dir, proxy_target, websocket_enabled, cert_id, https_enabled, force_https, custom_conf, vhost_path, extra_conf, extra_conf_path, options_json, enabled, status, created_at, updated_at)
		VALUES (?, 'local', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 'active', ?, ?)`,
		s.ID, s.Name, string(domJSON), s.Engine, s.SiteType, string(portsJSON), s.RootDir, s.ProxyTarget, wsInt, cRef, httpsInt, fhttpsInt, s.Conf, vhostPath, s.ExtraConf, extraPath, string(optJSON), now, now)
	if err != nil {
		_ = os.Remove(vhostPath)
		if wroteExtra {
			_ = os.Remove(extraPath)
		}
		return s, err
	}
	_, _ = m.Reload()
	s.VhostPath = vhostPath
	s.ExtraConfPath = extraPath
	s.MainConfPath = mainConf
	s.AutoIncluded = true
	s.Enabled = true
	s.Status = "active"
	return s, nil
}

func (m *Manager) Test() (string, error) {
	if isMockWebMode() {
		return "nginx: configuration file syntax is ok (win-mock)", nil
	}
	bin := "nginx"
	if _, err := exec.LookPath("openresty"); err == nil {
		bin = "openresty"
	}
	out, err := exec.Command(bin, "-t").CombinedOutput()
	return string(out), err
}

func (m *Manager) Reload() (string, error) {
	if isMockWebMode() {
		return "reloaded (win-mock)", nil
	}
	svc := "nginx"
	if _, err := exec.LookPath("openresty"); err == nil {
		svc = "openresty"
	}
	script := fmt.Sprintf("if systemctl is-active --quiet %s; then systemctl reload %s; else systemctl start %s; fi", svc, svc, svc)
	out, err := exec.Command("sh", "-c", script).CombinedOutput()
	return string(out), err
}

func (m *Manager) Toggle(id string) error {
	var enabled int
	var vp, conf string
	if err := m.st.DB.QueryRow(`SELECT enabled, vhost_path, custom_conf FROM websites WHERE id=?`, id).Scan(&enabled, &vp, &conf); err != nil {
		return err
	}
	nextEnabled := 1 - enabled
	disPath := vp + ".disabled"

	if nextEnabled == 0 {
		if _, err := os.Stat(vp); err == nil {
			if err := os.Rename(vp, disPath); err != nil {
				return err
			}
		}
	} else {
		if _, err := os.Stat(disPath); err == nil {
			if err := os.Rename(disPath, vp); err != nil {
				return err
			}
		} else if _, err := os.Stat(vp); os.IsNotExist(err) && conf != "" {
			if err := os.WriteFile(vp, []byte(conf), 0o644); err != nil {
				return err
			}
		}
	}

	if out, err := m.Test(); err != nil {
		if nextEnabled == 0 {
			_ = os.Rename(disPath, vp)
		} else {
			_ = os.Rename(vp, disPath)
		}
		return fmt.Errorf("nginx -t failed: %s (%w)", out, err)
	}

	status := "active"
	if nextEnabled == 0 {
		status = "stopped"
	}
	if _, err := m.st.DB.Exec(`UPDATE websites SET enabled=?, status=?, updated_at=? WHERE id=?`, nextEnabled, status, time.Now().Unix(), id); err != nil {
		return err
	}
	_, _ = m.Reload()
	return nil
}

func (m *Manager) Delete(id string) error {
	var vp, ep string
	if err := m.st.DB.QueryRow(`SELECT vhost_path, COALESCE(extra_conf_path,'') FROM websites WHERE id=?`, id).Scan(&vp, &ep); err == nil {
		if vp != "" {
			_ = os.Remove(vp)
			_ = os.Remove(vp + ".disabled")
		}
		if ep != "" {
			_ = os.Remove(ep)
		}
	}
	_ = os.Remove(m.htpasswdFilePath(id))
	_, err := m.st.DB.Exec(`DELETE FROM websites WHERE id=?`, id)
	_, _ = m.Reload()
	return err
}
