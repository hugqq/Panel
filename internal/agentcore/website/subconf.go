package website

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
	"unicode"

	"panel/internal/agentcore/hostsys"
	"panel/internal/vault"
)

type SiteOptions struct {
	ListenPort        int    `json:"listen_port"`
	EnableIPv6        *bool  `json:"enable_ipv6,omitempty"`
	ClientMaxBodySize string `json:"client_max_body_size"`
	EnableGzip        *bool  `json:"enable_gzip,omitempty"`
	SecurityHeaders   *bool  `json:"security_headers,omitempty"`
	ProxyTimeoutSec   int    `json:"proxy_timeout_sec"`
	AutoMatchCert     *bool  `json:"auto_match_cert,omitempty"`
}

type ConfPreview struct {
	Site               Site   `json:"site"`
	MainConfPath       string `json:"main_conf_path"`
	MainConfHasInclude bool   `json:"main_conf_has_include"`
	IncludeDirective   string `json:"include_directive"`
	VhostPath          string `json:"vhost_path"`
	ExtraConfPath      string `json:"extra_conf_path"`
	Conf               string `json:"conf"`
	ExtraConf          string `json:"extra_conf"`
	MatchedCertDomain  string `json:"matched_cert_domain,omitempty"`
}

var (
	reDigits       = regexp.MustCompile(`^[0-9]+$`)
	reBodySize     = regexp.MustCompile(`^[0-9]+[kKmMgG]?$`)
	reFullVhost    = regexp.MustCompile(`(?m)(^|\s)server\s*\{`)
	reUpstream     = regexp.MustCompile(`(?m)^\s*upstream\s+`)
	reInvalidChars = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)
	reMultiUnder   = regexp.MustCompile(`_+`)
)

func isMockWebMode() bool {
	return runtime.GOOS != "linux" || hostsys.ForceMock
}

func boolPtr(v bool) *bool {
	return &v
}

func boolOrDefault(p *bool, def bool) bool {
	if p == nil {
		return def
	}
	return *p
}

func DefaultSiteOptions() SiteOptions {
	return SiteOptions{
		ListenPort:        80,
		EnableIPv6:        boolPtr(true),
		ClientMaxBodySize: "50m",
		EnableGzip:        boolPtr(true),
		SecurityHeaders:   boolPtr(true),
		ProxyTimeoutSec:   60,
		AutoMatchCert:     boolPtr(true),
	}
}

func normalizeOptions(o *SiteOptions) error {
	if o.ListenPort == 0 {
		o.ListenPort = 80
	}
	if o.ListenPort < 1 || o.ListenPort > 65535 {
		return errors.New("listen_port must be 1..65535")
	}
	if o.EnableIPv6 == nil {
		o.EnableIPv6 = boolPtr(true)
	}
	o.ClientMaxBodySize = strings.TrimSpace(o.ClientMaxBodySize)
	if o.ClientMaxBodySize == "" {
		o.ClientMaxBodySize = "50m"
	}
	if !reBodySize.MatchString(o.ClientMaxBodySize) {
		return errors.New("client_max_body_size must match ^[0-9]+[kKmMgG]?$ (e.g. 50m)")
	}
	if o.EnableGzip == nil {
		o.EnableGzip = boolPtr(true)
	}
	if o.SecurityHeaders == nil {
		o.SecurityHeaders = boolPtr(true)
	}
	if o.ProxyTimeoutSec <= 0 {
		o.ProxyTimeoutSec = 60
	}
	if o.ProxyTimeoutSec < 5 {
		o.ProxyTimeoutSec = 5
	}
	if o.ProxyTimeoutSec > 3600 {
		o.ProxyTimeoutSec = 3600
	}
	if o.AutoMatchCert == nil {
		o.AutoMatchCert = boolPtr(true)
	}
	return nil
}

func decodeSiteOptions(raw string) SiteOptions {
	opt := DefaultSiteOptions()
	if strings.TrimSpace(raw) != "" && strings.TrimSpace(raw) != "{}" {
		_ = json.Unmarshal([]byte(raw), &opt)
	}
	_ = normalizeOptions(&opt)
	return opt
}

func safeConfBaseName(name string) string {
	s := strings.ReplaceAll(strings.TrimSpace(name), "*.", "wildcard_")
	s = strings.ReplaceAll(s, "*", "wildcard_")
	s = reInvalidChars.ReplaceAllString(s, "_")
	s = reMultiUnder.ReplaceAllString(s, "_")
	s = strings.Trim(s, "._")
	if s == "" {
		return "site"
	}
	return s
}

func NormalizeDomain(raw string) string {
	d := strings.ToLower(strings.TrimSpace(raw))
	d = strings.TrimPrefix(d, "https://")
	d = strings.TrimPrefix(d, "http://")
	if idx := strings.Index(d, "/"); idx >= 0 {
		d = d[:idx]
	}
	d = strings.TrimSuffix(d, ".")
	return strings.TrimSpace(d)
}

func NormalizeProxyTarget(raw string) string {
	t := strings.TrimSpace(raw)
	if t == "" {
		return ""
	}
	low := strings.ToLower(t)
	if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") {
		return t
	}
	if reDigits.MatchString(t) {
		return "http://127.0.0.1:" + t
	}
	if strings.HasPrefix(t, ":") {
		return "http://127.0.0.1" + t
	}
	return "http://" + t
}

func looksLikeFullVhost(conf string) bool {
	if reFullVhost.MatchString(conf) || reUpstream.MatchString(conf) {
		return true
	}
	return false
}

func (m *Manager) normalizeSiteInput(s *Site) error {
	seen := make(map[string]bool)
	cleanDomains := make([]string, 0, len(s.Domains))
	for _, raw := range s.Domains {
		d := NormalizeDomain(raw)
		if d == "" {
			continue
		}
		if !safeNginxToken(d) || strings.ContainsAny(d, " \t") {
			return fmt.Errorf("invalid domain %q", d)
		}
		if !seen[d] {
			seen[d] = true
			cleanDomains = append(cleanDomains, d)
		}
	}
	if len(cleanDomains) == 0 {
		return errors.New("at least one domain is required")
	}
	s.Domains = cleanDomains

	s.Name = strings.TrimSpace(s.Name)
	if s.Name == "" {
		s.Name = s.Domains[0]
	}
	if strings.TrimSpace(s.Engine) == "" {
		s.Engine = "openresty"
	}
	st := strings.ToLower(strings.TrimSpace(s.SiteType))
	if st == "static" {
		s.SiteType = "static"
	} else if st == "reverse_proxy" {
		s.SiteType = "reverse_proxy"
	} else {
		s.SiteType = "proxy"
	}
	if err := normalizeOptions(&s.Options); err != nil {
		return err
	}

	if s.SiteType == "static" {
		s.RootDir = strings.TrimSpace(s.RootDir)
		if s.RootDir == "" {
			if isMockWebMode() {
				s.RootDir = filepath.Join(m.st.DataDir, "www", safeConfBaseName(s.Name))
			} else {
				s.RootDir = "/var/www/" + safeConfBaseName(s.Name)
			}
		}
		if !safeNginxToken(s.RootDir) {
			return errors.New("invalid root_dir")
		}
	} else {
		s.ProxyTarget = NormalizeProxyTarget(s.ProxyTarget)
		if s.ProxyTarget == "" || !safeNginxToken(s.ProxyTarget) {
			return errors.New("valid proxy_target is required")
		}
	}

	s.ExtraConf = strings.TrimSpace(s.ExtraConf)
	if trimmedConf := strings.TrimSpace(s.Conf); trimmedConf != "" {
		if !looksLikeFullVhost(trimmedConf) {
			if s.ExtraConf != "" {
				s.ExtraConf = s.ExtraConf + "\n\n" + trimmedConf
			} else {
				s.ExtraConf = trimmedConf
			}
			s.Conf = ""
		}
	}
	return nil
}

func (m *Manager) resolvePaths() (mainConf, confDir string) {
	if isMockWebMode() {
		base := filepath.Join(m.st.DataDir, "nginx")
		mainConf = filepath.Join(base, "nginx.conf")
		confDir = filepath.Join(base, "conf.d")
		_ = os.MkdirAll(confDir, 0o755)
		if _, err := os.Stat(mainConf); err != nil {
			seed := "events {}\nhttp {\n    include mime.types;\n    default_type application/octet-stream;\n}\n"
			_ = os.WriteFile(mainConf, []byte(seed), 0o644)
		}
		return mainConf, confDir
	}
	if _, err := exec.LookPath("openresty"); err == nil {
		if _, serr := os.Stat("/usr/local/openresty/nginx/conf"); serr == nil {
			mainConf = "/usr/local/openresty/nginx/conf/nginx.conf"
			confDir = "/usr/local/openresty/nginx/conf/conf.d"
			_ = os.MkdirAll(confDir, 0o755)
			return mainConf, confDir
		}
	}
	if _, err := os.Stat("/etc/nginx"); err == nil {
		mainConf = "/etc/nginx/nginx.conf"
		confDir = "/etc/nginx/conf.d"
		_ = os.MkdirAll(confDir, 0o755)
		return mainConf, confDir
	}
	base := filepath.Join(m.st.DataDir, "nginx")
	mainConf = filepath.Join(base, "nginx.conf")
	confDir = filepath.Join(base, "conf.d")
	_ = os.MkdirAll(confDir, 0o755)
	return mainConf, confDir
}

func confIncludeDirective(confDir string) string {
	return fmt.Sprintf("include %s/*.conf;", filepath.ToSlash(confDir))
}

func hasConfDirInclude(mainText, confDir string) bool {
	targetSlash := filepath.ToSlash(confDir) + "/*.conf"
	for _, rawLine := range strings.Split(strings.ReplaceAll(mainText, "\r\n", "\n"), "\n") {
		line := rawLine
		if idx := strings.Index(line, "#"); idx >= 0 {
			line = line[:idx]
		}
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "include") {
			continue
		}
		rest := strings.TrimSpace(strings.TrimPrefix(line, "include"))
		rest = strings.TrimSuffix(rest, ";")
		rest = strings.TrimSpace(rest)
		rest = strings.Trim(rest, `"'`)
		if rest == targetSlash || rest == "conf.d/*.conf" || strings.HasSuffix(rest, "/conf.d/*.conf") {
			return true
		}
	}
	return false
}

func isIdentChar(r byte) bool {
	return unicode.IsLetter(rune(r)) || unicode.IsDigit(rune(r)) || r == '_'
}

func injectHTTPInclude(mainText, includeLine string) (string, bool, error) {
	n := len(mainText)
	i := 0
	depth := 0
	inSingle, inDouble, inComment := false, false, false

	for i < n {
		ch := mainText[i]
		if inComment {
			if ch == '\n' {
				inComment = false
			}
			i++
			continue
		}
		if inSingle {
			if ch == '\\' && i+1 < n {
				i += 2
				continue
			}
			if ch == '\'' {
				inSingle = false
			}
			i++
			continue
		}
		if inDouble {
			if ch == '\\' && i+1 < n {
				i += 2
				continue
			}
			if ch == '"' {
				inDouble = false
			}
			i++
			continue
		}

		switch ch {
		case '#':
			inComment = true
			i++
			continue
		case '\'':
			inSingle = true
			i++
			continue
		case '"':
			inDouble = true
			i++
			continue
		case '{':
			depth++
			i++
			continue
		case '}':
			if depth > 0 {
				depth--
			}
			i++
			continue
		}

		if depth == 0 && i+4 <= n && mainText[i:i+4] == "http" && (i == 0 || !isIdentChar(mainText[i-1])) && (i+4 == n || !isIdentChar(mainText[i+4])) {
			j := i + 4
			for j < n && (mainText[j] == ' ' || mainText[j] == '\t' || mainText[j] == '\r' || mainText[j] == '\n') {
				j++
			}
			if j < n && mainText[j] == '{' {
				// Walk to matching '}' of http block
				k := j + 1
				bDepth := 1
				bS, bD, bC := false, false, false
				for k < n && bDepth > 0 {
					c := mainText[k]
					if bC {
						if c == '\n' {
							bC = false
						}
						k++
						continue
					}
					if bS {
						if c == '\\' && k+1 < n {
							k += 2
							continue
						}
						if c == '\'' {
							bS = false
						}
						k++
						continue
					}
					if bD {
						if c == '\\' && k+1 < n {
							k += 2
							continue
						}
						if c == '"' {
							bD = false
						}
						k++
						continue
					}
					switch c {
					case '#':
						bC = true
					case '\'':
						bS = true
					case '"':
						bD = true
					case '{':
						bDepth++
					case '}':
						bDepth--
						if bDepth == 0 {
							insert := "\n    # Managed by Panel: site sub-configs\n    " + includeLine + "\n"
							updated := mainText[:k] + insert + mainText[k:]
							return updated, true, nil
						}
					}
					k++
				}
				return mainText, false, errors.New("unclosed http block in nginx.conf")
			}
		}
		i++
	}
	return mainText, false, errors.New("no http { ... } block found in nginx.conf")
}

func (m *Manager) snapshotConfigFile(path, content, actor string) {
	if m.st == nil || path == "" {
		return
	}
	if actor == "" {
		actor = "admin"
	}
	_, _ = m.st.DB.Exec(
		`INSERT INTO config_snapshots(id, node_id, target_path, content, sha256, created_by, created_at) VALUES (?, 'local', ?, ?, ?, ?, ?)`,
		"snap_"+vault.RandomHex(6), path, content, vault.SHA256Hex(content), actor, time.Now().Unix(),
	)
	_, _ = m.st.DB.Exec(
		`DELETE FROM config_snapshots WHERE node_id='local' AND target_path=? AND id NOT IN (SELECT id FROM config_snapshots WHERE node_id='local' AND target_path=? ORDER BY created_at DESC LIMIT 5)`,
		path, path,
	)
}

func (m *Manager) ensureMainConfInclude(actor string) (mainConf string, changed bool, prev []byte, err error) {
	mainConf, confDir := m.resolvePaths()
	raw, rerr := os.ReadFile(mainConf)
	if rerr != nil {
		if os.IsNotExist(rerr) {
			return mainConf, false, nil, nil
		}
		return mainConf, false, nil, rerr
	}
	if hasConfDirInclude(string(raw), confDir) {
		return mainConf, false, nil, nil
	}
	updated, ok, ierr := injectHTTPInclude(string(raw), confIncludeDirective(confDir))
	if ierr != nil {
		return mainConf, false, nil, ierr
	}
	if !ok {
		return mainConf, false, nil, nil
	}
	m.snapshotConfigFile(mainConf, string(raw), actor)
	if werr := os.WriteFile(mainConf, []byte(updated), 0o644); werr != nil {
		return mainConf, false, nil, werr
	}
	return mainConf, true, raw, nil
}

func domainMatchesCert(domain, certPattern string) bool {
	d := strings.ToLower(strings.TrimSpace(domain))
	p := strings.ToLower(strings.TrimSpace(certPattern))
	if d == "" || p == "" {
		return false
	}
	if d == p {
		return true
	}
	if strings.HasPrefix(p, "*.") {
		suffix := p[1:] // ".example.com"
		if strings.HasSuffix(d, suffix) {
			prefix := strings.TrimSuffix(d, suffix)
			return prefix != "" && !strings.Contains(prefix, ".")
		}
	}
	return false
}

func (m *Manager) matchCertificateForDomains(domains []string) (certID, primaryDomain string) {
	if len(domains) == 0 || m.st == nil {
		return "", ""
	}
	target := domains[0]
	rows, err := m.st.DB.Query(`SELECT id, primary_domain, domains_json, not_after FROM certificates ORDER BY created_at DESC`)
	if err != nil {
		return "", ""
	}
	defer rows.Close()
	now := time.Now().Unix()
	for rows.Next() {
		var id, primary, domJSON string
		var notAfter int64
		if rows.Scan(&id, &primary, &domJSON, &notAfter) != nil {
			continue
		}
		if notAfter > 0 && notAfter <= now {
			continue
		}
		var certDomains []string
		_ = json.Unmarshal([]byte(domJSON), &certDomains)
		if primary != "" {
			certDomains = append([]string{primary}, certDomains...)
		}
		for _, cd := range certDomains {
			if domainMatchesCert(target, cd) {
				return id, primary
			}
		}
	}
	return "", ""
}

func resolveCollisionFreeVhostPath(confDir, base, siteID string) string {
	cand := filepath.Join(confDir, base+".conf")
	_, errActive := os.Stat(cand)
	_, errDis := os.Stat(cand + ".disabled")
	if errActive != nil && errDis != nil {
		return cand
	}
	suffix := siteID
	if len(suffix) > 4 {
		suffix = suffix[len(suffix)-4:]
	}
	return filepath.Join(confDir, fmt.Sprintf("%s-%s.conf", base, suffix))
}

func (m *Manager) Preview(s Site) (ConfPreview, error) {
	if s.ID == "" {
		s.ID = "site_preview"
	}
	if err := m.normalizeSiteInput(&s); err != nil {
		return ConfPreview{}, err
	}
	mainConf, confDir := m.resolvePaths()
	hasInc := false
	if b, err := os.ReadFile(mainConf); err == nil {
		hasInc = hasConfDirInclude(string(b), confDir)
	}
	base := safeConfBaseName(s.Name)
	vhostPath := resolveCollisionFreeVhostPath(confDir, base, s.ID)
	vhostBase := strings.TrimSuffix(filepath.Base(vhostPath), ".conf")
	extraPath := filepath.Join(confDir, "panel-extra", vhostBase+".extra.conf")

	matchedDom := ""
	if boolOrDefault(s.Options.AutoMatchCert, true) && s.CertID == "" {
		if cid, pdom := m.matchCertificateForDomains(s.Domains); cid != "" {
			s.CertID = cid
			s.HTTPSEnabled = true
			matchedDom = pdom
		}
	}
	s.ForceHTTPS = s.ForceHTTPS && s.HTTPSEnabled
	var cp, kp string
	if s.HTTPSEnabled && s.CertID != "" {
		cp, kp = m.CertPaths(s.CertID)
		if cp == "" {
			s.HTTPSEnabled = false
			s.ForceHTTPS = false
		}
	}

	activeExtraPath := ""
	if strings.TrimSpace(s.ExtraConf) != "" {
		activeExtraPath = extraPath
	}
	conf := s.Conf
	if strings.TrimSpace(conf) == "" {
		conf = m.renderVhostWithSecurity(s, cp, kp, activeExtraPath)
	}
	return ConfPreview{
		Site:               s,
		MainConfPath:       mainConf,
		MainConfHasInclude: hasInc,
		IncludeDirective:   confIncludeDirective(confDir),
		VhostPath:          vhostPath,
		ExtraConfPath:      extraPath,
		Conf:               conf,
		ExtraConf:          s.ExtraConf,
		MatchedCertDomain:  matchedDom,
	}, nil
}
