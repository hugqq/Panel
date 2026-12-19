package runtime

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"panel/internal/server/tasks"
	"panel/internal/store"
	"panel/internal/vault"
)

type InstalledVersion struct {
	Version string `json:"version"`
	Tag     string `json:"tag"`
	Path    string `json:"path"`
	Active  bool   `json:"active"`
}

type VenvItem struct {
	ID        string `json:"id"`
	Path      string `json:"path"`
	Version   string `json:"version"`
	CreatedAt int64  `json:"created_at"`
}

type LangOverview struct {
	Lang      string             `json:"lang"`
	Active    string             `json:"active"`
	Mirror    string             `json:"mirror"`
	Corepack  bool               `json:"corepack,omitempty"`
	Installed []InstalledVersion `json:"installed"`
	Venvs     []VenvItem         `json:"venvs,omitempty"`
}

type Manager struct {
	st          *store.Store
	runtimesDir string
}

func NewManager(st *store.Store) *Manager {
	rd := filepath.Join(st.DataDir, "runtimes")
	_ = os.MkdirAll(rd, 0o755)
	return &Manager{st: st, runtimesDir: rd}
}

func (m *Manager) Overview(lang string) LangOverview {
	region := m.st.GetSetting("network_region")
	if region == "" {
		region = "global"
	}
	mirrorKey := "runtime_mirror_" + lang
	mirror := m.st.GetSetting(mirrorKey)
	if mirror == "" {
		mirror = defaultMirror(lang, region)
	}

	ov := LangOverview{
		Lang:   lang,
		Mirror: mirror,
	}
	if lang == "node" {
		ov.Corepack = m.st.GetSetting("runtime_node_corepack") != "false"
	}

	activeVer := detectSystemActive(lang)
	langDir := filepath.Join(m.runtimesDir, lang)
	if entries, err := os.ReadDir(langDir); err == nil {
		for _, e := range entries {
			if !e.IsDir() {
				continue
			}
			v := e.Name()
			ov.Installed = append(ov.Installed, InstalledVersion{
				Version: v,
				Tag:     "Managed",
				Path:    filepath.Join(langDir, v),
				Active:  activeVer == v,
			})
		}
	}
	if activeVer != "" && !hasVersion(ov.Installed, activeVer) {
		ov.Installed = append(ov.Installed, InstalledVersion{
			Version: activeVer,
			Tag:     "System",
			Path:    systemBinPath(lang),
			Active:  true,
		})
	}
	ov.Active = activeVer

	if lang == "python" {
		rows, err := m.st.DB.Query(`SELECT id, venv_path, version, created_at FROM runtime_venvs WHERE node_id='local' ORDER BY created_at DESC`)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var vi VenvItem
				if rows.Scan(&vi.ID, &vi.Path, &vi.Version, &vi.CreatedAt) == nil {
					ov.Venvs = append(ov.Venvs, vi)
				}
			}
		}
	}
	return ov
}

var reRuntimeVer = regexp.MustCompile(`^[a-zA-Z0-9._+-]{1,48}$`)

func validateLangVersion(lang, version string) error {
	switch lang {
	case "node", "go", "python":
	default:
		return fmt.Errorf("unsupported runtime: %s", lang)
	}
	v := strings.TrimSpace(version)
	if !reRuntimeVer.MatchString(v) || strings.HasPrefix(v, "-") || strings.Contains(v, "..") {
		return fmt.Errorf("invalid runtime version: %q", version)
	}
	return nil
}

func shSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'"
}

func (m *Manager) proxyEnvPrefix() string {
	if m == nil || m.st == nil {
		return ""
	}
	px := strings.TrimSpace(m.st.GetSetting("outbound_proxy"))
	if px == "" {
		return ""
	}
	u, err := url.Parse(px)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "socks5" && u.Scheme != "socks5h") {
		return ""
	}
	qp := shSingleQuote(px)
	return fmt.Sprintf("export HTTP_PROXY=%s HTTPS_PROXY=%s http_proxy=%s https_proxy=%s; ", qp, qp, qp, qp)
}

func (m *Manager) SetMirror(lang, mirror string, corepack *bool) error {
	if lang != "node" && lang != "go" && lang != "python" {
		return fmt.Errorf("unsupported runtime: %s", lang)
	}
	mirror = strings.TrimSpace(mirror)
	if mirror != "" {
		if strings.ContainsAny(mirror, " \t\r\n;|&$`\"'<>") {
			return errors.New("invalid characters in mirror URL")
		}
		parts := []string{mirror}
		if lang == "go" {
			parts = strings.Split(mirror, ",")
		}
		for _, part := range parts {
			part = strings.TrimSpace(part)
			if part == "" || (lang == "go" && (part == "direct" || part == "off")) {
				continue
			}
			u, err := url.Parse(part)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				return fmt.Errorf("invalid mirror URL: %q", part)
			}
		}
		_ = m.st.SetSetting("runtime_mirror_"+lang, mirror, false)
	}
	if lang == "node" && corepack != nil {
		v := "false"
		if *corepack {
			v = "true"
		}
		_ = m.st.SetSetting("runtime_node_corepack", v, false)
	}
	return nil
}

func (m *Manager) Install(lang, version string) (string, error) {
	var b strings.Builder
	err := m.InstallStream(lang, version, func(s string) { b.WriteString(s) })
	return b.String(), err
}

func (m *Manager) InstallStream(lang, version string, logf func(string)) error {
	return m.InstallStreamContext(context.Background(), lang, version, logf)
}

func (m *Manager) InstallStreamContext(ctx context.Context, lang, version string, logf func(string)) error {
	if err := validateLangVersion(lang, version); err != nil {
		return err
	}
	if logf == nil {
		logf = func(string) {}
	}
	if runtime.GOOS != "linux" {
		dir := filepath.Join(m.runtimesDir, lang, version)
		_ = os.MkdirAll(dir, 0o755)
		logf(fmt.Sprintf("[win-mock] %s %s prepared at %s\n", lang, version, dir))
		return nil
	}
	region := m.st.GetSetting("network_region")
	proxyEnv := m.proxyEnvPrefix()
	arch := "x64"
	goArch := "amd64"
	if runtime.GOARCH == "arm64" {
		arch = "arm64"
		goArch = "arm64"
	}
	dst := filepath.Join(m.runtimesDir, lang, version)

	switch lang {
	case "node":
		_ = os.MkdirAll(dst, 0o755)
		base := "https://nodejs.org/dist"
		if region == "cn" {
			base = "https://npmmirror.com/mirrors/node"
		}
		if cm := strings.TrimRight(strings.TrimSpace(m.st.GetSetting("runtime_mirror_node_dist")), "/"); cm != "" {
			if u, uerr := url.Parse(cm); uerr == nil && (u.Scheme == "http" || u.Scheme == "https") && !strings.ContainsAny(cm, " \t\r\n;|&$`\"'<>") {
				base = cm
			}
		}
		v := version
		if !strings.HasPrefix(v, "v") {
			v = "v" + v
		}
		dlURL := fmt.Sprintf("%s/%s/node-%s-linux-%s.tar.gz", base, v, v, arch)
		logf(fmt.Sprintf("[runtime] downloading %s...\n", dlURL))
		script := fmt.Sprintf(`%stmpf=$(mktemp /tmp/panel-node.XXXXXX); trap 'rm -f "$tmpf"' EXIT; curl -fL --progress-bar -o "$tmpf" -- %s && tar -xz --strip-components=1 -C %s -f "$tmpf"`, proxyEnv, shSingleQuote(dlURL), shSingleQuote(dst))
		err := tasks.RunShellStreamContext(ctx, script, logf)
		if err != nil {
			_ = os.RemoveAll(dst)
			return err
		}
		if detectSystemActive("node") == "" {
			_ = m.UseGlobal("node", version)
		}
		logf(fmt.Sprintf("[runtime] installed node %s -> %s\n", version, dst))
		return nil
	case "go":
		_ = os.MkdirAll(dst, 0o755)
		base := "https://go.dev/dl"
		if region == "cn" {
			base = "https://golang.google.cn/dl"
		}
		if cm := strings.TrimRight(strings.TrimSpace(m.st.GetSetting("runtime_mirror_go_dl")), "/"); cm != "" {
			if u, uerr := url.Parse(cm); uerr == nil && (u.Scheme == "http" || u.Scheme == "https") && !strings.ContainsAny(cm, " \t\r\n;|&$`\"'<>") {
				base = cm
			}
		}
		v := strings.TrimPrefix(version, "go")
		dlURL := fmt.Sprintf("%s/go%s.linux-%s.tar.gz", base, v, goArch)
		logf(fmt.Sprintf("[runtime] downloading %s...\n", dlURL))
		script := fmt.Sprintf(`%stmpf=$(mktemp /tmp/panel-go.XXXXXX); trap 'rm -f "$tmpf"' EXIT; curl -fL --progress-bar -o "$tmpf" -- %s && tar -xz --strip-components=1 -C %s -f "$tmpf"`, proxyEnv, shSingleQuote(dlURL), shSingleQuote(dst))
		err := tasks.RunShellStreamContext(ctx, script, logf)
		if err != nil {
			_ = os.RemoveAll(dst)
			return err
		}
		if detectSystemActive("go") == "" {
			_ = m.UseGlobal("go", version)
		}
		logf(fmt.Sprintf("[runtime] installed go %s -> %s\n", version, dst))
		return nil
	case "python":
		pyBase := filepath.Join(m.runtimesDir, "python")
		_ = os.MkdirAll(pyBase, 0o755)
		logf(fmt.Sprintf("[runtime] installing python %s via uv...\n", version))
		pipMirrorEnv := ""
		if pm := strings.TrimSpace(m.st.GetSetting("runtime_mirror_python")); pm != "" && !strings.ContainsAny(pm, " \t\r\n;|&$`\"'<>") {
			if u, uerr := url.Parse(pm); uerr == nil && (u.Scheme == "http" || u.Scheme == "https") {
				pipMirrorEnv = "UV_DEFAULT_INDEX=" + shSingleQuote(pm) + " "
			}
		}
		script := fmt.Sprintf(`%sexport HOME="${HOME:-/root}" PATH="/root/.local/bin:/usr/local/bin:$PATH"; command -v uv >/dev/null 2>&1 || curl -LsSf https://astral.sh/uv/install.sh | sh; export PATH="/root/.local/bin:$HOME/.local/bin:$PATH"; UV_PYTHON_INSTALL_DIR=%s %suv python install %s`, proxyEnv, shSingleQuote(pyBase), pipMirrorEnv, shSingleQuote(version))
		err := tasks.RunShellStreamContext(ctx, script, logf)
		if err == nil && detectSystemActive("python") == "" {
			_ = m.UseGlobal("python", version)
		}
		return err
	default:
		return fmt.Errorf("unsupported runtime: %s", lang)
	}
}

func (m *Manager) UseGlobal(lang, version string) error {
	if err := validateLangVersion(lang, version); err != nil {
		return err
	}
	if runtime.GOOS != "linux" {
		return nil
	}
	dir := filepath.Join(m.runtimesDir, lang, version)
	switch lang {
	case "node":
		for _, bin := range []string{"node", "npm", "npx", "corepack"} {
			src := filepath.Join(dir, "bin", bin)
			if _, err := os.Stat(src); err == nil {
				_ = os.Remove("/usr/local/bin/" + bin)
				_ = os.Symlink(src, "/usr/local/bin/"+bin)
			}
		}
	case "go":
		for _, bin := range []string{"go", "gofmt"} {
			src := filepath.Join(dir, "bin", bin)
			if _, err := os.Stat(src); err == nil {
				_ = os.Remove("/usr/local/bin/" + bin)
				_ = os.Symlink(src, "/usr/local/bin/"+bin)
			}
		}
	case "python":
		src := filepath.Join(dir, "bin", "python3")
		if _, err := os.Stat(src); err != nil {
			if entries, rerr := os.ReadDir(filepath.Join(m.runtimesDir, "python")); rerr == nil {
				for _, e := range entries {
					if e.IsDir() && strings.Contains(e.Name(), version) {
						cand := filepath.Join(m.runtimesDir, "python", e.Name(), "bin", "python3")
						if _, cerr := os.Stat(cand); cerr == nil {
							src = cand
							break
						}
					}
				}
			}
		}
		if _, err := os.Stat(src); err == nil {
			_ = os.Remove("/usr/local/bin/python3")
			_ = os.Symlink(src, "/usr/local/bin/python3")
		}
	}
	return nil
}

func (m *Manager) Uninstall(lang, version string) error {
	if err := validateLangVersion(lang, version); err != nil {
		return err
	}
	return os.RemoveAll(filepath.Join(m.runtimesDir, lang, version))
}

func (m *Manager) CreateVenv(venvPath, pyVersion string) (VenvItem, error) {
	if strings.TrimSpace(pyVersion) != "" {
		if err := validateLangVersion("python", pyVersion); err != nil {
			return VenvItem{}, err
		}
	}
	if venvPath == "" {
		venvPath = "/opt/apps/project/.venv"
	}
	if runtime.GOOS == "linux" {
		_ = exec.Command("sh", "-c", fmt.Sprintf(`export PATH="$HOME/.local/bin:$PATH"; uv venv %s --python %s || python3 -m venv %s`, shSingleQuote(venvPath), shSingleQuote(pyVersion), shSingleQuote(venvPath))).Run()
	}
	id := "venv_" + vault.RandomHex(6)
	now := time.Now().Unix()
	_, err := m.st.DB.Exec(`INSERT INTO runtime_venvs(id, node_id, lang, venv_path, version, created_at) VALUES (?, 'local', 'python', ?, ?, ?)`,
		id, venvPath, pyVersion, now)
	return VenvItem{ID: id, Path: venvPath, Version: pyVersion, CreatedAt: now}, err
}

func (m *Manager) DeleteVenv(id string) error {
	var p string
	if err := m.st.DB.QueryRow(`SELECT venv_path FROM runtime_venvs WHERE id=?`, id).Scan(&p); err == nil && p != "" {
		_ = os.RemoveAll(p)
	}
	_, err := m.st.DB.Exec(`DELETE FROM runtime_venvs WHERE id=?`, id)
	return err
}

func defaultMirror(lang, region string) string {
	switch lang {
	case "node":
		if region == "cn" {
			return "https://registry.npmmirror.com"
		}
		return "https://registry.npmjs.org"
	case "python":
		if region == "cn" {
			return "https://pypi.tuna.tsinghua.edu.cn/simple"
		}
		return "https://pypi.org/simple"
	case "go":
		if region == "cn" {
			return "https://goproxy.cn,direct"
		}
		return "https://proxy.golang.org,direct"
	}
	return ""
}

func detectSystemActive(lang string) string {
	switch lang {
	case "node":
		if out, err := exec.Command("node", "-v").Output(); err == nil {
			return strings.TrimSpace(string(out))
		}
	case "python":
		for _, bin := range []string{"python3", "python"} {
			if out, err := exec.Command(bin, "--version").Output(); err == nil {
				return strings.TrimSpace(strings.TrimPrefix(string(out), "Python "))
			}
		}
	case "go":
		if out, err := exec.Command("go", "version").Output(); err == nil {
			fields := strings.Fields(string(out))
			if len(fields) >= 3 {
				return strings.TrimPrefix(fields[2], "go")
			}
		}
	}
	return ""
}

func systemBinPath(lang string) string {
	p, _ := exec.LookPath(lang)
	return p
}

func hasVersion(list []InstalledVersion, ver string) bool {
	for _, it := range list {
		if it.Version == ver {
			return true
		}
	}
	return false
}
