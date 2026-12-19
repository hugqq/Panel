package tools

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"panel/internal/server/proxyhttp"
	"panel/internal/server/tasks"
)

type TunnelToolStatus struct {
	ID          string `json:"id"` // cloudflared | frpc | frps | realm | gost
	Name        string `json:"name"`
	Category    string `json:"category"`
	Installed   bool   `json:"installed"`
	Running     bool   `json:"running"`
	ServiceName string `json:"service_name"`
	Version     string `json:"version"`
	ConfigPath  string `json:"config_path"`
	ConfigText  string `json:"config_text"`
	ExtraArgs   string `json:"extra_args"`
}

var validTunnelIDs = map[string]bool{
	"cloudflared": true,
	"frpc":        true,
	"frps":        true,
	"realm":       true,
	"gost":        true,
}

func IsValidTunnelID(id string) bool {
	return validTunnelIDs[strings.ToLower(strings.TrimSpace(id))]
}

func (m *Manager) tunnelBaseDir() string {
	if m.st != nil && m.st.DataDir != "" {
		return filepath.Join(m.st.DataDir, "tunnels")
	}
	return "/opt/panel/data/tunnels"
}

func isTunnelInstalled(id, binPath, svcName string) bool {
	if _, err := os.Stat(binPath); err == nil {
		return true
	}
	if _, err := exec.LookPath(id); err == nil {
		return true
	}
	if _, err := os.Stat("/etc/systemd/system/" + svcName + ".service"); err == nil {
		return true
	}
	return false
}

func defaultTunnelConfig(id string) (ext string, text string) {
	switch id {
	case "cloudflared":
		return "env", "# Cloudflare Tunnel Token (Zero Trust -> Tunnels -> Configure)\nTUNNEL_TOKEN=\n"
	case "frpc":
		return "toml", "serverAddr = \"127.0.0.1\"\nserverPort = 7000\nauth.token = \"panel_frp_token\"\n\n[[proxies]]\nname = \"web\"\ntype = \"tcp\"\nlocalIP = \"127.0.0.1\"\nlocalPort = 80\nremotePort = 8080\n"
	case "frps":
		return "toml", "bindPort = 7000\nauth.token = \"panel_frp_token\"\nwebServer.addr = \"127.0.0.1\"\nwebServer.port = 7500\nwebServer.user = \"admin\"\nwebServer.password = \"admin\"\n"
	case "realm":
		return "toml", "[network]\nno_tcp = false\nuse_udp = true\n\n[[endpoints]]\nlisten = \"0.0.0.0:10080\"\nremote = \"127.0.0.1:80\"\n"
	case "gost":
		return "yaml", "services:\n  - name: tcp-forward-0\n    addr: \":18080\"\n    handler:\n      type: tcp\n    listener:\n      type: tcp\n    forwarder:\n      nodes:\n        - name: target-0\n          addr: \"127.0.0.1:80\"\n"
	default:
		return "conf", ""
	}
}

func (m *Manager) tunnelPaths(id string) (binPath, confPath, svcName string) {
	ext, _ := defaultTunnelConfig(id)
	svcName = "panel-" + id
	confPath = filepath.Join(m.tunnelBaseDir(), id, "config."+ext)
	if runtime.GOOS == "linux" {
		binPath = "/usr/local/bin/" + id
	} else {
		binPath = filepath.Join(m.tunnelBaseDir(), id, id+".mock")
	}
	return binPath, confPath, svcName
}

func (m *Manager) TunnelStatuses() []TunnelToolStatus {
	ids := []struct {
		id, name, cat string
	}{
		{"cloudflared", "Cloudflare Tunnel (cloudflared)", "内网穿透"},
		{"frpc", "frpc 客户端", "内网穿透"},
		{"frps", "frps 服务端", "内网穿透"},
		{"realm", "Realm 高性能转发", "流量中转"},
		{"gost", "GOST 多协议隧道", "流量中转"},
	}

	mockState := make(map[string]map[string]any)
	if runtime.GOOS != "linux" && m.st != nil {
		if raw := m.st.GetSetting("mock_tunnels_state"); raw != "" {
			_ = json.Unmarshal([]byte(raw), &mockState)
		}
	}

	out := make([]TunnelToolStatus, 0, len(ids))
	for _, it := range ids {
		binPath, confPath, svcName := m.tunnelPaths(it.id)
		_, defCfg := defaultTunnelConfig(it.id)
		st := TunnelToolStatus{
			ID:          it.id,
			Name:        it.name,
			Category:    it.cat,
			ServiceName: svcName + ".service",
			ConfigPath:  confPath,
			ConfigText:  defCfg,
		}
		if b, err := os.ReadFile(confPath); err == nil {
			st.ConfigText = string(b)
		}
		if runtime.GOOS != "linux" {
			if ms, ok := mockState[it.id]; ok {
				st.Installed, _ = ms["installed"].(bool)
				st.Running, _ = ms["running"].(bool)
				st.Version, _ = ms["version"].(string)
				st.ExtraArgs, _ = ms["extra_args"].(string)
			}
		} else {
			if _, err := os.Stat(binPath); err == nil {
				st.Installed = true
			} else if _, err := exec.LookPath(it.id); err == nil {
				st.Installed = true
			}
			if st.Installed {
				if vo, verr := exec.Command(it.id, "--version").CombinedOutput(); verr == nil {
					st.Version = strings.Split(strings.TrimSpace(string(vo)), "\n")[0]
				} else if vo, verr := exec.Command(it.id, "-v").CombinedOutput(); verr == nil {
					st.Version = strings.Split(strings.TrimSpace(string(vo)), "\n")[0]
				} else if vo, verr := exec.Command(it.id, "-V").CombinedOutput(); verr == nil {
					st.Version = strings.Split(strings.TrimSpace(string(vo)), "\n")[0]
				}
				st.Running = exec.Command("systemctl", "is-active", "--quiet", svcName).Run() == nil
			}
		}
		out = append(out, st)
	}
	return out
}

func (m *Manager) setMockTunnel(id string, installed, running bool, version, extraArgs string) {
	if m.st == nil {
		return
	}
	state := make(map[string]map[string]any)
	if raw := m.st.GetSetting("mock_tunnels_state"); raw != "" {
		_ = json.Unmarshal([]byte(raw), &state)
	}
	if !installed {
		delete(state, id)
	} else {
		state[id] = map[string]any{
			"installed":  true,
			"running":    running,
			"version":    version,
			"extra_args": extraArgs,
		}
	}
	b, _ := json.Marshal(state)
	_ = m.st.SetSetting("mock_tunnels_state", string(b), false)
}

func (m *Manager) InstallTunnel(id, configText, extraArgs string, appendLog func(string)) error {
	id = strings.ToLower(strings.TrimSpace(id))
	if !IsValidTunnelID(id) {
		return errors.New("unsupported tunnel tool")
	}
	if err := validateTunnelExtraArgs(extraArgs); err != nil {
		return err
	}
	if appendLog == nil {
		appendLog = func(string) {}
	}
	binPath, confPath, svcName := m.tunnelPaths(id)
	_ = os.MkdirAll(filepath.Dir(confPath), 0o700)
	if strings.TrimSpace(configText) == "" {
		if existing, err := os.ReadFile(confPath); err == nil && strings.TrimSpace(string(existing)) != "" {
			configText = string(existing)
		} else {
			_, configText = defaultTunnelConfig(id)
		}
	}
	if err := os.WriteFile(confPath, []byte(configText), 0o600); err != nil {
		return err
	}

	if runtime.GOOS != "linux" {
		appendLog(fmt.Sprintf("[win-mock] %s installed and configured at %s\n", id, confPath))
		m.setMockTunnel(id, true, true, "mock-latest", extraArgs)
		return nil
	}

	arch := runtime.GOARCH
	dlURL, extractBin, err := resolveTunnelDownload(m.st, id, arch)
	if err != nil {
		return err
	}
	appendLog(fmt.Sprintf("[tunnel] downloading %s (%s) from %s\n", id, arch, dlURL))

	tmpFile := filepath.Join(os.TempDir(), fmt.Sprintf("panel-%s-%d", id, time.Now().UnixNano()))
	defer os.Remove(tmpFile)

	client := proxyhttp.Client(m.st, 3*time.Minute)
	resp, err := client.Get(dlURL)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("download failed HTTP %d", resp.StatusCode)
	}
	outF, err := os.OpenFile(tmpFile, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	_, cErr := io.Copy(outF, resp.Body)
	_ = outF.Close()
	if cErr != nil {
		return cErr
	}

	if extractBin == "" {
		if err := copyAndChmod(tmpFile, binPath); err != nil {
			return err
		}
	} else {
		if err := extractTarGzBinary(tmpFile, extractBin, binPath); err != nil {
			return err
		}
	}
	appendLog(fmt.Sprintf("[tunnel] binary installed at %s\n", binPath))

	if err := writeTunnelUnit(id, binPath, confPath, svcName, extraArgs); err != nil {
		return err
	}
	appendLog(fmt.Sprintf("[tunnel] starting systemd service %s...\n", svcName))
	return tasks.RunShellStream(fmt.Sprintf("systemctl daemon-reload && systemctl enable --now %s", svcName), appendLog)
}

func resolveTunnelDownload(st interface{ GetSetting(string) string }, id, arch string) (url string, extractName string, err error) {
	isCN := st != nil && st.GetSetting("network_region") == "cn"
	ghPrefix := ""
	if isCN {
		ghPrefix = "https://ghfast.top/"
	}
	switch id {
	case "cloudflared":
		cfArch := "amd64"
		if arch == "arm64" {
			cfArch = "arm64"
		}
		return ghPrefix + "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-" + cfArch, "", nil
	case "frpc", "frps":
		frpArch := "amd64"
		if arch == "arm64" {
			frpArch = "arm64"
		}
		ver := "0.61.1"
		return ghPrefix + fmt.Sprintf("https://github.com/fatedier/frp/releases/download/v%s/frp_%s_linux_%s.tar.gz", ver, ver, frpArch), id, nil
	case "realm":
		rArch := "x86_64-unknown-linux-gnu"
		if arch == "arm64" {
			rArch = "aarch64-unknown-linux-gnu"
		}
		return ghPrefix + fmt.Sprintf("https://github.com/zhboner/realm/releases/latest/download/realm-%s.tar.gz", rArch), "realm", nil
	case "gost":
		gArch := "amd64"
		if arch == "arm64" {
			gArch = "arm64"
		}
		ver := "3.0.0-rc10"
		return ghPrefix + fmt.Sprintf("https://github.com/go-gost/gost/releases/download/v%s/gost_%s_linux_%s.tar.gz", ver, ver, gArch), "gost", nil
	default:
		return "", "", errors.New("unknown tunnel tool")
	}
}

func copyAndChmod(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, in)
	return err
}

func extractTarGzBinary(archivePath, targetBase, dstBin string) error {
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if hdr.Typeflag == tar.TypeReg && filepath.Base(hdr.Name) == targetBase {
			out, err := os.OpenFile(dstBin, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
			if err != nil {
				return err
			}
			_, cerr := io.Copy(out, tr)
			_ = out.Close()
			return cerr
		}
	}
	return fmt.Errorf("binary %s not found in archive", targetBase)
}

func validateTunnelExtraArgs(extraArgs string) error {
	if strings.ContainsAny(extraArgs, "\r\n") {
		return errors.New("extra_args cannot contain newlines")
	}
	for _, r := range extraArgs {
		if r < 0x20 || r == 0x7f {
			return errors.New("extra_args contains invalid control character")
		}
	}
	return nil
}

func writeTunnelUnit(id, binPath, confPath, svcName, extraArgs string) error {
	if err := validateTunnelExtraArgs(extraArgs); err != nil {
		return err
	}
	var execLine, envLine string
	switch id {
	case "cloudflared":
		envLine = "EnvironmentFile=" + confPath + "\n"
		execLine = fmt.Sprintf("%s tunnel --no-autoupdate run --token ${TUNNEL_TOKEN} %s", binPath, strings.TrimSpace(extraArgs))
	case "frpc", "frps", "realm":
		execLine = fmt.Sprintf("%s -c %s %s", binPath, confPath, strings.TrimSpace(extraArgs))
	case "gost":
		execLine = fmt.Sprintf("%s -C %s %s", binPath, confPath, strings.TrimSpace(extraArgs))
	}
	unit := fmt.Sprintf(`[Unit]
Description=Panel Managed %s Service
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
%sExecStart=%s
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
`, id, envLine, strings.TrimSpace(execLine))
	return os.WriteFile("/etc/systemd/system/"+svcName+".service", []byte(unit), 0o644)
}

func (m *Manager) SaveTunnelConfig(id, configText, extraArgs string) error {
	id = strings.ToLower(strings.TrimSpace(id))
	if !IsValidTunnelID(id) {
		return errors.New("unsupported tunnel tool")
	}
	if err := validateTunnelExtraArgs(extraArgs); err != nil {
		return err
	}
	binPath, confPath, svcName := m.tunnelPaths(id)
	_ = os.MkdirAll(filepath.Dir(confPath), 0o700)
	if err := os.WriteFile(confPath, []byte(configText), 0o600); err != nil {
		return err
	}
	if runtime.GOOS != "linux" {
		m.setMockTunnel(id, true, true, "mock-latest", extraArgs)
		return nil
	}
	if !isTunnelInstalled(id, binPath, svcName) {
		return nil
	}
	if err := writeTunnelUnit(id, binPath, confPath, svcName, extraArgs); err != nil {
		return err
	}
	_ = exec.Command("systemctl", "daemon-reload").Run()
	out, err := exec.Command("systemctl", "restart", svcName).CombinedOutput()
	if err != nil {
		return fmt.Errorf("restart %s: %s (%w)", svcName, strings.TrimSpace(string(out)), err)
	}
	return nil
}

func (m *Manager) ActionTunnel(id, action string) error {
	id = strings.ToLower(strings.TrimSpace(id))
	if !IsValidTunnelID(id) {
		return errors.New("unsupported tunnel tool")
	}
	switch action {
	case "start", "stop", "restart":
	default:
		return errors.New("unsupported action")
	}
	if runtime.GOOS != "linux" {
		m.setMockTunnel(id, true, action != "stop", "mock-latest", "")
		return nil
	}
	_, _, svcName := m.tunnelPaths(id)
	out, err := exec.Command("systemctl", action, svcName).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl %s %s: %s (%w)", action, svcName, strings.TrimSpace(string(out)), err)
	}
	return nil
}

func (m *Manager) LogsTunnel(id string) (string, error) {
	id = strings.ToLower(strings.TrimSpace(id))
	if !IsValidTunnelID(id) {
		return "", errors.New("unsupported tunnel tool")
	}
	if runtime.GOOS != "linux" {
		return fmt.Sprintf("[win-mock] journalctl -u panel-%s.service\n[INFO] service active\n", id), nil
	}
	_, _, svcName := m.tunnelPaths(id)
	out, err := exec.Command("journalctl", "-u", svcName, "-n", "120", "--no-pager").CombinedOutput()
	return string(out), err
}

func (m *Manager) UninstallTunnel(id string, purge bool) error {
	id = strings.ToLower(strings.TrimSpace(id))
	if !IsValidTunnelID(id) {
		return errors.New("unsupported tunnel tool")
	}
	binPath, confPath, svcName := m.tunnelPaths(id)
	if runtime.GOOS != "linux" {
		m.setMockTunnel(id, false, false, "", "")
		if purge {
			_ = os.RemoveAll(filepath.Dir(confPath))
		}
		return nil
	}
	_ = exec.Command("systemctl", "disable", "--now", svcName).Run()
	_ = os.Remove("/etc/systemd/system/" + svcName + ".service")
	_ = exec.Command("systemctl", "daemon-reload").Run()
	_ = os.Remove(binPath)
	if purge {
		_ = os.RemoveAll(filepath.Dir(confPath))
	}
	return nil
}
