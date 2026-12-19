package provider

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

type mockProvider struct {
	dataDir  string
	mu       sync.Mutex
	fwOn     bool
	fwRules  []FirewallRule
	swapOn   bool
	services []ServiceInfo
	sshd     SSHDConfig
}

// NewMock returns an in-memory/file-backed OSProvider safe for unit tests and non-Linux dev environments.
func NewMock(dataDir string) OSProvider {
	mp := &mockProvider{
		dataDir: dataDir,
		fwOn:    true,
		fwRules: []FirewallRule{
			{ID: "fw_22", Action: "ACCEPT", Proto: "TCP", Port: "22", Source: "0.0.0.0/0", Proc: "sshd", Note: "SSH"},
			{ID: "fw_18888", Action: "ACCEPT", Proto: "TCP", Port: "18888", Source: "0.0.0.0/0", Proc: "panel", Note: "Panel UI"},
			{ID: "fw_19999", Action: "ACCEPT", Proto: "TCP", Port: "19999", Source: "0.0.0.0/0", Proc: "panel", Note: "Agent Hub"},
		},
		services: []ServiceInfo{
			{Name: "panel-server.service", Desc: "Panel Master Control (Dev Mock)", Active: true, Enabled: true, Mem: "32 MiB"},
			{Name: "docker.service", Desc: "Docker Desktop Engine", Active: true, Enabled: true, Mem: "120 MiB"},
		},
		sshd: SSHDConfig{Port: 22, PermitRoot: "yes", AuthMode: "both", PasswordAuth: true, PubkeyAuth: true, PubkeyReady: true},
	}
	mp.loadState()
	return mp
}

func (p *mockProvider) stateFile() string { return filepath.Join(p.dataDir, "mock_state.json") }

func (p *mockProvider) loadState() {
	b, err := os.ReadFile(p.stateFile())
	if err != nil {
		return
	}
	var st struct {
		FwOn     bool           `json:"fw_on"`
		FwRules  []FirewallRule `json:"fw_rules"`
		SwapOn   bool           `json:"swap_on"`
		Services []ServiceInfo  `json:"services"`
		SSHD     SSHDConfig     `json:"sshd"`
	}
	if json.Unmarshal(b, &st) == nil {
		p.fwOn = st.FwOn
		if len(st.FwRules) > 0 {
			p.fwRules = st.FwRules
		}
		p.swapOn = st.SwapOn
		if len(st.Services) > 0 {
			p.services = st.Services
		}
		if st.SSHD.Port > 0 {
			p.sshd = st.SSHD
			if p.sshd.AuthMode == "" {
				_ = NormalizeSSHDConfig(&p.sshd)
			}
		}
	}
}

func (p *mockProvider) saveState() {
	b, _ := json.MarshalIndent(map[string]any{
		"fw_on":    p.fwOn,
		"fw_rules": p.fwRules,
		"swap_on":  p.swapOn,
		"services": p.services,
		"sshd":     p.sshd,
	}, "", "  ")
	_ = os.WriteFile(p.stateFile(), b, 0o600)
}

func (p *mockProvider) RootDiskPath() string {
	if runtime.GOOS == "windows" {
		return `C:\`
	}
	return "/"
}

func (p *mockProvider) LoadAvg() (float64, float64, float64) { return 0.15, 0.12, 0.10 }

func (p *mockProvider) DockerAvailable() bool {
	if _, err := exec.LookPath("docker"); err == nil {
		return exec.Command("docker", "info").Run() == nil
	}
	return false
}

func (p *mockProvider) DockerHTTPClient() *http.Client {
	return &http.Client{Timeout: 10 * time.Second}
}

func (p *mockProvider) FirewallStatus() (string, bool, []FirewallRule, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]FirewallRule, len(p.fwRules))
	copy(out, p.fwRules)
	return "nftables (mock)", p.fwOn, out, nil
}

func (p *mockProvider) FirewallSetEnabled(enabled bool) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.fwOn = enabled
	p.saveState()
	return nil
}

func (p *mockProvider) FirewallAddRule(action, proto, port, source, note string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.fwOn = true
	p.fwRules = append(p.fwRules, FirewallRule{
		ID:     fmt.Sprintf("fw_%d", time.Now().UnixNano()),
		Action: strings.ToUpper(action),
		Proto:  strings.ToUpper(proto),
		Port:   port,
		Source: source,
		Proc:   "custom",
		Note:   note,
	})
	p.saveState()
	return nil
}

func (p *mockProvider) FirewallDeleteRule(id string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	var next []FirewallRule
	for _, r := range p.fwRules {
		if r.ID != id {
			next = append(next, r)
		}
	}
	p.fwRules = next
	p.saveState()
	return nil
}

func (p *mockProvider) ListeningPorts() ([]ListeningPort, error) {
	return []ListeningPort{
		{Proto: "TCP", Addr: "0.0.0.0", Port: "18888", Proc: "panel-server"},
		{Proto: "TCP", Addr: "0.0.0.0", Port: "19999", Proc: "panel-server"},
	}, nil
}

func (p *mockProvider) ListServices() ([]ServiceInfo, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]ServiceInfo, len(p.services))
	copy(out, p.services)
	return out, nil
}

func (p *mockProvider) ServiceAction(name, action string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i := range p.services {
		if p.services[i].Name == name {
			switch action {
			case "start", "restart":
				p.services[i].Active = true
			case "stop":
				p.services[i].Active = false
			case "enable":
				p.services[i].Enabled = true
			case "disable":
				p.services[i].Enabled = false
			}
		}
	}
	p.saveState()
	return nil
}

func (p *mockProvider) ServiceLogs(name string, lines int) (string, error) {
	return fmt.Sprintf("[mock] journalctl -u %s (last %d lines)\n[OK] service healthy\n", name, lines), nil
}

func (p *mockProvider) CreateCustomService(name, workDir, execStart, user string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !strings.HasSuffix(name, ".service") {
		name += ".service"
	}
	if !strings.HasPrefix(name, "panel-app-") {
		name = "panel-app-" + name
	}
	p.services = append([]ServiceInfo{{Name: name, Desc: execStart, Active: true, Enabled: true, Mem: "24 MiB", Custom: true}}, p.services...)
	p.saveState()
	return nil
}

func (p *mockProvider) DeleteCustomService(name string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	var next []ServiceInfo
	for _, s := range p.services {
		if s.Name != name {
			next = append(next, s)
		}
	}
	p.services = next
	p.saveState()
	return nil
}

func (p *mockProvider) SwapStatus() (bool, uint64, string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.swapOn {
		return true, 2 * 1024 * 1024 * 1024, "2.0 GiB"
	}
	return false, 0, "0 B"
}

func (p *mockProvider) SwapCreate(sizeGB int) (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.swapOn = true
	p.saveState()
	return fmt.Sprintf("[mock] Swap %dG active", sizeGB), nil
}

func (p *mockProvider) SwapRemove() (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.swapOn = false
	p.saveState()
	return "[mock] Swap removed", nil
}

type mockPTY struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout io.ReadCloser
}

func (m *mockPTY) Read(b []byte) (int, error)     { return m.stdout.Read(b) }
func (m *mockPTY) Write(b []byte) (int, error)    { return m.stdin.Write(b) }
func (m *mockPTY) Resize(cols, rows uint16) error { return nil }
func (m *mockPTY) Close() error {
	_ = m.stdin.Close()
	_ = m.stdout.Close()
	if m.cmd.Process != nil {
		_ = m.cmd.Process.Kill()
	}
	return nil
}

func (p *mockProvider) SpawnPTY() (PTYSession, error) {
	return p.SpawnPTYInDir("")
}

func (p *mockProvider) SpawnPTYInDir(dir string) (PTYSession, error) {
	name := "/bin/sh"
	var args []string
	if runtime.GOOS == "windows" {
		name = "powershell.exe"
		args = []string{"-NoLogo", "-NoExit"}
	}
	cmd := exec.Command(name, args...)
	if dir != "" {
		if fi, err := os.Stat(dir); err == nil && fi.IsDir() {
			cmd.Dir = dir
		}
	}
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return &mockPTY{cmd: cmd, stdin: in, stdout: out}, nil
}

func (p *mockProvider) SpawnExecPTY(name string, args ...string) (PTYSession, error) {
	cmd := exec.Command(name, args...)
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return &mockPTY{cmd: cmd, stdin: in, stdout: out}, nil
}

func (p *mockProvider) ReadSSHDConfig() (SSHDConfig, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.sshd, nil
}

func (p *mockProvider) WriteSSHDConfig(cfg SSHDConfig) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if err := NormalizeSSHDConfig(&cfg); err != nil {
		return err
	}
	if !cfg.PasswordAuth && !p.sshd.PubkeyReady && !cfg.PubkeyReady {
		return errors.New("anti-lockout guard: no public key")
	}
	cfg.PubkeyReady = p.sshd.PubkeyReady || cfg.PubkeyReady
	p.sshd = cfg
	p.saveState()
	return nil
}
