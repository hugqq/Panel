package provider

import (
	"errors"
	"io"
	"net/http"
	"strings"
)

type FirewallRule struct {
	ID     string `json:"id"`
	Handle string `json:"handle,omitempty"`
	Action string `json:"action"`
	Proto  string `json:"proto"`
	Port   string `json:"port"`
	Source string `json:"source"`
	Proc   string `json:"proc"`
	Note   string `json:"note"`
}

type ListeningPort struct {
	Proto string `json:"proto"`
	Addr  string `json:"addr"`
	Port  string `json:"port"`
	Proc  string `json:"proc"`
}

type ServiceInfo struct {
	Name    string `json:"name"`
	Desc    string `json:"desc"`
	Active  bool   `json:"active"`
	Enabled bool   `json:"enabled"`
	Mem     string `json:"mem"`
	Custom  bool   `json:"custom"`
}

type SSHDConfig struct {
	Port         int    `json:"port"`
	PermitRoot   string `json:"permit_root"`
	AuthMode     string `json:"auth_mode"`     // "both" | "password_only" | "key_only"
	PasswordAuth bool   `json:"password_auth"`
	PubkeyAuth   bool   `json:"pubkey_auth"`
	PubkeyReady  bool   `json:"pubkey_ready"`
}

// NormalizeSSHDConfig validates and reconciles Port, PermitRoot, AuthMode, PasswordAuth, and PubkeyAuth.
func NormalizeSSHDConfig(cfg *SSHDConfig) error {
	if cfg.Port <= 0 || cfg.Port > 65535 {
		return errors.New("invalid SSH port")
	}
	pr := strings.ToLower(strings.TrimSpace(cfg.PermitRoot))
	if pr == "" {
		pr = "yes"
	}
	switch pr {
	case "yes", "prohibit-password", "without-password", "no":
		cfg.PermitRoot = pr
	default:
		return errors.New("invalid PermitRootLogin (expected yes|prohibit-password|no)")
	}

	mode := strings.ToLower(strings.TrimSpace(cfg.AuthMode))
	switch mode {
	case "":
		if !cfg.PasswordAuth {
			cfg.AuthMode = "key_only"
			cfg.PasswordAuth = false
			cfg.PubkeyAuth = true
		} else {
			cfg.AuthMode = "both"
			cfg.PasswordAuth = true
			cfg.PubkeyAuth = true
		}
	case "both":
		cfg.AuthMode = "both"
		cfg.PasswordAuth = true
		cfg.PubkeyAuth = true
	case "password_only", "password":
		cfg.AuthMode = "password_only"
		cfg.PasswordAuth = true
		cfg.PubkeyAuth = false
	case "key_only", "key":
		cfg.AuthMode = "key_only"
		cfg.PasswordAuth = false
		cfg.PubkeyAuth = true
	default:
		return errors.New("invalid auth_mode (expected both|password_only|key_only)")
	}

	if !cfg.PasswordAuth && !cfg.PubkeyAuth {
		return errors.New("cannot disable both password and public key authentication")
	}
	if cfg.AuthMode == "password_only" && (cfg.PermitRoot == "prohibit-password" || cfg.PermitRoot == "without-password") {
		return errors.New("仅密码登录模式下 PermitRootLogin 不能为仅允许密钥 (prohibit-password)，请设为 yes 或 no")
	}
	return nil
}

type PTYSession interface {
	io.ReadWriteCloser
	Resize(cols, rows uint16) error
}

type OSProvider interface {
	RootDiskPath() string
	LoadAvg() (float64, float64, float64)
	DockerAvailable() bool
	DockerHTTPClient() *http.Client
	FirewallStatus() (driver string, enabled bool, rules []FirewallRule, err error)
	FirewallSetEnabled(enabled bool) error
	FirewallAddRule(action, proto, port, source, note string) error
	FirewallDeleteRule(id string) error
	ListeningPorts() ([]ListeningPort, error)
	ListServices() ([]ServiceInfo, error)
	ServiceAction(name, action string) error
	ServiceLogs(name string, lines int) (string, error)
	CreateCustomService(name, workDir, execStart, user string) error
	DeleteCustomService(name string) error
	SwapStatus() (active bool, totalBytes uint64, label string)
	SwapCreate(sizeGB int) (string, error)
	SwapRemove() (string, error)
	SpawnPTY() (PTYSession, error)
	SpawnPTYInDir(dir string) (PTYSession, error)
	SpawnExecPTY(name string, args ...string) (PTYSession, error)
	ReadSSHDConfig() (SSHDConfig, error)
	WriteSSHDConfig(cfg SSHDConfig) error
}
