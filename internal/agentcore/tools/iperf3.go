package tools

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/shirou/gopsutil/v4/process"
)

const (
	DefaultIperf3Port = 5201

	iperf3UnitName   = "panel-iperf3"
	iperf3UnitPath   = "/etc/systemd/system/panel-iperf3.service"
	iperf3PIDFile    = "/run/panel-iperf3.pid"
	iperf3PortFile   = "/run/panel-iperf3.port"
	iperf3FWPortFile = "/var/lib/panel-iperf3.fwport"
	metaKeyIperf3Prefs = "tool_iperf3_prefs"
	iperf3MaxLogTail = 64 * 1024
)

var (
	ErrIperf3NotFound       = errors.New("iperf3 test run not found")
	ErrIperf3AlreadyRunning = errors.New("an iperf3 test is already running on this source node")
	ErrIperf3Running        = errors.New("cannot delete a running iperf3 test")
	ErrIperf3ServerBusy     = errors.New("iperf3 server operation is already in progress on this node")

	reIperf3Hostname = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$`)
	reIperf3Bitrate  = regexp.MustCompile(`^[0-9]+(\.[0-9]+)?[KMGkmg]?$`)
	reIperf3UnitPort = regexp.MustCompile(`-p\s+(\d+)`)
)

type Iperf3ServerStatus struct {
	TargetType   string `json:"target_type"`
	TargetID     string `json:"target_id"`
	TargetName   string `json:"target_name"`
	HostIP       string `json:"host_ip"`
	Installed    bool   `json:"installed"`
	Version      string `json:"version"`
	Running      bool   `json:"running"`
	Enabled      bool   `json:"enabled"`
	Port         int    `json:"port"`
	AutoFirewall bool   `json:"auto_firewall"`
	PID          int32  `json:"pid"`
	Uptime       string `json:"uptime"`
	ManagedBy    string `json:"managed_by"`
}

type Iperf3ServerToggleReq struct {
	TargetType   string `json:"target_type"` // "local" | "node" | "ssh_host"
	TargetID     string `json:"target_id"`
	Enabled      bool   `json:"enabled"`
	Port         int    `json:"port"`
	AutoFirewall *bool  `json:"auto_firewall"`
}

type Iperf3ServerPref struct {
	Port         int  `json:"port"`
	AutoFirewall bool `json:"auto_firewall"`
}

type Iperf3Options struct {
	Protocol  string `json:"protocol"`   // "tcp" | "udp"
	Direction string `json:"direction"`  // "upload" | "download" | "both"
	Duration  int    `json:"duration"`   // 1..60
	Parallel  int    `json:"parallel"`   // 1..32
	Bitrate   string `json:"bitrate"`    // udp only, e.g. "100M"
	IPVersion string `json:"ip_version"` // "auto" | "ipv4" | "ipv6"
}

type Iperf3StartReq struct {
	SourceType  string        `json:"source_type"` // "local" | "node" | "ssh_host"
	SourceID    string        `json:"source_id"`
	PeerType    string        `json:"peer_type"`   // "node" | "ssh_host" | "local" | "public" | "custom"
	PeerID      string        `json:"peer_id"`
	PeerName    string        `json:"peer_name"`
	PeerHost    string        `json:"peer_host"`
	PeerPort    int           `json:"peer_port"`
	PeerPortMin int           `json:"peer_port_min,omitempty"`
	PeerPortMax int           `json:"peer_port_max,omitempty"`
	Options     Iperf3Options `json:"options"`
}

type Iperf3Interval struct {
	Start         float64 `json:"start"`
	End           float64 `json:"end"`
	Seconds       float64 `json:"seconds"`
	Bytes         uint64  `json:"bytes"`
	BitsPerSecond float64 `json:"bits_per_second"`
	Retransmits   int     `json:"retransmits,omitempty"`
	JitterMs      float64 `json:"jitter_ms,omitempty"`
	LostPackets   int     `json:"lost_packets,omitempty"`
	Packets       int     `json:"packets,omitempty"`
	LostPercent   float64 `json:"lost_percent,omitempty"`
}

type Iperf3PhaseResult struct {
	Phase       string           `json:"phase"`
	Protocol    string           `json:"protocol"`
	DurationSec float64          `json:"duration_sec"`
	Bytes       uint64           `json:"bytes"`
	SenderBPS   float64          `json:"sender_bps"`
	ReceiverBPS float64          `json:"receiver_bps"`
	Retransmits int              `json:"retransmits"`
	JitterMs    float64          `json:"jitter_ms"`
	LostPackets int              `json:"lost_packets"`
	Packets     int              `json:"packets"`
	LostPercent float64          `json:"lost_percent"`
	Intervals   []Iperf3Interval `json:"intervals,omitempty"`
	Error       string           `json:"error,omitempty"`
}

type Iperf3Summary struct {
	Headline      string  `json:"headline"`
	UploadBPS     float64 `json:"upload_bps"`
	DownloadBPS   float64 `json:"download_bps"`
	UploadBytes   uint64  `json:"upload_bytes"`
	DownloadBytes uint64  `json:"download_bytes"`
	Retransmits   int     `json:"retransmits"`
	JitterMs      float64 `json:"jitter_ms"`
	LostPercent   float64 `json:"lost_percent"`
	Protocol      string  `json:"protocol"`
	Direction     string  `json:"direction"`
}

type Iperf3Result struct {
	Upload    *Iperf3PhaseResult `json:"upload,omitempty"`
	Download  *Iperf3PhaseResult `json:"download,omitempty"`
	RawErrors map[string]string  `json:"raw_errors,omitempty"`
}

type Iperf3RunSummary struct {
	ID          string        `json:"id"`
	TaskID      string        `json:"task_id"`
	SourceType  string        `json:"source_type"`
	SourceID    string        `json:"source_id"`
	SourceName  string        `json:"source_name"`
	SourceHost  string        `json:"source_host"`
	PeerType    string        `json:"peer_type"`
	PeerID      string        `json:"peer_id"`
	PeerName    string        `json:"peer_name"`
	PeerHost    string        `json:"peer_host"`
	PeerPort    int           `json:"peer_port"`
	Options     Iperf3Options `json:"options"`
	Status      string        `json:"status"`
	Summary     Iperf3Summary `json:"summary"`
	ErrorMsg    string        `json:"error_msg"`
	StartedAt   int64         `json:"started_at"`
	FinishedAt  int64         `json:"finished_at"`
	DurationSec int64         `json:"duration_sec"`
}

type Iperf3RunDetail struct {
	Iperf3RunSummary
	Result  *Iperf3Result `json:"result,omitempty"`
	LogText string        `json:"log_text"`
}

// ValidateIperf3Host validates an IPv4/IPv6 address or DNS hostname for iperf3 -c.
func ValidateIperf3Host(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("peer host is required")
	}
	if strings.HasPrefix(s, "-") {
		return "", errors.New("peer host cannot start with '-'")
	}
	if err := validateNoShellMeta(s, "peer_host"); err != nil {
		return "", err
	}
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") && len(s) > 2 {
		s = s[1 : len(s)-1]
	}
	if ip := net.ParseIP(s); ip != nil {
		return s, nil
	}
	if len(s) <= 253 && reIperf3Hostname.MatchString(s) {
		return s, nil
	}
	return "", fmt.Errorf("invalid peer host: %s", raw)
}

// ValidateIperf3ServerReq normalizes and validates a persistent iperf3 server toggle request.
func ValidateIperf3ServerReq(req *Iperf3ServerToggleReq) error {
	if req == nil {
		return errors.New("request body required")
	}
	req.TargetType = strings.TrimSpace(req.TargetType)
	req.TargetID = strings.TrimSpace(req.TargetID)
	if req.TargetType == "" {
		req.TargetType = "local"
	}
	switch req.TargetType {
	case "local":
		if req.TargetID == "" {
			req.TargetID = "local"
		}
	case "node", "ssh_host":
		if req.TargetID == "" {
			return errors.New("target_id is required")
		}
	default:
		return fmt.Errorf("unsupported target_type: %s", req.TargetType)
	}
	if req.Port == 0 {
		req.Port = DefaultIperf3Port
	}
	if req.Port < 1024 || req.Port > 65535 {
		return errors.New("port must be in 1024..65535")
	}
	if req.AutoFirewall == nil {
		def := true
		req.AutoFirewall = &def
	}
	return nil
}

// ValidateIperf3StartReq normalizes and validates an iperf3 client test request.
func ValidateIperf3StartReq(req *Iperf3StartReq) error {
	if req == nil {
		return errors.New("request body required")
	}
	req.SourceType = strings.TrimSpace(req.SourceType)
	req.SourceID = strings.TrimSpace(req.SourceID)
	req.PeerType = strings.TrimSpace(req.PeerType)
	req.PeerID = strings.TrimSpace(req.PeerID)
	req.PeerName = strings.TrimSpace(req.PeerName)
	req.PeerHost = strings.TrimSpace(req.PeerHost)

	if req.SourceType == "" {
		req.SourceType = "local"
	}
	switch req.SourceType {
	case "local":
		if req.SourceID == "" {
			req.SourceID = "local"
		}
	case "node", "ssh_host":
		if req.SourceID == "" {
			return errors.New("source_id is required")
		}
	default:
		return fmt.Errorf("unsupported source_type: %s", req.SourceType)
	}

	switch req.PeerType {
	case "local":
		if req.PeerID == "" {
			req.PeerID = "local"
		}
	case "node", "ssh_host":
		if req.PeerID == "" {
			return errors.New("peer_id is required")
		}
	case "custom", "public":
		if req.PeerHost == "" {
			return errors.New("peer_host is required")
		}
	default:
		return fmt.Errorf("unsupported peer_type: %s", req.PeerType)
	}

	if req.PeerHost != "" {
		cleanHost, err := ValidateIperf3Host(req.PeerHost)
		if err != nil {
			return err
		}
		req.PeerHost = cleanHost
	}

	if req.PeerPort == 0 {
		req.PeerPort = DefaultIperf3Port
	}
	if req.PeerPort < 1 || req.PeerPort > 65535 {
		return errors.New("peer_port must be in 1..65535")
	}
	if req.PeerPortMin == 0 && req.PeerPortMax == 0 {
		req.PeerPortMin = req.PeerPort
		req.PeerPortMax = req.PeerPort
	} else {
		if req.PeerPortMin == 0 {
			req.PeerPortMin = req.PeerPort
		}
		if req.PeerPortMax == 0 {
			req.PeerPortMax = req.PeerPortMin
		}
		if req.PeerPortMin < 1 || req.PeerPortMax > 65535 || req.PeerPortMin > req.PeerPortMax {
			return errors.New("invalid peer port range")
		}
		if req.PeerPortMax-req.PeerPortMin > 100 {
			return errors.New("peer port range cannot exceed 100 ports")
		}
		if req.PeerPort < req.PeerPortMin || req.PeerPort > req.PeerPortMax {
			req.PeerPort = req.PeerPortMin
		}
	}

	opts := &req.Options
	opts.Protocol = strings.ToLower(strings.TrimSpace(opts.Protocol))
	opts.Direction = strings.ToLower(strings.TrimSpace(opts.Direction))
	opts.Bitrate = strings.TrimSpace(opts.Bitrate)
	opts.IPVersion = strings.ToLower(strings.TrimSpace(opts.IPVersion))

	if opts.Protocol == "" {
		opts.Protocol = "tcp"
	}
	if opts.Protocol != "tcp" && opts.Protocol != "udp" {
		return fmt.Errorf("unsupported protocol: %s", opts.Protocol)
	}
	if opts.Direction == "" {
		opts.Direction = "both"
	}
	if opts.Direction != "upload" && opts.Direction != "download" && opts.Direction != "both" {
		return fmt.Errorf("unsupported direction: %s", opts.Direction)
	}
	if opts.Duration == 0 {
		opts.Duration = 10
	}
	if opts.Duration < 1 || opts.Duration > 60 {
		return errors.New("duration must be in 1..60 seconds")
	}
	if opts.Parallel == 0 {
		opts.Parallel = 1
	}
	if opts.Parallel < 1 || opts.Parallel > 32 {
		return errors.New("parallel must be in 1..32")
	}
	if opts.IPVersion == "" {
		opts.IPVersion = "auto"
	}
	if opts.IPVersion != "auto" && opts.IPVersion != "ipv4" && opts.IPVersion != "ipv6" {
		return fmt.Errorf("unsupported ip_version: %s", opts.IPVersion)
	}
	if opts.Protocol == "udp" {
		if opts.Bitrate == "" {
			opts.Bitrate = "100M"
		}
		if !reIperf3Bitrate.MatchString(opts.Bitrate) {
			return fmt.Errorf("invalid UDP bitrate: %s", opts.Bitrate)
		}
	} else {
		opts.Bitrate = ""
	}
	return nil
}

func (m *Manager) loadIperf3Prefs() map[string]Iperf3ServerPref {
	out := make(map[string]Iperf3ServerPref)
	if m == nil || m.st == nil {
		return out
	}
	raw := strings.TrimSpace(m.st.GetSetting(metaKeyIperf3Prefs))
	if raw == "" {
		return out
	}
	_ = json.Unmarshal([]byte(raw), &out)
	return out
}

func (m *Manager) GetIperf3Pref(targetKey string) Iperf3ServerPref {
	def := Iperf3ServerPref{Port: DefaultIperf3Port, AutoFirewall: true}
	prefs := m.loadIperf3Prefs()
	if p, ok := prefs[targetKey]; ok {
		if p.Port >= 1024 && p.Port <= 65535 {
			def.Port = p.Port
		}
		def.AutoFirewall = p.AutoFirewall
	}
	return def
}

func (m *Manager) SaveIperf3Pref(targetKey string, pref Iperf3ServerPref) error {
	if m == nil || m.st == nil {
		return nil
	}
	if pref.Port < 1024 || pref.Port > 65535 {
		pref.Port = DefaultIperf3Port
	}
	prefs := m.loadIperf3Prefs()
	prefs[targetKey] = pref
	b, err := json.Marshal(prefs)
	if err != nil {
		return err
	}
	return m.st.SetSetting(metaKeyIperf3Prefs, string(b), false)
}

// LocalIperf3ServerStatus inspects the local host's persistent iperf3 server state without starting anything.
func (m *Manager) LocalIperf3ServerStatus() Iperf3ServerStatus {
	pref := m.GetIperf3Pref("local")
	out := Iperf3ServerStatus{
		TargetType:   "local",
		TargetID:     "local",
		TargetName:   "local",
		HostIP:       m.localHostIP(),
		Port:         pref.Port,
		AutoFirewall: pref.AutoFirewall,
		ManagedBy:    "none",
	}
	if runtime.GOOS != "linux" {
		out.ManagedBy = "unsupported"
		return out
	}

	if binPath, err := exec.LookPath("iperf3"); err == nil && binPath != "" {
		out.Installed = true
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if verOut, verr := exec.CommandContext(ctx, binPath, "--version").CombinedOutput(); verr == nil {
			lines := strings.Split(strings.TrimSpace(string(verOut)), "\n")
			if len(lines) > 0 {
				out.Version = strings.TrimSpace(lines[0])
			}
		}
	}

	hasSystemd := false
	if _, err := os.Stat("/run/systemd/system"); err == nil {
		if _, err := exec.LookPath("systemctl"); err == nil {
			hasSystemd = true
		}
	}

	if hasSystemd {
		out.ManagedBy = "systemd"
		if unitBytes, err := os.ReadFile(iperf3UnitPath); err == nil {
			if matches := reIperf3UnitPort.FindStringSubmatch(string(unitBytes)); len(matches) == 2 {
				if p, perr := strconv.Atoi(matches[1]); perr == nil && p >= 1024 && p <= 65535 {
					out.Port = p
				}
			}
		}
		if showOut, err := exec.Command("systemctl", "show", iperf3UnitName,
			"--property=ActiveState,MainPID,ActiveEnterTimestamp", "--no-page").Output(); err == nil {
			var enterTS string
			for _, line := range strings.Split(string(showOut), "\n") {
				k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
				if !ok {
					continue
				}
				switch k {
				case "ActiveState":
					out.Running = v == "active"
				case "MainPID":
					if p, perr := strconv.ParseInt(v, 10, 32); perr == nil && p > 0 {
						out.PID = int32(p)
					}
				case "ActiveEnterTimestamp":
					enterTS = v
				}
			}
			if out.Running && enterTS != "" {
				if parsed, perr := parseSystemdTime(enterTS); perr == nil {
					out.Uptime = formatDurationShort(time.Since(parsed))
				}
			}
		}
		if enOut, err := exec.Command("systemctl", "is-enabled", iperf3UnitName).Output(); err == nil {
			out.Enabled = strings.TrimSpace(string(enOut)) == "enabled"
		}
		return out
	}

	if pidBytes, err := os.ReadFile(iperf3PIDFile); err == nil {
		if pidVal, perr := strconv.ParseInt(strings.TrimSpace(string(pidBytes)), 10, 32); perr == nil && pidVal > 0 {
			exists, _ := process.PidExists(int32(pidVal))
			if exists {
				isIperf := true
				if comm, cerr := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pidVal)); cerr == nil {
					isIperf = strings.Contains(strings.ToLower(string(comm)), "iperf3")
				}
				if isIperf {
					out.Running = true
					out.Enabled = true
					out.PID = int32(pidVal)
					out.ManagedBy = "daemon"
				}
			}
		}
	}
	if portBytes, err := os.ReadFile(iperf3PortFile); err == nil {
		if p, perr := strconv.Atoi(strings.TrimSpace(string(portBytes))); perr == nil && p >= 1024 && p <= 65535 {
			out.Port = p
		}
	}
	return out
}

const iperf3InstallSnippet = `ensure_iperf3() {
  if command -v iperf3 >/dev/null 2>&1; then
    return 0
  fi
  echo "[panel-iperf3] installing iperf3..."
  if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    if command -v debconf-set-selections >/dev/null 2>&1; then
      echo "iperf3 iperf3/start_daemon boolean false" | debconf-set-selections || true
    fi
    apt-get update -qq && apt-get install -y -qq iperf3
    systemctl disable --now iperf3 >/dev/null 2>&1 || service iperf3 stop >/dev/null 2>&1 || true
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y -q iperf3
  elif command -v yum >/dev/null 2>&1; then
    yum install -y -q iperf3
  elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache iperf3
  elif command -v pacman >/dev/null 2>&1; then
    pacman -Sy --noconfirm iperf3
  else
    echo "[panel-iperf3] ERROR: no supported package manager found to install iperf3"
    exit 127
  fi
  command -v iperf3 >/dev/null 2>&1 || { echo "[panel-iperf3] ERROR: iperf3 install failed"; exit 127; }
}
`

func iperf3EmitStatusSnippet(defaultPort int) string {
	return fmt.Sprintf(`emit_iperf3_status() {
  local def_port="%d"
  local installed="0"
  local version=""
  local running="0"
  local enabled="0"
  local port="$def_port"
  local pid="0"
  local uptime=""
  local managed_by="none"

  if command -v iperf3 >/dev/null 2>&1; then
    installed="1"
    version=$(iperf3 --version 2>&1 | head -n 1 | tr -d '\r')
  fi

  if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    managed_by="systemd"
    if [ -f %s ]; then
      local up
      up=$(sed -n 's/.* -p \([0-9][0-9]*\).*/\1/p' %s | head -n 1)
      [ -n "$up" ] && port="$up"
    fi
    local state
    state=$(systemctl show %s --property=ActiveState --value --no-page 2>/dev/null || true)
    if [ "$state" = "active" ]; then
      running="1"
      pid=$(systemctl show %s --property=MainPID --value --no-page 2>/dev/null || echo 0)
      local ts
      ts=$(systemctl show %s --property=ActiveEnterTimestamp --value --no-page 2>/dev/null || true)
      if [ -n "$ts" ] && command -v date >/dev/null 2>&1; then
        local start_s now_s diff_s
        start_s=$(date -d "$ts" +%%s 2>/dev/null || echo 0)
        now_s=$(date +%%s 2>/dev/null || echo 0)
        if [ "$start_s" -gt 0 ] && [ "$now_s" -ge "$start_s" ]; then
          diff_s=$((now_s - start_s))
          if [ "$diff_s" -ge 86400 ]; then
            uptime="$((diff_s / 86400))d $(((diff_s %% 86400) / 3600))h"
          elif [ "$diff_s" -ge 3600 ]; then
            uptime="$((diff_s / 3600))h $(((diff_s %% 3600) / 60))m"
          else
            uptime="$((diff_s / 60))m"
          fi
        fi
      fi
    fi
    local en
    en=$(systemctl is-enabled %s 2>/dev/null || true)
    [ "$en" = "enabled" ] && enabled="1"
  else
    if [ -f %s ]; then
      port=$(tr -dc '0-9' < %s)
      [ -z "$port" ] && port="$def_port"
    fi
    if [ -f %s ]; then
      local p
      p=$(tr -dc '0-9' < %s)
      if [ -n "$p" ] && kill -0 "$p" 2>/dev/null; then
        running="1"
        enabled="1"
        pid="$p"
        managed_by="daemon"
      fi
    fi
  fi

  echo "<<<PANEL_IPERF3_STATUS>>>"
  echo "installed=${installed}"
  echo "version=${version}"
  echo "running=${running}"
  echo "enabled=${enabled}"
  echo "port=${port}"
  echo "pid=${pid}"
  echo "uptime=${uptime}"
  echo "managed_by=${managed_by}"
  echo "<<<PANEL_IPERF3_STATUS_END>>>"
}
`, defaultPort, iperf3UnitPath, iperf3UnitPath, iperf3UnitName, iperf3UnitName, iperf3UnitName, iperf3UnitName,
		iperf3PortFile, iperf3PortFile, iperf3PIDFile, iperf3PIDFile)
}

// BuildIperf3ServerStatusScript constructs a read-only probe script for a remote Linux host.
func BuildIperf3ServerStatusScript(defaultPort int) string {
	if defaultPort < 1024 || defaultPort > 65535 {
		defaultPort = DefaultIperf3Port
	}
	var b strings.Builder
	b.WriteString("#!/usr/bin/env bash\nset -u\n\n")
	b.WriteString(iperf3EmitStatusSnippet(defaultPort))
	b.WriteString("\nemit_iperf3_status " + strconv.Itoa(defaultPort) + "\n")
	return b.String()
}

// BuildIperf3ServerToggleScript constructs a script that enables or disables the persistent iperf3 server.
func BuildIperf3ServerToggleScript(enabled bool, port int, autoFirewall bool) string {
	if port < 1024 || port > 65535 {
		port = DefaultIperf3Port
	}
	enVal := "0"
	if enabled {
		enVal = "1"
	}
	fwVal := "0"
	if autoFirewall {
		fwVal = "1"
	}

	var b strings.Builder
	b.WriteString("#!/usr/bin/env bash\nset -euo pipefail\n\n")
	b.WriteString(fmt.Sprintf("ENABLED=%s\nPORT=%d\nAUTO_FW=%s\n\n", enVal, port, fwVal))
	b.WriteString(iperf3InstallSnippet)
	b.WriteString("\n")
	b.WriteString(`fw_open() {
  local p="$1"
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
    ufw allow "${p}/tcp" >/dev/null 2>&1 || true
    ufw allow "${p}/udp" >/dev/null 2>&1 || true
  elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd --permanent --add-port="${p}/tcp" --add-port="${p}/udp" >/dev/null 2>&1 || true
    firewall-cmd --reload >/dev/null 2>&1 || true
  fi
}

fw_close() {
  local p="$1"
  [ -z "$p" ] && return 0
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
    ufw delete allow "${p}/tcp" >/dev/null 2>&1 || true
    ufw delete allow "${p}/udp" >/dev/null 2>&1 || true
  elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd --permanent --remove-port="${p}/tcp" --remove-port="${p}/udp" >/dev/null 2>&1 || true
    firewall-cmd --reload >/dev/null 2>&1 || true
  fi
}

stop_daemon_pid() {
  if [ -f ` + iperf3PIDFile + ` ]; then
    local p
    p=$(tr -dc '0-9' < ` + iperf3PIDFile + ` || true)
    if [ -n "$p" ] && kill -0 "$p" 2>/dev/null; then
      kill "$p" 2>/dev/null || true
      sleep 0.3
      kill -0 "$p" 2>/dev/null && kill -9 "$p" 2>/dev/null || true
    fi
    rm -f ` + iperf3PIDFile + ` ` + iperf3PortFile + `
  fi
}
`)
	b.WriteString("\n")
	b.WriteString(iperf3EmitStatusSnippet(port))
	b.WriteString("\n")
	b.WriteString(fmt.Sprintf(`if [ "$ENABLED" = "1" ]; then
  ensure_iperf3
  BIN=$(command -v iperf3)
  OLD_FW=""
  [ -f %s ] && OLD_FW=$(tr -dc '0-9' < %s || true)

  if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    stop_daemon_pid
    cat > %s <<EOF
[Unit]
Description=Panel iperf3 Persistent Test Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${BIN} -s -p ${PORT}
Restart=on-failure
RestartSec=3
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable %s >/dev/null 2>&1 || true
    systemctl restart %s
    sleep 0.4
    if ! systemctl is-active --quiet %s; then
      echo "[panel-iperf3] ERROR: %s failed to start"
      journalctl -u %s -n 15 --no-pager 2>/dev/null || true
      exit 1
    fi
  else
    stop_daemon_pid
    if command -v setsid >/dev/null 2>&1; then
      setsid "$BIN" -s -p "$PORT" -D -I %s </dev/null >/dev/null 2>&1
    else
      nohup "$BIN" -s -p "$PORT" -D -I %s </dev/null >/dev/null 2>&1 &
    fi
    printf '%%s\n' "$PORT" > %s
    sleep 0.4
    if [ ! -f %s ] || ! kill -0 "$(tr -dc '0-9' < %s)" 2>/dev/null; then
      echo "[panel-iperf3] ERROR: iperf3 daemon failed to start on port ${PORT}"
      exit 1
    fi
  fi

  if [ "$AUTO_FW" = "1" ]; then
    if [ -n "$OLD_FW" ] && [ "$OLD_FW" != "$PORT" ]; then
      fw_close "$OLD_FW"
    fi
    fw_open "$PORT"
    mkdir -p /var/lib
    printf '%%s\n' "$PORT" > %s
  fi
  echo "[panel-iperf3] server started on port ${PORT}"
else
  if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now %s >/dev/null 2>&1 || true
  fi
  stop_daemon_pid
  if [ "$AUTO_FW" = "1" ] && [ -f %s ]; then
    OLD_FW=$(tr -dc '0-9' < %s || true)
    fw_close "$OLD_FW"
    rm -f %s
  fi
  echo "[panel-iperf3] server stopped"
fi

emit_iperf3_status "$PORT"
`, iperf3FWPortFile, iperf3FWPortFile, iperf3UnitPath, iperf3UnitName, iperf3UnitName, iperf3UnitName,
		iperf3UnitName, iperf3UnitName, iperf3PIDFile, iperf3PIDFile, iperf3PortFile, iperf3PIDFile, iperf3PIDFile,
		iperf3FWPortFile, iperf3UnitName, iperf3FWPortFile, iperf3FWPortFile, iperf3FWPortFile))

	return b.String()
}

func buildCandidatePorts(port, portMin, portMax int) []int {
	if port < 1 || port > 65535 {
		port = DefaultIperf3Port
	}
	if portMin < 1 || portMax < portMin || portMax > 65535 {
		return []int{port}
	}
	out := make([]int, 0, 10)
	seen := make(map[int]bool, 10)
	add := func(p int) {
		if len(out) >= 10 || seen[p] || p < 1 || p > 65535 {
			return
		}
		seen[p] = true
		out = append(out, p)
	}
	add(port)
	for p := portMin; p <= portMax && len(out) < 10; p++ {
		add(p)
	}
	return out
}

// BuildIperf3ClientScript builds a self-cleaning bash script that runs iperf3 -c (retrying busy ports in range) and returns a JSON bundle.
func BuildIperf3ClientScript(host string, port, portMin, portMax int, opts Iperf3Options, token string) string {
	candPorts := buildCandidatePorts(port, portMin, portMax)
	candStrs := make([]string, len(candPorts))
	for i, p := range candPorts {
		candStrs[i] = strconv.Itoa(p)
	}

	var b strings.Builder
	b.WriteString("#!/usr/bin/env bash\n")
	b.WriteString("set -u\n")
	b.WriteString("export DEBIAN_FRONTEND=noninteractive\n\n")

	b.WriteString("HOST=" + shellSingleQuote(host) + "\n")
	b.WriteString(fmt.Sprintf("PORT=%d\n", port))
	b.WriteString(fmt.Sprintf("CANDIDATE_PORTS=(%s)\n", strings.Join(candStrs, " ")))
	b.WriteString(fmt.Sprintf("DUR=%d\n", opts.Duration))
	b.WriteString(fmt.Sprintf("PAR=%d\n", opts.Parallel))
	b.WriteString("PROTO=" + shellSingleQuote(opts.Protocol) + "\n")
	b.WriteString("DIR=" + shellSingleQuote(opts.Direction) + "\n")
	b.WriteString("BITRATE=" + shellSingleQuote(opts.Bitrate) + "\n")
	b.WriteString("IPVER=" + shellSingleQuote(opts.IPVersion) + "\n")
	b.WriteString("IPF_TOKEN=" + shellSingleQuote(token) + "\n\n")

	b.WriteString("for cmd in base64 mktemp; do\n")
	b.WriteString("  if ! command -v \"$cmd\" >/dev/null 2>&1; then\n")
	b.WriteString("    echo \"[panel-iperf3] ERROR: missing required command: $cmd\"\n")
	b.WriteString("    exit 127\n")
	b.WriteString("  fi\n")
	b.WriteString("done\n\n")

	b.WriteString(iperf3InstallSnippet)
	b.WriteString("\nensure_iperf3\n\n")

	b.WriteString(`workdir=$(mktemp -d /tmp/panel-ipf.XXXXXX)
trap 'rm -rf "$workdir"' EXIT

HAS_CONN_TIMEOUT=0
if iperf3 --help 2>&1 | grep -q -- '--connect-timeout'; then
  HAS_CONN_TIMEOUT=1
fi

ACTIVE_PORT=""

run_phase() {
  local phase="$1"
  local rev="$2"

  local try_ports=()
  if [ -n "$ACTIVE_PORT" ]; then
    try_ports+=("$ACTIVE_PORT")
  fi
  for p in "${CANDIDATE_PORTS[@]}"; do
    [ "$p" = "$ACTIVE_PORT" ] && continue
    try_ports+=("$p")
  done

  local total=${#try_ports[@]}
  local idx=0
  local rc=1
  for p in "${try_ports[@]}"; do
    idx=$((idx + 1))
    echo "[panel-iperf3] running ${phase}: ${HOST}:${p} (${PROTO}, ${DUR}s, P=${PAR})..."
    local args=(-c "$HOST" -p "$p" -t "$DUR" -P "$PAR" -i 1 -J)
    [ "$HAS_CONN_TIMEOUT" = "1" ] && args+=(--connect-timeout 5000)
    if [ "$PROTO" = "udp" ]; then
      args+=(-u)
      [ -n "$BITRATE" ] && args+=(-b "$BITRATE")
    fi
    if [ "$IPVER" = "ipv4" ]; then
      args+=(-4)
    elif [ "$IPVER" = "ipv6" ]; then
      args+=(-6)
    fi
    [ "$rev" = "1" ] && args+=(-R)

    rc=0
    local max_sec=$((DUR + 25))
    if command -v timeout >/dev/null 2>&1; then
      timeout "$max_sec" iperf3 "${args[@]}" > "$workdir/${phase}.json" 2> "$workdir/${phase}.err" < /dev/null || rc=$?
    else
      iperf3 "${args[@]}" > "$workdir/${phase}.json" 2> "$workdir/${phase}.err" < /dev/null || rc=$?
    fi
    if [ "$rc" -eq 0 ]; then
      ACTIVE_PORT="$p"
      break
    fi
    if [ "$idx" -lt "$total" ] && grep -Eiq 'server is busy|unable to connect|connection refused' "$workdir/${phase}.json" "$workdir/${phase}.err" 2>/dev/null; then
      echo "[panel-iperf3] port ${p} busy/unavailable, retrying next port..."
      continue
    fi
    break
  done
  echo "${phase}=${rc}" >> "$workdir/exit_codes.txt"
  echo "[panel-iperf3] finished ${phase} (exit=${rc})"
  return 0
}

if [ "$DIR" = "upload" ] || [ "$DIR" = "both" ]; then
  run_phase "upload" "0"
fi
if [ "$DIR" = "both" ]; then
  sleep 1
fi
if [ "$DIR" = "download" ] || [ "$DIR" = "both" ]; then
  run_phase "download" "1"
fi

echo "<<<PANEL_IPERF3_BUNDLE_BEGIN:${IPF_TOKEN}>>>"
for f in exit_codes.txt upload.json upload.err download.json download.err; do
  if [ -f "$workdir/$f" ]; then
    echo "<<<PANEL_IPERF3_FILE:${IPF_TOKEN}:$f>>>"
    head -c 2097152 "$workdir/$f" | base64 | tr -d '\n'
    echo ""
    echo "<<<PANEL_IPERF3_FILE_END:${IPF_TOKEN}:$f>>>"
  fi
done
echo "<<<PANEL_IPERF3_BUNDLE_END:${IPF_TOKEN}>>>"
`)

	return b.String()
}

// ParseIperf3ServerStatus parses key=value lines between <<<PANEL_IPERF3_STATUS>>> markers.
func ParseIperf3ServerStatus(raw string, defaultPort int) (Iperf3ServerStatus, bool) {
	const begin = "<<<PANEL_IPERF3_STATUS>>>"
	const end = "<<<PANEL_IPERF3_STATUS_END>>>"
	idx := strings.Index(raw, begin)
	if idx < 0 {
		return Iperf3ServerStatus{}, false
	}
	section := raw[idx+len(begin):]
	if endIdx := strings.Index(section, end); endIdx >= 0 {
		section = section[:endIdx]
	}

	out := Iperf3ServerStatus{
		Port:      defaultPort,
		ManagedBy: "none",
	}
	if out.Port < 1024 || out.Port > 65535 {
		out.Port = DefaultIperf3Port
	}
	for _, line := range strings.Split(section, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch k {
		case "installed":
			out.Installed = v == "1" || v == "true"
		case "version":
			out.Version = v
		case "running":
			out.Running = v == "1" || v == "true"
		case "enabled":
			out.Enabled = v == "1" || v == "true"
		case "port":
			if p, err := strconv.Atoi(v); err == nil && p >= 1024 && p <= 65535 {
				out.Port = p
			}
		case "pid":
			if p, err := strconv.ParseInt(v, 10, 32); err == nil && p > 0 {
				out.PID = int32(p)
			}
		case "uptime":
			out.Uptime = v
		case "managed_by":
			if v != "" {
				out.ManagedBy = v
			}
		}
	}
	return out, true
}

// Iperf3StreamCollector separates live visible logs from the base64 result bundle.
type Iperf3StreamCollector struct {
	mu           sync.Mutex
	token        string
	inBundle     bool
	bundleNotice bool
	lineBuf      string
	bundleBuf    bytes.Buffer
	onVisible    func(chunk string)
}

func NewIperf3StreamCollector(token string, onVisible func(chunk string)) *Iperf3StreamCollector {
	return &Iperf3StreamCollector{
		token:     token,
		onVisible: onVisible,
	}
}

func (c *Iperf3StreamCollector) WriteChunk(p []byte) {
	if len(p) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.inBundle {
		if c.bundleBuf.Len() < nqMaxBundleBytes {
			c.bundleBuf.Write(p)
		}
		return
	}

	c.lineBuf += string(p)
	for {
		idx := strings.IndexByte(c.lineBuf, '\n')
		if idx < 0 {
			break
		}
		line := c.lineBuf[:idx+1]
		c.lineBuf = c.lineBuf[idx+1:]
		c.processLineLocked(line)
	}
}

func (c *Iperf3StreamCollector) Flush() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lineBuf != "" {
		c.processLineLocked(c.lineBuf)
		c.lineBuf = ""
	}
}

func (c *Iperf3StreamCollector) BundleRaw() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.bundleBuf.String()
}

func (c *Iperf3StreamCollector) processLineLocked(line string) {
	if c.inBundle {
		if c.bundleBuf.Len() < nqMaxBundleBytes {
			c.bundleBuf.WriteString(line)
		}
		return
	}

	beginTag := fmt.Sprintf("<<<PANEL_IPERF3_BUNDLE_BEGIN:%s>>>", c.token)
	if idx := strings.Index(line, beginTag); idx >= 0 {
		prefix := line[:idx]
		if prefix != "" {
			c.emitVisibleLocked(prefix)
		}
		c.inBundle = true
		if c.bundleBuf.Len() < nqMaxBundleBytes {
			c.bundleBuf.WriteString(line[idx:])
		}
		if !c.bundleNotice {
			c.bundleNotice = true
			c.emitVisibleLocked("[panel-iperf3] collecting iperf3 JSON report...\n")
		}
		return
	}

	c.emitVisibleLocked(line)
}

func (c *Iperf3StreamCollector) emitVisibleLocked(raw string) {
	if c.onVisible == nil {
		return
	}
	cleaned := CleanTerminalText(raw)
	if cleaned != "" {
		c.onVisible(cleaned)
	}
}

// ParseIperf3Bundle extracts base64-encoded result files from the runner's bundle trailer.
func ParseIperf3Bundle(raw, token string) map[string][]byte {
	out := make(map[string][]byte)
	beginMarker := fmt.Sprintf("<<<PANEL_IPERF3_BUNDLE_BEGIN:%s>>>", token)
	endMarker := fmt.Sprintf("<<<PANEL_IPERF3_BUNDLE_END:%s>>>", token)

	startIdx := strings.Index(raw, beginMarker)
	if startIdx < 0 {
		return out
	}
	section := raw[startIdx+len(beginMarker):]
	if endIdx := strings.Index(section, endMarker); endIdx >= 0 {
		section = section[:endIdx]
	}

	filePrefix := fmt.Sprintf("<<<PANEL_IPERF3_FILE:%s:", token)
	fileEndPrefix := fmt.Sprintf("<<<PANEL_IPERF3_FILE_END:%s:", token)

	pos := 0
	for {
		idx := strings.Index(section[pos:], filePrefix)
		if idx < 0 {
			break
		}
		hdrStart := pos + idx + len(filePrefix)
		hdrEndRel := strings.Index(section[hdrStart:], ">>>")
		if hdrEndRel < 0 {
			break
		}
		fname := strings.TrimSpace(section[hdrStart : hdrStart+hdrEndRel])
		contentStart := hdrStart + hdrEndRel + 3
		endTag := fileEndPrefix + fname + ">>>"
		endRel := strings.Index(section[contentStart:], endTag)
		if endRel < 0 {
			break
		}
		b64 := strings.Map(func(r rune) rune {
			if r == ' ' || r == '\n' || r == '\r' || r == '\t' {
				return -1
			}
			return r
		}, section[contentStart:contentStart+endRel])
		if decoded, err := base64.StdEncoding.DecodeString(b64); err == nil {
			out[fname] = decoded
		}
		pos = contentStart + endRel + len(endTag)
	}
	return out
}

type rawIperf3JSON struct {
	Error     string `json:"error"`
	Intervals []struct {
		Sum struct {
			Start         float64 `json:"start"`
			End           float64 `json:"end"`
			Seconds       float64 `json:"seconds"`
			Bytes         uint64  `json:"bytes"`
			BitsPerSecond float64 `json:"bits_per_second"`
			Retransmits   int     `json:"retransmits"`
			JitterMs      float64 `json:"jitter_ms"`
			LostPackets   int     `json:"lost_packets"`
			Packets       int     `json:"packets"`
			LostPercent   float64 `json:"lost_percent"`
		} `json:"sum"`
	} `json:"intervals"`
	End struct {
		SumSent *struct {
			Seconds       float64 `json:"seconds"`
			Bytes         uint64  `json:"bytes"`
			BitsPerSecond float64 `json:"bits_per_second"`
			Retransmits   int     `json:"retransmits"`
			JitterMs      float64 `json:"jitter_ms"`
			LostPackets   int     `json:"lost_packets"`
			Packets       int     `json:"packets"`
			LostPercent   float64 `json:"lost_percent"`
		} `json:"sum_sent"`
		SumReceived *struct {
			Seconds       float64 `json:"seconds"`
			Bytes         uint64  `json:"bytes"`
			BitsPerSecond float64 `json:"bits_per_second"`
			JitterMs      float64 `json:"jitter_ms"`
			LostPackets   int     `json:"lost_packets"`
			Packets       int     `json:"packets"`
			LostPercent   float64 `json:"lost_percent"`
		} `json:"sum_received"`
		Sum *struct {
			Seconds       float64 `json:"seconds"`
			Bytes         uint64  `json:"bytes"`
			BitsPerSecond float64 `json:"bits_per_second"`
			Retransmits   int     `json:"retransmits"`
			JitterMs      float64 `json:"jitter_ms"`
			LostPackets   int     `json:"lost_packets"`
			Packets       int     `json:"packets"`
			LostPercent   float64 `json:"lost_percent"`
		} `json:"sum"`
	} `json:"end"`
}

func friendlyIperf3Error(errMsg string) string {
	low := strings.ToLower(errMsg)
	switch {
	case strings.Contains(low, "unable to connect") || strings.Contains(low, "connection refused") || strings.Contains(low, "no route to host") || strings.Contains(low, "timed out"):
		return errMsg + "（请确认对端已开启 iperf3 服务且防火墙放行对应端口）"
	default:
		return errMsg
	}
}

// ParseIperf3PhaseJSON parses the JSON output produced by `iperf3 -J`.
func ParseIperf3PhaseJSON(phase, protocol string, raw []byte) Iperf3PhaseResult {
	res := Iperf3PhaseResult{
		Phase:    phase,
		Protocol: protocol,
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		res.Error = "iperf3 returned empty JSON output"
		return res
	}
	var doc rawIperf3JSON
	if err := json.Unmarshal(trimmed, &doc); err != nil {
		res.Error = fmt.Sprintf("invalid iperf3 JSON output: %v", err)
		return res
	}
	if strings.TrimSpace(doc.Error) != "" {
		res.Error = friendlyIperf3Error(strings.TrimSpace(doc.Error))
		return res
	}

	if len(doc.Intervals) > 0 {
		res.Intervals = make([]Iperf3Interval, 0, len(doc.Intervals))
		for _, iv := range doc.Intervals {
			res.Intervals = append(res.Intervals, Iperf3Interval{
				Start:         iv.Sum.Start,
				End:           iv.Sum.End,
				Seconds:       iv.Sum.Seconds,
				Bytes:         iv.Sum.Bytes,
				BitsPerSecond: iv.Sum.BitsPerSecond,
				Retransmits:   iv.Sum.Retransmits,
				JitterMs:      iv.Sum.JitterMs,
				LostPackets:   iv.Sum.LostPackets,
				Packets:       iv.Sum.Packets,
				LostPercent:   iv.Sum.LostPercent,
			})
		}
	}

	if doc.End.SumSent != nil {
		res.SenderBPS = doc.End.SumSent.BitsPerSecond
		res.Bytes = doc.End.SumSent.Bytes
		res.DurationSec = doc.End.SumSent.Seconds
		res.Retransmits = doc.End.SumSent.Retransmits
		if doc.End.SumSent.Packets > 0 {
			res.JitterMs = doc.End.SumSent.JitterMs
			res.LostPackets = doc.End.SumSent.LostPackets
			res.Packets = doc.End.SumSent.Packets
			res.LostPercent = doc.End.SumSent.LostPercent
		}
	}
	if doc.End.SumReceived != nil {
		res.ReceiverBPS = doc.End.SumReceived.BitsPerSecond
		if doc.End.SumReceived.Bytes > 0 {
			res.Bytes = doc.End.SumReceived.Bytes
		}
		if doc.End.SumReceived.Seconds > 0 {
			res.DurationSec = doc.End.SumReceived.Seconds
		}
		if doc.End.SumReceived.Packets > 0 || doc.End.SumReceived.JitterMs > 0 {
			res.JitterMs = doc.End.SumReceived.JitterMs
			res.LostPackets = doc.End.SumReceived.LostPackets
			res.Packets = doc.End.SumReceived.Packets
			res.LostPercent = doc.End.SumReceived.LostPercent
		}
	}
	if doc.End.Sum != nil {
		if res.SenderBPS == 0 {
			res.SenderBPS = doc.End.Sum.BitsPerSecond
		}
		if res.ReceiverBPS == 0 {
			res.ReceiverBPS = doc.End.Sum.BitsPerSecond
		}
		if res.Bytes == 0 {
			res.Bytes = doc.End.Sum.Bytes
		}
		if res.DurationSec == 0 {
			res.DurationSec = doc.End.Sum.Seconds
		}
		if res.Retransmits == 0 {
			res.Retransmits = doc.End.Sum.Retransmits
		}
		if res.Packets == 0 && (doc.End.Sum.Packets > 0 || doc.End.Sum.JitterMs > 0) {
			res.JitterMs = doc.End.Sum.JitterMs
			res.LostPackets = doc.End.Sum.LostPackets
			res.Packets = doc.End.Sum.Packets
			res.LostPercent = doc.End.Sum.LostPercent
		}
	}
	return res
}

// FormatBitrate formats bits-per-second into a readable Gbps/Mbps/Kbps/bps string.
func FormatBitrate(bps float64) string {
	if bps <= 0 {
		return "0 bps"
	}
	switch {
	case bps >= 1e9:
		return fmt.Sprintf("%.2f Gbps", bps/1e9)
	case bps >= 1e6:
		return fmt.Sprintf("%.2f Mbps", bps/1e6)
	case bps >= 1e3:
		return fmt.Sprintf("%.1f Kbps", bps/1e3)
	default:
		return fmt.Sprintf("%.0f bps", bps)
	}
}

func phaseBestBPS(p *Iperf3PhaseResult) float64 {
	if p == nil {
		return 0
	}
	if p.ReceiverBPS > 0 {
		return p.ReceiverBPS
	}
	return p.SenderBPS
}

// BuildIperf3Result parses all bundled phase artifacts and builds summary + status.
func BuildIperf3Result(opts Iperf3Options, files map[string][]byte, cancelled bool) (status string, summary Iperf3Summary, result Iperf3Result, errMsg string) {
	summary = Iperf3Summary{
		Protocol:  opts.Protocol,
		Direction: opts.Direction,
	}

	parsePhase := func(phase string) *Iperf3PhaseResult {
		rawJSON := files[phase+".json"]
		rawErr := strings.TrimSpace(CleanTerminalText(string(files[phase+".err"])))
		var parsed Iperf3PhaseResult
		if len(bytes.TrimSpace(rawJSON)) > 0 {
			parsed = ParseIperf3PhaseJSON(phase, opts.Protocol, rawJSON)
		} else if rawErr != "" {
			parsed = Iperf3PhaseResult{
				Phase:    phase,
				Protocol: opts.Protocol,
				Error:    friendlyIperf3Error(rawErr),
			}
		} else {
			parsed = Iperf3PhaseResult{
				Phase:    phase,
				Protocol: opts.Protocol,
				Error:    phase + " produced no output",
			}
		}
		if parsed.Error != "" {
			if result.RawErrors == nil {
				result.RawErrors = make(map[string]string)
			}
			result.RawErrors[phase] = parsed.Error
		}
		return &parsed
	}

	var okPhases int
	var totalPhases int
	var phaseErrs []string

	if opts.Direction == "upload" || opts.Direction == "both" {
		totalPhases++
		up := parsePhase("upload")
		result.Upload = up
		if up.Error == "" {
			okPhases++
			summary.UploadBPS = phaseBestBPS(up)
			summary.UploadBytes = up.Bytes
			summary.Retransmits += up.Retransmits
			summary.JitterMs = up.JitterMs
			summary.LostPercent = up.LostPercent
		} else {
			phaseErrs = append(phaseErrs, "上行: "+up.Error)
		}
	}

	if opts.Direction == "download" || opts.Direction == "both" {
		totalPhases++
		down := parsePhase("download")
		result.Download = down
		if down.Error == "" {
			okPhases++
			summary.DownloadBPS = phaseBestBPS(down)
			summary.DownloadBytes = down.Bytes
			summary.Retransmits += down.Retransmits
			if down.JitterMs > summary.JitterMs {
				summary.JitterMs = down.JitterMs
			}
			if down.LostPercent > summary.LostPercent {
				summary.LostPercent = down.LostPercent
			}
		} else {
			phaseErrs = append(phaseErrs, "下行: "+down.Error)
		}
	}

	switch {
	case cancelled:
		status = "cancelled"
		errMsg = "已手动停止测试"
	case okPhases == 0:
		status = "failed"
		if len(phaseErrs) > 0 {
			errMsg = strings.Join(phaseErrs, "; ")
		} else {
			errMsg = "iperf3 test failed"
		}
	case okPhases < totalPhases:
		status = "partial"
		errMsg = strings.Join(phaseErrs, "; ")
	default:
		status = "done"
	}

	var parts []string
	if summary.UploadBPS > 0 {
		parts = append(parts, "↑ "+FormatBitrate(summary.UploadBPS))
	}
	if summary.DownloadBPS > 0 {
		parts = append(parts, "↓ "+FormatBitrate(summary.DownloadBPS))
	}
	if len(parts) > 0 {
		summary.Headline = strings.Join(parts, " · ")
	} else if cancelled {
		summary.Headline = "已取消"
	} else {
		summary.Headline = "测试失败"
	}
	return status, summary, result, errMsg
}

// AcquireIperf3ServerLock prevents concurrent server toggle commands against the same target node.
func (m *Manager) AcquireIperf3ServerLock(targetKey string) (func(), bool) {
	m.ipfMu.Lock()
	defer m.ipfMu.Unlock()
	if m.ipfSrvBusy == nil {
		m.ipfSrvBusy = make(map[string]bool)
	}
	if m.ipfSrvBusy[targetKey] {
		return nil, false
	}
	m.ipfSrvBusy[targetKey] = true
	return func() {
		m.ipfMu.Lock()
		delete(m.ipfSrvBusy, targetKey)
		m.ipfMu.Unlock()
	}, true
}

// MarkInterruptedIperf3Runs marks stale running records from a previous process as failed.
func (m *Manager) MarkInterruptedIperf3Runs() {
	if m == nil || m.st == nil || m.st.DB == nil {
		return
	}
	now := time.Now().Unix()
	_, _ = m.st.DB.Exec(
		`UPDATE iperf3_runs SET status='failed', error_msg=CASE WHEN error_msg='' THEN 'interrupted by restart' ELSE error_msg END, finished_at=CASE WHEN finished_at=0 THEN ? ELSE finished_at END WHERE status='running'`,
		now,
	)
}

func (m *Manager) RegisterIperf3Cancel(runID, sourceKey string, cancel context.CancelFunc) bool {
	m.ipfMu.Lock()
	defer m.ipfMu.Unlock()
	for _, sk := range m.ipfSources {
		if sk == sourceKey {
			return false
		}
	}
	m.ipfCancels[runID] = cancel
	m.ipfSources[runID] = sourceKey
	return true
}

func (m *Manager) UnregisterIperf3Cancel(runID string) {
	m.ipfMu.Lock()
	defer m.ipfMu.Unlock()
	delete(m.ipfCancels, runID)
	delete(m.ipfSources, runID)
}

func (m *Manager) CancelIperf3Run(runID string) error {
	m.ipfMu.Lock()
	cancel, ok := m.ipfCancels[runID]
	m.ipfMu.Unlock()
	if !ok {
		var status string
		err := m.st.DB.QueryRow(`SELECT status FROM iperf3_runs WHERE id=?`, runID).Scan(&status)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrIperf3NotFound
		}
		if err != nil {
			return err
		}
		return errors.New("iperf3 test run is not currently running")
	}
	cancel()
	return nil
}

func (m *Manager) CreateIperf3Run(summary Iperf3RunSummary) error {
	optsB, _ := jsonMarshalBytes(summary.Options)
	sumB, _ := jsonMarshalBytes(summary.Summary)
	_, err := m.st.DB.Exec(
		`INSERT INTO iperf3_runs(id, task_id, source_type, source_id, source_name, source_host, peer_type, peer_id, peer_name, peer_host, peer_port, options_json, status, summary_json, started_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		summary.ID, summary.TaskID, summary.SourceType, summary.SourceID, summary.SourceName, summary.SourceHost,
		summary.PeerType, summary.PeerID, summary.PeerName, summary.PeerHost, summary.PeerPort,
		string(optsB), summary.Status, string(sumB), summary.StartedAt,
	)
	return err
}

func (m *Manager) UpdateIperf3TaskID(runID, taskID string) {
	_, _ = m.st.DB.Exec(`UPDATE iperf3_runs SET task_id=? WHERE id=?`, taskID, runID)
}

func (m *Manager) UpdateIperf3Live(runID, logTail string) {
	if len(logTail) > iperf3MaxLogTail {
		logTail = logTail[len(logTail)-iperf3MaxLogTail:]
	}
	_, _ = m.st.DB.Exec(`UPDATE iperf3_runs SET log_text=? WHERE id=? AND status='running'`, logTail, runID)
}

func (m *Manager) FinishIperf3Run(
	runID, status string,
	summary Iperf3Summary,
	res *Iperf3Result,
	logTail, errMsg string,
	finishedAt, durationSec int64,
) error {
	if len(logTail) > iperf3MaxLogTail {
		logTail = logTail[len(logTail)-iperf3MaxLogTail:]
	}
	sumB, _ := jsonMarshalBytes(summary)
	resJSON := "{}"
	if res != nil {
		if b, err := jsonMarshalBytes(res); err == nil {
			resJSON = string(b)
		}
	}
	_, err := m.st.DB.Exec(
		`UPDATE iperf3_runs
		 SET status=?, summary_json=?, result_json=?, log_text=?, error_msg=?, finished_at=?, duration_sec=?
		 WHERE id=?`,
		status, string(sumB), resJSON, logTail, errMsg, finishedAt, durationSec, runID,
	)
	return err
}

func (m *Manager) ListIperf3Runs(limit int) ([]Iperf3RunSummary, error) {
	if limit <= 0 {
		limit = 30
	}
	if limit > 100 {
		limit = 100
	}
	rows, err := m.st.DB.Query(
		`SELECT id, task_id, source_type, source_id, source_name, source_host, peer_type, peer_id, peer_name, peer_host, peer_port, options_json, status, summary_json, error_msg, started_at, finished_at, duration_sec
		 FROM iperf3_runs ORDER BY started_at DESC LIMIT ?`,
		limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]Iperf3RunSummary, 0)
	for rows.Next() {
		var r Iperf3RunSummary
		var optsRaw, sumRaw string
		if err := rows.Scan(
			&r.ID, &r.TaskID, &r.SourceType, &r.SourceID, &r.SourceName, &r.SourceHost,
			&r.PeerType, &r.PeerID, &r.PeerName, &r.PeerHost, &r.PeerPort,
			&optsRaw, &r.Status, &sumRaw, &r.ErrorMsg, &r.StartedAt, &r.FinishedAt, &r.DurationSec,
		); err != nil {
			continue
		}
		_ = jsonUnmarshalString(optsRaw, &r.Options)
		_ = jsonUnmarshalString(sumRaw, &r.Summary)
		out = append(out, r)
	}
	return out, nil
}

func (m *Manager) GetIperf3Run(id string) (Iperf3RunDetail, error) {
	var d Iperf3RunDetail
	var optsRaw, sumRaw, resRaw string
	err := m.st.DB.QueryRow(
		`SELECT id, task_id, source_type, source_id, source_name, source_host, peer_type, peer_id, peer_name, peer_host, peer_port, options_json, status, summary_json, result_json, log_text, error_msg, started_at, finished_at, duration_sec
		 FROM iperf3_runs WHERE id=?`,
		id,
	).Scan(
		&d.ID, &d.TaskID, &d.SourceType, &d.SourceID, &d.SourceName, &d.SourceHost,
		&d.PeerType, &d.PeerID, &d.PeerName, &d.PeerHost, &d.PeerPort,
		&optsRaw, &d.Status, &sumRaw, &resRaw, &d.LogText, &d.ErrorMsg, &d.StartedAt, &d.FinishedAt, &d.DurationSec,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Iperf3RunDetail{}, ErrIperf3NotFound
		}
		return Iperf3RunDetail{}, err
	}
	_ = jsonUnmarshalString(optsRaw, &d.Options)
	_ = jsonUnmarshalString(sumRaw, &d.Summary)
	if strings.TrimSpace(resRaw) != "" && strings.TrimSpace(resRaw) != "{}" {
		var res Iperf3Result
		if err := jsonUnmarshalString(resRaw, &res); err == nil {
			d.Result = &res
		}
	}
	return d, nil
}

func (m *Manager) DeleteIperf3Run(id string) error {
	var status string
	err := m.st.DB.QueryRow(`SELECT status FROM iperf3_runs WHERE id=?`, id).Scan(&status)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrIperf3NotFound
	}
	if err != nil {
		return err
	}
	if status == "running" {
		return ErrIperf3Running
	}
	_, err = m.st.DB.Exec(`DELETE FROM iperf3_runs WHERE id=?`, id)
	return err
}
