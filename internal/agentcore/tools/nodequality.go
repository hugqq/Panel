package tools

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"
)

var (
	ErrNQNotFound       = errors.New("node quality run not found")
	ErrNQAlreadyRunning = errors.New("a node quality test is already running on this target")
	ErrNQRunning        = errors.New("cannot delete a running node quality test")
	reNQProvince        = regexp.MustCompile(`^[\p{Han}a-zA-Z]{0,16}$`)
)

const (
	nqMaxBundleBytes = 16 * 1024 * 1024
	nqMaxLogTail     = 64 * 1024
)

type NodeQualityOptions struct {
	Hardware          bool   `json:"hardware"`
	HardwareMode      string `json:"hardware_mode"`
	IP                bool   `json:"ip"`
	Net               bool   `json:"net"`
	NetLowData        bool   `json:"net_low_data"`
	Backroute         bool   `json:"backroute"`
	BackrouteProvince string `json:"backroute_province"`
	IPVersion         string `json:"ip_version"`
	Lang              string `json:"lang"`
	Privacy           bool   `json:"privacy"`
	ShowFullIP        bool   `json:"show_full_ip"`
}

type NodeQualitySSHInput struct {
	Host       string `json:"host"`
	Port       int    `json:"port"`
	Username   string `json:"username"`
	AuthType   string `json:"auth_type"` // "password" | "key" | "saved_key"
	Password   string `json:"password,omitempty"`
	PrivateKey string `json:"private_key,omitempty"`
	Passphrase string `json:"passphrase,omitempty"`
	SSHKeyID   string `json:"ssh_key_id,omitempty"`
}

type NodeQualityStartReq struct {
	TargetType string               `json:"target_type"` // "local" | "ssh_host" | "ssh_custom" | "node"
	TargetID   string               `json:"target_id"`
	TargetName string               `json:"target_name"`
	SSH        *NodeQualitySSHInput `json:"ssh,omitempty"`
	Options    NodeQualityOptions   `json:"options"`
}

type NodeQualityProgress struct {
	Modules   map[string]string `json:"modules"`
	Current   string            `json:"current"`
	Completed int               `json:"completed"`
	Total     int               `json:"total"`
}

type NodeQualityRunSummary struct {
	ID          string              `json:"id"`
	TaskID      string              `json:"task_id"`
	TargetType  string              `json:"target_type"`
	TargetID    string              `json:"target_id"`
	TargetName  string              `json:"target_name"`
	TargetHost  string              `json:"target_host"`
	Options     NodeQualityOptions  `json:"options"`
	Status      string              `json:"status"`
	Progress    NodeQualityProgress `json:"progress"`
	Summary     NodeQualitySummary  `json:"summary"`
	ErrorMsg    string              `json:"error_msg"`
	StartedAt   int64               `json:"started_at"`
	FinishedAt  int64               `json:"finished_at"`
	DurationSec int64               `json:"duration_sec"`
}

type NodeQualityRunDetail struct {
	NodeQualityRunSummary
	Report         *NodeQualityReport `json:"report,omitempty"`
	MarkdownReport string             `json:"markdown_report"`
	LogText        string             `json:"log_text"`
}

// ValidateNodeQualityRequest normalizes and validates a NodeQuality test start request.
func ValidateNodeQualityRequest(req *NodeQualityStartReq) error {
	if req == nil {
		return errors.New("request body required")
	}
	req.TargetType = strings.TrimSpace(req.TargetType)
	req.TargetID = strings.TrimSpace(req.TargetID)
	req.TargetName = strings.TrimSpace(req.TargetName)

	opts := &req.Options
	opts.HardwareMode = strings.TrimSpace(opts.HardwareMode)
	opts.BackrouteProvince = strings.TrimSpace(opts.BackrouteProvince)
	opts.IPVersion = strings.TrimSpace(opts.IPVersion)
	opts.Lang = strings.TrimSpace(opts.Lang)

	if opts.HardwareMode == "" {
		opts.HardwareMode = "fast"
	}
	if opts.IPVersion == "" {
		opts.IPVersion = "auto"
	}
	if opts.Lang == "" {
		opts.Lang = "cn"
	}

	switch req.TargetType {
	case "local", "ssh_host", "ssh_custom", "node":
	default:
		return fmt.Errorf("unsupported target_type: %s", req.TargetType)
	}

	if !opts.Hardware && !opts.IP && !opts.Net && !opts.Backroute {
		return errors.New("请至少勾选一项测试模块")
	}

	switch opts.HardwareMode {
	case "fast", "standard", "verbose":
	default:
		return fmt.Errorf("unsupported hardware_mode: %s", opts.HardwareMode)
	}

	switch opts.IPVersion {
	case "auto", "ipv4", "ipv6":
	default:
		return fmt.Errorf("unsupported ip_version: %s", opts.IPVersion)
	}

	switch opts.Lang {
	case "cn", "en":
	default:
		return fmt.Errorf("unsupported lang: %s", opts.Lang)
	}

	if !reNQProvince.MatchString(opts.BackrouteProvince) {
		return errors.New("backroute_province may only contain Chinese or ASCII letters (max 16 chars)")
	}

	if req.TargetType == "ssh_host" || req.TargetType == "node" {
		if req.TargetID == "" {
			return fmt.Errorf("target_id is required for %s", req.TargetType)
		}
	}

	if req.TargetType == "ssh_custom" {
		if req.SSH == nil {
			return errors.New("ssh configuration is required for ssh_custom")
		}
		req.SSH.Host = strings.TrimSpace(req.SSH.Host)
		req.SSH.Username = strings.TrimSpace(req.SSH.Username)
		req.SSH.AuthType = strings.TrimSpace(req.SSH.AuthType)
		req.SSH.SSHKeyID = strings.TrimSpace(req.SSH.SSHKeyID)
		if req.SSH.Host == "" {
			return errors.New("ssh host is required")
		}
		if strings.ContainsAny(req.SSH.Host, " \t\r\n;|&$`<>\"'\\") {
			return errors.New("ssh host contains invalid characters")
		}
		if req.SSH.Port == 0 {
			req.SSH.Port = 22
		}
		if req.SSH.Port < 1 || req.SSH.Port > 65535 {
			return errors.New("ssh port must be in 1..65535")
		}
		if req.SSH.Username == "" {
			req.SSH.Username = "root"
		}
		if req.SSH.AuthType == "" {
			req.SSH.AuthType = "password"
		}
		switch req.SSH.AuthType {
		case "password":
			if req.SSH.Password == "" {
				return errors.New("ssh password is required")
			}
		case "key":
			if strings.TrimSpace(req.SSH.PrivateKey) == "" {
				return errors.New("ssh private_key is required")
			}
		case "saved_key":
			if req.SSH.SSHKeyID == "" {
				return errors.New("ssh_key_id is required")
			}
		default:
			return fmt.Errorf("unsupported ssh auth_type: %s", req.SSH.AuthType)
		}
	}

	return nil
}

// SelectedModules returns the ordered module keys enabled in opts.
func SelectedModules(opts NodeQualityOptions) []string {
	var out []string
	if opts.IP {
		out = append(out, "ip")
	}
	if opts.Net {
		out = append(out, "net")
	}
	if opts.Backroute {
		out = append(out, "backroute")
	}
	if opts.Hardware {
		out = append(out, "hardware")
	}
	return out
}

// InitialProgress builds initial pending state for selected modules.
func InitialProgress(opts NodeQualityOptions) NodeQualityProgress {
	mods := SelectedModules(opts)
	m := make(map[string]string, len(mods))
	for _, k := range mods {
		m[k] = "pending"
	}
	return NodeQualityProgress{
		Modules:   m,
		Current:   "",
		Completed: 0,
		Total:     len(mods),
	}
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// BuildNodeQualityScript builds a self-cleaning bash runner executing checked Check.Place modules.
func BuildNodeQualityScript(opts NodeQualityOptions, token string) string {
	var b strings.Builder
	b.WriteString("#!/usr/bin/env bash\n")
	b.WriteString("set -u\n")
	b.WriteString("export DEBIAN_FRONTEND=noninteractive\n")
	b.WriteString("export TERM=xterm-256color\n")
	b.WriteString("export COLUMNS=120\n\n")

	b.WriteString("for cmd in curl base64 mktemp; do\n")
	b.WriteString("  if ! command -v \"$cmd\" >/dev/null 2>&1; then\n")
	b.WriteString("    echo \"[panel-nq] ERROR: missing required command: $cmd\"\n")
	b.WriteString("    exit 127\n")
	b.WriteString("  fi\n")
	b.WriteString("done\n\n")

	b.WriteString("workdir=$(mktemp -d /tmp/panel-nq.XXXXXX)\n")
	b.WriteString("trap 'rm -rf \"$workdir\"' EXIT\n")
	b.WriteString("mkdir -p \"$workdir/out\"\n\n")

	b.WriteString("collect_host_info() {\n")
	b.WriteString("  local virt=\"none\"\n")
	b.WriteString("  if [ -f /run/systemd/container ]; then virt=$(cat /run/systemd/container 2>/dev/null || echo container)\n")
	b.WriteString("  elif [ -f /.dockerenv ]; then virt=\"docker\"\n")
	b.WriteString("  elif [ -f /run/.containerenv ]; then virt=\"podman\"\n")
	b.WriteString("  elif grep -qa 'lxc' /proc/1/cgroup 2>/dev/null; then virt=\"lxc\"\n")
	b.WriteString("  elif grep -qa 'hypervisor' /proc/cpuinfo 2>/dev/null; then virt=\"kvm\"\n")
	b.WriteString("  fi\n")
	b.WriteString("  local os_pretty=\"\"\n")
	b.WriteString("  if [ -f /etc/os-release ]; then os_pretty=$(. /etc/os-release 2>/dev/null && printf '%s' \"${PRETTY_NAME:-}\"); fi\n")
	b.WriteString("  {\n")
	b.WriteString("    echo \"hostname=$(hostname 2>/dev/null || true)\"\n")
	b.WriteString("    echo \"kernel=$(uname -r 2>/dev/null || true)\"\n")
	b.WriteString("    echo \"arch=$(uname -m 2>/dev/null || true)\"\n")
	b.WriteString("    echo \"os=$os_pretty\"\n")
	b.WriteString("    echo \"uptime=$(uptime -p 2>/dev/null || uptime 2>/dev/null || true)\"\n")
	b.WriteString("    echo \"virt=$virt\"\n")
	b.WriteString("  } > \"$workdir/out/host_info.txt\"\n")
	b.WriteString("}\n")
	b.WriteString("collect_host_info\n\n")

	b.WriteString(fmt.Sprintf("NQ_TOKEN=%s\n", shellSingleQuote(token)))
	b.WriteString("run_mod() {\n")
	b.WriteString("  local name=\"$1\" url=\"$2\" timeout_sec=\"$3\" json_name=\"$4\" log_name=\"$5\"\n")
	b.WriteString("  shift 5\n")
	b.WriteString("  local t0=$(date +%s)\n")
	b.WriteString("  echo \"<<<PANEL_NQ_STAGE:${NQ_TOKEN}:${name}:running>>>\"\n")
	b.WriteString("  echo \"[panel-nq] === START ${name} ===\"\n")
	b.WriteString("  rm -f \"$workdir/out/$json_name\" \"$workdir/out/$log_name\"\n")
	b.WriteString("  if ! curl -fsSL --connect-timeout 20 --max-time 90 \"$url\" -o \"$workdir/$name.sh\"; then\n")
	b.WriteString("    local dt=$(( $(date +%s) - t0 ))\n")
	b.WriteString("    echo \"[panel-nq] ERROR: failed to download $url\"\n")
	b.WriteString("    echo \"${name}=126,${dt}\" >> \"$workdir/out/exit_codes.txt\"\n")
	b.WriteString("    echo \"<<<PANEL_NQ_STAGE:${NQ_TOKEN}:${name}:failed>>>\"\n")
	b.WriteString("    echo \"[panel-nq] === END ${name} (exit=126, ${dt}s) ===\"\n")
	b.WriteString("    return 0\n")
	b.WriteString("  fi\n")
	b.WriteString("  local rc=0\n")
	b.WriteString("  if command -v timeout >/dev/null 2>&1; then\n")
	b.WriteString("    ( set -o pipefail; timeout \"$timeout_sec\" bash \"$workdir/$name.sh\" \"$@\" -o \"$workdir/out/$json_name\" < /dev/null 2>&1 | tee \"$workdir/out/$log_name\" ) || rc=$?\n")
	b.WriteString("  else\n")
	b.WriteString("    ( set -o pipefail; bash \"$workdir/$name.sh\" \"$@\" -o \"$workdir/out/$json_name\" < /dev/null 2>&1 | tee \"$workdir/out/$log_name\" ) || rc=$?\n")
	b.WriteString("  fi\n")
	b.WriteString("  local dt=$(( $(date +%s) - t0 ))\n")
	b.WriteString("  echo \"${name}=${rc},${dt}\" >> \"$workdir/out/exit_codes.txt\"\n")
	b.WriteString("  if [ \"$rc\" -eq 0 ]; then\n")
	b.WriteString("    echo \"<<<PANEL_NQ_STAGE:${NQ_TOKEN}:${name}:done>>>\"\n")
	b.WriteString("  else\n")
	b.WriteString("    echo \"<<<PANEL_NQ_STAGE:${NQ_TOKEN}:${name}:failed>>>\"\n")
	b.WriteString("  fi\n")
	b.WriteString("  echo \"[panel-nq] === END ${name} (exit=${rc}, ${dt}s) ===\"\n")
	b.WriteString("  return 0\n")
	b.WriteString("}\n\n")

	var common []string
	common = append(common, "-y")
	if opts.Lang == "en" {
		common = append(common, "-E")
	}
	if opts.Privacy {
		common = append(common, "-p")
	}
	if opts.ShowFullIP {
		common = append(common, "-f")
	}

	ipFlag := ""
	if opts.IPVersion == "ipv4" {
		ipFlag = "-4"
	} else if opts.IPVersion == "ipv6" {
		ipFlag = "-6"
	}

	if opts.IP {
		args := append([]string{}, common...)
		if ipFlag != "" {
			args = append(args, ipFlag)
		}
		b.WriteString(buildRunModCall("ip", "https://IP.Check.Place", 480, "ip.json", "ip.log", args))
	}
	if opts.Net {
		args := append([]string{}, common...)
		if ipFlag != "" {
			args = append(args, ipFlag)
		}
		if opts.NetLowData {
			args = append(args, "-L")
		}
		b.WriteString(buildRunModCall("net", "https://Net.Check.Place", 900, "net.json", "net.log", args))
	}
	if opts.Backroute {
		args := append([]string{}, common...)
		if ipFlag != "" {
			args = append(args, ipFlag)
		}
		args = append(args, "-R")
		if opts.BackrouteProvince != "" {
			args = append(args, opts.BackrouteProvince)
		}
		args = append(args, "-S", "123")
		b.WriteString(buildRunModCall("backroute", "https://Net.Check.Place", 600, "backroute.json", "backroute.log", args))
	}
	if opts.Hardware {
		args := append([]string{}, common...)
		switch opts.HardwareMode {
		case "fast":
			args = append(args, "-F")
		case "verbose":
			args = append(args, "-V")
		}
		b.WriteString(buildRunModCall("hardware", "https://Hardware.Check.Place", 1200, "hardware.json", "hardware.log", args))
	}

	b.WriteString("\necho \"\"\n")
	b.WriteString("echo \"<<<PANEL_NQ_BUNDLE_BEGIN:${NQ_TOKEN}>>>\"\n")
	b.WriteString("for f in host_info.txt exit_codes.txt hardware.json ip.json net.json backroute.json hardware.log ip.log net.log backroute.log; do\n")
	b.WriteString("  if [ -f \"$workdir/out/$f\" ]; then\n")
	b.WriteString("    echo \"<<<PANEL_NQ_FILE:${NQ_TOKEN}:$f>>>\"\n")
	b.WriteString("    case \"$f\" in\n")
	b.WriteString("      *.log) tail -c 262144 \"$workdir/out/$f\" | base64 | tr -d '\\n' ;;\n")
	b.WriteString("      *)     head -c 2097152 \"$workdir/out/$f\" | base64 | tr -d '\\n' ;;\n")
	b.WriteString("    esac\n")
	b.WriteString("    echo \"\"\n")
	b.WriteString("    echo \"<<<PANEL_NQ_FILE_END:${NQ_TOKEN}:$f>>>\"\n")
	b.WriteString("  fi\n")
	b.WriteString("done\n")
	b.WriteString("echo \"<<<PANEL_NQ_BUNDLE_END:${NQ_TOKEN}>>>\"\n")
	return b.String()
}

func buildRunModCall(name, url string, timeoutSec int, jsonName, logName string, args []string) string {
	quoted := make([]string, 0, len(args))
	for _, a := range args {
		quoted = append(quoted, shellSingleQuote(a))
	}
	return fmt.Sprintf("run_mod %s %s %d %s %s %s\n",
		shellSingleQuote(name),
		shellSingleQuote(url),
		timeoutSec,
		shellSingleQuote(jsonName),
		shellSingleQuote(logName),
		strings.Join(quoted, " "),
	)
}

// NodeQualityStreamCollector separates live visible logs, stage events, and the base64 output bundle.
type NodeQualityStreamCollector struct {
	mu           sync.Mutex
	token        string
	inBundle     bool
	bundleNotice bool
	lineBuf      string
	bundleBuf    bytes.Buffer
	onStage      func(mod, state string)
	onVisible    func(chunk string)
}

func NewNodeQualityStreamCollector(token string, onStage func(mod, state string), onVisible func(chunk string)) *NodeQualityStreamCollector {
	return &NodeQualityStreamCollector{
		token:     token,
		onStage:   onStage,
		onVisible: onVisible,
	}
}

func (c *NodeQualityStreamCollector) WriteChunk(p []byte) {
	if len(p) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.inBundle {
		c.appendBundle(p)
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
		if c.inBundle {
			if c.lineBuf != "" {
				c.appendBundle([]byte(c.lineBuf))
				c.lineBuf = ""
			}
			break
		}
	}
}

func (c *NodeQualityStreamCollector) Flush() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lineBuf != "" {
		rest := c.lineBuf
		c.lineBuf = ""
		c.processLineLocked(rest)
	}
}

func (c *NodeQualityStreamCollector) BundleRaw() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.bundleBuf.String()
}

func (c *NodeQualityStreamCollector) appendBundle(p []byte) {
	rem := nqMaxBundleBytes - c.bundleBuf.Len()
	if rem > 0 {
		if len(p) > rem {
			p = p[:rem]
		}
		_, _ = c.bundleBuf.Write(p)
	}
}

func (c *NodeQualityStreamCollector) processLineLocked(line string) {
	if c.inBundle {
		c.appendBundle([]byte(line))
		return
	}
	beginMarker := fmt.Sprintf("<<<PANEL_NQ_BUNDLE_BEGIN:%s>>>", c.token)
	if idx := strings.Index(line, beginMarker); idx >= 0 {
		before := line[:idx]
		if before != "" {
			c.emitVisibleLocked(before)
		}
		c.inBundle = true
		c.appendBundle([]byte(line[idx:]))
		if !c.bundleNotice && c.onVisible != nil {
			c.bundleNotice = true
			c.onVisible("[panel-nq] 正在汇总并解析测试结果...\n")
		}
		return
	}

	stagePrefix := fmt.Sprintf("<<<PANEL_NQ_STAGE:%s:", c.token)
	if sIdx := strings.Index(line, stagePrefix); sIdx >= 0 {
		rest := line[sIdx+len(stagePrefix):]
		if eIdx := strings.Index(rest, ">>>"); eIdx >= 0 {
			parts := strings.SplitN(rest[:eIdx], ":", 2)
			if len(parts) == 2 && c.onStage != nil {
				c.onStage(strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]))
			}
			after := strings.TrimLeft(rest[eIdx+3:], "\r\n")
			if prefix := strings.TrimSpace(line[:sIdx]); prefix != "" {
				c.emitVisibleLocked(prefix + "\n")
			}
			if after != "" {
				c.emitVisibleLocked(after)
			}
			return
		}
	}

	c.emitVisibleLocked(line)
}

func (c *NodeQualityStreamCollector) emitVisibleLocked(raw string) {
	if c.onVisible == nil {
		return
	}
	cleaned := CleanTerminalText(raw)
	if cleaned != "" {
		c.onVisible(cleaned)
	}
}

// ParseNodeQualityBundle extracts base64-encoded files from the runner's bundle trailer.
func ParseNodeQualityBundle(raw, token string) map[string][]byte {
	out := make(map[string][]byte)
	beginMarker := fmt.Sprintf("<<<PANEL_NQ_BUNDLE_BEGIN:%s>>>", token)
	endMarker := fmt.Sprintf("<<<PANEL_NQ_BUNDLE_END:%s>>>", token)

	startIdx := strings.Index(raw, beginMarker)
	if startIdx < 0 {
		return out
	}
	section := raw[startIdx+len(beginMarker):]
	if endIdx := strings.Index(section, endMarker); endIdx >= 0 {
		section = section[:endIdx]
	}

	filePrefix := fmt.Sprintf("<<<PANEL_NQ_FILE:%s:", token)
	fileEndPrefix := fmt.Sprintf("<<<PANEL_NQ_FILE_END:%s:", token)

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

// MarkInterruptedNodeQualityRuns marks stale running records from a previous process as failed.
func (m *Manager) MarkInterruptedNodeQualityRuns() {
	if m == nil || m.st == nil || m.st.DB == nil {
		return
	}
	now := time.Now().Unix()
	_, _ = m.st.DB.Exec(
		`UPDATE node_quality_runs SET status='failed', error_msg=CASE WHEN error_msg='' THEN 'interrupted by restart' ELSE error_msg END, finished_at=CASE WHEN finished_at=0 THEN ? ELSE finished_at END WHERE status='running'`,
		now,
	)
}

func (m *Manager) RegisterNQCancel(runID, targetKey string, cancel context.CancelFunc) bool {
	m.nqMu.Lock()
	defer m.nqMu.Unlock()
	for _, tk := range m.nqTargets {
		if tk == targetKey {
			return false
		}
	}
	m.nqCancels[runID] = cancel
	m.nqTargets[runID] = targetKey
	return true
}

func (m *Manager) UnregisterNQCancel(runID string) {
	m.nqMu.Lock()
	defer m.nqMu.Unlock()
	delete(m.nqCancels, runID)
	delete(m.nqTargets, runID)
}

func (m *Manager) CancelNodeQualityRun(runID string) error {
	m.nqMu.Lock()
	cancel, ok := m.nqCancels[runID]
	m.nqMu.Unlock()
	if !ok {
		var status string
		err := m.st.DB.QueryRow(`SELECT status FROM node_quality_runs WHERE id=?`, runID).Scan(&status)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNQNotFound
		}
		if err != nil {
			return err
		}
		return errors.New("test run is not currently running")
	}
	cancel()
	return nil
}

func (m *Manager) CreateNodeQualityRun(summary NodeQualityRunSummary) error {
	optsB, _ := jsonMarshalBytes(summary.Options)
	progB, _ := jsonMarshalBytes(summary.Progress)
	sumB, _ := jsonMarshalBytes(summary.Summary)
	_, err := m.st.DB.Exec(
		`INSERT INTO node_quality_runs(id, task_id, target_type, target_id, target_name, target_host, options_json, status, progress_json, summary_json, started_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		summary.ID, summary.TaskID, summary.TargetType, summary.TargetID, summary.TargetName, summary.TargetHost,
		string(optsB), summary.Status, string(progB), string(sumB), summary.StartedAt,
	)
	return err
}

func (m *Manager) UpdateNodeQualityTaskID(runID, taskID string) {
	_, _ = m.st.DB.Exec(`UPDATE node_quality_runs SET task_id=? WHERE id=?`, taskID, runID)
}

func (m *Manager) UpdateNodeQualityLive(runID string, progress NodeQualityProgress, logTail string) {
	if len(logTail) > nqMaxLogTail {
		logTail = logTail[len(logTail)-nqMaxLogTail:]
	}
	progB, _ := jsonMarshalBytes(progress)
	_, _ = m.st.DB.Exec(`UPDATE node_quality_runs SET progress_json=?, log_text=? WHERE id=? AND status='running'`, string(progB), logTail, runID)
}

func (m *Manager) FinishNodeQualityRun(
	runID, status string,
	progress NodeQualityProgress,
	summary NodeQualitySummary,
	report *NodeQualityReport,
	md, logTail, errMsg string,
	finishedAt, durationSec int64,
) error {
	if len(logTail) > nqMaxLogTail {
		logTail = logTail[len(logTail)-nqMaxLogTail:]
	}
	progB, _ := jsonMarshalBytes(progress)
	sumB, _ := jsonMarshalBytes(summary)
	repJSON := "{}"
	if report != nil {
		if b, err := jsonMarshalBytes(report); err == nil {
			repJSON = string(b)
		}
	}
	_, err := m.st.DB.Exec(
		`UPDATE node_quality_runs
		 SET status=?, progress_json=?, summary_json=?, report_json=?, markdown_report=?, log_text=?, error_msg=?, finished_at=?, duration_sec=?
		 WHERE id=?`,
		status, string(progB), string(sumB), repJSON, md, logTail, errMsg, finishedAt, durationSec, runID,
	)
	return err
}

func (m *Manager) ListNodeQualityRuns(limit int) ([]NodeQualityRunSummary, error) {
	if limit <= 0 {
		limit = 30
	}
	if limit > 100 {
		limit = 100
	}
	rows, err := m.st.DB.Query(
		`SELECT id, task_id, target_type, target_id, target_name, target_host, options_json, status, progress_json, summary_json, error_msg, started_at, finished_at, duration_sec
		 FROM node_quality_runs ORDER BY started_at DESC LIMIT ?`,
		limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]NodeQualityRunSummary, 0)
	for rows.Next() {
		var r NodeQualityRunSummary
		var optsRaw, progRaw, sumRaw string
		if err := rows.Scan(
			&r.ID, &r.TaskID, &r.TargetType, &r.TargetID, &r.TargetName, &r.TargetHost,
			&optsRaw, &r.Status, &progRaw, &sumRaw, &r.ErrorMsg, &r.StartedAt, &r.FinishedAt, &r.DurationSec,
		); err != nil {
			continue
		}
		_ = jsonUnmarshalString(optsRaw, &r.Options)
		_ = jsonUnmarshalString(progRaw, &r.Progress)
		_ = jsonUnmarshalString(sumRaw, &r.Summary)
		if r.Progress.Modules == nil {
			r.Progress.Modules = map[string]string{}
		}
		out = append(out, r)
	}
	return out, nil
}

func (m *Manager) GetNodeQualityRun(id string) (NodeQualityRunDetail, error) {
	var d NodeQualityRunDetail
	var optsRaw, progRaw, sumRaw, repRaw string
	err := m.st.DB.QueryRow(
		`SELECT id, task_id, target_type, target_id, target_name, target_host, options_json, status, progress_json, summary_json, report_json, markdown_report, log_text, error_msg, started_at, finished_at, duration_sec
		 FROM node_quality_runs WHERE id=?`,
		id,
	).Scan(
		&d.ID, &d.TaskID, &d.TargetType, &d.TargetID, &d.TargetName, &d.TargetHost,
		&optsRaw, &d.Status, &progRaw, &sumRaw, &repRaw, &d.MarkdownReport, &d.LogText, &d.ErrorMsg, &d.StartedAt, &d.FinishedAt, &d.DurationSec,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return NodeQualityRunDetail{}, ErrNQNotFound
		}
		return NodeQualityRunDetail{}, err
	}
	_ = jsonUnmarshalString(optsRaw, &d.Options)
	_ = jsonUnmarshalString(progRaw, &d.Progress)
	_ = jsonUnmarshalString(sumRaw, &d.Summary)
	if d.Progress.Modules == nil {
		d.Progress.Modules = map[string]string{}
	}
	if strings.TrimSpace(repRaw) != "" && strings.TrimSpace(repRaw) != "{}" {
		var rep NodeQualityReport
		if err := jsonUnmarshalString(repRaw, &rep); err == nil {
			d.Report = &rep
		}
	}
	return d, nil
}

func (m *Manager) DeleteNodeQualityRun(id string) error {
	var status string
	err := m.st.DB.QueryRow(`SELECT status FROM node_quality_runs WHERE id=?`, id).Scan(&status)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNQNotFound
	}
	if err != nil {
		return err
	}
	if status == "running" {
		return ErrNQRunning
	}
	_, err = m.st.DB.Exec(`DELETE FROM node_quality_runs WHERE id=?`, id)
	return err
}
