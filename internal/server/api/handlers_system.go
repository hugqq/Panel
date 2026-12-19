package api

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
	"unicode/utf8"

	"panel/internal/auth"
	"panel/internal/server/proxyhttp"
	"panel/internal/vault"
	"panel/internal/version"
)

func (s *Server) handleSystemVersion(w http.ResponseWriter, r *http.Request) {
	repo := strings.TrimSpace(s.st.GetSetting("update_repo"))
	if repo == "" {
		repo = version.DefaultRepo
	}
	dlURL := strings.TrimSpace(s.st.GetSetting("update_url"))
	tlsEn, tlsSelf, tlsFP := s.tlsInfo()
	resp := map[string]any{
		"version":         version.Version,
		"build_time":      version.BuildTime,
		"os":              runtime.GOOS,
		"arch":            runtime.GOARCH,
		"update_repo":     repo,
		"update_url":      dlURL,
		"tls_enabled":     tlsEn,
		"tls_self_signed": tlsSelf,
		"tls_fingerprint": tlsFP,
	}
	if r.URL.Query().Get("check") == "1" && repo != "" {
		apiURL := fmt.Sprintf("https://api.github.com/repos/%s/releases/latest", repo)
		req, _ := http.NewRequest("GET", apiURL, nil)
		req.Header.Set("User-Agent", "Panel/"+version.Version)
		if res, err := proxyhttp.Client(s.st, 10*time.Second).Do(req); err == nil {
			defer res.Body.Close()
			if res.StatusCode == 200 {
				var rel struct {
					TagName string `json:"tag_name"`
					HTMLURL string `json:"html_url"`
				}
				if json.NewDecoder(res.Body).Decode(&rel) == nil && rel.TagName != "" {
					resp["latest_version"] = rel.TagName
					resp["release_url"] = rel.HTMLURL
					resp["has_update"] = rel.TagName != version.Version
				}
			}
		}
	}
	auth.WriteJSON(w, 200, 0, resp, "ok")
}

func runDetachedUnit(unitPrefix, shellCmd string) error {
	if _, err := exec.LookPath("systemd-run"); err == nil {
		unit := fmt.Sprintf("%s-%d", unitPrefix, time.Now().Unix())
		if cmdErr := exec.Command("systemd-run", "--unit="+unit, "--collect", "/bin/sh", "-c", shellCmd).Start(); cmdErr == nil {
			return nil
		}
	}
	return exec.Command("setsid", "/bin/sh", "-c", shellCmd+" >/tmp/panel-lifecycle.log 2>&1 </dev/null &").Start()
}

var reUpdateRepo = regexp.MustCompile(`^[a-zA-Z0-9._-]+/[a-zA-Z0-9._-]+$`)

const (
	updateLogMaxBytes   = 64 * 1024
	updateStaleDuration = 600 // 10 minutes
)

type systemUpdateState struct {
	ID         string `json:"id"`
	Mode       string `json:"mode"`
	Status     string `json:"status"`
	Target     string `json:"target"`
	StartedAt  int64  `json:"started_at"`
	FinishedAt int64  `json:"finished_at"`
}

func (s *Server) updateStatePath() string {
	return filepath.Join(s.st.DataDir, "panel-update.state")
}

func (s *Server) updateLogPath() string {
	return filepath.Join(s.st.DataDir, "panel-update.log")
}

func (s *Server) updateRunnerPath() string {
	return filepath.Join(s.st.DataDir, "panel-update-runner.sh")
}

func writeFileAtomic0600(path string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (s *Server) writeUpdateState(st systemUpdateState) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return writeFileAtomic0600(s.updateStatePath(), b, 0o600)
}

func (s *Server) readUpdateState() (systemUpdateState, bool) {
	var st systemUpdateState
	b, err := os.ReadFile(s.updateStatePath())
	if err != nil {
		return st, false
	}
	if err := json.Unmarshal(b, &st); err != nil || st.Status == "" {
		return st, false
	}
	return st, true
}

func (s *Server) writeUpdateLog(text string) {
	_ = os.MkdirAll(s.st.DataDir, 0o700)
	_ = os.WriteFile(s.updateLogPath(), []byte(text), 0o600)
}

func (s *Server) appendUpdateLog(line string) {
	_ = os.MkdirAll(s.st.DataDir, 0o700)
	f, err := os.OpenFile(s.updateLogPath(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.WriteString(line)
}

func normalizeUpdateLogCR(raw string) string {
	if raw == "" {
		return ""
	}
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	lines := strings.Split(raw, "\n")
	for i, line := range lines {
		if idx := strings.LastIndexByte(line, '\r'); idx >= 0 {
			lines[i] = line[idx+1:]
		}
	}
	out := strings.Join(lines, "\n")
	if len(out) > updateLogMaxBytes {
		start := len(out) - updateLogMaxBytes
		for start < len(out) && !utf8.RuneStart(out[start]) {
			start++
		}
		out = "...[truncated earlier logs]...\n" + out[start:]
	}
	return out
}

func inferUpdateProgress(status, logText string) (int, string) {
	switch status {
	case "idle":
		return 0, ""
	case "done":
		return 100, "更新完成"
	case "failed":
		if strings.Contains(logText, "Rolling back") {
			return 100, "更新失败，已自动回滚"
		}
		return 100, "更新失败"
	case "running":
		switch {
		case strings.Contains(logText, "Updated successfully") || strings.Contains(logText, "panel-server restarted"):
			return 96, "正在完成收尾..."
		case strings.Contains(logText, "Syncing panel-agent"):
			return 88, "正在同步 Agent 与辅助脚本..."
		case strings.Contains(logText, "Starting updated panel-server") || strings.Contains(logText, "health check") || strings.Contains(logText, "restarting"):
			return 78, "正在重启服务并进行健康检查..."
		case strings.Contains(logText, "Stopping panel-server") || strings.Contains(logText, "backing up database") || strings.Contains(logText, "Backed up panel.db"):
			return 62, "正在备份数据库并替换程序..."
		case strings.Contains(logText, "Verifying SHA-256") || strings.Contains(logText, "verified ELF"):
			return 48, "正在校验 SHA-256 与二进制格式..."
		case strings.Contains(logText, "Downloading update"):
			return 28, "正在下载最新二进制包..."
		default:
			return 12, "正在初始化更新任务..."
		}
	default:
		return 0, ""
	}
}

func renderUpdateStateJSONTemplate(st systemUpdateState, finalStatus string) string {
	tmp := st
	tmp.Status = finalStatus
	tmp.FinishedAt = -999999999
	b, _ := json.Marshal(tmp)
	return strings.Replace(string(b), "-999999999", "__FIN__", 1)
}

func shellQuoteSingle(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func (s *Server) handleSystemUpdateStatus(w http.ResponseWriter, r *http.Request) {
	if p, ok := auth.GetPrincipal(r); (ok && p.IsViewer()) || strings.EqualFold(r.Header.Get("X-Panel-Role"), "viewer") {
		auth.WriteJSON(w, http.StatusForbidden, 40304, nil, "read-only role does not permit viewing update status")
		return
	}
	st, ok := s.readUpdateState()
	if !ok {
		auth.WriteJSON(w, 200, 0, map[string]any{
			"id":          "",
			"mode":        "",
			"status":      "idle",
			"target":      "",
			"progress":    0,
			"stage":       "",
			"log":         "",
			"version":     version.Version,
			"build_time":  version.BuildTime,
			"started_at":  0,
			"finished_at": 0,
		}, "ok")
		return
	}
	logBytes, _ := os.ReadFile(s.updateLogPath())
	logText := normalizeUpdateLogCR(string(logBytes))
	if st.Status == "running" && st.StartedAt > 0 && time.Now().Unix()-st.StartedAt > updateStaleDuration {
		st.Status = "failed"
		st.FinishedAt = time.Now().Unix()
		_ = s.writeUpdateState(st)
		if !strings.Contains(logText, "timed out") {
			logText += "\n[Panel] Update task timed out or exited unexpectedly.\n"
		}
	}
	progress, stage := inferUpdateProgress(st.Status, logText)
	auth.WriteJSON(w, 200, 0, map[string]any{
		"id":          st.ID,
		"mode":        st.Mode,
		"status":      st.Status,
		"target":      st.Target,
		"progress":    progress,
		"stage":       stage,
		"log":         logText,
		"version":     version.Version,
		"build_time":  version.BuildTime,
		"started_at":  st.StartedAt,
		"finished_at": st.FinishedAt,
	}, "ok")
}

func (s *Server) handleSystemUpdate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		URL  string `json:"url"`
		Repo string `json:"repo"`
	}
	_ = decodeBody(r, &req)
	uURL := strings.TrimSpace(req.URL)
	uRepo := strings.TrimSpace(req.Repo)
	if uRepo == "" {
		uRepo = strings.TrimSpace(s.st.GetSetting("update_repo"))
	}
	if uRepo == "" {
		uRepo = version.DefaultRepo
	}
	if !reUpdateRepo.MatchString(uRepo) {
		auth.WriteJSON(w, 400, 40001, nil, "invalid update repository format (expected owner/repo)")
		return
	}
	if uURL != "" {
		parsed, uerr := url.Parse(uURL)
		if uerr != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || strings.ContainsAny(uURL, " \t\r\n;|&$`<>\"'\\") {
			auth.WriteJSON(w, 400, 40001, nil, "invalid update URL")
			return
		}
	}
	if !auth.RequireConfirm(w, r) {
		return
	}
	_ = s.st.SetSetting("update_url", uURL, false)
	_ = s.st.SetSetting("update_repo", uRepo, false)

	updID := "upd_" + vault.RandomHex(6)
	target := uRepo
	if uURL != "" {
		target = uURL
	}
	now := time.Now().Unix()
	st := systemUpdateState{
		ID:        updID,
		Mode:      "online",
		Status:    "running",
		Target:    target,
		StartedAt: now,
	}
	_ = s.writeUpdateState(st)
	s.writeUpdateLog(fmt.Sprintf("[%s] Starting online update (%s) from %s\n", time.Now().Format(time.RFC3339), updID, target))

	if runtime.GOOS != "linux" {
		s.appendUpdateLog("[win-mock] Downloading update...\n[win-mock] Verifying SHA-256 checksum...\n[win-mock] Updated successfully -> " + version.Version + "\n")
		st.Status = "done"
		st.FinishedAt = time.Now().Unix()
		_ = s.writeUpdateState(st)
		auth.WriteJSON(w, 200, 0, map[string]string{"id": updID, "message": "[win-mock] update scheduled from " + uRepo}, "ok")
		return
	}

	var flagArg string
	if uURL != "" {
		flagArg = "--url " + shellQuoteSingle(uURL)
	} else {
		flagArg = "--repo " + shellQuoteSingle(uRepo)
	}
	doneJSON := renderUpdateStateJSONTemplate(st, "done")
	failedJSON := renderUpdateStateJSONTemplate(st, "failed")
	runnerScript := fmt.Sprintf(`#!/usr/bin/env bash
set -o pipefail
LOG_FILE=%s
STATE_FILE=%s
DONE_TMPL=%s
FAIL_TMPL=%s
exec >>"$LOG_FILE" 2>&1
umask 077
write_state() {
  local tmpl="$1"
  local fin
  fin="$(date +%%s)"
  printf '%%s\n' "${tmpl/__FIN__/$fin}" > "${STATE_FILE}.tmp" && mv -f "${STATE_FILE}.tmp" "$STATE_FILE"
}
sleep 1
if [ -x /opt/panel/update.sh ]; then
  bash /opt/panel/update.sh %s
else
  curl -fsSL https://raw.githubusercontent.com/%s/main/scripts/update.sh | bash -s -- %s
fi
rc=$?
if [ "$rc" -eq 0 ]; then
  write_state "$DONE_TMPL"
else
  echo "[Panel] Update exited with status ${rc}"
  write_state "$FAIL_TMPL"
fi
exit "$rc"
`,
		shellQuoteSingle(s.updateLogPath()),
		shellQuoteSingle(s.updateStatePath()),
		shellQuoteSingle(doneJSON),
		shellQuoteSingle(failedJSON),
		flagArg,
		uRepo,
		flagArg,
	)
	runnerPath := s.updateRunnerPath()
	if err := writeFileAtomic0600(runnerPath, []byte(runnerScript), 0o700); err != nil {
		st.Status = "failed"
		st.FinishedAt = time.Now().Unix()
		_ = s.writeUpdateState(st)
		s.appendUpdateLog("[Panel] Failed to write runner script: " + err.Error() + "\n")
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	if err := runDetachedUnit("panel-update", "bash "+shellQuoteSingle(runnerPath)); err != nil {
		st.Status = "failed"
		st.FinishedAt = time.Now().Unix()
		_ = s.writeUpdateState(st)
		s.appendUpdateLog("[Panel] Failed to launch update runner: " + err.Error() + "\n")
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, map[string]string{"id": updID, "message": "正在后台拉取更新并平滑重启，请查看下方实时日志"}, "ok")
}

func (s *Server) handleSystemUpdateUpload(w http.ResponseWriter, r *http.Request) {
	if !auth.RequireConfirm(w, r) {
		return
	}
	if err := r.ParseMultipartForm(128 << 20); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	f, fh, err := r.FormFile("binary")
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	defer f.Close()

	updID := "upd_" + vault.RandomHex(6)
	target := "offline-upload"
	if fh != nil && strings.TrimSpace(fh.Filename) != "" {
		target = filepath.Base(fh.Filename)
	}
	st := systemUpdateState{
		ID:        updID,
		Mode:      "offline",
		Status:    "running",
		Target:    target,
		StartedAt: time.Now().Unix(),
	}
	_ = s.writeUpdateState(st)
	s.writeUpdateLog(fmt.Sprintf("[%s] Starting offline binary update (%s): %s\n", time.Now().Format(time.RFC3339), updID, target))

	raw, err := io.ReadAll(io.LimitReader(f, 128<<20))
	if err != nil {
		st.Status = "failed"
		st.FinishedAt = time.Now().Unix()
		_ = s.writeUpdateState(st)
		s.appendUpdateLog("[Panel] Failed reading uploaded file: " + err.Error() + "\n")
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	s.appendUpdateLog(fmt.Sprintf("[Panel] Received upload (%d bytes)\n", len(raw)))
	if len(raw) >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
		s.appendUpdateLog("[Panel] Decompressing gzip payload...\n")
		gz, gerr := gzip.NewReader(bytes.NewReader(raw))
		if gerr != nil {
			st.Status = "failed"
			st.FinishedAt = time.Now().Unix()
			_ = s.writeUpdateState(st)
			s.appendUpdateLog("[Panel] Invalid gzip binary\n")
			auth.WriteJSON(w, 400, 40001, nil, "invalid gzip binary")
			return
		}
		raw, err = io.ReadAll(io.LimitReader(gz, 128<<20))
		_ = gz.Close()
		if err != nil {
			st.Status = "failed"
			st.FinishedAt = time.Now().Unix()
			_ = s.writeUpdateState(st)
			s.appendUpdateLog("[Panel] Gzip decompression failed: " + err.Error() + "\n")
			auth.WriteJSON(w, 400, 40001, nil, err.Error())
			return
		}
	}
	if runtime.GOOS == "linux" && (len(raw) < 4 || raw[0] != 0x7f || raw[1] != 'E' || raw[2] != 'L' || raw[3] != 'F') {
		st.Status = "failed"
		st.FinishedAt = time.Now().Unix()
		_ = s.writeUpdateState(st)
		s.appendUpdateLog("[Panel] Uploaded file is not a valid Linux ELF binary\n")
		auth.WriteJSON(w, 400, 40001, nil, "uploaded file is not a valid Linux ELF binary")
		return
	}
	s.appendUpdateLog(fmt.Sprintf("[Panel] verified ELF binary (%d bytes)\n", len(raw)))

	if runtime.GOOS != "linux" {
		s.appendUpdateLog("[win-mock] Backed up panel.db\n[win-mock] Updated successfully -> " + version.Version + "\n")
		st.Status = "done"
		st.FinishedAt = time.Now().Unix()
		_ = s.writeUpdateState(st)
		auth.WriteJSON(w, 200, 0, map[string]string{"id": updID, "message": fmt.Sprintf("[win-mock] accepted %d bytes", len(raw))}, "ok")
		return
	}

	bakDB := filepath.Join(s.st.DataDir, "backups", fmt.Sprintf("pre-update-%d.db", time.Now().Unix()))
	_ = os.MkdirAll(filepath.Dir(bakDB), 0o700)
	if serr := s.st.SafeBackup(bakDB); serr == nil {
		s.appendUpdateLog("[Panel] Backed up panel.db -> " + filepath.Base(bakDB) + "\n")
	} else if dbBytes, derr := os.ReadFile(filepath.Join(s.st.DataDir, "panel.db")); derr == nil {
		if werr := os.WriteFile(bakDB, dbBytes, 0o600); werr == nil {
			s.appendUpdateLog("[Panel] Backed up panel.db -> " + filepath.Base(bakDB) + "\n")
		}
	}
	if err := os.WriteFile("/opt/panel/panel-server.new", raw, 0o755); err != nil {
		st.Status = "failed"
		st.FinishedAt = time.Now().Unix()
		_ = s.writeUpdateState(st)
		s.appendUpdateLog("[Panel] Failed writing new binary: " + err.Error() + "\n")
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	if cur, cerr := os.ReadFile("/opt/panel/panel-server"); cerr == nil {
		_ = os.WriteFile("/opt/panel/panel-server.bak", cur, 0o755)
	}
	if rerr := os.Rename("/opt/panel/panel-server.new", "/opt/panel/panel-server"); rerr != nil {
		st.Status = "failed"
		st.FinishedAt = time.Now().Unix()
		_ = s.writeUpdateState(st)
		s.appendUpdateLog("[Panel] Failed replacing binary: " + rerr.Error() + "\n")
		auth.WriteJSON(w, 500, 50001, nil, rerr.Error())
		return
	}
	s.appendUpdateLog("[Panel] Replaced /opt/panel/panel-server; restarting panel-server...\n")

	doneJSON := renderUpdateStateJSONTemplate(st, "done")
	failedJSON := renderUpdateStateJSONTemplate(st, "failed")
	runnerScript := fmt.Sprintf(`#!/usr/bin/env bash
set -o pipefail
LOG_FILE=%s
STATE_FILE=%s
DONE_TMPL=%s
FAIL_TMPL=%s
exec >>"$LOG_FILE" 2>&1
umask 077
write_state() {
  local tmpl="$1"
  local fin
  fin="$(date +%%s)"
  printf '%%s\n' "${tmpl/__FIN__/$fin}" > "${STATE_FILE}.tmp" && mv -f "${STATE_FILE}.tmp" "$STATE_FILE"
}
sleep 1
echo "[Panel] Starting updated panel-server & running health check..."
systemctl restart panel-server
sleep 1
if systemctl is-active --quiet panel-server; then
  echo "[Panel] panel-server restarted successfully -> $(/usr/local/bin/panel version 2>/dev/null || echo ok)"
  write_state "$DONE_TMPL"
  exit 0
fi
echo "[Panel] panel-server failed to restart after offline binary upload"
write_state "$FAIL_TMPL"
exit 1
`,
		shellQuoteSingle(s.updateLogPath()),
		shellQuoteSingle(s.updateStatePath()),
		shellQuoteSingle(doneJSON),
		shellQuoteSingle(failedJSON),
	)
	runnerPath := s.updateRunnerPath()
	_ = writeFileAtomic0600(runnerPath, []byte(runnerScript), 0o700)
	_ = runDetachedUnit("panel-restart", "bash "+shellQuoteSingle(runnerPath))
	auth.WriteJSON(w, 200, 0, map[string]string{"id": updID, "message": "离线安装包已校验写入，panel-server 正在重启"}, "ok")
}

func (s *Server) handleSystemUninstall(w http.ResponseWriter, r *http.Request) {
	if !auth.RequireConfirm(w, r) {
		return
	}
	var req struct {
		ConfirmText string `json:"confirm_text"`
		KeepData    bool   `json:"keep_data"`
	}
	if err := decodeBody(r, &req); err != nil || req.ConfirmText != "UNINSTALL" {
		auth.WriteJSON(w, 400, 40001, nil, "must pass confirm_text=UNINSTALL")
		return
	}
	if runtime.GOOS != "linux" {
		auth.WriteJSON(w, 200, 0, map[string]string{"message": "[win-mock] uninstall confirmed (no host files deleted on Windows)"}, "ok")
		return
	}
	keepFlag := ""
	cleanCmd := "rm -rf /opt/panel"
	if req.KeepData {
		keepFlag = " --keep-data"
		cleanCmd = "rm -f /opt/panel/panel-server /opt/panel/panel-server.bak /opt/panel/panel-agent /opt/panel/*.sh"
	}
	shellCmd := fmt.Sprintf(`sleep 1
if [ -x /opt/panel/uninstall.sh ]; then
  bash /opt/panel/uninstall.sh --yes%s
else
  systemctl disable --now panel-server panel-agent 2>/dev/null || true
  rm -f /etc/systemd/system/panel-server.service /etc/systemd/system/panel-agent.service
  systemctl daemon-reload 2>/dev/null || true
  nft delete table inet panel_fw 2>/dev/null || true
  rm -f /usr/local/bin/panel
  %s
fi`, keepFlag, cleanCmd)
	if err := runDetachedUnit("panel-uninstall", shellCmd); err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, map[string]string{"message": "一键卸载指令已触发，面板服务即将在 1 秒后停止并清理"}, "ok")
}

func (s *Server) handleListIPBlacklist(w http.ResponseWriter, r *http.Request) {
	list, err := s.authSvc.ListBlacklist()
	if err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, list, "ok")
}

func (s *Server) handleBanIP(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IP     string `json:"ip"`
		Reason string `json:"reason"`
		Hours  int    `json:"hours"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if err := s.authSvc.BanIP(req.IP, req.Reason, req.Hours); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleUnbanIP(w http.ResponseWriter, r *http.Request) {
	_ = s.authSvc.UnbanIP(r.PathValue("ip"))
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleClearIPBlacklist(w http.ResponseWriter, r *http.Request) {
	if !auth.RequireConfirm(w, r) {
		return
	}
	_ = s.authSvc.ClearBlacklist()
	auth.WriteJSON(w, 200, 0, nil, "ok")
}
