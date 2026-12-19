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

	"panel/internal/auth"
	"panel/internal/server/proxyhttp"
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

func shellQuoteSingle(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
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

	if runtime.GOOS != "linux" {
		auth.WriteJSON(w, 200, 0, map[string]string{"message": "[win-mock] update scheduled from " + uRepo}, "ok")
		return
	}

	var flagArg string
	if uURL != "" {
		flagArg = "--url " + shellQuoteSingle(uURL)
	} else {
		flagArg = "--repo " + shellQuoteSingle(uRepo)
	}
	shellCmd := fmt.Sprintf("sleep 1; if [ -x /opt/panel/update.sh ]; then bash /opt/panel/update.sh %s; else curl -fsSL https://raw.githubusercontent.com/%s/main/scripts/update.sh | bash -s -- %s; fi",
		flagArg, uRepo, flagArg)
	if err := runDetachedUnit("panel-update", shellCmd); err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, map[string]string{"message": "正在后台拉取更新并平滑重启，请约 8 秒后刷新页面"}, "ok")
}

func (s *Server) handleSystemUpdateUpload(w http.ResponseWriter, r *http.Request) {
	if !auth.RequireConfirm(w, r) {
		return
	}
	if err := r.ParseMultipartForm(128 << 20); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	f, _, err := r.FormFile("binary")
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	defer f.Close()

	raw, err := io.ReadAll(io.LimitReader(f, 128<<20))
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if len(raw) >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
		gz, gerr := gzip.NewReader(bytes.NewReader(raw))
		if gerr != nil {
			auth.WriteJSON(w, 400, 40001, nil, "invalid gzip binary")
			return
		}
		raw, err = io.ReadAll(io.LimitReader(gz, 128<<20))
		_ = gz.Close()
		if err != nil {
			auth.WriteJSON(w, 400, 40001, nil, err.Error())
			return
		}
	}
	if runtime.GOOS == "linux" && (len(raw) < 4 || raw[0] != 0x7f || raw[1] != 'E' || raw[2] != 'L' || raw[3] != 'F') {
		auth.WriteJSON(w, 400, 40001, nil, "uploaded file is not a valid Linux ELF binary")
		return
	}
	if runtime.GOOS != "linux" {
		auth.WriteJSON(w, 200, 0, map[string]string{"message": fmt.Sprintf("[win-mock] accepted %d bytes", len(raw))}, "ok")
		return
	}
	bakDB := filepath.Join(s.st.DataDir, "backups", fmt.Sprintf("pre-update-%d.db", time.Now().Unix()))
	_ = os.MkdirAll(filepath.Dir(bakDB), 0o700)
	if dbBytes, derr := os.ReadFile(filepath.Join(s.st.DataDir, "panel.db")); derr == nil {
		_ = os.WriteFile(bakDB, dbBytes, 0o600)
	}
	_ = os.WriteFile("/opt/panel/panel-server.new", raw, 0o755)
	if cur, cerr := os.ReadFile("/opt/panel/panel-server"); cerr == nil {
		_ = os.WriteFile("/opt/panel/panel-server.bak", cur, 0o755)
	}
	if rerr := os.Rename("/opt/panel/panel-server.new", "/opt/panel/panel-server"); rerr != nil {
		auth.WriteJSON(w, 500, 50001, nil, rerr.Error())
		return
	}
	_ = runDetachedUnit("panel-restart", "sleep 1 && systemctl restart panel-server")
	auth.WriteJSON(w, 200, 0, map[string]string{"message": "离线安装包已校验写入，panel-server 正在重启"}, "ok")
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
