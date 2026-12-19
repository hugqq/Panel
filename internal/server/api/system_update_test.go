package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"panel/internal/agentcore/hostsys"
	"panel/internal/auth"
	"panel/internal/provider"
	"panel/internal/store"
	"panel/internal/vault"
)

func TestInferUpdateProgress(t *testing.T) {
	cases := []struct {
		name     string
		status   string
		log      string
		wantPct  int
		wantSub  string
	}{
		{name: "idle", status: "idle", log: "", wantPct: 0, wantSub: ""},
		{name: "done", status: "done", log: "", wantPct: 100, wantSub: "更新完成"},
		{name: "failed_plain", status: "failed", log: "boom", wantPct: 100, wantSub: "更新失败"},
		{name: "failed_rollback", status: "failed", log: "[Panel] Health check failed! Rolling back to previous binary", wantPct: 100, wantSub: "已自动回滚"},
		{name: "running_init", status: "running", log: "starting...", wantPct: 12, wantSub: "初始化"},
		{name: "running_download", status: "running", log: "[Panel] Downloading update from https://example.com", wantPct: 28, wantSub: "下载"},
		{name: "running_verify", status: "running", log: "[Panel] Downloading update...\n[Panel] Verifying SHA-256 checksum...", wantPct: 48, wantSub: "SHA-256"},
		{name: "running_elf", status: "running", log: "[Panel] verified ELF binary (1024 bytes)", wantPct: 48, wantSub: "SHA-256"},
		{name: "running_stop_backup", status: "running", log: "[Panel] Stopping panel-server & backing up database...", wantPct: 62, wantSub: "备份数据库"},
		{name: "running_backed_up", status: "running", log: "[Panel] Backed up panel.db -> pre-update.db", wantPct: 62, wantSub: "备份数据库"},
		{name: "running_restart", status: "running", log: "[Panel] Starting updated panel-server & running health check...", wantPct: 78, wantSub: "重启服务"},
		{name: "running_sync", status: "running", log: "[Panel] Syncing panel-agent binaries & helper scripts...", wantPct: 88, wantSub: "Agent"},
		{name: "running_finish", status: "running", log: "[Panel] Updated successfully -> v1.0.0", wantPct: 96, wantSub: "收尾"},
		{name: "running_offline_restarted", status: "running", log: "[Panel] panel-server restarted successfully -> v1.0.0", wantPct: 96, wantSub: "收尾"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pct, stage := inferUpdateProgress(tc.status, tc.log)
			if pct != tc.wantPct {
				t.Fatalf("status=%s log=%q: got pct=%d, want %d", tc.status, tc.log, pct, tc.wantPct)
			}
			if tc.wantSub != "" && !strings.Contains(stage, tc.wantSub) {
				t.Fatalf("status=%s log=%q: got stage=%q, want substring %q", tc.status, tc.log, stage, tc.wantSub)
			}
			if tc.wantSub == "" && stage != "" {
				t.Fatalf("status=%s: got stage=%q, want empty", tc.status, stage)
			}
		})
	}
}

func TestNormalizeUpdateLogCR(t *testing.T) {
	if got := normalizeUpdateLogCR("10%\r50%\r100%\n"); got != "100%\n" {
		t.Fatalf("got %q, want %q", got, "100%\n")
	}
	if got := normalizeUpdateLogCR("line1\r\nline2\r\n"); got != "line1\nline2\n" {
		t.Fatalf("crlf got %q", got)
	}
	big := strings.Repeat("中", 30000) // ~90 KiB, multi-byte UTF-8
	trunc := normalizeUpdateLogCR(big)
	if !strings.HasPrefix(trunc, "...[truncated earlier logs]...\n") {
		t.Fatalf("expected truncation prefix, got %q", trunc[:min(40, len(trunc))])
	}
	if !utf8.ValidString(trunc) {
		t.Fatalf("truncated log is not valid UTF-8")
	}
}

func TestSystemUpdateStatusEndpointAndRBAC(t *testing.T) {
	hostsys.ForceMock = true
	defer func() { hostsys.ForceMock = false }()

	t.Setenv("PANEL_INIT_PASS", "UpdPass123!")
	dir := t.TempDir()
	v, err := vault.LoadOrInit(dir)
	if err != nil {
		t.Fatalf("vault init: %v", err)
	}
	st, err := store.Open(dir, v)
	if err != nil {
		t.Fatalf("store open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	srv := NewServer(st, provider.NewMock(dir))
	defer srv.Close()
	h := srv.Router(true)

	login := func(user, pass string) *http.Cookie {
		res, lerr := srv.authSvc.Login(user, pass, "127.0.0.1", "test")
		if lerr != nil {
			t.Fatalf("login %s: %v", user, lerr)
		}
		return &http.Cookie{Name: auth.SessionCookieName, Value: res.Token}
	}
	adminCookie := login("admin", "UpdPass123!")

	// Seed a viewer user via API
	createBody, _ := json.Marshal(map[string]string{
		"username": "viewer_upd",
		"password": "ViewerPass123!",
		"role":     "viewer",
	})
	createReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/users", bytes.NewReader(createBody))
	createReq.Header.Set("Content-Type", "application/json")
	createReq.Header.Set("X-Confirm-Action", "true")
	createReq.AddCookie(adminCookie)
	createRR := httptest.NewRecorder()
	h.ServeHTTP(createRR, createReq)
	if createRR.Code != http.StatusOK {
		t.Fatalf("create viewer: %d %s", createRR.Code, createRR.Body.String())
	}
	viewerCookie := login("viewer_upd", "ViewerPass123!")

	doGet := func(cookie *http.Cookie) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/system/update/status", nil)
		req.AddCookie(cookie)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}

	// Admin gets idle when no state file exists
	rr := doGet(adminCookie)
	if rr.Code != http.StatusOK {
		t.Fatalf("admin idle status code=%d body=%s", rr.Code, rr.Body.String())
	}
	var env struct {
		Code int `json:"code"`
		Data struct {
			Status   string `json:"status"`
			Progress int    `json:"progress"`
			Log      string `json:"log"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode idle: %v", err)
	}
	if env.Code != 0 || env.Data.Status != "idle" || env.Data.Progress != 0 {
		t.Fatalf("unexpected idle envelope: %+v", env)
	}

	// Viewer is denied with 403 / 40304
	rrV := doGet(viewerCookie)
	if rrV.Code != http.StatusForbidden {
		t.Fatalf("viewer status code=%d body=%s, want 403", rrV.Code, rrV.Body.String())
	}
	var envV struct {
		Code int `json:"code"`
	}
	_ = json.Unmarshal(rrV.Body.Bytes(), &envV)
	if envV.Code != 40304 {
		t.Fatalf("viewer code=%d, want 40304", envV.Code)
	}

	// Running state with milestone log is parsed and returned with normalized CR
	stateBytes, _ := json.Marshal(systemUpdateState{
		ID:        "upd_test123",
		Mode:      "online",
		Status:    "running",
		Target:    "hugqq/Panel",
		StartedAt: time.Now().Unix(),
	})
	if err := os.WriteFile(filepath.Join(dir, "panel-update.state"), stateBytes, 0o600); err != nil {
		t.Fatalf("write state: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "panel-update.log"), []byte("[Panel] Downloading update...\n10%\r50%\r[Panel] Verifying SHA-256 checksum...\n"), 0o600); err != nil {
		t.Fatalf("write log: %v", err)
	}
	rrR := doGet(adminCookie)
	if rrR.Code != http.StatusOK {
		t.Fatalf("admin running status code=%d body=%s", rrR.Code, rrR.Body.String())
	}
	var envR struct {
		Data struct {
			Status   string `json:"status"`
			Progress int    `json:"progress"`
			Stage    string `json:"stage"`
			Log      string `json:"log"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rrR.Body.Bytes(), &envR); err != nil {
		t.Fatalf("decode running: %v", err)
	}
	if envR.Data.Status != "running" || envR.Data.Progress != 48 || strings.Contains(envR.Data.Log, "10%") {
		t.Fatalf("unexpected running response: %+v", envR.Data)
	}
}
