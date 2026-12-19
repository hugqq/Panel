package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"panel/internal/auth"
	"panel/internal/provider"
	"panel/internal/store"
	"panel/internal/vault"
)

func TestPhase2And3HardeningRegressions(t *testing.T) {
	t.Setenv("PANEL_INIT_PASS", "Phase23Pass123!")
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

	loginRes, err := srv.authSvc.Login("admin", "Phase23Pass123!", "127.0.0.1", "test")
	if err != nil {
		t.Fatalf("admin login: %v", err)
	}
	adminCookie := &http.Cookie{Name: auth.SessionCookieName, Value: loginRes.Token}

	doReq := func(method, path string, body any, confirm bool) *httptest.ResponseRecorder {
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, rdr)
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(adminCookie)
		if confirm {
			req.Header.Set("X-Confirm-Action", "true")
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}

	// 1. validateDownloadURL: reject file://, metadata IP, loopback, whitespace
	for _, bad := range []string{
		"file:///etc/passwd",
		"http://169.254.169.254/latest/meta-data/",
		"http://127.0.0.1:8080/secret",
		"https://example.com/a b.tar.gz",
		"-o /tmp/pwn https://example.com/x",
	} {
		if err := validateDownloadURL(bad, false); err == nil {
			t.Fatalf("expected validateDownloadURL to reject %q", bad)
		}
	}
	if err := validateDownloadURL("https://github.com/octocat/Hello-World/archive/refs/heads/master.zip", false); err != nil {
		t.Fatalf("expected https URL allowed, got %v", err)
	}

	// 2. sync_docker_mirrors setting is accepted in handlePutSettings
	if rr := doReq(http.MethodPut, "/api/v1/settings", map[string]string{
		"network_region":      "global",
		"sync_docker_mirrors": "false",
	}, false); rr.Code != http.StatusOK {
		t.Fatalf("expected settings update with sync_docker_mirrors to succeed, got %d %s", rr.Code, rr.Body.String())
	}

	// 3. Uptime monitor rejects metadata host
	if rr := doReq(http.MethodPost, "/api/v1/monitors/uptime", map[string]any{
		"name":         "bad-meta",
		"monitor_type": "http",
		"target":       "http://169.254.169.254/latest/meta-data/",
	}, false); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected monitor metadata host 400, got %d %s", rr.Code, rr.Body.String())
	}

	// 4. AI provider rejects metadata host but permits local Ollama
	if rr := doReq(http.MethodPost, "/api/v1/ai/providers", map[string]any{
		"name":     "meta",
		"base_url": "http://169.254.169.254/v1",
		"model":    "gpt-4o",
	}, false); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected AI provider metadata host 400, got %d %s", rr.Code, rr.Body.String())
	}
	if rr := doReq(http.MethodPost, "/api/v1/ai/providers", map[string]any{
		"name":     "ollama",
		"base_url": "http://127.0.0.1:11434/v1",
		"model":    "llama3",
		"enabled":  true,
	}, false); rr.Code != http.StatusOK {
		t.Fatalf("expected local Ollama AI provider 200, got %d %s", rr.Code, rr.Body.String())
	}

	// 5. Stack delete requires X-Confirm-Action
	if rr := doReq(http.MethodDelete, "/api/v1/docker/stacks/nonexistent", nil, false); rr.Code != http.StatusForbidden {
		t.Fatalf("expected DELETE /docker/stacks/{id} without X-Confirm-Action to return 403, got %d %s", rr.Code, rr.Body.String())
	}

	// 6. Masked outbound_proxy round-trip must preserve stored credentials
	if rr := doReq(http.MethodPut, "/api/v1/settings", map[string]string{
		"outbound_proxy": "http://alice:s3cr3t@proxy.example.com:8080",
	}, false); rr.Code != http.StatusOK {
		t.Fatalf("save outbound_proxy: %d %s", rr.Code, rr.Body.String())
	}
	getRR := doReq(http.MethodGet, "/api/v1/settings", nil, false)
	var getEnv struct {
		Data map[string]string `json:"data"`
	}
	_ = json.Unmarshal(getRR.Body.Bytes(), &getEnv)
	maskedProxy := getEnv.Data["outbound_proxy"]
	if maskedProxy == "" || strings.Contains(maskedProxy, "s3cr3t") || strings.Contains(maskedProxy, "%E2%80%A2") {
		t.Fatalf("unexpected masked outbound_proxy: %q", maskedProxy)
	}
	if rr := doReq(http.MethodPut, "/api/v1/settings", map[string]string{
		"outbound_proxy": maskedProxy,
	}, false); rr.Code != http.StatusOK {
		t.Fatalf("re-save masked outbound_proxy: %d %s", rr.Code, rr.Body.String())
	}
	if got := st.GetSetting("outbound_proxy"); got != "http://alice:s3cr3t@proxy.example.com:8080" {
		t.Fatalf("masked round-trip overwrote stored proxy: got %q", got)
	}

	// 7. executeBackup must reject database/website/directory backups without target identifiers
	for _, tc := range []backupRunReq{
		{NodeID: "local", Category: "database"},
		{NodeID: "local", Category: "website"},
		{NodeID: "local", Category: "directory"},
	} {
		if err := srv.executeBackup(tc, nil); err == nil {
			t.Fatalf("expected executeBackup(%+v) to fail without target", tc)
		}
	}

	// 8. Node token rotation returns enroll_token and install_cmd
	nid, _, nerr := srv.hub.CreatePendingNode("rot-check", "203.0.113.11")
	if nerr != nil {
		t.Fatalf("CreatePendingNode: %v", nerr)
	}
	rotRR := doReq(http.MethodPost, "/api/v1/nodes/"+nid+"/rotate-token", nil, true)
	if rotRR.Code != http.StatusOK {
		t.Fatalf("rotate-token: %d %s", rotRR.Code, rotRR.Body.String())
	}
	var rotResp struct {
		Data struct {
			EnrollToken string `json:"enroll_token"`
			InstallCmd  string `json:"install_cmd"`
		} `json:"data"`
	}
	_ = json.Unmarshal(rotRR.Body.Bytes(), &rotResp)
	if rotResp.Data.EnrollToken == "" || rotResp.Data.InstallCmd == "" {
		t.Fatalf("expected non-empty enroll_token & install_cmd, got %+v", rotResp.Data)
	}

	// 9. GET /api/v1/docker/mirrors returns mirrors array
	mirRR := doReq(http.MethodGet, "/api/v1/docker/mirrors", nil, false)
	if mirRR.Code != http.StatusOK {
		t.Fatalf("docker/mirrors: %d %s", mirRR.Code, mirRR.Body.String())
	}

	// 10. isReadOnlySQL allows single SELECT / WITH CTE but blocks stacked statements and mutating CTEs
	for _, ro := range []string{
		"SELECT 1;",
		"-- comment\nSELECT ';' AS x;",
		"WITH t AS (SELECT 1 AS n) SELECT * FROM t;",
	} {
		if !isReadOnlySQL(ro) {
			t.Fatalf("expected isReadOnlySQL(%q) = true", ro)
		}
	}
	for _, rw := range []string{
		"SELECT 1; DROP TABLE users;",
		"WITH x AS (SELECT 1) DELETE FROM users;",
		"SELECT 1; --\nUPDATE users SET role='admin';",
	} {
		if isReadOnlySQL(rw) {
			t.Fatalf("expected isReadOnlySQL(%q) = false", rw)
		}
	}

	// 11. QueryAudits 'operation' includes both 'operation' and legacy 'ops' categories
	st.WriteAudit("u1", "admin", "operation", "local", "sites", "create", "s1", "127.0.0.1", "ua", 200, 1, "")
	st.WriteAudit("u1", "admin", "ops", "local", "tools", "diag", "ping", "127.0.0.1", "ua", 200, 1, "")
	if items, total, qerr := st.QueryAudits(store.AuditFilter{Category: "operation", Page: 1, PageSize: 20}); qerr != nil || total < 2 || len(items) < 2 {
		t.Fatalf("QueryAudits(operation): total=%d len=%d err=%v", total, len(items), qerr)
	}
}
