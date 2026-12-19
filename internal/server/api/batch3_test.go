package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"panel/internal/agentcore/hostsys"
	"panel/internal/auth"
	"panel/internal/provider"
	"panel/internal/store"
	"panel/internal/vault"
)

func TestBatch3HostFeaturesAndRBAC(t *testing.T) {
	hostsys.ForceMock = true
	defer func() { hostsys.ForceMock = false }()

	t.Setenv("PANEL_INIT_PASS", "Batch3Pass123!")
	dir := t.TempDir()
	v, err := vault.LoadOrInit(dir)
	if err != nil {
		t.Fatalf("vault init: %v", err)
	}
	st, err := store.Open(dir, v)
	if err != nil {
		t.Fatalf("store open: %v", err)
	}
	defer st.Close()

	srv := NewServer(st, provider.NewMock(dir))
	defer srv.Close()
	h := srv.Router(true)

	adminLogin, err := srv.authSvc.Login("admin", "Batch3Pass123!", "127.0.0.1", "test")
	if err != nil {
		t.Fatalf("admin login: %v", err)
	}
	adminCookie := &http.Cookie{Name: auth.SessionCookieName, Value: adminLogin.Token}

	doReq := func(method, path string, cookie *http.Cookie, body any, confirm bool) *httptest.ResponseRecorder {
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, rdr)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if cookie != nil {
			req.AddCookie(cookie)
		}
		if confirm {
			req.Header.Set("X-Confirm-Action", "true")
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}

	if rr := doReq(http.MethodPost, "/api/v1/auth/users", adminCookie, map[string]string{
		"username": "viewer3",
		"password": "ViewerPass123!",
		"role":     "viewer",
	}, false); rr.Code != http.StatusOK {
		t.Fatalf("create viewer3: %d %s", rr.Code, rr.Body.String())
	}
	viewerLogin, err := srv.authSvc.Login("viewer3", "ViewerPass123!", "127.0.0.1", "test")
	if err != nil {
		t.Fatalf("viewer login: %v", err)
	}
	viewerCookie := &http.Cookie{Name: auth.SessionCookieName, Value: viewerLogin.Token}

	// 1. Viewer RBAC checks
	for _, p := range []string{"/api/v1/host/packages", "/api/v1/host/users", "/api/v1/host/logs"} {
		if rr := doReq(http.MethodGet, p, viewerCookie, nil, false); rr.Code != http.StatusForbidden {
			t.Fatalf("expected viewer 403 on %s, got %d", p, rr.Code)
		}
	}

	// 2. Packages list, validation, confirm guard, install task
	rr := doReq(http.MethodGet, "/api/v1/host/packages?mode=upgradable", adminCookie, nil, false)
	if rr.Code != http.StatusOK {
		t.Fatalf("packages list: %d %s", rr.Code, rr.Body.String())
	}
	var pkgResp apiResp[hostsys.PackageListResp]
	_ = json.Unmarshal(rr.Body.Bytes(), &pkgResp)
	if len(pkgResp.Data.Items) == 0 {
		t.Fatal("expected mock upgradable packages")
	}
	if rr := doReq(http.MethodGet, "/api/v1/host/packages?mode=search&q=curl;id", adminCookie, nil, false); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid search query, got %d", rr.Code)
	}
	if rr := doReq(http.MethodPost, "/api/v1/host/packages/action", adminCookie, map[string]string{
		"action":  "remove",
		"package": "curl",
	}, false); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when removing without X-Confirm-Action, got %d", rr.Code)
	}
	rr = doReq(http.MethodPost, "/api/v1/host/packages/action", adminCookie, map[string]string{
		"action":  "install",
		"package": "htop",
	}, false)
	if rr.Code != http.StatusOK {
		t.Fatalf("install htop: %d %s", rr.Code, rr.Body.String())
	}
	var tskResp apiResp[struct {
		ID string `json:"id"`
	}]
	_ = json.Unmarshal(rr.Body.Bytes(), &tskResp)
	if !strings.HasPrefix(tskResp.Data.ID, "tsk_") {
		t.Fatalf("expected tsk_ id, got %q", tskResp.Data.ID)
	}

	// 3. Users & Groups CRUD + protection
	rr = doReq(http.MethodGet, "/api/v1/host/users", adminCookie, nil, false)
	if rr.Code != http.StatusOK {
		t.Fatalf("list users: %d %s", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), `"root"`) {
		t.Fatalf("expected root in users overview: %s", rr.Body.String())
	}
	if rr := doReq(http.MethodPost, "/api/v1/host/users", adminCookie, map[string]any{
		"username": "Bad!User",
	}, false); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid username, got %d", rr.Code)
	}
	if rr := doReq(http.MethodPost, "/api/v1/host/users", adminCookie, map[string]any{
		"username": "deploy",
		"password": "DeployPass123!",
		"shell":    "/bin/bash",
		"sudo":     true,
	}, false); rr.Code != http.StatusOK {
		t.Fatalf("create deploy: %d %s", rr.Code, rr.Body.String())
	}
	sudoFalse := false
	if rr := doReq(http.MethodPut, "/api/v1/host/users/deploy", adminCookie, map[string]any{
		"shell": "/bin/sh",
		"sudo":  sudoFalse,
	}, false); rr.Code != http.StatusOK {
		t.Fatalf("update deploy: %d %s", rr.Code, rr.Body.String())
	}
	if rr := doReq(http.MethodDelete, "/api/v1/host/users/root", adminCookie, nil, true); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 deleting root, got %d", rr.Code)
	}
	if rr := doReq(http.MethodDelete, "/api/v1/host/users/deploy", adminCookie, nil, true); rr.Code != http.StatusOK {
		t.Fatalf("delete deploy: %d %s", rr.Code, rr.Body.String())
	}

	// 4. Log Center list, read, grep & traversal guard
	rr = doReq(http.MethodGet, "/api/v1/host/logs", adminCookie, nil, false)
	if rr.Code != http.StatusOK {
		t.Fatalf("list logs: %d %s", rr.Code, rr.Body.String())
	}
	var logListResp apiResp[[]hostsys.LogFileEntry]
	_ = json.Unmarshal(rr.Body.Bytes(), &logListResp)
	syslogPath := ""
	hasPanelCmd := false
	for _, lf := range logListResp.Data {
		if lf.Path == "cmd:panel" {
			hasPanelCmd = true
		}
		if lf.Name == "syslog" {
			syslogPath = lf.Path
		}
	}
	if !hasPanelCmd || syslogPath == "" {
		t.Fatalf("expected cmd:panel and syslog in log list: %+v", logListResp.Data)
	}
	rr = doReq(http.MethodGet, "/api/v1/host/logs/read?path="+syslogPath+"&grep=BBR", adminCookie, nil, false)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "BBR") {
		t.Fatalf("read syslog with grep: %d %s", rr.Code, rr.Body.String())
	}
	if rr := doReq(http.MethodGet, "/api/v1/host/logs/read?path=../../../etc/passwd", adminCookie, nil, false); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on path traversal, got %d", rr.Code)
	}
}
