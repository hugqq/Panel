package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"panel/internal/agentcore/dbclient"
	"panel/internal/agentcore/hostsys"
	"panel/internal/auth"
	"panel/internal/provider"
	"panel/internal/store"
	"panel/internal/vault"
)

func TestDatabasePasswordRevealAndCharset(t *testing.T) {
	hostsys.ForceMock = true
	defer func() { hostsys.ForceMock = false }()

	t.Setenv("PANEL_INIT_PASS", "DbPwPass123!")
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
	doReq := func(method, path string, cookie *http.Cookie, body any) *httptest.ResponseRecorder {
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, rdr)
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(cookie)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}

	adminCookie := login("admin", "DbPwPass123!")
	if rr := doReq(http.MethodPost, "/api/v1/auth/users", adminCookie, map[string]string{
		"username": "dbviewer",
		"password": "ViewerPass123!",
		"role":     "viewer",
	}); rr.Code != http.StatusOK {
		t.Fatalf("create viewer: %d %s", rr.Code, rr.Body.String())
	}
	viewerCookie := login("dbviewer", "ViewerPass123!")

	pgSrv, err := srv.dbm.Install(dbclient.InstallOptions{
		Engine:     "postgresql",
		Version:    "17",
		DeployMode: "container",
		Port:       55432,
	}, nil)
	if err != nil {
		t.Fatalf("install mock pg: %v", err)
	}

	// Create DB with empty password (auto-generated)
	createRR := doReq(http.MethodPost, "/api/v1/databases/servers/"+pgSrv.ID+"/dbs", adminCookie, map[string]string{
		"db_name":  "emby",
		"username": "emby",
		"password": "",
	})
	if createRR.Code != http.StatusOK {
		t.Fatalf("create db failed: %d %s", createRR.Code, createRR.Body.String())
	}
	var created apiResp[struct {
		DBName   string `json:"db_name"`
		Charset  string `json:"charset"`
		Password string `json:"password"`
	}]
	_ = json.Unmarshal(createRR.Body.Bytes(), &created)
	if created.Data.Password == "" {
		t.Fatalf("expected auto-generated password returned on create")
	}
	if created.Data.Charset != "UTF8" {
		t.Fatalf("expected postgresql charset UTF8, got %q", created.Data.Charset)
	}

	// List must NOT leak plaintext password
	listRR := doReq(http.MethodGet, "/api/v1/databases/servers/"+pgSrv.ID+"/dbs", adminCookie, nil)
	if listRR.Code != http.StatusOK {
		t.Fatalf("list dbs failed: %d %s", listRR.Code, listRR.Body.String())
	}
	if strings.Contains(listRR.Body.String(), created.Data.Password) {
		t.Fatalf("list dbs leaked plaintext password: %s", listRR.Body.String())
	}

	// Admin can reveal password
	pwRR := doReq(http.MethodGet, "/api/v1/databases/servers/"+pgSrv.ID+"/dbs/emby/password", adminCookie, nil)
	if pwRR.Code != http.StatusOK {
		t.Fatalf("admin reveal db password failed: %d %s", pwRR.Code, pwRR.Body.String())
	}
	var pwResp apiResp[struct {
		Password string `json:"password"`
	}]
	_ = json.Unmarshal(pwRR.Body.Bytes(), &pwResp)
	if pwResp.Data.Password != created.Data.Password {
		t.Fatalf("revealed password mismatch: got %q want %q", pwResp.Data.Password, created.Data.Password)
	}

	// Viewer must be denied
	viewerRR := doReq(http.MethodGet, "/api/v1/databases/servers/"+pgSrv.ID+"/dbs/emby/password", viewerCookie, nil)
	if viewerRR.Code != http.StatusForbidden {
		t.Fatalf("viewer reveal db password expected 403, got %d (%s)", viewerRR.Code, viewerRR.Body.String())
	}
}
