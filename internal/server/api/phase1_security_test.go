package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"panel/internal/auth"
	"panel/internal/provider"
	"panel/internal/store"
	"panel/internal/vault"
)

func TestPhase1SecurityHardening(t *testing.T) {
	t.Setenv("PANEL_INIT_PASS", "Phase1Pass123!")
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

	loginRes, err := srv.authSvc.Login("admin", "Phase1Pass123!", "127.0.0.1", "test")
	if err != nil {
		t.Fatalf("admin login: %v", err)
	}
	adminCookie := &http.Cookie{Name: auth.SessionCookieName, Value: loginRes.Token}

	// 1. NormalizeRole fails closed to viewer; invalid role rejected on create
	if got := auth.NormalizeRole("superadmin"); got != "viewer" {
		t.Fatalf("NormalizeRole fail-closed check: got %q, want viewer", got)
	}
	badRoleBody, _ := json.Marshal(map[string]string{"username": "u_bad", "password": "Password123!", "role": "vewer"})
	reqBad := httptest.NewRequest(http.MethodPost, "/api/v1/auth/users", bytes.NewReader(badRoleBody))
	reqBad.Header.Set("Content-Type", "application/json")
	reqBad.AddCookie(adminCookie)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, reqBad)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid role, got %d (%s)", rr.Code, rr.Body.String())
	}

	// 2. Read-only API token blocked on interactive WS endpoints and secret reads
	akBody, _ := json.Marshal(map[string]any{
		"name":            "ro-phase1",
		"scopes":          `["read"]`,
		"expires_in_days": 7,
	})
	reqAK := httptest.NewRequest(http.MethodPost, "/api/v1/auth/api-keys", bytes.NewReader(akBody))
	reqAK.Header.Set("Content-Type", "application/json")
	reqAK.AddCookie(adminCookie)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, reqAK)
	if rr.Code != http.StatusOK {
		t.Fatalf("create api key: %d %s", rr.Code, rr.Body.String())
	}
	var akResp apiResp[struct {
		Token     string `json:"token"`
		ExpiresAt int64  `json:"expires_at"`
	}]
	_ = json.Unmarshal(rr.Body.Bytes(), &akResp)
	if akResp.Data.Token == "" || akResp.Data.ExpiresAt <= time.Now().Unix() {
		t.Fatalf("expected token and future expires_at, got %+v", akResp.Data)
	}

	for _, path := range []string{
		"/ws/v1/ssh/terminal",
		"/ws/v1/docker/containers/abc/exec",
		"/api/v1/docker/stacks",
		"/api/v1/files/content?path=/etc/hosts",
	} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+akResp.Data.Token)
		rr = httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusForbidden {
			t.Fatalf("read-only API token expected 403 on %s, got %d (%s)", path, rr.Code, rr.Body.String())
		}
	}

	// 3. Viewer RBAC: compose stack env redacted & service unit denied
	encEnv, _ := v.Encrypt("DB_PASSWORD=supersecret")
	_, _ = st.DB.Exec(`INSERT INTO compose_stacks(id, node_id, name, work_dir, compose_yaml, env_enc, status, created_at, updated_at) VALUES('stk_1', 'local', 'app', '/tmp/app', 'services:{}', ?, 'running', 1, 1)`, encEnv)

	vBody, _ := json.Marshal(map[string]string{"username": "v_p1", "password": "ViewerPass123!", "role": "viewer"})
	reqV := httptest.NewRequest(http.MethodPost, "/api/v1/auth/users", bytes.NewReader(vBody))
	reqV.Header.Set("Content-Type", "application/json")
	reqV.AddCookie(adminCookie)
	h.ServeHTTP(httptest.NewRecorder(), reqV)

	vLogin, err := srv.authSvc.Login("v_p1", "ViewerPass123!", "127.0.0.1", "test")
	if err != nil {
		t.Fatalf("viewer login: %v", err)
	}
	vCookie := &http.Cookie{Name: auth.SessionCookieName, Value: vLogin.Token}

	reqStk := httptest.NewRequest(http.MethodGet, "/api/v1/docker/stacks", nil)
	reqStk.AddCookie(vCookie)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, reqStk)
	if rr.Code != http.StatusOK {
		t.Fatalf("viewer stacks list: %d", rr.Code)
	}
	if bytes.Contains(rr.Body.Bytes(), []byte("supersecret")) {
		t.Fatalf("viewer /api/v1/docker/stacks leaked decrypted .env!")
	}

	reqUnit := httptest.NewRequest(http.MethodGet, "/api/v1/services/panel-agent/unit", nil)
	reqUnit.AddCookie(vCookie)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, reqUnit)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("viewer /services/panel-agent/unit expected 403, got %d", rr.Code)
	}

	// 4. Right-to-left X-Forwarded-For spoofing defense
	_ = st.SetSetting("trusted_proxies", `["10.0.0.1"]`, false)
	reqSpoof := httptest.NewRequest(http.MethodGet, "/", nil)
	reqSpoof.RemoteAddr = "10.0.0.1:443"
	reqSpoof.Header.Set("X-Forwarded-For", "127.0.0.1, 198.51.100.88, 10.0.0.1")
	if got := srv.authSvc.ClientIP(reqSpoof); got != "198.51.100.88" {
		t.Fatalf("right-to-left XFF failed: got %q, want 198.51.100.88", got)
	}

	// 5. Paginated audits endpoint
	reqAud := httptest.NewRequest(http.MethodGet, "/api/v1/audits?page=1&page_size=10", nil)
	reqAud.AddCookie(adminCookie)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, reqAud)
	if rr.Code != http.StatusOK || !bytes.Contains(rr.Body.Bytes(), []byte(`"items"`)) || !bytes.Contains(rr.Body.Bytes(), []byte(`"total"`)) {
		t.Fatalf("unexpected audits response: %d %s", rr.Code, rr.Body.String())
	}
}
