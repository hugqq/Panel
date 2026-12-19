package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"panel/internal/auth"
	"panel/internal/provider"
	"panel/internal/store"
	"panel/internal/vault"
)

func TestUserRBACAndManagement(t *testing.T) {
	t.Setenv("PANEL_INIT_PASS", "AdminPass123!")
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

	srv := NewServer(st, provider.New(dir))
	h := srv.Router(true)

	login := func(user, pass string) *http.Cookie {
		b, _ := json.Marshal(map[string]string{"username": user, "password": pass})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(&http.Cookie{Name: auth.EntranceCookieName, Value: "panel"})
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("login %s failed: %d %s", user, rr.Code, rr.Body.String())
		}
		for _, c := range rr.Result().Cookies() {
			if c.Name == auth.SessionCookieName {
				return c
			}
		}
		t.Fatalf("missing session cookie for %s", user)
		return nil
	}

	doJSON := func(method, path string, cookie *http.Cookie, body any) *httptest.ResponseRecorder {
		var rdr *bytes.Reader
		if body != nil {
			raw, _ := json.Marshal(body)
			rdr = bytes.NewReader(raw)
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
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}

	adminCookie := login("admin", "AdminPass123!")

	// Cannot demote or delete the sole admin
	if rr := doJSON(http.MethodPut, "/api/v1/auth/users/usr_admin", adminCookie, map[string]string{"role": "viewer"}); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 demoting last admin, got %d (%s)", rr.Code, rr.Body.String())
	}
	if rr := doJSON(http.MethodDelete, "/api/v1/auth/users/usr_admin", adminCookie, nil); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 deleting self/last admin, got %d (%s)", rr.Code, rr.Body.String())
	}

	// Admin creates viewer user
	rr := doJSON(http.MethodPost, "/api/v1/auth/users", adminCookie, map[string]string{
		"username": "readonly",
		"password": "ViewerPass123!",
		"role":     "viewer",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("create viewer failed: %d %s", rr.Code, rr.Body.String())
	}
	var createdResp struct {
		Data struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &createdResp)
	viewerID := createdResp.Data.ID
	if viewerID == "" {
		t.Fatalf("expected non-empty viewer ID")
	}

	viewerCookie := login("readonly", "ViewerPass123!")

	// Viewer auth/me returns role=viewer and filtered settings
	rr = doJSON(http.MethodGet, "/api/v1/auth/me", viewerCookie, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("viewer /auth/me: got %d", rr.Code)
	}
	var meResp struct {
		Data struct {
			Role     string            `json:"role"`
			Settings map[string]string `json:"settings"`
		} `json:"data"`
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &meResp)
	if meResp.Data.Role != "viewer" {
		t.Fatalf("expected role=viewer, got %q", meResp.Data.Role)
	}
	if _, hasEnt := meResp.Data.Settings["entrance_code"]; hasEnt {
		t.Fatalf("viewer /auth/me leaked entrance_code in settings")
	}

	// Viewer allowed read + own password change
	if rr := doJSON(http.MethodGet, "/api/v1/nodes", viewerCookie, nil); rr.Code != http.StatusOK {
		t.Fatalf("viewer GET /api/v1/nodes: got %d", rr.Code)
	}
	if rr := doJSON(http.MethodPut, "/api/v1/settings/password", viewerCookie, map[string]string{
		"current_password": "ViewerPass123!",
		"new_password":     "ViewerPassNew1!",
	}); rr.Code != http.StatusOK {
		t.Fatalf("viewer PUT /api/v1/settings/password: got %d (%s)", rr.Code, rr.Body.String())
	}

	// Viewer forbidden on sensitive GETs and mutations
	blocked := []struct{ m, p string }{
		{http.MethodGet, "/api/v1/settings"},
		{http.MethodGet, "/api/v1/auth/users"},
		{http.MethodGet, "/api/v1/files/search?root=/&q=x"},
		{http.MethodPost, "/api/v1/nodes"},
		{http.MethodPost, "/api/v1/tools/diag"},
	}
	for _, tc := range blocked {
		if rr := doJSON(tc.m, tc.p, viewerCookie, map[string]string{"type": "ping", "target": "1.1.1.1"}); rr.Code != http.StatusForbidden {
			t.Fatalf("viewer expected 403 on %s %s, got %d (%s)", tc.m, tc.p, rr.Code, rr.Body.String())
		}
	}

	// Admin promotes viewer -> admin then deletes
	if rr := doJSON(http.MethodPut, "/api/v1/auth/users/"+viewerID, adminCookie, map[string]string{"role": "admin"}); rr.Code != http.StatusOK {
		t.Fatalf("promote viewer failed: %d %s", rr.Code, rr.Body.String())
	}
	reqDel := httptest.NewRequest(http.MethodDelete, "/api/v1/auth/users/"+viewerID, nil)
	reqDel.AddCookie(adminCookie)
	reqDel.Header.Set("X-Confirm-Action", "true")
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, reqDel)
	if rr.Code != http.StatusOK {
		t.Fatalf("delete user failed: %d %s", rr.Code, rr.Body.String())
	}
}
