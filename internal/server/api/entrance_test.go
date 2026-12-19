package api

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"panel/internal/auth"
	"panel/internal/provider"
	"panel/internal/store"
	"panel/internal/vault"
)

func TestEntranceRoutes(t *testing.T) {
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

	// 1. Root without entrance cookie must return 404
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/", nil))
	if rr.Code != http.StatusNotFound {
		t.Fatalf("GET / without cookie: got %d, want 404", rr.Code)
	}

	// 2. Wrong short-path & wrong /entrance/* must return 404
	for _, p := range []string{"/wrong", "/entrance/wrong"} {
		rr = httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, p, nil))
		if rr.Code != http.StatusNotFound {
			t.Fatalf("GET %s: got %d, want 404", p, rr.Code)
		}
	}

	// 3. Valid /panel, /panel/, /entrance/panel, /entrance/panel/ -> 302 Location:/ + panel_ent=panel cookie
	for _, p := range []string{"/panel", "/panel/", "/entrance/panel", "/entrance/panel/"} {
		rr = httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, p, nil))
		if rr.Code != http.StatusFound {
			t.Fatalf("GET %s: got %d, want 302", p, rr.Code)
		}
		if loc := rr.Header().Get("Location"); loc != "/" {
			t.Fatalf("GET %s Location=%q, want /", p, loc)
		}
		var entCookie *http.Cookie
		for _, c := range rr.Result().Cookies() {
			if c.Name == auth.EntranceCookieName {
				entCookie = c
				break
			}
		}
		if entCookie == nil || entCookie.Value != "panel" {
			t.Fatalf("GET %s missing panel_ent=panel cookie: %+v", p, rr.Result().Cookies())
		}
		if entCookie.SameSite != http.SameSiteLaxMode || entCookie.MaxAge <= 0 {
			t.Fatalf("GET %s unexpected cookie attrs: SameSite=%v MaxAge=%d", p, entCookie.SameSite, entCookie.MaxAge)
		}
	}

	// 4. Root with valid panel_ent=panel cookie succeeds (not 404)
	reqOK := httptest.NewRequest(http.MethodGet, "/", nil)
	reqOK.AddCookie(&http.Cookie{Name: auth.EntranceCookieName, Value: "panel"})
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, reqOK)
	if rr.Code == http.StatusNotFound {
		t.Fatalf("GET / with panel_ent=panel returned 404")
	}
}
