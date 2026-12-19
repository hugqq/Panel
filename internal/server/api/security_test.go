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

	"panel/internal/auth"
	"panel/internal/provider"
	"panel/internal/store"
	"panel/internal/vault"
)

func TestSecurityHardening(t *testing.T) {
	t.Setenv("PANEL_INIT_PASS", "TestPass123!")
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

	// 1. POST /api/v1/auth/login without entrance cookie must return 404 when entrance_code is set
	loginBody, _ := json.Marshal(map[string]string{"username": "admin", "password": "TestPass123!"})
	reqNoEnt := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewReader(loginBody))
	reqNoEnt.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, reqNoEnt)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("POST /api/v1/auth/login without entrance cookie: got %d, want 404", rr.Code)
	}

	// With valid entrance cookie -> 200
	reqEnt := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewReader(loginBody))
	reqEnt.Header.Set("Content-Type", "application/json")
	reqEnt.AddCookie(&http.Cookie{Name: auth.EntranceCookieName, Value: "panel"})
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, reqEnt)
	if rr.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/auth/login with entrance cookie: got %d (%s), want 200", rr.Code, rr.Body.String())
	}
	var sessionCookie *http.Cookie
	for _, c := range rr.Result().Cookies() {
		if c.Name == auth.SessionCookieName {
			sessionCookie = c
			break
		}
	}
	if sessionCookie == nil {
		t.Fatalf("expected session cookie after login")
	}
	if strings.Contains(rr.Body.String(), "psid_") {
		t.Fatalf("login JSON body leaked raw session token: %s", rr.Body.String())
	}

	// 2. AgentRouter excludes admin routes (must return 404 on /api/v1/nodes)
	ah := srv.AgentRouter()
	rr = httptest.NewRecorder()
	ah.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/v1/nodes", nil))
	if rr.Code != http.StatusNotFound {
		t.Fatalf("AgentRouter GET /api/v1/nodes: got %d, want 404", rr.Code)
	}
	rr = httptest.NewRecorder()
	ah.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/api/v1/health", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("AgentRouter GET /api/v1/health: got %d, want 200", rr.Code)
	}

	// 3. SystemUpdate rejects shell metacharacters in repo or URL
	for _, bad := range []map[string]string{
		{"repo": "hugqq/Panel;id"},
		{"url": "https://example.com/bin;rm -rf /"},
		{"url": "file:///etc/passwd"},
	} {
		b, _ := json.Marshal(bad)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/system/update", bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(sessionCookie)
		rr = httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("unsafe update %v: got %d, want 400", bad, rr.Code)
		}
	}

	// 4. API Token scopes & allowed_ips enforcement
	akBody, _ := json.Marshal(map[string]string{
		"name":        "ro-key",
		"scopes":      `["read"]`,
		"allowed_ips": `["198.51.100.0/24"]`,
	})
	reqAK := httptest.NewRequest(http.MethodPost, "/api/v1/auth/api-keys", bytes.NewReader(akBody))
	reqAK.Header.Set("Content-Type", "application/json")
	reqAK.AddCookie(sessionCookie)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, reqAK)
	if rr.Code != http.StatusOK {
		t.Fatalf("create API key: got %d (%s)", rr.Code, rr.Body.String())
	}
	var akResp apiResp[struct {
		Token string `json:"token"`
	}]
	_ = json.Unmarshal(rr.Body.Bytes(), &akResp)
	roTok := akResp.Data.Token

	// Wrong IP -> 401
	reqTok := httptest.NewRequest(http.MethodGet, "/api/v1/docker/containers", nil)
	reqTok.RemoteAddr = "203.0.113.5:1234"
	reqTok.Header.Set("Authorization", "Bearer "+roTok)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, reqTok)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("API token from disallowed IP: got %d, want 401", rr.Code)
	}

	// Allowed IP + GET -> 200
	reqTokOK := httptest.NewRequest(http.MethodGet, "/api/v1/docker/containers", nil)
	reqTokOK.RemoteAddr = "198.51.100.42:1234"
	reqTokOK.Header.Set("Authorization", "Bearer "+roTok)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, reqTokOK)
	if rr.Code != http.StatusOK {
		t.Fatalf("API token read from allowed IP: got %d (%s), want 200", rr.Code, rr.Body.String())
	}

	// Allowed IP + POST -> 403 (read-only scope)
	reqTokWrite := httptest.NewRequest(http.MethodPost, "/api/v1/docker/prune", nil)
	reqTokWrite.RemoteAddr = "198.51.100.42:1234"
	reqTokWrite.Header.Set("Authorization", "Bearer "+roTok)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, reqTokWrite)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("API token write with read scope: got %d, want 403", rr.Code)
	}

	// 5. Trusted proxies ClientIP resolution
	_ = st.SetSetting("trusted_proxies", `["10.0.0.1"]`, false)
	reqUntrusted := httptest.NewRequest(http.MethodGet, "/", nil)
	reqUntrusted.RemoteAddr = "203.0.113.7:9999"
	reqUntrusted.Header.Set("X-Forwarded-For", "1.2.3.4")
	if got := srv.authSvc.ClientIP(reqUntrusted); got != "203.0.113.7" {
		t.Fatalf("untrusted proxy spoof check: got %q, want 203.0.113.7", got)
	}
	reqTrusted := httptest.NewRequest(http.MethodGet, "/", nil)
	reqTrusted.RemoteAddr = "10.0.0.1:9999"
	reqTrusted.Header.Set("X-Forwarded-For", "198.51.100.77, 10.0.0.1")
	if got := srv.authSvc.ClientIP(reqTrusted); got != "198.51.100.77" {
		t.Fatalf("trusted proxy XFF check: got %q, want 198.51.100.77", got)
	}

	// 6. CheckSameOrigin
	rSame := httptest.NewRequest(http.MethodGet, "/", nil)
	rSame.Host = "panel.example.com:18888"
	rSame.Header.Set("Origin", "https://panel.example.com:18888")
	if !auth.CheckSameOrigin(rSame) {
		t.Fatalf("expected same origin true")
	}
	rCross := httptest.NewRequest(http.MethodGet, "/", nil)
	rCross.Host = "panel.example.com:18888"
	rCross.Header.Set("Origin", "https://evil.example.com")
	if auth.CheckSameOrigin(rCross) {
		t.Fatalf("expected cross origin false")
	}

	// 7. Global CSP, X-Frame-Options: DENY, Permissions-Policy
	reqRoot := httptest.NewRequest(http.MethodGet, "/", nil)
	reqRoot.AddCookie(&http.Cookie{Name: auth.EntranceCookieName, Value: "panel"})
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, reqRoot)
	if csp := rr.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "frame-ancestors 'none'") || !strings.Contains(csp, "script-src 'self'") {
		t.Fatalf("unexpected CSP header: %q", csp)
	}
	if xfo := rr.Header().Get("X-Frame-Options"); xfo != "DENY" {
		t.Fatalf("expected X-Frame-Options=DENY, got %q", xfo)
	}
	if pp := rr.Header().Get("Permissions-Policy"); pp == "" {
		t.Fatalf("expected non-empty Permissions-Policy header")
	}

	// 8. Safe attachment download prevents同源 XSS (.svg/.html) and blocks directory listing
	xssFile := filepath.Join(dir, "evil.svg")
	_ = os.WriteFile(xssFile, []byte(`<svg onload="alert(1)"></svg>`), 0o600)
	reqDL := httptest.NewRequest(http.MethodGet, "/api/v1/files/download?path="+xssFile, nil)
	reqDL.AddCookie(sessionCookie)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, reqDL)
	if rr.Code != http.StatusOK {
		t.Fatalf("download svg: got %d (%s)", rr.Code, rr.Body.String())
	}
	if ct := rr.Header().Get("Content-Type"); ct != "application/octet-stream" {
		t.Fatalf("expected application/octet-stream on file download, got %q", ct)
	}
	if cd := rr.Header().Get("Content-Disposition"); !strings.HasPrefix(cd, "attachment;") {
		t.Fatalf("expected attachment Content-Disposition, got %q", cd)
	}
	if dlCSP := rr.Header().Get("Content-Security-Policy"); dlCSP != "sandbox" {
		t.Fatalf("expected sandbox CSP on file download, got %q", dlCSP)
	}
	reqDLDir := httptest.NewRequest(http.MethodGet, "/api/v1/files/download?path="+dir, nil)
	reqDLDir.AddCookie(sessionCookie)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, reqDLDir)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("directory download should return 400, got %d", rr.Code)
	}

	// 9. CSRF protection (cross-port/subdomain Origin & Sec-Fetch-Site, form text/plain rejection, system/update/upload confirm)
	reqCSRFOrigin := httptest.NewRequest(http.MethodPost, "/api/v1/docker/prune", bytes.NewReader([]byte(`{}`)))
	reqCSRFOrigin.Host = "panel.example.com:18888"
	reqCSRFOrigin.Header.Set("Origin", "https://blog.example.com")
	reqCSRFOrigin.Header.Set("Content-Type", "application/json")
	reqCSRFOrigin.AddCookie(sessionCookie)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, reqCSRFOrigin)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("cross-origin POST expected 403, got %d", rr.Code)
	}

	reqCSRFFetchSite := httptest.NewRequest(http.MethodPost, "/api/v1/docker/prune", bytes.NewReader([]byte(`{}`)))
	reqCSRFFetchSite.Header.Set("Sec-Fetch-Site", "same-site")
	reqCSRFFetchSite.Header.Set("Content-Type", "application/json")
	reqCSRFFetchSite.AddCookie(sessionCookie)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, reqCSRFFetchSite)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("same-site POST expected 403, got %d", rr.Code)
	}

	reqTextPlain := httptest.NewRequest(http.MethodPut, "/api/v1/settings", bytes.NewReader([]byte(`{"panel_name":"hacked"}`)))
	reqTextPlain.Header.Set("Content-Type", "text/plain")
	reqTextPlain.AddCookie(sessionCookie)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, reqTextPlain)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("text/plain JSON smuggling expected 400, got %d", rr.Code)
	}

	reqSysUpload := httptest.NewRequest(http.MethodPost, "/api/v1/system/update/upload", nil)
	reqSysUpload.AddCookie(sessionCookie)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, reqSysUpload)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("system/update/upload without confirm expected 403, got %d", rr.Code)
	}

	// 10. Settings allowlist
	badSetBody, _ := json.Marshal(map[string]string{"evil_setting_key": "1"})
	reqBadSet := httptest.NewRequest(http.MethodPut, "/api/v1/settings", bytes.NewReader(badSetBody))
	reqBadSet.Header.Set("Content-Type", "application/json")
	reqBadSet.AddCookie(sessionCookie)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, reqBadSet)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("disallowed setting key expected 400, got %d", rr.Code)
	}

	// 11. Public endpoint anti-fingerprinting & agent token verification & entrance brute-force ban
	reqHealthExt := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
	reqHealthExt.RemoteAddr = "198.51.100.200:5555"
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, reqHealthExt)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("external /api/v1/health without entrance cookie expected 404, got %d", rr.Code)
	}
	reqHealthLocal := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
	reqHealthLocal.RemoteAddr = "127.0.0.1:5555"
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, reqHealthLocal)
	if rr.Code != http.StatusOK {
		t.Fatalf("loopback /api/v1/health expected 200, got %d", rr.Code)
	}

	reqScriptBad := httptest.NewRequest(http.MethodGet, "/api/v1/agent/install.sh?node_id=node_fake&token=enr_1234567890abcdef", nil)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, reqScriptBad)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("agent install script with unknown token expected 404, got %d", rr.Code)
	}
	reqBinBad := httptest.NewRequest(http.MethodGet, "/api/v1/agent/binary?arch=amd64", nil)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, reqBinBad)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("unauthenticated agent binary download expected 404, got %d", rr.Code)
	}

	nodeID, enrollTok, err := srv.hub.CreatePendingNode("sec-node", "198.51.100.99")
	if err != nil {
		t.Fatalf("create pending node: %v", err)
	}
	reqScriptOK := httptest.NewRequest(http.MethodGet, "/api/v1/agent/install.sh?node_id="+nodeID+"&token="+enrollTok, nil)
	reqScriptOK.Host = "panel.example.com:18888"
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, reqScriptOK)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "X-Enroll-Token: "+enrollTok) || !strings.Contains(rr.Body.String(), "EnvironmentFile=/etc/panel-agent/env") {
		t.Fatalf("valid node install script expected 200 with X-Enroll-Token and EnvironmentFile, got %d (%s)", rr.Code, rr.Body.String())
	}

	if dlTkt := srv.issueAgentDownloadTicket(time.Minute); !srv.validAgentDownloadTicket(dlTkt) {
		t.Fatalf("expected newly issued agent download ticket to be valid")
	}

	for i := 0; i < 5; i++ {
		reqBrute := httptest.NewRequest(http.MethodGet, "/entrance/wrongcode", nil)
		reqBrute.RemoteAddr = "203.0.113.222:12345"
		rr = httptest.NewRecorder()
		h.ServeHTTP(rr, reqBrute)
	}
	reqAfterBan := httptest.NewRequest(http.MethodGet, "/entrance/panel", nil)
	reqAfterBan.RemoteAddr = "203.0.113.222:12345"
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, reqAfterBan)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected attacker IP banned after 5 invalid entrance attempts, got %d", rr.Code)
	}
}
