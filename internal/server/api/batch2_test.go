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

func TestBatch2FeaturesAndRBAC(t *testing.T) {
	t.Setenv("PANEL_INIT_PASS", "Batch2Pass123!")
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
	srv.ddnsSvc.DetectIPFn = func(ipv6 bool) (string, error) {
		if ipv6 {
			return "2001:db8::42", nil
		}
		return "203.0.113.42", nil
	}
	srv.ddnsSvc.SyncRecordFn = func(accountID, domain, recordName, recordType, ip string, ttl int, proxied bool) error {
		return nil
	}

	h := srv.Router(true)

	adminLogin, err := srv.authSvc.Login("admin", "Batch2Pass123!", "127.0.0.1", "test")
	if err != nil {
		t.Fatalf("admin login: %v", err)
	}
	adminCookie := &http.Cookie{Name: auth.SessionCookieName, Value: adminLogin.Token}

	doReq := func(method, path string, cookie *http.Cookie, body any) *httptest.ResponseRecorder {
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
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}

	if rr := doReq(http.MethodPost, "/api/v1/auth/users", adminCookie, map[string]string{
		"username": "viewer1",
		"password": "ViewerPass123!",
		"role":     "viewer",
	}); rr.Code != http.StatusOK {
		t.Fatalf("create viewer: %d %s", rr.Code, rr.Body.String())
	}
	viewerLogin, err := srv.authSvc.Login("viewer1", "ViewerPass123!", "127.0.0.1", "test")
	if err != nil {
		t.Fatalf("viewer login: %v", err)
	}
	viewerCookie := &http.Cookie{Name: auth.SessionCookieName, Value: viewerLogin.Token}

	// 1. Security Baseline (allowed for both admin and viewer, returns 10 items)
	for _, ck := range []*http.Cookie{adminCookie, viewerCookie} {
		rr := doReq(http.MethodGet, "/api/v1/security/baseline?node_id=local", ck, nil)
		if rr.Code != http.StatusOK {
			t.Fatalf("baseline get: %d %s", rr.Code, rr.Body.String())
		}
		var resp apiResp[BaselineReport]
		_ = json.Unmarshal(rr.Body.Bytes(), &resp)
		if len(resp.Data.Items) != 10 {
			t.Fatalf("expected 10 baseline items, got %d", len(resp.Data.Items))
		}
		if resp.Data.Score < 0 || resp.Data.Score > 100 {
			t.Fatalf("unexpected score %d", resp.Data.Score)
		}
	}

	// 2. Script Snippets CRUD + viewer 403
	if rr := doReq(http.MethodGet, "/api/v1/snippets", viewerCookie, nil); rr.Code != http.StatusForbidden {
		t.Fatalf("expected viewer snippets GET 403, got %d", rr.Code)
	}
	rr := doReq(http.MethodPost, "/api/v1/snippets", adminCookie, map[string]any{
		"name":     "Disk Usage",
		"category": "disk",
		"content":  "df -h",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("create snippet: %d %s", rr.Code, rr.Body.String())
	}
	var snipResp apiResp[ScriptSnippet]
	_ = json.Unmarshal(rr.Body.Bytes(), &snipResp)
	if snipResp.Data.ID == "" {
		t.Fatal("expected non-empty snippet id")
	}
	if rr := doReq(http.MethodGet, "/api/v1/snippets?q=disk", adminCookie, nil); rr.Code != http.StatusOK {
		t.Fatalf("list snippets: %d %s", rr.Code, rr.Body.String())
	}
	if rr := doReq(http.MethodDelete, "/api/v1/snippets/"+snipResp.Data.ID, adminCookie, nil); rr.Code != http.StatusOK {
		t.Fatalf("delete snippet: %d %s", rr.Code, rr.Body.String())
	}

	// 3. DDNS CRUD + toggle + run + viewer 403
	if rr := doReq(http.MethodGet, "/api/v1/ddns", viewerCookie, nil); rr.Code != http.StatusForbidden {
		t.Fatalf("expected viewer ddns GET 403, got %d", rr.Code)
	}
	now := time.Now().Unix()
	if _, err := st.DB.Exec(
		`INSERT INTO dns_accounts(id, name, provider, credentials_enc, created_at, updated_at) VALUES('dns_test1', 'cf', 'cloudflare', '{}', ?, ?)`,
		now, now,
	); err != nil {
		t.Fatalf("insert dummy dns account: %v", err)
	}
	rr = doReq(http.MethodPost, "/api/v1/ddns", adminCookie, map[string]any{
		"name":           "Home IP",
		"dns_account_id": "dns_test1",
		"domain":         "example.com",
		"record_name":    "home",
		"record_type":    "A",
		"ip_source":      "public_v4",
		"interval_sec":   300,
		"ttl":            600,
		"enabled":        true,
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("create ddns: %d %s", rr.Code, rr.Body.String())
	}
	var ddResp apiResp[struct {
		ID         string `json:"id"`
		LastIP     string `json:"last_ip"`
		LastStatus string `json:"last_status"`
		Enabled    bool   `json:"enabled"`
	}]
	_ = json.Unmarshal(rr.Body.Bytes(), &ddResp)
	ddID := ddResp.Data.ID
	if ddID == "" {
		t.Fatal("expected non-empty ddns id")
	}

	rr = doReq(http.MethodPost, "/api/v1/ddns/"+ddID+"/run", adminCookie, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("run ddns: %d %s", rr.Code, rr.Body.String())
	}
	_ = json.Unmarshal(rr.Body.Bytes(), &ddResp)
	if ddResp.Data.LastIP != "203.0.113.42" || ddResp.Data.LastStatus != "ok" {
		t.Fatalf("unexpected ddns run result: %+v", ddResp.Data)
	}

	if rr := doReq(http.MethodPost, "/api/v1/ddns/"+ddID+"/toggle", adminCookie, nil); rr.Code != http.StatusOK {
		t.Fatalf("toggle ddns: %d %s", rr.Code, rr.Body.String())
	}
	if rr := doReq(http.MethodDelete, "/api/v1/ddns/"+ddID, adminCookie, nil); rr.Code != http.StatusOK {
		t.Fatalf("delete ddns: %d %s", rr.Code, rr.Body.String())
	}

	// 4. Task history filtering
	if _, err := st.DB.Exec(
		`INSERT INTO async_tasks(id, node_id, task_type, title, status, log_text, started_at, finished_at) VALUES('tsk_b2a', 'local', 'backup', 'batch2 ok task', 'done', 'all good', ?, ?)`,
		now, now+2,
	); err != nil {
		t.Fatalf("insert async task 1: %v", err)
	}
	if _, err := st.DB.Exec(
		`INSERT INTO async_tasks(id, node_id, task_type, title, status, log_text, started_at, finished_at) VALUES('tsk_b2b', 'local', 'backup', 'other fail task', 'failed', 'err', ?, ?)`,
		now+1, now+3,
	); err != nil {
		t.Fatalf("insert async task 2: %v", err)
	}
	rr = doReq(http.MethodGet, "/api/v1/tasks?status=done&limit=100&q=batch2", adminCookie, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("filtered tasks: %d %s", rr.Code, rr.Body.String())
	}
	var tkResp apiResp[[]struct {
		ID string `json:"id"`
	}]
	_ = json.Unmarshal(rr.Body.Bytes(), &tkResp)
	if len(tkResp.Data) != 1 || tkResp.Data[0].ID != "tsk_b2a" {
		t.Fatalf("expected only tsk_b2a, got %+v", tkResp.Data)
	}
}
