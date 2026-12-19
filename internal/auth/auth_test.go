package auth

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"panel/internal/store"
	"panel/internal/vault"
)

func TestIPBlacklistAfterFiveFailures24h(t *testing.T) {
	_ = os.Setenv("PANEL_INIT_PASS", "correct_pass_123")
	defer os.Unsetenv("PANEL_INIT_PASS")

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

	svc := NewService(st)
	attackerIP := "203.0.113.55"

	for i := 1; i <= 4; i++ {
		_, lerr := svc.Login("admin", "wrong", attackerIP, "test")
		if lerr == nil || errors.Is(lerr, ErrIPBanned) {
			t.Fatalf("attempt %d unexpected err: %v", i, lerr)
		}
	}

	// 5th failure must ban for 24h
	_, lerr := svc.Login("admin", "wrong", attackerIP, "test")
	if !errors.Is(lerr, ErrIPBanned) {
		t.Fatalf("expected ErrIPBanned on 5th failure, got: %v", lerr)
	}

	// Verify 24h duration stored in SQLite
	list, err := svc.ListBlacklist()
	if err != nil || len(list) != 1 || list[0].IP != attackerIP {
		t.Fatalf("expected attackerIP in blacklist, got: %+v err=%v", list, err)
	}
	if list[0].RemainingSec < int64(23*3600) || list[0].RemainingSec > int64(24*3600+5) {
		t.Fatalf("expected ~24h ban remaining, got %ds", list[0].RemainingSec)
	}

	// 6th attempt even with CORRECT password from attackerIP must still be blocked
	_, lerr = svc.Login("admin", "correct_pass_123", attackerIP, "test")
	if !errors.Is(lerr, ErrIPBanned) {
		t.Fatalf("expected blocked even with valid password, got: %v", lerr)
	}

	// Persistence across service restart
	svc2 := NewService(st)
	if banned, _ := svc2.IsIPBanned(attackerIP); !banned {
		t.Fatalf("expected IP ban to persist across service restart")
	}

	// Clean IP must NOT be locked out
	if res, cerr := svc2.Login("admin", "correct_pass_123", "198.51.100.10", "test"); cerr != nil || res.Token == "" {
		t.Fatalf("expected clean IP to log in cleanly, got err=%v", cerr)
	}

	// Unban restores attackerIP
	if err := svc2.UnbanIP(attackerIP); err != nil {
		t.Fatalf("unban: %v", err)
	}
	if res, uerr := svc2.Login("admin", "correct_pass_123", attackerIP, "test"); uerr != nil || res.Token == "" {
		t.Fatalf("expected unbanned IP to succeed, got err=%v", uerr)
	}

	// Expired ban auto-cleans
	_, _ = st.DB.Exec(`INSERT INTO ip_blacklist(ip, failed_attempts, banned_until, reason, last_attempt_at, created_at) VALUES (?, 5, ?, 'expired', 1, 1)`,
		"192.0.2.99", time.Now().Add(-time.Minute).Unix())
	if banned, _ := svc2.IsIPBanned("192.0.2.99"); banned {
		t.Fatalf("expected expired ban to auto-clear")
	}
}

func TestDefaultEntranceCodePanel(t *testing.T) {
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

	if got := st.GetSetting("entrance_code"); got != "panel" {
		t.Fatalf("expected default entrance_code 'panel', got %q", got)
	}

	svc := NewService(st)
	reqNoCookie := httptest.NewRequest(http.MethodGet, "/", nil)
	if svc.CheckEntrance(reqNoCookie) {
		t.Fatalf("expected CheckEntrance=false without cookie")
	}

	reqWrong := httptest.NewRequest(http.MethodGet, "/", nil)
	reqWrong.AddCookie(&http.Cookie{Name: EntranceCookieName, Value: "wrong"})
	if svc.CheckEntrance(reqWrong) {
		t.Fatalf("expected CheckEntrance=false with wrong cookie")
	}

	reqOK := httptest.NewRequest(http.MethodGet, "/", nil)
	reqOK.AddCookie(&http.Cookie{Name: EntranceCookieName, Value: "panel"})
	if !svc.CheckEntrance(reqOK) {
		t.Fatalf("expected CheckEntrance=true with panel_ent=panel")
	}

	if err := st.SetSetting("entrance_code", "", false); err != nil {
		t.Fatalf("clear entrance_code: %v", err)
	}
	if !svc.CheckEntrance(reqNoCookie) {
		t.Fatalf("expected CheckEntrance=true when entrance_code cleared")
	}
}

func TestPrincipalAllowsUserRole(t *testing.T) {
	admin := &Principal{UserID: "usr_admin", Username: "admin", Role: "admin"}
	viewer := &Principal{UserID: "usr_v", Username: "viewer1", Role: "viewer"}

	if !admin.AllowsUserRole(http.MethodPost, "/api/v1/nodes") || !admin.AllowsUserRole(http.MethodGet, "/api/v1/settings") {
		t.Fatalf("admin should be permitted everywhere")
	}

	allowedViewer := []struct{ m, p string }{
		{http.MethodGet, "/api/v1/nodes"},
		{http.MethodGet, "/api/v1/metrics/overview"},
		{http.MethodGet, "/api/v1/docker/containers"},
		{http.MethodGet, "/api/v1/services"},
		{http.MethodGet, "/api/v1/journal"},
		{http.MethodPost, "/api/v1/auth/logout"},
		{http.MethodPut, "/api/v1/settings/password"},
		{http.MethodPost, "/api/v1/auth/2fa/setup"},
		{http.MethodDelete, "/api/v1/auth/sessions/ses_123"},
	}
	for _, tc := range allowedViewer {
		if !viewer.AllowsUserRole(tc.m, tc.p) {
			t.Fatalf("viewer expected allowed for %s %s", tc.m, tc.p)
		}
	}

	deniedViewer := []struct{ m, p string }{
		{http.MethodGet, "/api/v1/settings"},
		{http.MethodGet, "/api/v1/auth/users"},
		{http.MethodGet, "/api/v1/auth/api-keys"},
		{http.MethodGet, "/api/v1/files/search"},
		{http.MethodGet, "/api/v1/snapshots"},
		{http.MethodGet, "/api/v1/ssh/keys"},
		{http.MethodGet, "/ws/v1/ssh/terminal"},
		{http.MethodGet, "/ws/v1/docker/containers/abc/exec"},
		{http.MethodGet, "/api/v1/databases/servers/1/password"},
		{http.MethodGet, "/api/v1/wg/clients/1/export"},
		{http.MethodPost, "/api/v1/nodes"},
		{http.MethodPost, "/api/v1/tools/diag"},
		{http.MethodPut, "/api/v1/settings"},
		{http.MethodDelete, "/api/v1/docker/containers/abc"},
	}
	for _, tc := range deniedViewer {
		if viewer.AllowsUserRole(tc.m, tc.p) {
			t.Fatalf("viewer expected denied for %s %s", tc.m, tc.p)
		}
	}
}

func TestAuditDetailCaptureAndSanitization(t *testing.T) {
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

	svc := NewService(st)
	tok, err := svc.createSession("usr_admin", "127.0.0.1", "test-ua")
	if err != nil || tok == "" {
		t.Fatalf("create session: %v", err)
	}

	handler := svc.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Database   string `json:"database"`
			Query      string `json:"query"`
			Password   string `json:"password"`
			Passphrase string `json:"passphrase"`
			Content    string `json:"content"`
		}
		if derr := json.NewDecoder(r.Body).Decode(&body); derr != nil {
			t.Fatalf("handler body decode failed after audit peek: %v", derr)
		}
		SetAuditDetail(r, map[string]any{"extra": "ok", "token": "secret123"})
		WriteJSON(w, 200, 0, nil, "ok")
	})

	payload := `{"database":"appdb","query":"SELECT id FROM users","password":"p1","passphrase":"p2","content":"hello-world"}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/databases/servers/db1/query?action=exec", strings.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.AddCookie(&http.Cookie{Name: SessionCookieName, Value: tok})
	rr := httptest.NewRecorder()
	handler(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (%s)", rr.Code, rr.Body.String())
	}

	var rawDetail string
	if err := st.DB.QueryRow(`SELECT detail_json FROM audit_logs ORDER BY id DESC LIMIT 1`).Scan(&rawDetail); err != nil || rawDetail == "" {
		t.Fatalf("expected audit detail_json persisted, err=%v raw=%q", err, rawDetail)
	}
	var detail map[string]any
	if err := json.Unmarshal([]byte(rawDetail), &detail); err != nil {
		t.Fatalf("unmarshal detail_json %q: %v", rawDetail, err)
	}
	if detail["database"] != "appdb" || detail["query"] != "SELECT id FROM users" || detail["action"] != "exec" || detail["extra"] != "ok" {
		t.Fatalf("missing non-sensitive audit details: %+v", detail)
	}
	if detail["password"] != "***" || detail["passphrase"] != "***" || detail["token"] != "***" {
		t.Fatalf("expected password/passphrase/token redacted to '***', got %+v", detail)
	}
	if !bytes.Contains([]byte(rawDetail), []byte("[redacted 11 bytes]")) {
		t.Fatalf("expected content redacted with byte count, got %s", rawDetail)
	}
}
