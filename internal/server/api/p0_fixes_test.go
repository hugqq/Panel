package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	cronmgr "panel/internal/agentcore/cron"
	"panel/internal/auth"
	"panel/internal/provider"
	"panel/internal/server/storage"
	"panel/internal/store"
	"panel/internal/vault"
)

func TestP0SchemaVersionGuard(t *testing.T) {
	dir := t.TempDir()
	v, err := vault.LoadOrInit(dir)
	if err != nil {
		t.Fatalf("vault init: %v", err)
	}
	st, err := store.Open(dir, v)
	if err != nil {
		t.Fatalf("store open: %v", err)
	}
	if _, err := st.DB.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, store.CurrentSchemaVersion+1)); err != nil {
		t.Fatalf("bump user_version: %v", err)
	}
	_ = st.Close()

	if _, err := store.Open(dir, v); err == nil || !strings.Contains(err.Error(), "newer than supported version") {
		t.Fatalf("expected newer schema version rejection, got err=%v", err)
	}
}

func TestP0APITokenAndViewerBoundaries(t *testing.T) {
	t.Setenv("PANEL_INIT_PASS", "P0TestPass123!")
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

	loginRes, err := srv.authSvc.Login("admin", "P0TestPass123!", "127.0.0.1", "test")
	if err != nil {
		t.Fatalf("admin login: %v", err)
	}
	adminCookie := &http.Cookie{Name: auth.SessionCookieName, Value: loginRes.Token}

	createKey := func(name, scopes string) string {
		b, _ := json.Marshal(map[string]string{
			"name":        name,
			"scopes":      scopes,
			"allowed_ips": `["127.0.0.1"]`,
		})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/api-keys", bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(adminCookie)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("create api key %s: %d %s", name, rr.Code, rr.Body.String())
		}
		var resp apiResp[struct {
			Token string `json:"token"`
		}]
		_ = json.Unmarshal(rr.Body.Bytes(), &resp)
		return resp.Data.Token
	}

	writeTok := createKey("write-only", `["write"]`)
	starTok := createKey("full-star", `["*"]`)

	// write token must NOT create admin users or export migration bundles
	for _, tc := range []struct {
		path string
		body string
	}{
		{"/api/v1/auth/users", `{"username":"eviladmin","password":"Password123!","role":"admin"}`},
		{"/api/v1/settings/migration/export", `{"passphrase":"StrongPass#2026"}`},
	} {
		req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
		req.RemoteAddr = "127.0.0.1:1234"
		req.Header.Set("Authorization", "Bearer "+writeTok)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Confirm-Action", "true")
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusForbidden {
			t.Fatalf("write token unexpectedly allowed %s: status=%d body=%s", tc.path, rr.Code, rr.Body.String())
		}
	}

	// * token passes scope gate on /auth/users
	reqStar := httptest.NewRequest(http.MethodPost, "/api/v1/auth/users", strings.NewReader(`{"username":"starviewer","password":"ViewerPass123!","role":"viewer"}`))
	reqStar.RemoteAddr = "127.0.0.1:1234"
	reqStar.Header.Set("Authorization", "Bearer "+starTok)
	reqStar.Header.Set("Content-Type", "application/json")
	rrStar := httptest.NewRecorder()
	h.ServeHTTP(rrStar, reqStar)
	if rrStar.Code != http.StatusOK {
		t.Fatalf("* token create viewer expected 200, got %d (%s)", rrStar.Code, rrStar.Body.String())
	}

	// Insert compose stack with sensitive YAML & env
	encEnv, _ := v.Encrypt("DB_PASS=supersecret")
	now := time.Now().Unix()
	if _, err := st.DB.Exec(`INSERT INTO compose_stacks(id, node_id, name, work_dir, compose_yaml, env_enc, status, created_at, updated_at) VALUES (?, 'local', ?, ?, ?, ?, 'running', ?, ?)`,
		"stk_1", "secret-stack", "/opt/stacks/secret", "services:\n  app:\n    environment:\n      TOKEN: inline_secret\n", encEnv, now, now); err != nil {
		t.Fatalf("insert stack: %v", err)
	}

	viewerLogin, err := srv.authSvc.Login("starviewer", "ViewerPass123!", "127.0.0.1", "test")
	if err != nil {
		t.Fatalf("viewer login: %v", err)
	}
	viewerCookie := &http.Cookie{Name: auth.SessionCookieName, Value: viewerLogin.Token}

	// Viewer must be denied /api/v1/crons
	reqCron := httptest.NewRequest(http.MethodGet, "/api/v1/crons", nil)
	reqCron.AddCookie(viewerCookie)
	rrCron := httptest.NewRecorder()
	h.ServeHTTP(rrCron, reqCron)
	if rrCron.Code != http.StatusForbidden {
		t.Fatalf("viewer GET /api/v1/crons: got %d, want 403", rrCron.Code)
	}

	// Viewer must see redacted compose_yaml and env on /api/v1/docker/stacks
	reqStk := httptest.NewRequest(http.MethodGet, "/api/v1/docker/stacks", nil)
	reqStk.AddCookie(viewerCookie)
	rrStk := httptest.NewRecorder()
	h.ServeHTTP(rrStk, reqStk)
	if rrStk.Code != http.StatusOK {
		t.Fatalf("viewer GET /api/v1/docker/stacks: got %d", rrStk.Code)
	}
	if strings.Contains(rrStk.Body.String(), "inline_secret") || strings.Contains(rrStk.Body.String(), "supersecret") {
		t.Fatalf("viewer leaked compose secret: %s", rrStk.Body.String())
	}
	if !strings.Contains(rrStk.Body.String(), `"compose_redacted":true`) || !strings.Contains(rrStk.Body.String(), `"env_redacted":true`) {
		t.Fatalf("expected compose_redacted and env_redacted flags, got %s", rrStk.Body.String())
	}
}

func TestP0BackupRetentionScopedByNodeAndDirRestore(t *testing.T) {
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

	now := time.Now().Unix()
	for _, nid := range []string{"node_a", "node_b"} {
		_, err := st.DB.Exec(`INSERT INTO nodes(id, name, enroll_token_hash, public_ip, status, created_at, updated_at) VALUES (?, ?, 'hash', '127.0.0.1', 'online', ?, ?)`, nid, nid, now, now)
		if err != nil {
			t.Fatalf("insert node %s: %v", nid, err)
		}
	}
	insertRec := func(id, nid string, ts int64) {
		p := filepath.Join(dir, id+".tar.gz")
		_ = os.WriteFile(p, []byte("archive"), 0o600)
		_, err := st.DB.Exec(`INSERT INTO backup_records(id, node_id, category, source_id, source_name, storage_id, object_path, size_bytes, status, started_at, finished_at, created_at)
			VALUES (?, ?, 'website', 'site_1', 'demo', 'st_local', ?, 7, 'success', ?, ?, ?)`, id, nid, p, ts, ts, ts)
		if err != nil {
			t.Fatalf("insert backup %s: %v", id, err)
		}
	}
	insertRec("bak_a1", "node_a", 100)
	insertRec("bak_a2", "node_a", 200)
	insertRec("bak_b1", "node_b", 50)

	// Prune node_a down to keep=1; node_b's record must stay untouched
	storage.EnforceRetention(st, "node_a", "website", "site_1", 1)

	var aCount, bCount int
	_ = st.DB.QueryRow(`SELECT COUNT(1) FROM backup_records WHERE node_id='node_a'`).Scan(&aCount)
	_ = st.DB.QueryRow(`SELECT COUNT(1) FROM backup_records WHERE node_id='node_b'`).Scan(&bCount)
	if aCount != 1 || bCount != 1 {
		t.Fatalf("expected node_a=1, node_b=1 after scoped retention, got node_a=%d node_b=%d", aCount, bCount)
	}

	// Safe directory restore validation
	srv := NewServer(st, provider.NewMock(dir))
	defer srv.Close()

	srcDir := filepath.Join(dir, "app_src")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatalf("mkdir src: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "hello.txt"), []byte("safe-restore"), 0o600); err != nil {
		t.Fatalf("write src file: %v", err)
	}
	archivePath := filepath.Join(dir, "dirbak.tar.gz")
	if err := srv.fm.Compress([]string{srcDir}, archivePath); err != nil {
		t.Fatalf("compress dir: %v", err)
	}

	for _, badTarget := range []string{"", "/", "relative/path"} {
		if err := srv.restoreLocalBackupArchive("directory", badTarget, archivePath, func(string) {}); err == nil {
			t.Fatalf("expected directory restore to reject unsafe target %q", badTarget)
		}
	}

	_ = os.RemoveAll(srcDir)
	if err := srv.restoreLocalBackupArchive("directory", srcDir, archivePath, func(string) {}); err != nil {
		t.Fatalf("restoreLocalBackupArchive valid target failed: %v", err)
	}
	restoredBytes, err := os.ReadFile(filepath.Join(srcDir, "hello.txt"))
	if err != nil || string(restoredBytes) != "safe-restore" {
		t.Fatalf("restored file content mismatch: err=%v got=%q", err, string(restoredBytes))
	}
}

func TestP0CronValidationAndLogRotate(t *testing.T) {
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

	cm := cronmgr.NewManager(st)
	if _, err := cm.Create(cronmgr.Job{Name: "bad", JobType: "totally_unknown", CronExpr: "0 3 * * *"}); err == nil {
		t.Fatalf("expected unknown cron job_type to be rejected")
	}

	emptyShell, err := cm.Create(cronmgr.Job{Name: "empty-shell", JobType: "shell", CronExpr: "0 3 * * *", PayloadJSON: `{}`})
	if err != nil {
		t.Fatalf("create empty shell cron: %v", err)
	}
	rec, err := cm.RunNowContext(context.Background(), emptyShell.ID, "manual")
	if err != nil || rec.Status != "failed" {
		t.Fatalf("expected empty shell cron to record failed, got err=%v status=%q", err, rec.Status)
	}

	// log_rotate rejects outside allowed directories
	badRot, err := cm.Create(cronmgr.Job{
		Name:        "bad-rot",
		JobType:     "log_rotate",
		CronExpr:    "0 3 * * *",
		PayloadJSON: `{"path":"/etc/passwd","max_size_mb":1,"keep":2}`,
	})
	if err != nil {
		t.Fatalf("create bad-rot: %v", err)
	}
	badRec, err := cm.RunNowContext(context.Background(), badRot.ID, "manual")
	if err != nil || badRec.Status != "failed" {
		t.Fatalf("expected log_rotate on /etc/passwd to fail, got err=%v status=%q", err, badRec.Status)
	}

	// log_rotate succeeds inside DataDir/logs
	logDir := filepath.Join(dir, "logs")
	_ = os.MkdirAll(logDir, 0o755)
	logFile := filepath.Join(logDir, "app.log")
	bigData := bytes.Repeat([]byte("A"), 2*1024*1024)
	if err := os.WriteFile(logFile, bigData, 0o600); err != nil {
		t.Fatalf("write big log: %v", err)
	}
	pay, _ := json.Marshal(map[string]any{"path": filepath.Join(logDir, "*.log"), "max_size_mb": 1, "keep": 3})
	okRot, err := cm.Create(cronmgr.Job{Name: "ok-rot", JobType: "log_rotate", CronExpr: "0 3 * * *", PayloadJSON: string(pay)})
	if err != nil {
		t.Fatalf("create ok-rot: %v", err)
	}
	okRec, err := cm.RunNowContext(context.Background(), okRot.ID, "manual")
	if err != nil || okRec.Status != "success" {
		t.Fatalf("expected log_rotate success, got err=%v status=%q out=%s", err, okRec.Status, okRec.OutputLog)
	}
	if fi, serr := os.Stat(logFile); serr != nil || fi.Size() != 0 {
		t.Fatalf("expected rotated log file truncated to 0, err=%v size=%v", serr, fi)
	}
	if _, serr := os.Stat(logFile + ".1.gz"); serr != nil {
		t.Fatalf("expected rotated gzip archive %s.1.gz to exist: %v", logFile, serr)
	}
}

func TestP0MigrationPassphraseBundleAndPreRestoreBackup(t *testing.T) {
	t.Setenv("PANEL_INIT_PASS", "MigPass123!")
	dir := t.TempDir()
	v, err := vault.LoadOrInit(dir)
	if err != nil {
		t.Fatalf("vault init: %v", err)
	}
	st, err := store.Open(dir, v)
	if err != nil {
		t.Fatalf("store open: %v", err)
	}
	defer func() { _ = st.Close() }()

	srv := NewServer(st, provider.NewMock(dir))
	srv.onExit = func() {} // prevent os.Exit in test
	defer srv.Close()
	h := srv.Router(true)

	loginRes, err := srv.authSvc.Login("admin", "MigPass123!", "127.0.0.1", "test")
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	cookie := &http.Cookie{Name: auth.SessionCookieName, Value: loginRes.Token}

	// Missing/short passphrase must fail with 400
	reqBad := httptest.NewRequest(http.MethodPost, "/api/v1/settings/migration/export", strings.NewReader(`{"passphrase":"123"}`))
	reqBad.Header.Set("Content-Type", "application/json")
	reqBad.Header.Set("X-Confirm-Action", "true")
	reqBad.AddCookie(cookie)
	rrBad := httptest.NewRecorder()
	h.ServeHTTP(rrBad, reqBad)
	if rrBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for short migration passphrase, got %d", rrBad.Code)
	}

	// Valid passphrase export produces PNLMIG1 encrypted bundle (not gzip)
	reqExp := httptest.NewRequest(http.MethodPost, "/api/v1/settings/migration/export", strings.NewReader(`{"passphrase":"ExportSecret#2026"}`))
	reqExp.Header.Set("Content-Type", "application/json")
	reqExp.Header.Set("X-Confirm-Action", "true")
	reqExp.AddCookie(cookie)
	rrExp := httptest.NewRecorder()
	h.ServeHTTP(rrExp, reqExp)
	if rrExp.Code != http.StatusOK {
		t.Fatalf("export failed: %d %s", rrExp.Code, rrExp.Body.String())
	}
	bundleBytes := rrExp.Body.Bytes()
	if !bytes.HasPrefix(bundleBytes, []byte("PNLMIG1\x00")) {
		t.Fatalf("expected encrypted PNLMIG1 header on exported bundle, got prefix %q", bundleBytes[:min(8, len(bundleBytes))])
	}

	uploadMig := func(filename string, data []byte, fields map[string]string) *httptest.ResponseRecorder {
		var body bytes.Buffer
		mw := multipart.NewWriter(&body)
		for k, val := range fields {
			_ = mw.WriteField(k, val)
		}
		fw, _ := mw.CreateFormFile("bundle", filename)
		_, _ = io.Copy(fw, bytes.NewReader(data))
		_ = mw.Close()
		req := httptest.NewRequest(http.MethodPost, "/api/v1/settings/migration/import", &body)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		req.Header.Set("X-Confirm-Action", "true")
		req.AddCookie(cookie)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}

	// Wrong passphrase fails
	if rr := uploadMig("panel.pmig", bundleBytes, map[string]string{"passphrase": "WrongSecret#2026"}); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on wrong migration passphrase, got %d (%s)", rr.Code, rr.Body.String())
	}

	// Unencrypted gzip magic without allow_legacy=true fails
	if rr := uploadMig("legacy.tar.gz", []byte("\x1f\x8b\x08\x00legacy"), nil); rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "allow_legacy") {
		t.Fatalf("expected 400 allow_legacy check, got %d (%s)", rr.Code, rr.Body.String())
	}

	// Valid passphrase succeeds and creates pre-restore backup directory
	if rr := uploadMig("panel.pmig", bundleBytes, map[string]string{"passphrase": "ExportSecret#2026"}); rr.Code != http.StatusOK {
		t.Fatalf("valid migration import failed: %d (%s)", rr.Code, rr.Body.String())
	}
	matches, _ := filepath.Glob(filepath.Join(dir, "backups", "pre-restore-*", "panel.db"))
	if len(matches) == 0 {
		t.Fatalf("expected pre-restore backup panel.db to be created under %s/backups/pre-restore-*", dir)
	}
}

func TestP0AgentInstallScriptIntegrityAndTaskCancel(t *testing.T) {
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

	nid, tok, err := srv.hub.CreatePendingNode("n1", "203.0.113.10")
	if err != nil {
		t.Fatalf("CreatePendingNode: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/v1/agent/install.sh?token=%s&node_id=%s", tok, nid), nil)
	req.Host = "panel.example.com:18888"
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("agent install.sh status=%d body=%s", rr.Code, rr.Body.String())
	}
	script := rr.Body.String()
	for _, want := range []string{"sha256sum /opt/panel/panel-agent.new", "mv -f /opt/panel/panel-agent.new /opt/panel/panel-agent", "ExecStopPost="} {
		if !strings.Contains(script, want) {
			t.Fatalf("expected install script to contain %q", want)
		}
	}

	// Cancel propagation via StartAsyncStreamContext
	canceledCh := make(chan struct{})
	tsk := srv.taskMgr.StartAsyncStreamContext("local", "test_cancel", "cancellable", func(ctx context.Context, _ func(string)) error {
		<-ctx.Done()
		close(canceledCh)
		return ctx.Err()
	})
	if err := srv.taskMgr.Cancel(tsk.ID); err != nil {
		t.Fatalf("Cancel failed: %v", err)
	}
	select {
	case <-canceledCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for cancelled context signal")
	}
	// Give defer DB update a moment to complete
	time.Sleep(50 * time.Millisecond)
	var status string
	_ = st.DB.QueryRow(`SELECT status FROM async_tasks WHERE id=?`, tsk.ID).Scan(&status)
	if status != "cancelled" {
		t.Fatalf("expected async task status 'cancelled', got %q", status)
	}
}
