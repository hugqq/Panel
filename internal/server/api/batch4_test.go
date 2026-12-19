package api

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"panel/internal/agentcore/hostsys"
	"panel/internal/auth"
	"panel/internal/provider"
	"panel/internal/store"
	"panel/internal/vault"
)

func TestBatch4FeaturesAndRBAC(t *testing.T) {
	hostsys.ForceMock = true
	defer func() { hostsys.ForceMock = false }()

	t.Setenv("PANEL_INIT_PASS", "Batch4Pass123!")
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

	adminLogin, err := srv.authSvc.Login("admin", "Batch4Pass123!", "127.0.0.1", "test")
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
		"username": "viewer4",
		"password": "ViewerPass123!",
		"role":     "viewer",
	}, false); rr.Code != http.StatusOK {
		t.Fatalf("create viewer4: %d %s", rr.Code, rr.Body.String())
	}
	viewerLogin, err := srv.authSvc.Login("viewer4", "ViewerPass123!", "127.0.0.1", "test")
	if err != nil {
		t.Fatalf("viewer login: %v", err)
	}
	viewerCookie := &http.Cookie{Name: auth.SessionCookieName, Value: viewerLogin.Token}

	// 1. Public Status Page
	now := time.Now().Unix()
	if _, err := st.DB.Exec(
		`INSERT INTO uptime_monitors(id, name, monitor_type, target, interval_sec, timeout_sec, expect_code, enabled, last_status, last_latency_ms, last_checked_at, total_checks, success_checks, created_at, updated_at)
		 VALUES('mon_b4', 'API Gateway', 'http', 'https://secret.internal/health', 60, 10, 200, 1, 'up', 22, ?, 10, 10, ?, ?)`,
		now, now, now,
	); err != nil {
		t.Fatalf("insert uptime monitor: %v", err)
	}
	rr := doReq(http.MethodPost, "/api/v1/monitors/status-pages", adminCookie, map[string]any{
		"slug":         "prod-status",
		"title":        "Production Status",
		"description":  "Core services",
		"monitor_ids":  []string{"mon_b4"},
		"enabled":      true,
		"show_targets": false,
	}, false)
	if rr.Code != http.StatusOK {
		t.Fatalf("create status page: %d %s", rr.Code, rr.Body.String())
	}

	if rr := doReq(http.MethodGet, "/api/v1/public/status/prod-status", nil, nil, false); rr.Code != http.StatusOK {
		t.Fatalf("public status JSON: %d %s", rr.Code, rr.Body.String())
	} else if strings.Contains(rr.Body.String(), "secret.internal") {
		t.Fatalf("expected target hidden when show_targets=false: %s", rr.Body.String())
	}

	if rr := doReq(http.MethodGet, "/status/prod-status", nil, nil, false); rr.Code != http.StatusOK {
		t.Fatalf("public status HTML: %d", rr.Code)
	} else if !strings.Contains(rr.Body.String(), "Production Status") || strings.Contains(rr.Body.String(), "<script") {
		t.Fatalf("unexpected public status HTML body")
	}

	if rr := doReq(http.MethodGet, "/status/missing-slug", nil, nil, false); rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for missing status page, got %d", rr.Code)
	}

	// 2. Network Tables
	if rr := doReq(http.MethodGet, "/api/v1/network/tables", adminCookie, nil, false); rr.Code != http.StatusOK {
		t.Fatalf("network tables: %d %s", rr.Code, rr.Body.String())
	} else if !strings.Contains(rr.Body.String(), `"routes"`) || !strings.Contains(rr.Body.String(), `"connections"`) {
		t.Fatalf("missing routes/connections in network tables: %s", rr.Body.String())
	}

	// 3. Disk fstab & RBAC
	if rr := doReq(http.MethodGet, "/api/v1/disks/fstab", viewerCookie, nil, false); rr.Code != http.StatusForbidden {
		t.Fatalf("expected viewer 403 on fstab, got %d", rr.Code)
	}
	if rr := doReq(http.MethodPost, "/api/v1/disks/fstab/verify", adminCookie, nil, false); rr.Code != http.StatusOK {
		t.Fatalf("verify fstab: %d %s", rr.Code, rr.Body.String())
	}
	if rr := doReq(http.MethodPost, "/api/v1/disks/fstab", adminCookie, map[string]string{
		"device":     "/dev/sdb1",
		"mountpoint": "/mnt/data",
		"fstype":     "ext4",
		"options":    "defaults,nofail",
	}, false); rr.Code != http.StatusOK {
		t.Fatalf("add fstab entry: %d %s", rr.Code, rr.Body.String())
	}
	rr = doReq(http.MethodGet, "/api/v1/disks/fstab", adminCookie, nil, false)
	if rr.Code != http.StatusOK {
		t.Fatalf("list fstab: %d %s", rr.Code, rr.Body.String())
	}
	var fsResp apiResp[struct {
		Entries []struct {
			LineNo     int    `json:"line_no"`
			Mountpoint string `json:"mountpoint"`
		} `json:"entries"`
	}]
	_ = json.Unmarshal(rr.Body.Bytes(), &fsResp)
	var rootLine, dataLine int
	for _, e := range fsResp.Data.Entries {
		if e.Mountpoint == "/" {
			rootLine = e.LineNo
		}
		if e.Mountpoint == "/mnt/data" {
			dataLine = e.LineNo
		}
	}
	if rootLine == 0 || dataLine == 0 {
		t.Fatalf("expected / and /mnt/data in fstab entries: %+v", fsResp.Data.Entries)
	}
	if rr := doReq(http.MethodDelete, "/api/v1/disks/fstab/2", adminCookie, nil, true); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 deleting /, got %d", rr.Code)
	}
	if rr := doReq(http.MethodDelete, "/api/v1/disks/fstab/3", adminCookie, nil, true); rr.Code != http.StatusOK {
		t.Fatalf("delete /mnt/data: %d %s", rr.Code, rr.Body.String())
	}

	// 4. MariaDB + SQL Console + SQLite Explorer
	rr = doReq(http.MethodPost, "/api/v1/databases/engine/install", adminCookie, map[string]any{
		"engine":   "mariadb",
		"version":  "11.4",
		"external": true,
		"host":     "127.0.0.1",
		"port":     3306,
	}, false)
	if rr.Code != http.StatusOK {
		t.Fatalf("register mariadb: %d %s", rr.Code, rr.Body.String())
	}
	var dbSrvResp apiResp[struct {
		ID string `json:"id"`
	}]
	_ = json.Unmarshal(rr.Body.Bytes(), &dbSrvResp)
	if rr := doReq(http.MethodPost, "/api/v1/databases/servers/"+dbSrvResp.Data.ID+"/query", adminCookie, map[string]string{
		"query": "SELECT 1;",
	}, false); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "mock-row") {
		t.Fatalf("mariadb SQL console: %d %s", rr.Code, rr.Body.String())
	}

	tmpDB := filepath.Join(dir, "sample.db")
	sdb, err := sql.Open("sqlite", filepath.ToSlash(tmpDB))
	if err != nil {
		t.Fatalf("open sample.db: %v", err)
	}
	_, _ = sdb.Exec(`CREATE TABLE items(id INTEGER PRIMARY KEY, label TEXT); INSERT INTO items(label) VALUES('alpha');`)
	_ = sdb.Close()

	if rr := doReq(http.MethodGet, "/api/v1/databases/sqlite/inspect?path="+tmpDB, viewerCookie, nil, false); rr.Code != http.StatusForbidden {
		t.Fatalf("expected viewer 403 on sqlite inspect, got %d", rr.Code)
	}
	if rr := doReq(http.MethodGet, "/api/v1/databases/sqlite/inspect?path="+tmpDB, adminCookie, nil, false); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "alpha") {
		t.Fatalf("sqlite inspect: %d %s", rr.Code, rr.Body.String())
	}
	if rr := doReq(http.MethodPost, "/api/v1/databases/sqlite/query", adminCookie, map[string]any{
		"path":      tmpDB,
		"query":     "SELECT label FROM items;",
		"read_only": true,
	}, false); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "alpha") {
		t.Fatalf("sqlite query: %d %s", rr.Code, rr.Body.String())
	}
	if rr := doReq(http.MethodGet, "/api/v1/databases/sqlite/inspect?path="+filepath.Join(dir, "bad.txt"), adminCookie, nil, false); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-db extension, got %d", rr.Code)
	}
}
