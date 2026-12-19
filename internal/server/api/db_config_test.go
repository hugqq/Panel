package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"panel/internal/agentcore/dbclient"
	"panel/internal/agentcore/hostsys"
	"panel/internal/auth"
	"panel/internal/provider"
	"panel/internal/server/tasks"
	"panel/internal/store"
	"panel/internal/vault"
)

func TestWebsitePreviewAndDBConfigRBAC(t *testing.T) {
	hostsys.ForceMock = true
	defer func() { hostsys.ForceMock = false }()

	t.Setenv("PANEL_INIT_PASS", "DBCfgPass123!")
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

	adminLogin, err := srv.authSvc.Login("admin", "DBCfgPass123!", "127.0.0.1", "test")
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
		"username": "viewerdb",
		"password": "ViewerPass123!",
		"role":     "viewer",
	}, false); rr.Code != http.StatusOK {
		t.Fatalf("create viewerdb: %d %s", rr.Code, rr.Body.String())
	}
	viewerLogin, err := srv.authSvc.Login("viewerdb", "ViewerPass123!", "127.0.0.1", "test")
	if err != nil {
		t.Fatalf("viewer login: %v", err)
	}
	viewerCookie := &http.Cookie{Name: auth.SessionCookieName, Value: viewerLogin.Token}

	// 1. Website preview-conf auto-completion
	rr := doReq(http.MethodPost, "/api/v1/websites/preview-conf", adminCookie, map[string]any{
		"domains":      []string{"app.example.com"},
		"proxy_target": "3000",
		"extra_conf":   "location /healthz { return 200; }",
	}, false)
	if rr.Code != http.StatusOK {
		t.Fatalf("website preview-conf: %d %s", rr.Code, rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), "http://127.0.0.1:3000") || !strings.Contains(rr.Body.String(), ".extra.conf") {
		t.Fatalf("unexpected preview-conf output: %s", rr.Body.String())
	}

	// 2. Seed mock container servers for PG, MariaDB, MySQL, Redis
	pgSrv, err := srv.dbm.InstallOrRegister("postgresql", "17-alpine", "127.0.0.1", 5432, false, "", "postgres", "PgInit123!")
	if err != nil {
		t.Fatalf("install pg: %v", err)
	}
	maSrv, err := srv.dbm.InstallOrRegister("mariadb", "11.4", "127.0.0.1", 3306, false, "", "root", "MaInit123!")
	if err != nil {
		t.Fatalf("install mariadb: %v", err)
	}
	mySrv, err := srv.dbm.InstallOrRegister("mysql", "8.4", "127.0.0.1", 3307, false, "", "root", "MyInit123!")
	if err != nil {
		t.Fatalf("install mysql: %v", err)
	}
	rdSrv, err := srv.dbm.InstallOrRegister("redis", "7.4-alpine", "127.0.0.1", 6379, false, "", "", "")
	if err != nil {
		t.Fatalf("install redis: %v", err)
	}
	extSrv, err := srv.dbm.InstallOrRegister("postgresql", "external", "", 5433, true, "10.66.0.9", "extadmin", "ExtPw123!")
	if err != nil {
		t.Fatalf("register external pg: %v", err)
	}

	// Viewer 403 and confirm guard 403
	if rr := doReq(http.MethodGet, "/api/v1/databases/servers/"+pgSrv.ID+"/config", viewerCookie, nil, false); rr.Code != http.StatusForbidden {
		t.Fatalf("expected viewer 403 on db config GET, got %d", rr.Code)
	}
	if rr := doReq(http.MethodPut, "/api/v1/databases/servers/"+pgSrv.ID+"/config", adminCookie, map[string]any{}, false); rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without X-Confirm-Action, got %d", rr.Code)
	}

	// 3. PostgreSQL config update
	rr = doReq(http.MethodPut, "/api/v1/databases/servers/"+pgSrv.ID+"/config", adminCookie, map[string]any{
		"auto_firewall": true,
		"config": map[string]any{
			"bind_addr":            "0.0.0.0",
			"new_password":         "PgNewPass456!",
			"max_connections":      300,
			"shared_buffers":       "512MB",
			"max_worker_processes": 12,
		},
	}, true)
	if rr.Code != http.StatusOK {
		t.Fatalf("pg update config: %d %s", rr.Code, rr.Body.String())
	}
	var pgCfgResp apiResp[dbclient.DBConfigResp]
	_ = json.Unmarshal(rr.Body.Bytes(), &pgCfgResp)
	if pgCfgResp.Data.Server.Host != "0.0.0.0" ||
		!strings.Contains(pgCfgResp.Data.RenderedConf, "max_connections = 300") ||
		!strings.Contains(pgCfgResp.Data.RenderedConf, "max_worker_processes = 12") ||
		!strings.Contains(pgCfgResp.Data.RenderedConf, "shared_buffers = '512MB'") {
		t.Fatalf("unexpected pg config response: %+v", pgCfgResp.Data)
	}

	// 4. MariaDB thread pool vs MySQL fallback
	rr = doReq(http.MethodPut, "/api/v1/databases/servers/"+maSrv.ID+"/config", adminCookie, map[string]any{
		"config": map[string]any{
			"bind_addr":         "0.0.0.0",
			"max_connections":   500,
			"thread_cache_size": 32,
			"thread_handling":   "pool-of-threads",
			"thread_pool_size":  16,
		},
	}, true)
	if rr.Code != http.StatusOK {
		t.Fatalf("mariadb update config: %d %s", rr.Code, rr.Body.String())
	}
	var maCfgResp apiResp[dbclient.DBConfigResp]
	_ = json.Unmarshal(rr.Body.Bytes(), &maCfgResp)
	if !strings.Contains(maCfgResp.Data.RenderedConf, "thread_handling = pool-of-threads") ||
		!strings.Contains(maCfgResp.Data.RenderedConf, "thread_pool_size = 16") ||
		!strings.Contains(maCfgResp.Data.RenderedConf, "thread_cache_size = 32") {
		t.Fatalf("unexpected mariadb rendered conf:\n%s", maCfgResp.Data.RenderedConf)
	}

	rr = doReq(http.MethodPut, "/api/v1/databases/servers/"+mySrv.ID+"/config", adminCookie, map[string]any{
		"config": map[string]any{
			"bind_addr":       "127.0.0.1",
			"thread_handling": "pool-of-threads",
			"thread_pool_size": 16,
		},
	}, true)
	if rr.Code != http.StatusOK {
		t.Fatalf("mysql update config: %d %s", rr.Code, rr.Body.String())
	}
	var myCfgResp apiResp[dbclient.DBConfigResp]
	_ = json.Unmarshal(rr.Body.Bytes(), &myCfgResp)
	if myCfgResp.Data.Config.ThreadHandling != "one-thread-per-connection" || strings.Contains(myCfgResp.Data.RenderedConf, "thread_pool_size") {
		t.Fatalf("expected mysql to ignore pool-of-threads: %+v", myCfgResp.Data)
	}

	// 5. Redis: reject 0.0.0.0 without password; accept with password & mask in preview
	if _, err := st.DB.Exec(
		`INSERT INTO db_servers(id, node_id, name, engine, deploy_mode, container_id, host, port, admin_user, admin_password_enc, image, config_json, status, created_at, updated_at)
		 VALUES('dbs_rd_nopw', 'local', 'redis-nopw', 'redis', 'container', '', '127.0.0.1', 6380, '', '', 'redis:7.4-alpine', '{}', 'online', 1, 1)`,
	); err != nil {
		t.Fatalf("insert nopw redis: %v", err)
	}
	if rr := doReq(http.MethodPut, "/api/v1/databases/servers/dbs_rd_nopw/config", adminCookie, map[string]any{
		"config": map[string]any{
			"bind_addr":  "0.0.0.0",
			"io_threads": 4,
		},
	}, true); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for redis 0.0.0.0 without password, got %d %s", rr.Code, rr.Body.String())
	}

	rr = doReq(http.MethodPut, "/api/v1/databases/servers/"+rdSrv.ID+"/config", adminCookie, map[string]any{
		"config": map[string]any{
			"bind_addr":           "0.0.0.0",
			"new_password":        "RedisSecret999!",
			"io_threads":          4,
			"io_threads_do_reads": true,
			"maxmemory":           "512mb",
			"maxmemory_policy":    "allkeys-lru",
		},
	}, true)
	if rr.Code != http.StatusOK {
		t.Fatalf("redis update config: %d %s", rr.Code, rr.Body.String())
	}
	if strings.Contains(rr.Body.String(), "RedisSecret999!") {
		t.Fatalf("plaintext redis password leaked in API response: %s", rr.Body.String())
	}
	var rdCfgResp apiResp[dbclient.DBConfigResp]
	_ = json.Unmarshal(rr.Body.Bytes(), &rdCfgResp)
	if !strings.Contains(rdCfgResp.Data.RenderedConf, "requirepass ••••••••") ||
		!strings.Contains(rdCfgResp.Data.RenderedConf, "io-threads 4") ||
		!strings.Contains(rdCfgResp.Data.RenderedConf, "maxmemory 512mb") {
		t.Fatalf("unexpected redis rendered conf:\n%s", rdCfgResp.Data.RenderedConf)
	}

	// 6. External server updates connection details cleanly
	rr = doReq(http.MethodPut, "/api/v1/databases/servers/"+extSrv.ID+"/config", adminCookie, map[string]any{
		"host":       "10.66.0.10",
		"port":       5434,
		"admin_user": "ext2",
	}, true)
	if rr.Code != http.StatusOK {
		t.Fatalf("external db update: %d %s", rr.Code, rr.Body.String())
	}

	// 7. Database host env detection + native install + invalid deploy_mode + Debian container default
	rr = doReq(http.MethodGet, "/api/v1/databases/env", adminCookie, nil, false)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/databases/env: %d %s", rr.Code, rr.Body.String())
	}
	var envResp apiResp[dbclient.HostEnvInfo]
	_ = json.Unmarshal(rr.Body.Bytes(), &envResp)
	if !envResp.Data.NativeReady || envResp.Data.Family != "debian" {
		t.Fatalf("expected native_ready debian in mock env, got %+v", envResp.Data)
	}

	if rr := doReq(http.MethodPost, "/api/v1/databases/engine/install", adminCookie, map[string]any{
		"engine":      "postgresql",
		"deploy_mode": "invalid_mode",
	}, false); rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on invalid deploy_mode, got %d %s", rr.Code, rr.Body.String())
	}

	rr = doReq(http.MethodPost, "/api/v1/databases/engine/install", adminCookie, map[string]any{
		"engine":      "postgresql",
		"version":     "17",
		"deploy_mode": "native",
		"bind_addr":   "127.0.0.1",
		"port":        5438,
	}, false)
	if rr.Code != http.StatusOK {
		t.Fatalf("native install API failed: %d %s", rr.Code, rr.Body.String())
	}
	var natTaskResp apiResp[tasks.Task]
	_ = json.Unmarshal(rr.Body.Bytes(), &natTaskResp)
	taskDone := false
	for i := 0; i < 40; i++ {
		tr := doReq(http.MethodGet, "/api/v1/tasks", adminCookie, nil, false)
		var listResp apiResp[[]tasks.Task]
		_ = json.Unmarshal(tr.Body.Bytes(), &listResp)
		for _, tsk := range listResp.Data {
			if tsk.ID == natTaskResp.Data.ID && (tsk.Status == "done" || tsk.Status == "failed") {
				if tsk.Status == "failed" {
					t.Fatalf("native install task failed: %s", tsk.LogText)
				}
				taskDone = true
				break
			}
		}
		if taskDone {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !taskDone {
		t.Fatalf("timed out waiting for native install async task %s", natTaskResp.Data.ID)
	}

	defPG, err := srv.dbm.Install(dbclient.InstallOptions{Engine: "postgresql", Port: 5439}, nil)
	if err != nil {
		t.Fatalf("default pg install: %v", err)
	}
	defRD, err := srv.dbm.Install(dbclient.InstallOptions{Engine: "redis", Port: 6389}, nil)
	if err != nil {
		t.Fatalf("default redis install: %v", err)
	}
	if defPG.Image != "postgres:17" || defRD.Image != "redis:7.4" {
		t.Fatalf("expected Debian official defaults postgres:17 and redis:7.4, got %s and %s", defPG.Image, defRD.Image)
	}
}
