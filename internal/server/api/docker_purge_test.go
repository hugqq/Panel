package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"panel/internal/agentcore/hostsys"
	"panel/internal/auth"
	"panel/internal/provider"
	"panel/internal/store"
	"panel/internal/vault"
)

func TestDockerPurgeRequiresConfirmAction(t *testing.T) {
	hostsys.ForceMock = true
	defer func() { hostsys.ForceMock = false }()

	t.Setenv("PANEL_INIT_PASS", "PurgePass123!")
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

	loginRes, err := srv.authSvc.Login("admin", "PurgePass123!", "127.0.0.1", "test")
	if err != nil {
		t.Fatalf("login admin: %v", err)
	}
	adminCookie := &http.Cookie{Name: auth.SessionCookieName, Value: loginRes.Token}

	doPost := func(path string, body map[string]any, confirm bool) *httptest.ResponseRecorder {
		b, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		if confirm {
			req.Header.Set("X-Confirm-Action", "true")
		}
		req.AddCookie(adminCookie)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}

	// Ensure at least one app template exists for /api/v1/apps/install
	if _, err := st.DB.Exec(`INSERT OR IGNORE INTO app_templates(id, slug, name, category, version, compose_yaml, env_schema_json, is_builtin, created_at, updated_at)
		VALUES ('tpl_test_purge', 'test-purge-app', 'Test Purge App', 'test', '1.0', 'services:\n  app:\n    image: alpine\n', '[]', 0, 1700000000, 1700000000)`); err != nil {
		t.Fatalf("seed app template: %v", err)
	}

	cases := []struct {
		name string
		path string
		body map[string]any
	}{
		{
			name: "qmediasync_purge_data",
			path: "/api/v1/tools/qmediasync/install",
			body: map[string]any{"purge_data": true},
		},
		{
			name: "qmediasync_purge_media",
			path: "/api/v1/tools/qmediasync/install",
			body: map[string]any{"purge_media": true},
		},
		{
			name: "emby_purge_data",
			path: "/api/v1/tools/emby/install",
			body: map[string]any{"purge_data": true},
		},
		{
			name: "emby_purge_media",
			path: "/api/v1/tools/emby/install",
			body: map[string]any{"purge_media": true},
		},
		{
			name: "vertex_purge_data",
			path: "/api/v1/tools/vertex/install",
			body: map[string]any{"purge_data": true},
		},
		{
			name: "pt_stack_vertex_purge",
			path: "/api/v1/tools/stack/install",
			body: map[string]any{
				"install_qb":     false,
				"install_vertex": true,
				"vertex":         map[string]any{"purge_data": true},
			},
		},
		{
			name: "emby_stack_purge",
			path: "/api/v1/tools/emby-stack/install",
			body: map[string]any{
				"install_emby":       true,
				"install_qmediasync": true,
				"emby":               map[string]any{"purge_media": true},
				"qmediasync":         map[string]any{"purge_data": true, "purge_media": true},
			},
		},
		{
			name: "db_container_purge",
			path: "/api/v1/databases/engine/install",
			body: map[string]any{
				"engine":      "postgresql",
				"version":     "17",
				"deploy_mode": "container",
				"port":        55439,
				"purge_data":  true,
			},
		},
		{
			name: "compose_stack_purge",
			path: "/api/v1/docker/stacks",
			body: map[string]any{
				"name":         "purge-test-stack",
				"compose_yaml": "services:\n  app:\n    image: alpine\n",
				"env":          "TZ=Asia/Shanghai\n",
				"action":       "save",
				"purge_data":   true,
			},
		},
		{
			name: "app_install_purge",
			path: "/api/v1/apps/install",
			body: map[string]any{
				"slug":       "test-purge-app",
				"name":       "test-purge-app-1",
				"purge_data": true,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rrNo := doPost(tc.path, tc.body, false)
			if rrNo.Code == http.StatusOK {
				t.Fatalf("expected confirm rejection without X-Confirm-Action, got 200 body=%s", rrNo.Body.String())
			}
			rrYes := doPost(tc.path, tc.body, true)
			if rrYes.Code != http.StatusOK {
				t.Fatalf("expected 200 with X-Confirm-Action, got %d body=%s", rrYes.Code, rrYes.Body.String())
			}
		})
	}
}
