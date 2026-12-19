package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"runtime"
	"testing"
	"time"

	"panel/internal/auth"
	"panel/internal/provider"
	"panel/internal/store"
	"panel/internal/vault"
)

func TestEmbyStackAPIEndpoints(t *testing.T) {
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

	doReq := func(method, path string, cookie *http.Cookie, body any, confirm bool) *httptest.ResponseRecorder {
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
		if confirm {
			req.Header.Set("X-Confirm-Action", "true")
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}

	adminCookie := login("admin", "AdminPass123!")

	// Create viewer account
	if rr := doReq(http.MethodPost, "/api/v1/auth/users", adminCookie, map[string]string{
		"username": "viewer1",
		"password": "ViewerPass123!",
		"role":     "viewer",
	}, false); rr.Code != http.StatusOK {
		t.Fatalf("create viewer: %d %s", rr.Code, rr.Body.String())
	}
	viewerCookie := login("viewer1", "ViewerPass123!")

	// 1. Catalog exposes Emby & QMediaSync defaults
	rr := doReq(http.MethodGet, "/api/v1/tools/catalog", adminCookie, nil, false)
	if rr.Code != http.StatusOK {
		t.Fatalf("catalog failed: %d %s", rr.Code, rr.Body.String())
	}
	var catResp struct {
		Data struct {
			DefaultEmbyImage string `json:"default_emby_image"`
			DefaultQMSImage  string `json:"default_qmediasync_image"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &catResp); err != nil {
		t.Fatal(err)
	}
	if catResp.Data.DefaultEmbyImage != "amilys/embyserver:latest" || catResp.Data.DefaultQMSImage != "qicfan/qmediasync:latest" {
		t.Fatalf("unexpected catalog defaults: %+v", catResp.Data)
	}

	// 2. Status returns emby and qmediasync objects (viewer also allowed GET)
	rr = doReq(http.MethodGet, "/api/v1/tools/status", viewerCookie, nil, false)
	if rr.Code != http.StatusOK {
		t.Fatalf("viewer status failed: %d %s", rr.Code, rr.Body.String())
	}
	var stResp struct {
		Data struct {
			Emby struct {
				Installed     bool   `json:"installed"`
				ContainerName string `json:"container_name"`
				LocalMounts   []struct {
					HostPath      string `json:"host_path"`
					ContainerPath string `json:"container_path"`
					ReadOnly      bool   `json:"read_only"`
				} `json:"local_mounts"`
			} `json:"emby"`
			QMediaSync struct {
				Installed     bool   `json:"installed"`
				ContainerName string `json:"container_name"`
			} `json:"qmediasync"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &stResp); err != nil {
		t.Fatal(err)
	}
	if stResp.Data.Emby.ContainerName != "emby" || stResp.Data.QMediaSync.ContainerName != "qmediasync" {
		t.Fatalf("unexpected status defaults: %+v", stResp.Data)
	}

	// 3. Viewer is blocked on all Emby / QMediaSync / stack mutations
	for _, ep := range []string{
		"/api/v1/tools/emby/install",
		"/api/v1/tools/qmediasync/install",
		"/api/v1/tools/emby-stack/install",
	} {
		if rr := doReq(http.MethodPost, ep, viewerCookie, map[string]any{}, false); rr.Code != http.StatusForbidden {
			t.Fatalf("viewer expected 403 on %s, got %d (%s)", ep, rr.Code, rr.Body.String())
		}
	}

	// 4. Colliding ports are rejected with 400
	rr = doReq(http.MethodPost, "/api/v1/tools/emby-stack/install", adminCookie, map[string]any{
		"install_emby":       true,
		"install_qmediasync": true,
		"emby":               map[string]any{"port": 8095},
		"qmediasync":         map[string]any{"proxy_port": 8095},
	}, false)
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on colliding ports, got %d (%s)", rr.Code, rr.Body.String())
	}

	// 5. On non-Linux (Windows mock), test async stack install & confirmed uninstall lifecycle
	if runtime.GOOS != "linux" {
		rr = doReq(http.MethodPost, "/api/v1/tools/emby-stack/install", adminCookie, map[string]any{
			"install_emby":       true,
			"install_qmediasync": true,
			"media_dir":          "/opt/emby-115/media",
			"tz":                 "Asia/Shanghai",
			"emby": map[string]any{
				"local_mounts": []map[string]any{
					{"host_path": "/data/movies", "container_path": "/local/movies", "read_only": true},
				},
			},
		}, false)
		if rr.Code != http.StatusOK {
			t.Fatalf("stack install failed: %d %s", rr.Code, rr.Body.String())
		}

		deadline := time.Now().Add(3 * time.Second)
		installedBoth := false
		for time.Now().Before(deadline) {
			srr := doReq(http.MethodGet, "/api/v1/tools/status", adminCookie, nil, false)
			_ = json.Unmarshal(srr.Body.Bytes(), &stResp)
			if stResp.Data.Emby.Installed && stResp.Data.QMediaSync.Installed {
				installedBoth = true
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if !installedBoth {
			t.Fatalf("expected emby and qmediasync installed via mock, got %+v", stResp.Data)
		}
		if len(stResp.Data.Emby.LocalMounts) != 1 ||
			stResp.Data.Emby.LocalMounts[0].HostPath != "/data/movies" ||
			stResp.Data.Emby.LocalMounts[0].ContainerPath != "/local/movies" ||
			!stResp.Data.Emby.LocalMounts[0].ReadOnly {
			t.Fatalf("expected round-tripped local_mounts, got %+v", stResp.Data.Emby.LocalMounts)
		}

		// Uninstall without X-Confirm-Action must fail
		if rr := doReq(http.MethodPost, "/api/v1/tools/emby/uninstall", adminCookie, map[string]bool{"purge_data": false}, false); rr.Code == http.StatusOK {
			t.Fatalf("expected uninstall without X-Confirm-Action to be rejected, got 200")
		}

		// Uninstall with X-Confirm-Action succeeds and clears installed flag
		if rr := doReq(http.MethodPost, "/api/v1/tools/emby/uninstall", adminCookie, map[string]bool{"purge_data": false}, true); rr.Code != http.StatusOK {
			t.Fatalf("confirmed emby uninstall failed: %d %s", rr.Code, rr.Body.String())
		}

		deadline = time.Now().Add(3 * time.Second)
		cleared := false
		for time.Now().Before(deadline) {
			srr := doReq(http.MethodGet, "/api/v1/tools/status", adminCookie, nil, false)
			_ = json.Unmarshal(srr.Body.Bytes(), &stResp)
			if !stResp.Data.Emby.Installed {
				cleared = true
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		if !cleared {
			t.Fatalf("expected emby.installed to become false after uninstall")
		}
	}
}
