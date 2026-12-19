package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"panel/internal/auth"
	"panel/internal/provider"
	"panel/internal/store"
	"panel/internal/vault"
)

func TestExtendedAPIsAndRBAC(t *testing.T) {
	t.Setenv("PANEL_INIT_PASS", "ExtPass123!")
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

	loginRes, err := srv.authSvc.Login("admin", "ExtPass123!", "127.0.0.1", "test")
	if err != nil {
		t.Fatalf("admin login: %v", err)
	}
	adminCookie := &http.Cookie{Name: auth.SessionCookieName, Value: loginRes.Token}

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

	// 1. Node metadata update (tags + region_mode) & batch exec
	if rr := doReq(http.MethodPut, "/api/v1/nodes/local", adminCookie, map[string]any{
		"region_mode": "cn",
		"tags":        []string{"prod", "hk"},
	}, false); rr.Code != http.StatusOK {
		t.Fatalf("update node meta: %d %s", rr.Code, rr.Body.String())
	}
	if rr := doReq(http.MethodGet, "/api/v1/nodes/overview", adminCookie, nil, false); rr.Code != http.StatusOK {
		t.Fatalf("nodes overview: %d %s", rr.Code, rr.Body.String())
	}
	if rr := doReq(http.MethodPost, "/api/v1/nodes/batch-exec", adminCookie, map[string]any{
		"node_ids": []string{"local"},
		"command":  "echo hello-panel",
	}, true); rr.Code != http.StatusOK {
		t.Fatalf("batch exec: %d %s", rr.Code, rr.Body.String())
	}

	// 2. Traffic quota config & summary
	srv.trf.AddDelta(2*1024*1024, 3*1024*1024)
	if rr := doReq(http.MethodPut, "/api/v1/network/traffic/config", adminCookie, map[string]any{
		"enabled":   true,
		"reset_day": 15,
		"limit_gb":  500,
		"mode":      "both",
		"warn_80":   true,
	}, false); rr.Code != http.StatusOK {
		t.Fatalf("traffic config: %d %s", rr.Code, rr.Body.String())
	}
	rr := doReq(http.MethodGet, "/api/v1/network/traffic", adminCookie, nil, false)
	if rr.Code != http.StatusOK {
		t.Fatalf("traffic summary: %d %s", rr.Code, rr.Body.String())
	}
	var trResp apiResp[struct {
		RxBytes int64 `json:"rx_bytes"`
		TxBytes int64 `json:"tx_bytes"`
	}]
	_ = json.Unmarshal(rr.Body.Bytes(), &trResp)
	if trResp.Data.RxBytes < 2*1024*1024 || trResp.Data.TxBytes < 3*1024*1024 {
		t.Fatalf("unexpected traffic bytes: %+v", trResp.Data)
	}

	// 3. SSH Guard scan on mock log + unban
	mockLog := "Dec 17 20:00:00 host sshd[123]: Failed password for root from 203.0.113.88 port 50001 ssh2\n" +
		"Dec 17 20:00:02 host sshd[123]: Failed password for root from 203.0.113.88 port 50002 ssh2\n" +
		"Dec 17 20:00:04 host sshd[123]: Failed password for invalid user test from 203.0.113.88 port 50003 ssh2\n"
	_ = os.WriteFile(filepath.Join(dir, "mock_sshd_auth.log"), []byte(mockLog), 0o600)
	if rr := doReq(http.MethodPut, "/api/v1/security/ssh-guard/config", adminCookie, map[string]any{
		"enabled":    true,
		"window_sec": 600,
		"max_fails":  3,
		"ban_hours":  24,
	}, false); rr.Code != http.StatusOK {
		t.Fatalf("ssh guard config: %d %s", rr.Code, rr.Body.String())
	}
	rr = doReq(http.MethodPost, "/api/v1/security/ssh-guard/scan", adminCookie, nil, false)
	if rr.Code != http.StatusOK {
		t.Fatalf("ssh guard scan: %d %s", rr.Code, rr.Body.String())
	}
	var sgResp apiResp[struct {
		Banned []string `json:"banned"`
	}]
	_ = json.Unmarshal(rr.Body.Bytes(), &sgResp)
	if len(sgResp.Data.Banned) != 1 || sgResp.Data.Banned[0] != "203.0.113.88" {
		t.Fatalf("expected 203.0.113.88 banned, got %+v", sgResp.Data.Banned)
	}
	if rr := doReq(http.MethodDelete, "/api/v1/security/ssh-guard/bans/203.0.113.88", adminCookie, nil, false); rr.Code != http.StatusOK {
		t.Fatalf("ssh guard unban: %d %s", rr.Code, rr.Body.String())
	}

	// 4. Port forward PUT update
	fwdRR := doReq(http.MethodPost, "/api/v1/forwards", adminCookie, map[string]any{
		"entry_node_id": "local",
		"listen_port":   19001,
		"protocol":      "TCP",
		"target_node_id": "local",
		"target_addr":   "127.0.0.1:8080",
		"remark":        "init",
	}, false)
	if fwdRR.Code != http.StatusOK {
		t.Fatalf("create forward: %d %s", fwdRR.Code, fwdRR.Body.String())
	}
	var fwdCreated apiResp[struct {
		ID string `json:"id"`
	}]
	_ = json.Unmarshal(fwdRR.Body.Bytes(), &fwdCreated)
	if rr := doReq(http.MethodPut, "/api/v1/forwards/"+fwdCreated.Data.ID, adminCookie, map[string]any{
		"listen_port": 19002,
		"protocol":    "TCP+UDP",
		"target_addr": "127.0.0.1:8443",
		"remark":      "updated",
	}, false); rr.Code != http.StatusOK {
		t.Fatalf("update forward: %d %s", rr.Code, rr.Body.String())
	}
	_ = doReq(http.MethodDelete, "/api/v1/forwards/"+fwdCreated.Data.ID, adminCookie, nil, true)

	// 5. Monitors uptime + alert rules + hostsys + tunnels
	if rr := doReq(http.MethodPost, "/api/v1/monitors/uptime", adminCookie, map[string]any{
		"name":         "local-health",
		"monitor_type": "tcp",
		"target":       "127.0.0.1:1",
		"interval_sec": 60,
		"enabled":      true,
	}, false); rr.Code != http.StatusOK {
		t.Fatalf("save uptime monitor: %d %s", rr.Code, rr.Body.String())
	}
	if rr := doReq(http.MethodPost, "/api/v1/monitors/rules", adminCookie, map[string]any{
		"node_id":     "*",
		"metric_type": "cpu",
		"threshold":   95,
		"enabled":     true,
	}, false); rr.Code != http.StatusOK {
		t.Fatalf("save alert rule: %d %s", rr.Code, rr.Body.String())
	}
	if rr := doReq(http.MethodGet, "/api/v1/host/system", adminCookie, nil, false); rr.Code != http.StatusOK {
		t.Fatalf("host system: %d %s", rr.Code, rr.Body.String())
	}
	if rr := doReq(http.MethodGet, "/api/v1/network/interfaces", adminCookie, nil, false); rr.Code != http.StatusOK {
		t.Fatalf("network interfaces: %d %s", rr.Code, rr.Body.String())
	}
	if rr := doReq(http.MethodGet, "/api/v1/disks/smart", adminCookie, nil, false); rr.Code != http.StatusOK {
		t.Fatalf("disk smart: %d %s", rr.Code, rr.Body.String())
	}
	if rr := doReq(http.MethodPut, "/api/v1/tools/tunnels/frpc/config", adminCookie, map[string]any{
		"config_text": "serverAddr = \"1.2.3.4\"\n",
	}, false); rr.Code != http.StatusOK {
		t.Fatalf("save tunnel config: %d %s", rr.Code, rr.Body.String())
	}
	if rr := doReq(http.MethodGet, "/api/v1/tools/tunnels", adminCookie, nil, false); rr.Code != http.StatusOK {
		t.Fatalf("list tunnels: %d %s", rr.Code, rr.Body.String())
	}

	// 6. Viewer RBAC check on new sensitive endpoints
	_ = doReq(http.MethodPost, "/api/v1/auth/users", adminCookie, map[string]string{
		"username": "v1",
		"password": "ViewerPass123!",
		"role":     "viewer",
	}, false)
	vLogin, err := srv.authSvc.Login("v1", "ViewerPass123!", "127.0.0.1", "test")
	if err != nil {
		t.Fatalf("viewer login: %v", err)
	}
	viewerCookie := &http.Cookie{Name: auth.SessionCookieName, Value: vLogin.Token}
	for _, p := range []string{
		"/api/v1/host/network-files",
		"/api/v1/disks/remotes",
		"/api/v1/security/ssh-guard",
		"/api/v1/tools/tunnels",
	} {
		if rr := doReq(http.MethodGet, p, viewerCookie, nil, false); rr.Code != http.StatusForbidden {
			t.Fatalf("viewer expected 403 on %s, got %d", p, rr.Code)
		}
	}
}
