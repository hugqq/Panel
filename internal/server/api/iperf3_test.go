package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"runtime"
	"testing"
	"time"

	toolsmgr "panel/internal/agentcore/tools"
	"panel/internal/auth"
	"panel/internal/provider"
	"panel/internal/store"
	"panel/internal/vault"
)

func TestIperf3APILifecycle(t *testing.T) {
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

	srv := NewServer(st, provider.New(dir))
	h := srv.Router(false)

	loginRes, err := srv.authSvc.Login("admin", "TestPass123!", "127.0.0.1", "test")
	if err != nil {
		t.Fatalf("login failed: %v", err)
	}
	cookie := &http.Cookie{Name: auth.SessionCookieName, Value: loginRes.Token}

	doReq := func(method, path string, body any, withAuth bool, nodeHeader string) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			_ = json.NewEncoder(&buf).Encode(body)
		}
		req := httptest.NewRequest(method, path, &buf)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if withAuth {
			req.AddCookie(cookie)
		}
		if nodeHeader != "" {
			req.Header.Set("X-Node-ID", nodeHeader)
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}

	// 1. Requires auth
	rr := doReq(http.MethodGet, "/api/v1/tools/iperf3/server", nil, false, "")
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth, got %d", rr.Code)
	}

	// 2. Bypasses withNodeProxy even when X-Node-ID points to a non-existent remote node
	rr = doReq(http.MethodGet, "/api/v1/tools/iperf3/server", nil, true, "node_nonexistent")
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 (withNodeProxy bypass), got %d: %s", rr.Code, rr.Body.String())
	}
	var srvResp apiResp[toolsmgr.Iperf3ServerStatus]
	if err := json.Unmarshal(rr.Body.Bytes(), &srvResp); err != nil {
		t.Fatalf("decode server status: %v", err)
	}
	if srvResp.Data.Running || srvResp.Data.Enabled || srvResp.Data.Port != toolsmgr.DefaultIperf3Port {
		t.Fatalf("expected iperf3 server default off on port 5201, got %+v", srvResp.Data)
	}

	// 3. Rejects invalid port on server toggle
	rr = doReq(http.MethodPost, "/api/v1/tools/iperf3/server", map[string]any{
		"target_type": "local",
		"enabled":     true,
		"port":        80,
	}, true, "")
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for privileged port, got %d", rr.Code)
	}

	// 4. Rejects missing peer host or unsafe peer host
	rr = doReq(http.MethodPost, "/api/v1/tools/iperf3/runs", map[string]any{
		"source_type": "local",
		"peer_type":   "custom",
		"peer_host":   "1.1.1.1;rm -rf /",
	}, true, "")
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unsafe peer_host, got %d", rr.Code)
	}

	rr = doReq(http.MethodPost, "/api/v1/tools/iperf3/runs", map[string]any{
		"source_type": "local",
		"peer_type":   "custom",
	}, true, "")
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing custom peer_host, got %d", rr.Code)
	}

	// 5. Rejects missing node or ssh_host
	rr = doReq(http.MethodPost, "/api/v1/tools/iperf3/runs", map[string]any{
		"source_type": "ssh_host",
		"source_id":   "host_missing",
		"peer_type":   "custom",
		"peer_host":   "203.0.113.10",
	}, true, "")
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for missing ssh_host source, got %d", rr.Code)
	}

	if runtime.GOOS != "linux" {
		rr = doReq(http.MethodPost, "/api/v1/tools/iperf3/runs", map[string]any{
			"source_type": "local",
			"peer_type":   "custom",
			"peer_host":   "203.0.113.10",
		}, true, "")
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for local source on %s, got %d", runtime.GOOS, rr.Code)
		}
	}

	// 6. Create/list/get/delete run lifecycle & 409 guard while running
	now := time.Now().Unix()
	runID := "ipf_test01"
	opts := toolsmgr.Iperf3Options{
		Protocol:  "tcp",
		Direction: "both",
		Duration:  10,
		Parallel:  4,
		IPVersion: "auto",
	}
	if err := srv.tm.CreateIperf3Run(toolsmgr.Iperf3RunSummary{
		ID:         runID,
		SourceType: "local",
		SourceID:   "local",
		SourceName: "Master",
		PeerType:   "node",
		PeerID:     "node_hk",
		PeerName:   "HK-Edge",
		PeerHost:   "203.0.113.10",
		PeerPort:   5201,
		Options:    opts,
		Status:     "running",
		Summary:    toolsmgr.Iperf3Summary{Protocol: "tcp", Direction: "both"},
		StartedAt:  now,
	}); err != nil {
		t.Fatalf("create run: %v", err)
	}

	rr = doReq(http.MethodDelete, "/api/v1/tools/iperf3/runs/"+runID, nil, true, "")
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 deleting running run, got %d", rr.Code)
	}

	res := toolsmgr.Iperf3Result{
		Upload:   &toolsmgr.Iperf3PhaseResult{Phase: "upload", Protocol: "tcp", Bytes: 1250000000, SenderBPS: 1000000000, ReceiverBPS: 980000000, Retransmits: 2},
		Download: &toolsmgr.Iperf3PhaseResult{Phase: "download", Protocol: "tcp", Bytes: 1125000000, SenderBPS: 900000000, ReceiverBPS: 890000000, Retransmits: 1},
	}
	if err := srv.tm.FinishIperf3Run(
		runID,
		"done",
		toolsmgr.Iperf3Summary{
			Headline:    "↑ 980.00 Mbps · ↓ 890.00 Mbps",
			UploadBPS:   980000000,
			DownloadBPS: 890000000,
			Protocol:    "tcp",
			Direction:   "both",
		},
		&res,
		"done\n",
		"",
		now+20,
		20,
	); err != nil {
		t.Fatalf("finish run: %v", err)
	}

	rr = doReq(http.MethodGet, "/api/v1/tools/iperf3/runs", nil, true, "")
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 listing runs, got %d", rr.Code)
	}

	rr = doReq(http.MethodGet, "/api/v1/tools/iperf3/runs/"+runID, nil, true, "")
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 getting run detail, got %d: %s", rr.Code, rr.Body.String())
	}
	var detailResp apiResp[toolsmgr.Iperf3RunDetail]
	if err := json.Unmarshal(rr.Body.Bytes(), &detailResp); err != nil {
		t.Fatalf("decode detail: %v", err)
	}
	if detailResp.Data.Summary.Headline != "↑ 980.00 Mbps · ↓ 890.00 Mbps" || detailResp.Data.Result == nil || detailResp.Data.Result.Upload == nil {
		t.Fatalf("unexpected run detail: %+v", detailResp.Data)
	}

	rr = doReq(http.MethodDelete, "/api/v1/tools/iperf3/runs/"+runID, nil, true, "")
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 deleting finished run, got %d", rr.Code)
	}
	rr = doReq(http.MethodGet, "/api/v1/tools/iperf3/runs/"+runID, nil, true, "")
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", rr.Code)
	}
}
