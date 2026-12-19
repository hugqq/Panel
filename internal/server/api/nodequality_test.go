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

func TestNodeQualityAPILifecycle(t *testing.T) {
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
	rr := doReq(http.MethodGet, "/api/v1/tools/nodequality/runs", nil, false, "")
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth, got %d", rr.Code)
	}

	// 2. Stays on master even when X-Node-ID points to a non-existent remote node
	rr = doReq(http.MethodGet, "/api/v1/tools/nodequality/runs", nil, true, "node_nonexistent")
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 (withNodeProxy bypass), got %d: %s", rr.Code, rr.Body.String())
	}

	// 3. Rejects zero modules
	rr = doReq(http.MethodPost, "/api/v1/tools/nodequality/runs", map[string]any{
		"target_type": "local",
		"options":     map[string]any{},
	}, true, "")
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when no modules checked, got %d", rr.Code)
	}

	// 4. Rejects shell-injection backroute_province
	rr = doReq(http.MethodPost, "/api/v1/tools/nodequality/runs", map[string]any{
		"target_type": "local",
		"options":     map[string]any{"backroute": true, "backroute_province": "北京;id"},
	}, true, "")
	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unsafe province, got %d", rr.Code)
	}

	// 5. Rejects missing ssh_host
	rr = doReq(http.MethodPost, "/api/v1/tools/nodequality/runs", map[string]any{
		"target_type": "ssh_host",
		"target_id":   "host_missing",
		"options":     map[string]any{"ip": true},
	}, true, "")
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for missing ssh_host, got %d", rr.Code)
	}

	// 6. On non-Linux, rejects local target cleanly
	if runtime.GOOS != "linux" {
		rr = doReq(http.MethodPost, "/api/v1/tools/nodequality/runs", map[string]any{
			"target_type": "local",
			"options":     map[string]any{"ip": true},
		}, true, "")
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for local target on %s, got %d", runtime.GOOS, rr.Code)
		}
	}

	// 7. Create/get/delete run lifecycle & 409 guard while running
	now := time.Now().Unix()
	runID := "nq_test01"
	opts := toolsmgr.NodeQualityOptions{IP: true, Lang: "cn", Privacy: true}
	if err := srv.tm.CreateNodeQualityRun(toolsmgr.NodeQualityRunSummary{
		ID:         runID,
		TargetType: "ssh_host",
		TargetID:   "host_1",
		TargetName: "HK-Edge",
		TargetHost: "root@198.51.100.2:22",
		Options:    opts,
		Status:     "running",
		Progress:   toolsmgr.InitialProgress(opts),
		StartedAt:  now,
	}); err != nil {
		t.Fatalf("create run: %v", err)
	}

	rr = doReq(http.MethodDelete, "/api/v1/tools/nodequality/runs/"+runID, nil, true, "")
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 deleting running run, got %d", rr.Code)
	}

	rep := toolsmgr.NodeQualityReport{
		Modules: map[string]toolsmgr.NQModuleMeta{"ip": {Status: "done", ExitCode: 0, DurationSec: 5}},
	}
	if err := srv.tm.FinishNodeQualityRun(
		runID,
		"done",
		toolsmgr.NodeQualityProgress{Modules: map[string]string{"ip": "done"}, Completed: 1, Total: 1},
		toolsmgr.NodeQualitySummary{Headline: "AS123 · HK", ModulesOK: 1, ModulesTotal: 1},
		&rep,
		"# Report\n",
		"done",
		"",
		now+5,
		5,
	); err != nil {
		t.Fatalf("finish run: %v", err)
	}

	rr = doReq(http.MethodGet, "/api/v1/tools/nodequality/runs/"+runID, nil, true, "")
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 getting run detail, got %d: %s", rr.Code, rr.Body.String())
	}
	var detailResp apiResp[toolsmgr.NodeQualityRunDetail]
	if err := json.Unmarshal(rr.Body.Bytes(), &detailResp); err != nil {
		t.Fatalf("decode detail: %v", err)
	}
	if detailResp.Data.Summary.Headline != "AS123 · HK" || detailResp.Data.MarkdownReport != "# Report\n" {
		t.Fatalf("unexpected run detail: %+v", detailResp.Data)
	}

	rr = doReq(http.MethodDelete, "/api/v1/tools/nodequality/runs/"+runID, nil, true, "")
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 deleting finished run, got %d", rr.Code)
	}
	rr = doReq(http.MethodGet, "/api/v1/tools/nodequality/runs/"+runID, nil, true, "")
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after delete, got %d", rr.Code)
	}
}
