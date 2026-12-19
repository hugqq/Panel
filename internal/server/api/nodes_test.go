package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"panel/internal/auth"
	"panel/internal/provider"
	"panel/internal/server/nodehub"
	"panel/internal/store"
	"panel/internal/vault"
)

type apiResp[T any] struct {
	Code    int    `json:"code"`
	Data    T      `json:"data"`
	Message string `json:"message"`
}

func TestUpdateNode(t *testing.T) {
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

	doReq := func(method, path string, body any, host string, withAuth bool, extraHeaders map[string]string) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		if body != nil {
			if err := json.NewEncoder(&buf).Encode(body); err != nil {
				t.Fatalf("encode body: %v", err)
			}
		}
		req := httptest.NewRequest(method, path, &buf)
		if host != "" {
			req.Host = host
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if withAuth {
			req.AddCookie(cookie)
		}
		for k, val := range extraHeaders {
			req.Header.Set(k, val)
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}

	// 1. Unauthenticated -> 401
	rr := doReq(http.MethodPut, "/api/v1/nodes/local", map[string]string{"name": "demo"}, "", false, nil)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated PUT: got %d, want 401", rr.Code)
	}

	// 2. Rename local node + verify fillLocalNodeIP & GET /api/v1/nodes
	rr = doReq(http.MethodPut, "/api/v1/nodes/local", map[string]string{"name": "德国法兰克福-主控"}, "203.0.113.10:18888", true, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("rename local: got %d (%s), want 200", rr.Code, rr.Body.String())
	}
	var oneResp apiResp[nodehub.NodeInfo]
	if err := json.Unmarshal(rr.Body.Bytes(), &oneResp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if oneResp.Code != 0 || oneResp.Data.Name != "德国法兰克福-主控" || oneResp.Data.PublicIP != "203.0.113.10" {
		t.Fatalf("unexpected rename local response: %+v", oneResp)
	}

	listRR := doReq(http.MethodGet, "/api/v1/nodes", nil, "203.0.113.10:18888", true, nil)
	if listRR.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/nodes: got %d", listRR.Code)
	}
	var listResp apiResp[[]nodehub.NodeInfo]
	if err := json.Unmarshal(listRR.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("decode list response: %v", err)
	}
	if len(listResp.Data) == 0 || listResp.Data[0].Name != "德国法兰克福-主控" {
		t.Fatalf("GET /api/v1/nodes did not return updated name: %+v", listResp.Data)
	}

	// 3. Trim whitespace
	rr = doReq(http.MethodPut, "/api/v1/nodes/local", map[string]string{"name": "  my-node  "}, "", true, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("trim rename: got %d (%s), want 200", rr.Code, rr.Body.String())
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &oneResp); err != nil || oneResp.Data.Name != "my-node" {
		t.Fatalf("expected trimmed name 'my-node', got %+v (err=%v)", oneResp, err)
	}

	// 4. Same-name no-op
	rr = doReq(http.MethodPut, "/api/v1/nodes/local", map[string]string{"name": "my-node"}, "", true, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("same-name no-op: got %d (%s), want 200", rr.Code, rr.Body.String())
	}

	// 5. Invalid names -> 400
	for _, bad := range []string{"", "   ", strings.Repeat("中", 65), "bad\nname"} {
		rr = doReq(http.MethodPut, "/api/v1/nodes/local", map[string]string{"name": bad}, "", true, nil)
		if rr.Code != http.StatusBadRequest {
			t.Fatalf("invalid name %q: got %d (%s), want 400", bad, rr.Code, rr.Body.String())
		}
	}

	// 6. 64-rune name -> 200
	name64 := strings.Repeat("中", 64)
	rr = doReq(http.MethodPut, "/api/v1/nodes/local", map[string]string{"name": name64}, "", true, nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("64-rune name: got %d (%s), want 200", rr.Code, rr.Body.String())
	}

	// 7. Duplicate name conflict -> 409 (code 40901)
	edgeID, _, err := srv.hub.CreatePendingNode("edge-1", "1.2.3.4")
	if err != nil {
		t.Fatalf("create pending node: %v", err)
	}
	rr = doReq(http.MethodPut, "/api/v1/nodes/local", map[string]string{"name": "edge-1"}, "", true, nil)
	if rr.Code != http.StatusConflict {
		t.Fatalf("duplicate name: got %d (%s), want 409", rr.Code, rr.Body.String())
	}
	var errResp apiResp[any]
	if err := json.Unmarshal(rr.Body.Bytes(), &errResp); err != nil || errResp.Code != 40901 {
		t.Fatalf("expected code 40901, got %+v (err=%v)", errResp, err)
	}

	// 8. Unknown node -> 404 (code 40404)
	rr = doReq(http.MethodPut, "/api/v1/nodes/node_missing", map[string]string{"name": "valid"}, "", true, nil)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("unknown node: got %d (%s), want 404", rr.Code, rr.Body.String())
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &errResp); err != nil || errResp.Code != 40404 {
		t.Fatalf("expected code 40404, got %+v (err=%v)", errResp, err)
	}

	// 9. Rename offline remote node with X-Node-ID set -> 200 (must run on master, not proxy)
	rr = doReq(http.MethodPut, "/api/v1/nodes/"+edgeID, map[string]string{"name": "edge-renamed"}, "", true, map[string]string{"X-Node-ID": edgeID})
	if rr.Code != http.StatusOK {
		t.Fatalf("rename remote node with X-Node-ID: got %d (%s), want 200", rr.Code, rr.Body.String())
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &oneResp); err != nil || oneResp.Data.Name != "edge-renamed" {
		t.Fatalf("expected 'edge-renamed', got %+v (err=%v)", oneResp, err)
	}
}
