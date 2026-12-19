package api

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"panel/internal/agentcore/forward"
	"panel/internal/auth"
	"panel/internal/provider"
	"panel/internal/store"
	"panel/internal/vault"
)

func TestMultiFrontExposureAndSync(t *testing.T) {
	t.Setenv("PANEL_INIT_PASS", "MultiFront123!")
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
	defer srv.Close()
	h := srv.Router(false)

	loginRes, err := srv.authSvc.Login("admin", "MultiFront123!", "127.0.0.1", "test")
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	cookie := &http.Cookie{Name: auth.SessionCookieName, Value: loginRes.Token}

	// Start a real temporary echo server acting as an exposed origin service on node A (local)
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	defer echoLn.Close()
	echoPort := echoLn.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, aerr := echoLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	doJSON := func(method, path string, body any) *httptest.ResponseRecorder {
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
		req.AddCookie(cookie)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}

	// 1. Register two front nodes B & C
	nodeB, _, err := srv.hub.CreatePendingNode("front-B", "198.51.100.2")
	if err != nil {
		t.Fatalf("create node B: %v", err)
	}
	nodeC, _, err := srv.hub.CreatePendingNode("front-C", "198.51.100.3")
	if err != nil {
		t.Fatalf("create node C: %v", err)
	}

	// 2. Exposed ports discovery on origin node local must find echoPort
	rr := doJSON(http.MethodGet, "/api/v1/forwards/exposed-ports?target_node_id=local", nil)
	if rr.Code != http.StatusOK {
		t.Fatalf("exposed-ports: %d %s", rr.Code, rr.Body.String())
	}
	var matResp apiResp[struct {
		ExposedPorts []ExposedPortInfo `json:"exposed_ports"`
		FrontNodes   []struct {
			ID string `json:"id"`
		} `json:"front_nodes"`
	}]
	_ = json.Unmarshal(rr.Body.Bytes(), &matResp)
	foundEcho := false
	for _, p := range matResp.Data.ExposedPorts {
		if p.Port == echoPort {
			foundEcho = true
			break
		}
	}
	if !foundEcho {
		t.Fatalf("expected exposed port %d to be discovered, got %+v", echoPort, matResp.Data.ExposedPorts)
	}
	if len(matResp.Data.FrontNodes) != 2 {
		t.Fatalf("expected 2 front nodes (B & C), got %d", len(matResp.Data.FrontNodes))
	}

	// 3. Batch check echoPort on both B and C (multi-front load balancing)
	syncRR := doJSON(http.MethodPost, "/api/v1/forwards/sync-subscriptions", map[string]any{
		"target_node_id":      "local",
		"entry_node_ids":      []string{nodeB, nodeC},
		"auto_firewall":       true,
		"replace_for_entries": true,
		"selections": []map[string]any{
			{"target_port": echoPort, "listen_port": echoPort, "protocol": "TCP"},
		},
	})
	if syncRR.Code != http.StatusOK {
		t.Fatalf("sync-subscriptions: %d %s", syncRR.Code, syncRR.Body.String())
	}
	var syncResp apiResp[struct {
		Rules []forward.Rule `json:"rules"`
	}]
	_ = json.Unmarshal(syncRR.Body.Bytes(), &syncResp)
	if len(syncResp.Data.Rules) != 2 {
		t.Fatalf("expected 2 forward rules (B->A and C->A), got %d", len(syncResp.Data.Rules))
	}

	// 4. Uncheck on node B only -> C remains, B removed
	uncheckRR := doJSON(http.MethodPost, "/api/v1/forwards/sync-subscriptions", map[string]any{
		"target_node_id":      "local",
		"entry_node_ids":      []string{nodeB},
		"auto_firewall":       true,
		"replace_for_entries": true,
		"selections":          []any{},
	})
	if uncheckRR.Code != http.StatusOK {
		t.Fatalf("uncheck node B: %d %s", uncheckRR.Code, uncheckRR.Body.String())
	}
	_ = json.Unmarshal(uncheckRR.Body.Bytes(), &syncResp)
	if len(syncResp.Data.Rules) != 1 || syncResp.Data.Rules[0].EntryNodeID != nodeC {
		t.Fatalf("expected only nodeC rule remaining, got %+v", syncResp.Data.Rules)
	}

	// 5. End-to-end data plane test of Agent ApplySyncedRules forwarding to echoPort + port conflict reporting
	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("alloc free port: %v", err)
	}
	freePort := probeLn.Addr().(*net.TCPAddr).Port
	_ = probeLn.Close()

	res := srv.fw.ApplySyncedRules([]forward.SyncedRule{
		{
			ID:         "fwd_test_ok",
			BindAddr:   "127.0.0.1",
			ListenPort: freePort,
			Protocol:   "TCP",
			TargetAddr: echoLn.Addr().String(),
			Enabled:    true,
		},
		{
			ID:         "fwd_test_conflict",
			BindAddr:   "127.0.0.1",
			ListenPort: echoPort, // already occupied by echoLn!
			Protocol:   "TCP",
			TargetAddr: echoLn.Addr().String(),
			Enabled:    true,
		},
	})
	if res.Statuses["fwd_test_ok"] != "active" {
		t.Fatalf("expected fwd_test_ok active, got %+v", res)
	}
	if res.Statuses["fwd_test_conflict"] != "error" || res.Errors["fwd_test_conflict"] == "" {
		t.Fatalf("expected fwd_test_conflict error due to port conflict, got %+v", res)
	}

	// Connect through the synced forwarder and verify payload round-trip
	conn, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", itoa(freePort)))
	if err != nil {
		t.Fatalf("dial synced forwarder: %v", err)
	}
	_, _ = conn.Write([]byte("ping-multi-front"))
	buf := make([]byte, 16)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read echoed bytes: %v", err)
	}
	_ = conn.Close()
	if string(buf) != "ping-multi-front" {
		t.Fatalf("unexpected echoed payload: %q", string(buf))
	}

	// Collect stats (allow forwarding goroutine a brief moment after conn.Close to flush al.tx) and clear synced rules cleanly
	var rxTotal, txTotal int64
	for i := 0; i < 20; i++ {
		stats := srv.fw.CollectSyncedStats()
		rxTotal += stats["fwd_test_ok"][0]
		txTotal += stats["fwd_test_ok"][1]
		if rxTotal > 0 && txTotal > 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if rxTotal == 0 || txTotal == 0 {
		t.Fatalf("expected non-zero rx/tx stats for fwd_test_ok, got rx=%d tx=%d", rxTotal, txTotal)
	}
	_ = srv.fw.ApplySyncedRules(nil)
}

func itoa(n int) string {
	return net.JoinHostPort("", string(func() []byte {
		var b [12]byte
		i := len(b)
		for n > 0 {
			i--
			b[i] = byte('0' + n%10)
			n /= 10
		}
		return b[i:]
	}()))[1:]
}
