package nodehub

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"panel/internal/store"
	"panel/internal/vault"
)

func TestHandleAgentWSAuthAndOrigin(t *testing.T) {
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

	hub := NewHub(st)
	id, tok, err := hub.CreatePendingNode("edge-a", "203.0.113.5")
	if err != nil {
		t.Fatalf("CreatePendingNode: %v", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(hub.HandleAgentWS))
	defer srv.Close()
	wsBase := "ws" + strings.TrimPrefix(srv.URL, "http")

	// 1. Wrong token + valid node_id must be rejected (regression check for OR id=? bypass)
	_, resp, err := websocket.DefaultDialer.Dial(wsBase+"?token=wrong_tok&node_id="+id, nil)
	if err == nil || resp == nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong token with valid node_id, err=%v resp=%+v", err, resp)
	}

	// 2. Arbitrary token + node_id=local must be rejected
	_, resp, err = websocket.DefaultDialer.Dial(wsBase+"?token=any_tok&node_id=local", nil)
	if err == nil || resp == nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for node_id=local, err=%v resp=%+v", err, resp)
	}

	// 3. Cross-origin browser Upgrade must be rejected
	hdr := http.Header{"Origin": []string{"https://evil.example.com"}}
	_, resp, err = websocket.DefaultDialer.Dial(wsBase+"?token="+tok+"&node_id="+id, hdr)
	if err == nil || resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin WS upgrade, err=%v resp=%+v", err, resp)
	}

	// 4. Valid token connects successfully
	conn, resp, err := websocket.DefaultDialer.Dial(wsBase+"?token="+tok+"&node_id="+id+"&os=linux&arch=amd64", nil)
	if err != nil {
		t.Fatalf("expected valid token WS dial to succeed, err=%v resp=%+v", err, resp)
	}
	_ = conn.Close()
}

func TestRotateNodeTokenAndDisconnectWakeup(t *testing.T) {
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

	hub := NewHub(st)
	defer hub.Close()
	id, tok, err := hub.CreatePendingNode("edge-rot", "203.0.113.9")
	if err != nil {
		t.Fatalf("CreatePendingNode: %v", err)
	}
	newTok, err := hub.RotateNodeToken(id)
	if err != nil || newTok == "" || newTok == tok {
		t.Fatalf("RotateNodeToken: newTok=%q err=%v", newTok, err)
	}

	srv := httptest.NewServer(http.HandlerFunc(hub.HandleAgentWS))
	defer srv.Close()
	wsBase := "ws" + strings.TrimPrefix(srv.URL, "http")

	// Old token must fail, rotated token must succeed
	if _, resp, derr := websocket.DefaultDialer.Dial(wsBase+"?token="+tok+"&node_id="+id, nil); derr == nil || resp == nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected old token to be rejected after rotation, err=%v resp=%+v", derr, resp)
	}
	conn, resp, err := websocket.DefaultDialer.Dial(wsBase+"?token="+newTok+"&node_id="+id+"&os=linux&arch=amd64", nil)
	if err != nil {
		t.Fatalf("dial with rotated token failed: %v resp=%+v", err, resp)
	}

	errCh := make(chan error, 1)
	go func() {
		_, ferr := hub.ForwardWithOptions(context.Background(), id, http.MethodGet, "/api/v1/health", nil, nil, 15*time.Second)
		errCh <- ferr
	}()
	time.Sleep(80 * time.Millisecond)
	_ = conn.Close()

	select {
	case ferr := <-errCh:
		if ferr == nil {
			t.Fatalf("expected ForwardWithOptions error after disconnect")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("ForwardWithOptions did not wake up promptly on agent disconnect")
	}
}

func TestDeleteNodeResetsWGHub(t *testing.T) {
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

	hub := NewHub(st)
	id, _, err := hub.CreatePendingNode("wg-hub-edge", "203.0.113.20")
	if err != nil {
		t.Fatalf("CreatePendingNode: %v", err)
	}
	now := time.Now().Unix()
	if _, err := st.DB.Exec(`INSERT INTO wg_networks(id, interface_name, cidr, listen_port, hub_node_id, mtu, auto_firewall, enabled, updated_at)
		VALUES ('wg_1', 'wg0', '10.66.0.0/24', 51820, ?, 1420, 1, 1, ?)`, id, now); err != nil {
		t.Fatalf("insert wg_network: %v", err)
	}
	if err := hub.DeleteNode(id); err != nil {
		t.Fatalf("DeleteNode referencing wg_networks.hub_node_id failed: %v", err)
	}
	var hubID string
	if err := st.DB.QueryRow(`SELECT hub_node_id FROM wg_networks WHERE id='wg_1'`).Scan(&hubID); err != nil || hubID != "local" {
		t.Fatalf("expected hub_node_id reset to 'local', got %q (err=%v)", hubID, err)
	}
}
