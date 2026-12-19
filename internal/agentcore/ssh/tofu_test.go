package sshmgr

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"panel/internal/store"
	"panel/internal/vault"
)

func genTestSSHPubKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519 gen: %v", err)
	}
	spub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("ssh pub: %v", err)
	}
	return spub
}

func TestTOFUHostKeyCallback(t *testing.T) {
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

	mgr := NewManager(st)
	cb := NewTOFUHostKeyCallback(st)
	k1 := genTestSSHPubKey(t)
	k2 := genTestSSHPubKey(t)
	addr := &net.TCPAddr{IP: net.ParseIP("203.0.113.9"), Port: 22}

	// First connection pins key1
	if err := cb("203.0.113.9:22", addr, k1); err != nil {
		t.Fatalf("first TOFU trust failed: %v", err)
	}
	// Repeat with same key succeeds
	if err := cb("203.0.113.9:22", addr, k1); err != nil {
		t.Fatalf("repeat matching key failed: %v", err)
	}
	// Changed key fails with mismatch
	if err := cb("203.0.113.9:22", addr, k2); err == nil || !strings.Contains(err.Error(), "mismatch") {
		t.Fatalf("expected host key mismatch error, got %v", err)
	}

	list, err := mgr.ListKnownHosts()
	if err != nil || len(list) != 1 || list[0].HostPort != "203.0.113.9:22" {
		t.Fatalf("unexpected known hosts list: %+v err=%v", list, err)
	}

	// Resetting known host permits new key
	if err := mgr.ResetKnownHost("203.0.113.9:22"); err != nil {
		t.Fatalf("ResetKnownHost: %v", err)
	}
	if err := cb("203.0.113.9:22", addr, k2); err != nil {
		t.Fatalf("expected k2 to succeed after reset, got %v", err)
	}
}
