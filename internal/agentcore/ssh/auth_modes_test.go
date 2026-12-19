package sshmgr

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"testing"

	"golang.org/x/crypto/ssh"

	"panel/internal/provider"
	"panel/internal/store"
	"panel/internal/vault"
)

func TestSSHImportKeyAndHostAuthModes(t *testing.T) {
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

	// Generate a real Ed25519 OpenSSH private key PEM and import it
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("gen ed25519: %v", err)
	}
	pb, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatalf("marshal priv: %v", err)
	}
	privPEM := string(pem.EncodeToMemory(pb))

	kItem, err := mgr.ImportKey("imported-test", privPEM, "")
	if err != nil {
		t.Fatalf("ImportKey: %v", err)
	}
	if kItem.Algorithm != "ed25519" || kItem.Fingerprint == "" {
		t.Fatalf("unexpected imported key metadata: %+v", kItem)
	}

	// 1. key-only host
	hKey, err := mgr.SaveHost(HostItem{
		Name:     "key-host",
		Host:     "198.51.100.10",
		Port:     22,
		Username: "root",
		AuthType: "key",
		SSHKeyID: kItem.ID,
	}, "")
	if err != nil {
		t.Fatalf("save key-only host: %v", err)
	}
	if hKey.HasPassword || hKey.AuthType != "key" {
		t.Fatalf("expected key-only host without password, got %+v", hKey)
	}

	// 2. password-only host
	hPass, err := mgr.SaveHost(HostItem{
		Name:     "pass-host",
		Host:     "198.51.100.11",
		Port:     2222,
		Username: "ubuntu",
		AuthType: "password",
	}, "SecretPass123")
	if err != nil {
		t.Fatalf("save password-only host: %v", err)
	}
	if !hPass.HasPassword || hPass.AuthType != "password" {
		t.Fatalf("expected password-only host with password, got %+v", hPass)
	}

	// 3. both (password + key) host & edit preserving existing password
	hBoth, err := mgr.SaveHost(HostItem{
		Name:     "both-host",
		Host:     "198.51.100.12",
		Port:     22,
		Username: "root",
		AuthType: "both",
		SSHKeyID: kItem.ID,
	}, "BothPass123")
	if err != nil {
		t.Fatalf("save both host: %v", err)
	}
	if !hBoth.HasPassword || hBoth.AuthType != "both" || hBoth.SSHKeyID != kItem.ID {
		t.Fatalf("unexpected both host: %+v", hBoth)
	}

	// Update host without supplying new password -> must preserve existing password
	hBothEdited, err := mgr.SaveHost(HostItem{
		ID:       hBoth.ID,
		Name:     "both-host-v2",
		Host:     "198.51.100.12",
		Port:     2200,
		Username: "root",
		AuthType: "both",
		SSHKeyID: kItem.ID,
	}, "")
	if err != nil || !hBothEdited.HasPassword {
		t.Fatalf("edit both host preserving password failed: %+v err=%v", hBothEdited, err)
	}

	// buildAuthMethods verification for all 3 modes
	if mKey, err := mgr.buildAuthMethods("key", kItem.ID, "", "", ""); err != nil || len(mKey) != 1 {
		t.Fatalf("key auth methods: len=%d err=%v", len(mKey), err)
	}
	if mPass, err := mgr.buildAuthMethods("password", "", "", "", "pw"); err != nil || len(mPass) != 2 {
		t.Fatalf("password auth methods: len=%d err=%v", len(mPass), err)
	}
	if mBoth, err := mgr.buildAuthMethods("both", kItem.ID, "", "", "pw"); err != nil || len(mBoth) != 3 {
		t.Fatalf("both auth methods: len=%d err=%v", len(mBoth), err)
	}

	// Validation: key mode missing ssh_key_id fails
	if _, err := mgr.SaveHost(HostItem{Name: "bad-key", Host: "1.2.3.4", AuthType: "key"}, ""); err == nil {
		t.Fatalf("expected error for key-only host missing ssh_key_id")
	}
}

func TestSSHDConfigAuthModesAndGuard(t *testing.T) {
	dir := t.TempDir()
	prov := provider.NewMock(dir)

	// 1. Both mode
	if err := prov.WriteSSHDConfig(provider.SSHDConfig{
		Port:       22,
		PermitRoot: "yes",
		AuthMode:   "both",
	}); err != nil {
		t.Fatalf("write both mode: %v", err)
	}
	got, err := prov.ReadSSHDConfig()
	if err != nil || got.AuthMode != "both" || !got.PasswordAuth || !got.PubkeyAuth {
		t.Fatalf("unexpected both state: %+v err=%v", got, err)
	}

	// 2. Password-only with prohibit-password must be rejected
	if err := prov.WriteSSHDConfig(provider.SSHDConfig{
		Port:       22,
		PermitRoot: "prohibit-password",
		AuthMode:   "password_only",
	}); err == nil {
		t.Fatalf("expected error for password_only + prohibit-password")
	}

	// 3. Password-only with yes succeeds
	if err := prov.WriteSSHDConfig(provider.SSHDConfig{
		Port:       2222,
		PermitRoot: "yes",
		AuthMode:   "password_only",
	}); err != nil {
		t.Fatalf("write password_only mode: %v", err)
	}
	got, _ = prov.ReadSSHDConfig()
	if got.AuthMode != "password_only" || !got.PasswordAuth || got.PubkeyAuth || got.Port != 2222 {
		t.Fatalf("unexpected password_only state: %+v", got)
	}

	// 4. Key-only succeeds (mock has PubkeyReady=true)
	if err := prov.WriteSSHDConfig(provider.SSHDConfig{
		Port:       22,
		PermitRoot: "prohibit-password",
		AuthMode:   "key_only",
	}); err != nil {
		t.Fatalf("write key_only mode: %v", err)
	}
	got, _ = prov.ReadSSHDConfig()
	if got.AuthMode != "key_only" || got.PasswordAuth || !got.PubkeyAuth {
		t.Fatalf("unexpected key_only state: %+v", got)
	}

	// 5. Disabling both password and pubkey rejected by NormalizeSSHDConfig
	cBad := provider.SSHDConfig{Port: 22, PermitRoot: "yes", PasswordAuth: false, PubkeyAuth: false, AuthMode: "invalid"}
	if err := provider.NormalizeSSHDConfig(&cBad); err == nil {
		t.Fatalf("expected error for invalid auth_mode")
	}
}
