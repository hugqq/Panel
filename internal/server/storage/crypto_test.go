package storage

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"panel/internal/vault"
)

func TestEncryptDecryptFileRoundTripAndTamper(t *testing.T) {
	dir := t.TempDir()
	v, err := vault.LoadOrInit(dir)
	if err != nil {
		t.Fatalf("vault init: %v", err)
	}

	plain := filepath.Join(dir, "plain.bin")
	enc := filepath.Join(dir, "plain.bin.enc")
	dec := filepath.Join(dir, "plain.bin.dec")

	payload := bytes.Repeat([]byte("PanelEncryptedBackupChunkTest-0123456789!"), 40000) // > 1 MiB multi-chunk
	if err := os.WriteFile(plain, payload, 0o600); err != nil {
		t.Fatalf("write plain: %v", err)
	}
	if err := EncryptFile(v, plain, enc); err != nil {
		t.Fatalf("EncryptFile: %v", err)
	}
	if err := DecryptFile(v, enc, dec); err != nil {
		t.Fatalf("DecryptFile: %v", err)
	}
	got, err := os.ReadFile(dec)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("decrypted content mismatch (got %d bytes, want %d, err=%v)", len(got), len(payload), err)
	}

	// Flip a byte inside ciphertext and verify DecryptFile rejects tampered input
	encData, err := os.ReadFile(enc)
	if err != nil || len(encData) < 32 {
		t.Fatalf("read enc: %v", err)
	}
	encData[len(encData)-5] ^= 0xFF
	tampered := filepath.Join(dir, "tampered.enc")
	if err := os.WriteFile(tampered, encData, 0o600); err != nil {
		t.Fatalf("write tampered: %v", err)
	}
	if err := DecryptFile(v, tampered, filepath.Join(dir, "tampered.dec")); err == nil {
		t.Fatalf("expected DecryptFile to fail on tampered ciphertext")
	}
}

func TestPassphraseMigrationRoundTripAndFailures(t *testing.T) {
	dir := t.TempDir()
	plain := filepath.Join(dir, "bundle.tar.gz")
	enc := filepath.Join(dir, "bundle.pmig")
	dec := filepath.Join(dir, "bundle.dec.tar.gz")
	payload := bytes.Repeat([]byte("MigrationTarPayload-MasterKey-Certs-DB!"), 1024)
	if err := os.WriteFile(plain, payload, 0o600); err != nil {
		t.Fatalf("write plain: %v", err)
	}
	if err := EncryptFileWithPassphrase("short", plain, enc); err == nil {
		t.Fatalf("expected short passphrase to be rejected")
	}
	if err := EncryptFileWithPassphrase("StrongPass#2026", plain, enc); err != nil {
		t.Fatalf("EncryptFileWithPassphrase: %v", err)
	}
	if !IsPassphraseEncrypted(enc) {
		t.Fatalf("expected IsPassphraseEncrypted to return true")
	}
	if IsPassphraseEncrypted(plain) {
		t.Fatalf("expected IsPassphraseEncrypted to return false on plaintext")
	}
	if err := DecryptFileWithPassphrase("WrongPass#2026", enc, dec); err == nil {
		t.Fatalf("expected wrong passphrase to fail")
	}
	if err := DecryptFileWithPassphrase("StrongPass#2026", enc, dec); err != nil {
		t.Fatalf("DecryptFileWithPassphrase: %v", err)
	}
	got, err := os.ReadFile(dec)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("decrypted migration payload mismatch: err=%v len=%d", err, len(got))
	}
}
