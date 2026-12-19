package vault

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const prefixV1 = "enc:v1:"

// Vault provides AES-256-GCM authenticated encryption backed by a 32-byte master key.
type Vault struct {
	aead cipher.AEAD
}

// KeyFilePath returns the canonical master key file path under dataDir.
func KeyFilePath(dataDir string) string {
	return filepath.Join(dataDir, "master.key")
}

// LoadOrInit reads PANEL_MASTER_KEY or <dataDir>/master.key, creating one with 0600 permissions on first run.
func LoadOrInit(dataDir string) (*Vault, error) {
	if envKey := strings.TrimSpace(os.Getenv("PANEL_MASTER_KEY")); envKey != "" {
		raw, err := decodeKey(envKey)
		if err != nil {
			return nil, fmt.Errorf("invalid PANEL_MASTER_KEY: %w", err)
		}
		return newFromKey(raw)
	}

	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	keyPath := KeyFilePath(dataDir)
	info, statErr := os.Stat(keyPath)
	b, err := os.ReadFile(keyPath)
	if err == nil {
		if runtime.GOOS == "linux" && statErr == nil && info.Mode().Perm()&0o077 != 0 {
			log.Printf("[VAULT] warning: %s has overly permissive mode %#o, tightening to 0600", keyPath, info.Mode().Perm())
			_ = os.Chmod(keyPath, 0o600)
		}
		raw, derr := decodeKey(strings.TrimSpace(string(b)))
		if derr != nil {
			return nil, fmt.Errorf("invalid %s: %w", keyPath, derr)
		}
		return newFromKey(raw)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}

	raw := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return nil, err
	}
	if err := os.WriteFile(keyPath, []byte(hex.EncodeToString(raw)+"\n"), 0o600); err != nil {
		return nil, err
	}
	return newFromKey(raw)
}

func decodeKey(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("empty master key")
	}
	if len(s) == 64 {
		if b, err := hex.DecodeString(s); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	if b, err := base64.StdEncoding.DecodeString(s); err == nil && len(b) == 32 {
		return b, nil
	}
	return nil, errors.New("master key must be 64-char hex or 32-byte base64")
}

// NewFromKey constructs a Vault backed by a caller-supplied 32-byte AES-256 key.
func NewFromKey(key []byte) (*Vault, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("master key must be 32 bytes, got %d", len(key))
	}
	return newFromKey(key)
}

func newFromKey(key []byte) (*Vault, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Vault{aead: aead}, nil
}

// SealBytes encrypts raw bytes with AES-256-GCM using a random 12-byte nonce prepended to ciphertext.
func (v *Vault) SealBytes(plain []byte) ([]byte, error) {
	nonce := make([]byte, v.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return v.aead.Seal(nonce, nonce, plain, nil), nil
}

// OpenBytes decrypts bytes produced by SealBytes.
func (v *Vault) OpenBytes(sealed []byte) ([]byte, error) {
	ns := v.aead.NonceSize()
	if len(sealed) < ns {
		return nil, errors.New("ciphertext too short")
	}
	return v.aead.Open(nil, sealed[:ns], sealed[ns:], nil)
}

// Encrypt encrypts plaintext into "enc:v1:<base64(nonce||ciphertext||tag)>".
func (v *Vault) Encrypt(plain string) (string, error) {
	if plain == "" {
		return "", nil
	}
	nonce := make([]byte, v.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	ct := v.aead.Seal(nonce, nonce, []byte(plain), nil)
	return prefixV1 + base64.StdEncoding.EncodeToString(ct), nil
}

// Decrypt decrypts "enc:v1:..." ciphertext; passes through legacy unprefixed empty values.
func (v *Vault) Decrypt(enc string) (string, error) {
	if enc == "" {
		return "", nil
	}
	if !strings.HasPrefix(enc, prefixV1) {
		return enc, nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(enc, prefixV1))
	if err != nil {
		return "", err
	}
	ns := v.aead.NonceSize()
	if len(raw) < ns {
		return "", errors.New("ciphertext too short")
	}
	plain, err := v.aead.Open(nil, raw[:ns], raw[ns:], nil)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// Mask returns fixed bullets when non-empty so secrets never leak over REST.
func Mask(s string) string {
	if s == "" {
		return ""
	}
	return "••••••••"
}

// RandomHex returns n random bytes hex-encoded.
func RandomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Reader.Read(b)
	return hex.EncodeToString(b)
}

// SHA256Hex returns lowercase hex SHA-256 of s.
func SHA256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
