package storage

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"os"

	"golang.org/x/crypto/argon2"

	"panel/internal/vault"
)

var (
	encFileMagic = []byte("PNLENC1\x00")
	migFileMagic = []byte("PNLMIG1\x00")
)

const migSaltLen = 16

func derivePassphraseVault(passphrase string, salt []byte) (*vault.Vault, error) {
	key := argon2.IDKey([]byte(passphrase), salt, 2, 64*1024, 2, 32)
	return vault.NewFromKey(key)
}

func encryptStream(v *vault.Vault, in io.Reader, out io.Writer) error {
	buf := make([]byte, 1<<20)
	var lenBuf [4]byte
	for {
		n, rerr := in.Read(buf)
		if n > 0 {
			sealed, serr := v.SealBytes(buf[:n])
			if serr != nil {
				return serr
			}
			binary.BigEndian.PutUint32(lenBuf[:], uint32(len(sealed)))
			if _, werr := out.Write(lenBuf[:]); werr != nil {
				return werr
			}
			if _, werr := out.Write(sealed); werr != nil {
				return werr
			}
		}
		if rerr == io.EOF {
			return nil
		}
		if rerr != nil {
			return rerr
		}
	}
}

func decryptStream(v *vault.Vault, in io.Reader, out io.Writer) error {
	var lenBuf [4]byte
	for {
		_, rerr := io.ReadFull(in, lenBuf[:])
		if rerr == io.EOF {
			return nil
		}
		if rerr != nil {
			return rerr
		}
		sz := binary.BigEndian.Uint32(lenBuf[:])
		if sz == 0 || sz > 8<<20 {
			return errors.New("invalid encrypted chunk length")
		}
		sealed := make([]byte, sz)
		if _, rerr := io.ReadFull(in, sealed); rerr != nil {
			return rerr
		}
		plain, oerr := v.OpenBytes(sealed)
		if oerr != nil {
			return oerr
		}
		if _, werr := out.Write(plain); werr != nil {
			return werr
		}
	}
}

// EncryptFile encrypts src into dst using chunked AES-256-GCM (1 MiB plaintext chunks).
func EncryptFile(v *vault.Vault, src, dst string) error {
	if v == nil {
		return errors.New("vault unavailable")
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := out.Write(encFileMagic); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	if err := encryptStream(v, in, out); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	return out.Close()
}

// DecryptFile decrypts a file written by EncryptFile from src into dst.
func DecryptFile(v *vault.Vault, src, dst string) error {
	if v == nil {
		return errors.New("vault unavailable")
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	magic := make([]byte, len(encFileMagic))
	if _, err := io.ReadFull(in, magic); err != nil {
		return err
	}
	if !bytes.Equal(magic, encFileMagic) {
		return errors.New("invalid encrypted backup header")
	}

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err := decryptStream(v, in, out); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	return out.Close()
}

// EncryptFileWithPassphrase encrypts src into dst using Argon2id + chunked AES-256-GCM.
func EncryptFileWithPassphrase(passphrase, src, dst string) error {
	if len(passphrase) < 8 {
		return errors.New("passphrase must be at least 8 characters")
	}
	salt := make([]byte, migSaltLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return err
	}
	v, err := derivePassphraseVault(passphrase, salt)
	if err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := out.Write(migFileMagic); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	if _, err := out.Write(salt); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	if err := encryptStream(v, in, out); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	return out.Close()
}

// DecryptFileWithPassphrase decrypts a passphrase-encrypted migration bundle created by EncryptFileWithPassphrase.
func DecryptFileWithPassphrase(passphrase, src, dst string) error {
	if passphrase == "" {
		return errors.New("passphrase is required")
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	magic := make([]byte, len(migFileMagic))
	if _, err := io.ReadFull(in, magic); err != nil {
		return err
	}
	if !bytes.Equal(magic, migFileMagic) {
		return errors.New("invalid encrypted migration bundle header")
	}
	salt := make([]byte, migSaltLen)
	if _, err := io.ReadFull(in, salt); err != nil {
		return err
	}
	v, err := derivePassphraseVault(passphrase, salt)
	if err != nil {
		return err
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err := decryptStream(v, in, out); err != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		return err
	}
	return out.Close()
}

// IsPassphraseEncrypted reports whether path starts with the PNLMIG1 magic header.
func IsPassphraseEncrypted(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	buf := make([]byte, len(migFileMagic))
	n, err := io.ReadFull(f, buf)
	return err == nil && n == len(migFileMagic) && bytes.Equal(buf, migFileMagic)
}
