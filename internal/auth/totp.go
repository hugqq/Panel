package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// GenerateTOTPSecret generates a 20-byte random Base32 secret (without padding).
func GenerateTOTPSecret() (string, error) {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b), nil
}

// TOTPUri builds a standard otpauth://totp/... URI for authenticator apps.
func TOTPUri(issuer, account, secret string) string {
	return fmt.Sprintf("otpauth://totp/%s:%s?secret=%s&issuer=%s&algorithm=SHA1&digits=6&period=30",
		url.PathEscape(issuer), url.PathEscape(account), url.QueryEscape(secret), url.QueryEscape(issuer))
}

// VerifyTOTP validates a 6-digit RFC 6238 code with ±1 window tolerance.
func VerifyTOTP(secret, code string, now time.Time) bool {
	ok, _ := VerifyTOTPStep(secret, code, now)
	return ok
}

// VerifyTOTPStep validates a 6-digit RFC 6238 code with ±1 window tolerance and returns the matched time step.
func VerifyTOTPStep(secret, code string, now time.Time) (bool, int64) {
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return false, 0
	}
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimSpace(secret)))
	if err != nil {
		return false, 0
	}
	step := now.Unix() / 30
	for offset := int64(-1); offset <= 1; offset++ {
		cand := hotp(key, uint64(step+offset))
		if subtle.ConstantTimeCompare([]byte(cand), []byte(code)) == 1 {
			return true, step + offset
		}
	}
	return false, 0
}

func hotp(key []byte, counter uint64) string {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(sha1.New, key)
	_, _ = mac.Write(buf[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	bin := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])
	return fmt.Sprintf("%06d", bin%1000000)
}
