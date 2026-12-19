package vault

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

func TestEnsureSelfSignedCertAndPinning(t *testing.T) {
	dir := t.TempDir()
	kp1, fp1, certPath, keyPath, err := EnsureSelfSignedCert(dir, []string{"203.0.113.10"}, []string{"panel.example.com"})
	if err != nil {
		t.Fatalf("EnsureSelfSignedCert: %v", err)
	}
	if certPath == "" || keyPath == "" || len(fp1) != 64 || len(kp1.Certificate) == 0 {
		t.Fatalf("invalid generated cert outputs: fp=%q cert=%q key=%q", fp1, certPath, keyPath)
	}

	// Calling again with same SANs should reuse existing cert
	_, fp2, _, _, err := EnsureSelfSignedCert(dir, []string{"203.0.113.10"}, []string{"panel.example.com"})
	if err != nil {
		t.Fatalf("second EnsureSelfSignedCert: %v", err)
	}
	if fp1 != fp2 {
		t.Fatalf("expected cert reuse with same SANs, fp1=%s fp2=%s", fp1, fp2)
	}

	// Calling with a new non-loopback IP should regenerate with the new SAN
	_, fp3, _, _, err := EnsureSelfSignedCert(dir, []string{"203.0.113.10", "198.51.100.20"}, []string{"panel.example.com"})
	if err != nil {
		t.Fatalf("third EnsureSelfSignedCert: %v", err)
	}
	if fp3 == fp1 {
		t.Fatalf("expected cert regeneration when new external IP SAN is added")
	}

	// Pinned TLS listener + client verification
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	kp3, _, _, _, _ := EnsureSelfSignedCert(dir, []string{"203.0.113.10", "198.51.100.20"}, nil)
	tlsLn := NewTLSOrRedirectListener(ln, &tls.Config{Certificates: []tls.Certificate{kp3}, MinVersion: tls.VersionTLS12})
	defer tlsLn.Close()

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "ok-tls")
		}),
	}
	go func() { _ = srv.Serve(tlsLn) }()
	defer srv.Close()

	// 1. Plain HTTP on same port must 308 redirect to https://
	plainClient := &http.Client{
		Timeout: 3 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := plainClient.Get("http://" + ln.Addr().String() + "/panel?x=1")
	if err != nil {
		t.Fatalf("plain HTTP check: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusPermanentRedirect || !strings.HasPrefix(resp.Header.Get("Location"), "https://") || !strings.HasSuffix(resp.Header.Get("Location"), "/panel?x=1") {
		t.Fatalf("expected 308 redirect to https://.../panel?x=1, got %d loc=%q", resp.StatusCode, resp.Header.Get("Location"))
	}

	// 2. HTTPS with matching pin succeeds
	okClient := &http.Client{
		Timeout:   3 * time.Second,
		Transport: &http.Transport{TLSClientConfig: NewPinnedTLSConfig(fp3)},
	}
	hresp, err := okClient.Get("https://" + ln.Addr().String() + "/api/v1/health")
	if err != nil {
		t.Fatalf("pinned HTTPS request failed: %v", err)
	}
	body, _ := io.ReadAll(hresp.Body)
	hresp.Body.Close()
	if string(body) != "ok-tls" {
		t.Fatalf("unexpected HTTPS body: %q", string(body))
	}

	// 3. HTTPS with wrong pin fails
	badClient := &http.Client{
		Timeout:   3 * time.Second,
		Transport: &http.Transport{TLSClientConfig: NewPinnedTLSConfig(strings.Repeat("0", 64))},
	}
	if _, err := badClient.Get("https://" + ln.Addr().String() + "/"); err == nil {
		t.Fatalf("expected fingerprint mismatch error")
	}
}

func TestHotReloadCert(t *testing.T) {
	fbDir := t.TempDir()
	fbKP, fbFP, _, _, err := EnsureSelfSignedCert(fbDir, []string{"203.0.113.10"}, nil)
	if err != nil {
		t.Fatalf("fallback EnsureSelfSignedCert: %v", err)
	}

	acmeDir := t.TempDir()
	acmeCertPath := acmeDir + "/panel-acme.crt"
	acmeKeyPath := acmeDir + "/panel-acme.key"

	var reloadEvents []string
	hrc := NewHotReloadCert(acmeCertPath, acmeKeyPath, fbKP, func(fp string, selfSigned bool) {
		reloadEvents = append(reloadEvents, fp)
	})

	_, gotFP, gotSelf := hrc.Active()
	if !gotSelf || gotFP != fbFP {
		t.Fatalf("expected fallback cert initially, gotSelf=%v gotFP=%s want=%s", gotSelf, gotFP, fbFP)
	}

	// Write a separate cert to panel-acme.{crt,key} and simulate elapsed check interval
	extDir := t.TempDir()
	_, extFP, extCrt, extKey, err := EnsureSelfSignedCert(extDir, []string{"198.51.100.99"}, nil)
	if err != nil {
		t.Fatalf("ext EnsureSelfSignedCert: %v", err)
	}
	cb, err := os.ReadFile(extCrt)
	if err != nil {
		t.Fatalf("read ext cert: %v", err)
	}
	kb, err := os.ReadFile(extKey)
	if err != nil {
		t.Fatalf("read ext key: %v", err)
	}
	if err := os.WriteFile(acmeCertPath, cb, 0o644); err != nil {
		t.Fatalf("write acme cert: %v", err)
	}
	if err := os.WriteFile(acmeKeyPath, kb, 0o600); err != nil {
		t.Fatalf("write acme key: %v", err)
	}

	hrc.mu.Lock()
	hrc.lastChk = time.Now().Add(-1 * time.Minute)
	hrc.mu.Unlock()

	cert, gotFP, gotSelf := hrc.Active()
	if gotSelf || gotFP != extFP || cert == nil {
		t.Fatalf("expected hot-reloaded cert fp=%s, gotSelf=%v gotFP=%s", extFP, gotSelf, gotFP)
	}
	if len(reloadEvents) == 0 || reloadEvents[len(reloadEvents)-1] != extFP {
		t.Fatalf("expected reload callback with %s, got %+v", extFP, reloadEvents)
	}

	// Removing the acme cert should revert cleanly to fallback
	_ = os.Remove(acmeCertPath)
	hrc.mu.Lock()
	hrc.lastChk = time.Now().Add(-1 * time.Minute)
	hrc.mu.Unlock()

	_, gotFP, gotSelf = hrc.Active()
	if !gotSelf || gotFP != fbFP {
		t.Fatalf("expected revert to fallback fp=%s, gotSelf=%v gotFP=%s", fbFP, gotSelf, gotFP)
	}
}

func TestWriteInspectAndForceReload(t *testing.T) {
	fbDir := t.TempDir()
	fbKP, fbFP, _, _, err := EnsureSelfSignedCert(fbDir, []string{"203.0.113.10"}, nil)
	if err != nil {
		t.Fatalf("EnsureSelfSignedCert fallback: %v", err)
	}

	extDir := t.TempDir()
	_, extFP, extCrt, extKey, err := EnsureSelfSignedCert(extDir, []string{"198.51.100.77"}, []string{"panel.example.test"})
	if err != nil {
		t.Fatalf("EnsureSelfSignedCert ext: %v", err)
	}
	cb, _ := os.ReadFile(extCrt)
	kb, _ := os.ReadFile(extKey)

	_, otherFP, otherCrt, _, err := EnsureSelfSignedCert(t.TempDir(), []string{"192.0.2.55"}, nil)
	if err != nil || otherFP == "" {
		t.Fatalf("EnsureSelfSignedCert other: %v", err)
	}
	otherCB, _ := os.ReadFile(otherCrt)

	targetDir := t.TempDir()
	acmeCrt := targetDir + "/panel-acme.crt"
	acmeKey := targetDir + "/panel-acme.key"

	// Mismatched cert/key must fail
	if _, merr := WriteCertKeyPair(acmeCrt, acmeKey, otherCB, kb); merr == nil {
		t.Fatalf("expected mismatched cert/key error")
	}

	hrc := NewHotReloadCert(acmeCrt, acmeKey, fbKP, nil)
	st0 := hrc.Status()
	if !st0.SelfSigned || st0.Source != "self_signed" || st0.Fingerprint != fbFP {
		t.Fatalf("unexpected initial status: %+v", st0)
	}

	meta, err := WriteCertKeyPair(acmeCrt, acmeKey, cb, kb)
	if err != nil {
		t.Fatalf("WriteCertKeyPair: %v", err)
	}
	if meta.Fingerprint != extFP || meta.DaysLeft < 3600 {
		t.Fatalf("unexpected written meta: %+v", meta)
	}

	insp, err := InspectCertFile(acmeCrt)
	if err != nil || insp.Fingerprint != extFP {
		t.Fatalf("InspectCertFile mismatch: err=%v insp=%+v", err, insp)
	}

	// ForceReload must bypass the 30s stat cache
	_, gotFP, gotSelf := hrc.ForceReload()
	if gotSelf || gotFP != extFP {
		t.Fatalf("ForceReload expected fp=%s self=false, got fp=%s self=%v", extFP, gotFP, gotSelf)
	}
	st1 := hrc.Status()
	if st1.SelfSigned || st1.Source != "acme" || st1.Fingerprint != extFP {
		t.Fatalf("unexpected post-reload status: %+v", st1)
	}
}
