package vault

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// CertFingerprint returns the lowercase SHA-256 hex fingerprint of the leaf certificate.
func CertFingerprint(cert tls.Certificate) string {
	if len(cert.Certificate) == 0 {
		return ""
	}
	sum := sha256.Sum256(cert.Certificate[0])
	return hex.EncodeToString(sum[:])
}

// EnsureSelfSignedCert loads or generates an ECDSA P-256 self-signed TLS certificate in dataDir.
// It regenerates if missing, invalid, expiring within 30 days, or missing any non-loopback extraIP/extraDNS SAN.
func EnsureSelfSignedCert(dataDir string, extraIPs, extraDNS []string) (tls.Certificate, string, string, string, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return tls.Certificate{}, "", "", "", err
	}
	certPath := filepath.Join(dataDir, "panel-tls.crt")
	keyPath := filepath.Join(dataDir, "panel-tls.key")

	ips, dnsNames := collectTLSSANs(extraIPs, extraDNS)

	if kp, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil && len(kp.Certificate) > 0 {
		if leaf, perr := x509.ParseCertificate(kp.Certificate[0]); perr == nil {
			if time.Now().Add(30*24*time.Hour).Before(leaf.NotAfter) && certHasSANs(leaf, ips, dnsNames) {
				return kp, CertFingerprint(kp), certPath, keyPath, nil
			}
		}
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", "", "", fmt.Errorf("generate ecdsa key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, "", "", "", fmt.Errorf("generate cert serial: %w", err)
	}

	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "panel",
			Organization: []string{"Panel"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           ips,
		DNSNames:              dnsNames,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, "", "", "", fmt.Errorf("create certificate: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, "", "", "", fmt.Errorf("marshal private key: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	tmpCert := certPath + ".tmp"
	tmpKey := keyPath + ".tmp"
	if err := os.WriteFile(tmpCert, certPEM, 0o644); err != nil {
		return tls.Certificate{}, "", "", "", err
	}
	if err := os.WriteFile(tmpKey, keyPEM, 0o600); err != nil {
		_ = os.Remove(tmpCert)
		return tls.Certificate{}, "", "", "", err
	}
	if err := os.Rename(tmpKey, keyPath); err != nil {
		_ = os.Remove(tmpCert)
		_ = os.Remove(tmpKey)
		return tls.Certificate{}, "", "", "", err
	}
	if err := os.Rename(tmpCert, certPath); err != nil {
		_ = os.Remove(tmpCert)
		return tls.Certificate{}, "", "", "", err
	}

	kp, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, "", "", "", err
	}
	return kp, CertFingerprint(kp), certPath, keyPath, nil
}

func collectTLSSANs(extraIPs, extraDNS []string) ([]net.IP, []string) {
	ipSeen := make(map[string]net.IP)
	addIP := func(ip net.IP) {
		if ip == nil {
			return
		}
		if v4 := ip.To4(); v4 != nil {
			ip = v4
		}
		ipSeen[ip.String()] = ip
	}
	addIP(net.ParseIP("127.0.0.1"))
	addIP(net.ParseIP("::1"))

	if ifaces, err := net.Interfaces(); err == nil {
		for _, iface := range ifaces {
			if isVirtualInterface(iface.Name) {
				continue
			}
			addrs, aerr := iface.Addrs()
			if aerr != nil {
				continue
			}
			for _, a := range addrs {
				if ipNet, ok := a.(*net.IPNet); ok && !ipNet.IP.IsLinkLocalUnicast() && !ipNet.IP.IsMulticast() {
					addIP(ipNet.IP)
				}
			}
		}
	}
	for _, raw := range extraIPs {
		s := strings.TrimSpace(raw)
		if ip := net.ParseIP(s); ip != nil {
			addIP(ip)
		}
	}

	dnsSeen := make(map[string]bool)
	addDNS := func(h string) {
		h = strings.TrimSpace(h)
		if h == "" {
			return
		}
		if ip := net.ParseIP(h); ip != nil {
			addIP(ip)
			return
		}
		low := strings.ToLower(h)
		if !dnsSeen[low] {
			dnsSeen[low] = true
		}
	}
	addDNS("localhost")
	if hn, err := os.Hostname(); err == nil && hn != "" {
		addDNS(hn)
	}
	for _, d := range extraDNS {
		addDNS(d)
	}
	if envHosts := strings.TrimSpace(os.Getenv("PANEL_TLS_HOST")); envHosts != "" {
		for _, part := range strings.Split(envHosts, ",") {
			addDNS(part)
		}
	}

	ips := make([]net.IP, 0, len(ipSeen))
	for _, ip := range ipSeen {
		ips = append(ips, ip)
	}
	dnsNames := make([]string, 0, len(dnsSeen))
	for d := range dnsSeen {
		dnsNames = append(dnsNames, d)
	}
	return ips, dnsNames
}

func certHasSANs(leaf *x509.Certificate, wantIPs []net.IP, wantDNS []string) bool {
	haveIP := make(map[string]bool, len(leaf.IPAddresses))
	for _, ip := range leaf.IPAddresses {
		if v4 := ip.To4(); v4 != nil {
			ip = v4
		}
		haveIP[ip.String()] = true
	}
	for _, ip := range wantIPs {
		if ip.IsLoopback() {
			continue
		}
		if !haveIP[ip.String()] {
			return false
		}
	}
	haveDNS := make(map[string]bool, len(leaf.DNSNames))
	for _, d := range leaf.DNSNames {
		haveDNS[strings.ToLower(d)] = true
	}
	for _, d := range wantDNS {
		if !haveDNS[strings.ToLower(d)] {
			return false
		}
	}
	return true
}

// NewPinnedTLSConfig returns a TLS client config that optionally pins the server's leaf certificate SHA-256.
func NewPinnedTLSConfig(fingerprintHex string) *tls.Config {
	pin := strings.ToLower(strings.TrimSpace(fingerprintHex))
	if pin == "" {
		return &tls.Config{MinVersion: tls.VersionTLS12}
	}
	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errors.New("server presented no TLS certificate")
			}
			sum := sha256.Sum256(rawCerts[0])
			got := hex.EncodeToString(sum[:])
			if subtle.ConstantTimeCompare([]byte(got), []byte(pin)) != 1 {
				return fmt.Errorf("TLS certificate fingerprint mismatch: expected %s, got %s", pin, got)
			}
			return nil
		},
	}
}

type prefixConn struct {
	net.Conn
	r io.Reader
}

func (p *prefixConn) Read(b []byte) (int, error) {
	return p.r.Read(b)
}

type tlsOrRedirectListener struct {
	inner    net.Listener
	tlsCfg   *tls.Config
	acceptCh chan net.Conn
	errCh    chan error
	closeCh  chan struct{}
	sem      chan struct{}
	once     sync.Once
}

func isVirtualInterface(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	for _, p := range []string{"lo", "docker", "veth", "br-", "cni", "flannel", "wg", "tailscale", "virbr", "tun", "tap"} {
		if n == p || strings.HasPrefix(n, p) {
			return true
		}
	}
	return false
}

// NewTLSOrRedirectListener wraps a TCP listener so TLS connections proceed normally while plain HTTP
// connections on the same port receive a 308 Permanent Redirect to https://<host><uri>.
func NewTLSOrRedirectListener(inner net.Listener, tlsCfg *tls.Config) net.Listener {
	l := &tlsOrRedirectListener{
		inner:    inner,
		tlsCfg:   tlsCfg,
		acceptCh: make(chan net.Conn, 64),
		errCh:    make(chan error, 1),
		closeCh:  make(chan struct{}),
		sem:      make(chan struct{}, 1024),
	}
	go l.serve()
	return l
}

func (l *tlsOrRedirectListener) serve() {
	for {
		rawConn, err := l.inner.Accept()
		if err != nil {
			select {
			case l.errCh <- err:
			default:
			}
			return
		}
		select {
		case l.sem <- struct{}{}:
			go func(c net.Conn) {
				defer func() { <-l.sem }()
				l.dispatch(c)
			}(rawConn)
		default:
			_ = rawConn.Close()
		}
	}
}

func (l *tlsOrRedirectListener) dispatch(rawConn net.Conn) {
	_ = rawConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	br := bufio.NewReaderSize(io.LimitReader(rawConn, 64*1024), 4096)
	first, err := br.Peek(1)
	if err != nil {
		_ = rawConn.Close()
		return
	}
	if first[0] == 0x16 {
		_ = rawConn.SetReadDeadline(time.Time{})
		buffered := make([]byte, br.Buffered())
		_, _ = io.ReadFull(br, buffered)
		var r io.Reader = rawConn
		if len(buffered) > 0 {
			r = io.MultiReader(bytes.NewReader(buffered), rawConn)
		}
		tlsConn := tls.Server(&prefixConn{Conn: rawConn, r: r}, l.tlsCfg)
		select {
		case l.acceptCh <- tlsConn:
		case <-l.closeCh:
			_ = tlsConn.Close()
		}
		return
	}

	// Plain HTTP on TLS port -> 308 Permanent Redirect to https://
	req, rerr := http.ReadRequest(br)
	targetPath := "/"
	host := ""
	if rerr == nil && req != nil {
		if req.URL != nil && req.URL.RequestURI() != "" {
			u := req.URL.RequestURI()
			if strings.HasPrefix(u, "/") && !strings.HasPrefix(u, "//") && !strings.HasPrefix(u, `/\`) {
				targetPath = u
			}
		}
		host = sanitizeRedirectHost(req.Host)
		if req.Body != nil {
			_ = req.Body.Close()
		}
	}
	if host == "" {
		if _, port, perr := net.SplitHostPort(l.inner.Addr().String()); perr == nil && port != "" {
			host = "127.0.0.1:" + port
		}
	}
	targetPath = strings.NewReplacer("\r", "", "\n", "").Replace(targetPath)
	if host != "" {
		_ = rawConn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		resp := fmt.Sprintf("HTTP/1.1 308 Permanent Redirect\r\nLocation: https://%s%s\r\nConnection: close\r\nContent-Length: 0\r\n\r\n", host, targetPath)
		_, _ = io.WriteString(rawConn, resp)
	}
	_ = rawConn.Close()
}

func sanitizeRedirectHost(raw string) string {
	h := strings.TrimSpace(strings.NewReplacer("\r", "", "\n", "").Replace(raw))
	if h == "" || strings.ContainsAny(h, " \t/@\\?#") {
		return ""
	}
	hostOnly := h
	if parsedHost, _, err := net.SplitHostPort(h); err == nil {
		hostOnly = parsedHost
	}
	hostOnly = strings.TrimSuffix(strings.TrimPrefix(hostOnly, "["), "]")
	if net.ParseIP(hostOnly) != nil {
		return h
	}
	if len(hostOnly) == 0 || len(hostOnly) > 253 {
		return ""
	}
	for i := 0; i < len(hostOnly); i++ {
		c := hostOnly[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-') {
			return ""
		}
	}
	return h
}

func (l *tlsOrRedirectListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.acceptCh:
		return c, nil
	case err := <-l.errCh:
		return nil, err
	case <-l.closeCh:
		return nil, net.ErrClosed
	}
}

func (l *tlsOrRedirectListener) Close() error {
	var err error
	l.once.Do(func() {
		close(l.closeCh)
		err = l.inner.Close()
	})
	return err
}

func (l *tlsOrRedirectListener) Addr() net.Addr {
	return l.inner.Addr()
}

// HotReloadCert watches an optional ACME cert/key pair and falls back to a self-signed cert when absent or expired.
type HotReloadCert struct {
	mu       sync.RWMutex
	certPath string
	keyPath  string
	certMod  time.Time
	keyMod   time.Time
	lastChk  time.Time
	cert     *tls.Certificate
	fp       string
	fallback tls.Certificate
	fbFP     string
	failCnt  int
	onChange func(fp string, isSelfSigned bool)
}

var certWriteMu sync.Mutex

func NewHotReloadCert(certPath, keyPath string, fallback tls.Certificate, onChange func(fp string, isSelfSigned bool)) *HotReloadCert {
	h := &HotReloadCert{
		certPath: certPath,
		keyPath:  keyPath,
		fallback: fallback,
		fbFP:     CertFingerprint(fallback),
		onChange: onChange,
	}
	h.mu.Lock()
	cb, fp, self := h.tryReloadLocked(true)
	h.mu.Unlock()
	if cb != nil {
		cb(fp, self)
	}
	return h
}

func (h *HotReloadCert) tryReloadLocked(initial bool) (func(string, bool), string, bool) {
	now := time.Now()
	h.lastChk = now

	cInfo, err1 := os.Stat(h.certPath)
	kInfo, err2 := os.Stat(h.keyPath)
	if err1 != nil || err2 != nil {
		if h.cert != nil {
			h.cert = nil
			h.fp = ""
			h.certMod = time.Time{}
			h.keyMod = time.Time{}
			return h.onChange, h.fbFP, true
		}
		return nil, "", false
	}

	if !initial && h.cert != nil && cInfo.ModTime().Equal(h.certMod) && kInfo.ModTime().Equal(h.keyMod) {
		if len(h.cert.Certificate) > 0 {
			if leaf, perr := x509.ParseCertificate(h.cert.Certificate[0]); perr == nil && now.Before(leaf.NotAfter) {
				return nil, "", false
			}
		}
	}

	kp, err := tls.LoadX509KeyPair(h.certPath, h.keyPath)
	if err == nil && len(kp.Certificate) > 0 {
		if leaf, perr := x509.ParseCertificate(kp.Certificate[0]); perr == nil && now.Before(leaf.NotAfter) {
			newFP := CertFingerprint(kp)
			changed := h.cert == nil || newFP != h.fp
			h.cert = &kp
			h.fp = newFP
			h.certMod = cInfo.ModTime()
			h.keyMod = kInfo.ModTime()
			h.failCnt = 0
			if changed && h.onChange != nil {
				return h.onChange, newFP, false
			}
			return nil, "", false
		}
	}

	if h.cert != nil {
		h.failCnt++
		if !initial && h.failCnt < 2 {
			// Keep previous valid cert active across transient rename windows
			return nil, "", false
		}
		h.cert = nil
		h.fp = ""
		h.certMod = time.Time{}
		h.keyMod = time.Time{}
		h.failCnt = 0
		return h.onChange, h.fbFP, true
	}
	return nil, "", false
}

// Active returns the currently active certificate, SHA-256 fingerprint, and whether it is the fallback self-signed cert.
func (h *HotReloadCert) Active() (*tls.Certificate, string, bool) {
	h.mu.RLock()
	needCheck := time.Since(h.lastChk) >= 30*time.Second
	if !needCheck {
		c, fp, self := h.currentLocked()
		h.mu.RUnlock()
		return c, fp, self
	}
	h.mu.RUnlock()

	h.mu.Lock()
	var cb func(string, bool)
	var cbFP string
	var cbSelf bool
	if time.Since(h.lastChk) >= 30*time.Second {
		cb, cbFP, cbSelf = h.tryReloadLocked(false)
	}
	c, fp, self := h.currentLocked()
	h.mu.Unlock()
	if cb != nil {
		cb(cbFP, cbSelf)
	}
	return c, fp, self
}

func (h *HotReloadCert) currentLocked() (*tls.Certificate, string, bool) {
	if h.cert != nil {
		return h.cert, h.fp, false
	}
	fb := h.fallback
	return &fb, h.fbFP, true
}

func (h *HotReloadCert) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	c, _, _ := h.Active()
	return c, nil
}

// CertMeta describes metadata of an active or uploaded X.509 certificate.
type CertMeta struct {
	Source      string   `json:"source"` // acme | custom_db | self_signed | disabled
	SelfSigned  bool     `json:"self_signed"`
	Fingerprint string   `json:"fingerprint"`
	Subject     string   `json:"subject"`
	Issuer      string   `json:"issuer"`
	DNSNames    []string `json:"dns_names"`
	IPAddresses []string `json:"ip_addresses"`
	NotBefore   int64    `json:"not_before"`
	NotAfter    int64    `json:"not_after"`
	DaysLeft    int      `json:"days_left"`
}

// InspectCertificate extracts X.509 metadata from a loaded tls.Certificate.
func InspectCertificate(cert tls.Certificate, source string, selfSigned bool) CertMeta {
	meta := CertMeta{
		Source:      source,
		SelfSigned:  selfSigned,
		Fingerprint: CertFingerprint(cert),
		DNSNames:    []string{},
		IPAddresses: []string{},
	}
	if len(cert.Certificate) == 0 {
		return meta
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return meta
	}
	meta.Subject = leaf.Subject.String()
	meta.Issuer = leaf.Issuer.CommonName
	if meta.Issuer == "" {
		meta.Issuer = leaf.Issuer.String()
	}
	if len(leaf.DNSNames) > 0 {
		meta.DNSNames = append([]string(nil), leaf.DNSNames...)
	}
	for _, ip := range leaf.IPAddresses {
		meta.IPAddresses = append(meta.IPAddresses, ip.String())
	}
	meta.NotBefore = leaf.NotBefore.Unix()
	meta.NotAfter = leaf.NotAfter.Unix()
	rem := time.Until(leaf.NotAfter)
	if rem > 0 {
		meta.DaysLeft = int(rem.Hours() / 24)
	}
	return meta
}

// InspectCertFile parses the first PEM CERTIFICATE block from certPath.
func InspectCertFile(certPath string) (CertMeta, error) {
	raw, err := os.ReadFile(certPath)
	if err != nil {
		return CertMeta{}, err
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return CertMeta{}, errors.New("no certificate PEM block found")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return CertMeta{}, err
	}
	kp := tls.Certificate{Certificate: [][]byte{leaf.Raw}}
	return InspectCertificate(kp, "acme", false), nil
}

// WriteCertKeyPair validates a PEM certificate/key pair and atomically writes them to certPath and keyPath.
func WriteCertKeyPair(certPath, keyPath string, certPEM, keyPEM []byte) (CertMeta, error) {
	certWriteMu.Lock()
	defer certWriteMu.Unlock()
	kp, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return CertMeta{}, fmt.Errorf("invalid certificate/key pair: %w", err)
	}
	if len(kp.Certificate) == 0 {
		return CertMeta{}, errors.New("empty certificate chain")
	}
	leaf, err := x509.ParseCertificate(kp.Certificate[0])
	if err != nil {
		return CertMeta{}, fmt.Errorf("parse certificate: %w", err)
	}
	if time.Now().After(leaf.NotAfter) {
		return CertMeta{}, errors.New("certificate is already expired")
	}
	if err := os.MkdirAll(filepath.Dir(certPath), 0o700); err != nil {
		return CertMeta{}, err
	}
	tmpCert := certPath + ".tmp"
	tmpKey := keyPath + ".tmp"
	if err := os.WriteFile(tmpCert, certPEM, 0o644); err != nil {
		return CertMeta{}, err
	}
	if err := os.WriteFile(tmpKey, keyPEM, 0o600); err != nil {
		_ = os.Remove(tmpCert)
		return CertMeta{}, err
	}
	if err := os.Rename(tmpKey, keyPath); err != nil {
		_ = os.Remove(tmpCert)
		_ = os.Remove(tmpKey)
		return CertMeta{}, err
	}
	if err := os.Rename(tmpCert, certPath); err != nil {
		_ = os.Remove(tmpCert)
		return CertMeta{}, err
	}
	return InspectCertificate(kp, "acme", false), nil
}

// ForceReload immediately re-checks certPath/keyPath bypassing the 30s stat cache.
func (h *HotReloadCert) ForceReload() (*tls.Certificate, string, bool) {
	h.mu.Lock()
	cb, _, _ := h.tryReloadLocked(true)
	c, fp, self := h.currentLocked()
	h.mu.Unlock()
	if cb != nil {
		cb(fp, self)
	}
	return c, fp, self
}

// Status returns metadata for the currently active certificate.
func (h *HotReloadCert) Status() CertMeta {
	c, _, self := h.Active()
	src := "acme"
	if self {
		src = "self_signed"
	}
	if c == nil {
		return CertMeta{Source: src, SelfSigned: self}
	}
	return InspectCertificate(*c, src, self)
}
