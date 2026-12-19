package acme

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/acme"

	"panel/internal/server/proxyhttp"
	"panel/internal/store"
	"panel/internal/vault"
)

type IssueRequest struct {
	ID            string   `json:"id,omitempty"`
	Domains       []string `json:"domains"`
	ChallengeType string   `json:"challenge_type"` // http-01 | dns-01
	DNSAccountID  string   `json:"dns_account_id"`
	CAProvider    string   `json:"ca_provider,omitempty"` // letsencrypt | zerossl
	EABKID        string   `json:"eab_kid,omitempty"`
	EABHMACKey    string   `json:"eab_hmac_key,omitempty"`
	Email         string   `json:"email"`
	AutoRenew     bool     `json:"auto_renew"`
}

type CertResult struct {
	ID            string `json:"id"`
	PrimaryDomain string `json:"primary_domain"`
	Issuer        string `json:"issuer"`
	NotBefore     int64  `json:"not_before"`
	NotAfter      int64  `json:"not_after"`
	CertPath      string `json:"cert_path"`
	KeyPath       string `json:"key_path"`
}

type Service struct {
	st       *store.Store
	renewMu  sync.Mutex
	stopCh   chan struct{}
	stopOnce sync.Once
}

func NewService(st *store.Store) *Service {
	return &Service{
		st:     st,
		stopCh: make(chan struct{}),
	}
}

func (s *Service) Stop() {
	s.stopOnce.Do(func() {
		if s.stopCh != nil {
			close(s.stopCh)
		}
	})
}

func (s *Service) WebrootDir() string {
	if runtime.GOOS == "linux" {
		_ = os.MkdirAll("/var/www/panel-acme/.well-known/acme-challenge", 0o755)
		return "/var/www/panel-acme"
	}
	d := filepath.Join(s.st.DataDir, "acme-webroot")
	_ = os.MkdirAll(filepath.Join(d, ".well-known", "acme-challenge"), 0o755)
	return d
}

func (s *Service) loadOrCreateAccountKey() (*ecdsa.PrivateKey, error) {
	if raw := s.st.GetSetting("acme_account_key_enc"); raw != "" {
		block, _ := pem.Decode([]byte(raw))
		if block != nil {
			if k, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
				return k, nil
			}
		}
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		return nil, err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	_ = s.st.SetSetting("acme_account_key_enc", string(pemBytes), true)
	return k, nil
}

func (s *Service) Issue(req IssueRequest, logf func(string)) (CertResult, error) {
	if len(req.Domains) == 0 {
		return CertResult{}, errors.New("at least one domain is required")
	}
	chalType := strings.ToLower(strings.TrimSpace(req.ChallengeType))
	if chalType == "" {
		chalType = "http-01"
	}
	if chalType == "dns-01" && req.DNSAccountID == "" {
		return CertResult{}, errors.New("dns_account_id is required for dns-01")
	}
	if logf == nil {
		logf = func(string) {}
	}

	acctKey, err := s.loadOrCreateAccountKey()
	if err != nil {
		return CertResult{}, err
	}
	dirURL := acme.LetsEncryptURL
	caProv := strings.ToLower(strings.TrimSpace(req.CAProvider))
	if caProv == "zerossl" {
		dirURL = "https://acme.zerossl.com/v2/DV90"
	} else {
		caProv = "letsencrypt"
	}
	client := &acme.Client{
		Key:          acctKey,
		DirectoryURL: dirURL,
		HTTPClient:   proxyhttp.Client(s.st, 30*time.Second),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	logf("[acme] registering/verifying account (" + caProv + ")...\n")
	acct := &acme.Account{}
	if req.Email != "" {
		acct.Contact = []string{"mailto:" + strings.TrimSpace(req.Email)}
	}
	if req.EABKID != "" && req.EABHMACKey != "" {
		if hmacKey, derr := base64.RawURLEncoding.DecodeString(strings.TrimRight(strings.TrimSpace(req.EABHMACKey), "=")); derr == nil {
			acct.ExternalAccountBinding = &acme.ExternalAccountBinding{
				KID: req.EABKID,
				Key: hmacKey,
			}
		}
	}
	if _, rerr := client.Register(ctx, acct, acme.AcceptTOS); rerr != nil && !errors.Is(rerr, acme.ErrAccountAlreadyExists) {
		return CertResult{}, fmt.Errorf("acme register: %w", rerr)
	}
	if req.Email != "" {
		acctKeyPEM := ""
		if der, merr := x509.MarshalECPrivateKey(acctKey); merr == nil {
			acctKeyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
		}
		if keyEnc, eerr := s.st.Vault.Encrypt(acctKeyPEM); eerr == nil {
			_, _ = s.st.DB.Exec(`INSERT INTO acme_accounts(id, email, ca_provider, private_key_enc, registration_json, eab_kid, created_at)
				VALUES (?, ?, ?, ?, '{}', ?, ?) ON CONFLICT(id) DO UPDATE SET email=excluded.email, ca_provider=excluded.ca_provider`,
				"acme_"+caProv, strings.TrimSpace(req.Email), caProv, keyEnc, req.EABKID, time.Now().Unix())
		}
	}

	logf(fmt.Sprintf("[acme] authorizing order (%s) for %v...\n", chalType, req.Domains))
	order, err := client.AuthorizeOrder(ctx, acme.DomainIDs(req.Domains...))
	if err != nil {
		return CertResult{}, fmt.Errorf("authorize order: %w", err)
	}

	var dnsProv string
	var dnsCreds map[string]string
	if chalType == "dns-01" {
		var credEnc string
		if err := s.st.DB.QueryRow(`SELECT provider, credentials_enc FROM dns_accounts WHERE id=?`, req.DNSAccountID).Scan(&dnsProv, &credEnc); err != nil {
			return CertResult{}, fmt.Errorf("dns account not found: %w", err)
		}
		dec, _ := s.st.Vault.Decrypt(credEnc)
		dnsCreds = make(map[string]string)
		_ = json.Unmarshal([]byte(dec), &dnsCreds)
	}

	var cleanups []func()
	defer func() {
		for _, fn := range cleanups {
			fn()
		}
	}()

	for _, authURL := range order.AuthzURLs {
		authz, err := client.GetAuthorization(ctx, authURL)
		if err != nil {
			return CertResult{}, err
		}
		if authz.Status == acme.StatusValid {
			continue
		}
		var chosen *acme.Challenge
		for _, ch := range authz.Challenges {
			if ch.Type == chalType {
				chosen = ch
				break
			}
		}
		if chosen == nil {
			return CertResult{}, fmt.Errorf("challenge %s not offered for %s", chalType, authz.Identifier.Value)
		}

		dom := strings.TrimPrefix(authz.Identifier.Value, "*.")
		if chalType == "http-01" {
			respText, err := client.HTTP01ChallengeResponse(chosen.Token)
			if err != nil {
				return CertResult{}, err
			}
			chalPath := filepath.Join(s.WebrootDir(), ".well-known", "acme-challenge", filepath.Base(chosen.Token))
			if err := os.WriteFile(chalPath, []byte(respText), 0o644); err != nil {
				return CertResult{}, err
			}
			cleanups = append(cleanups, func() { _ = os.Remove(chalPath) })
			logf(fmt.Sprintf("[acme] wrote HTTP-01 token for %s\n", dom))
		} else {
			recVal, err := client.DNS01ChallengeRecord(chosen.Token)
			if err != nil {
				return CertResult{}, err
			}
			fqdn := "_acme-challenge." + dom
			logf(fmt.Sprintf("[acme] creating TXT %s via %s...\n", fqdn, dnsProv))
			cleanupFn, err := createDNSRecord(s.st, dnsProv, dnsCreds, dom, fqdn, recVal)
			if err != nil {
				return CertResult{}, fmt.Errorf("dns-01 %s: %w", dnsProv, err)
			}
			cleanups = append(cleanups, cleanupFn)
			logf("[acme] polling DNS propagation for " + fqdn + "...\n")
			waitDNSPropagation(ctx, fqdn, recVal)
		}

		if _, err := client.Accept(ctx, chosen); err != nil {
			return CertResult{}, fmt.Errorf("accept challenge: %w", err)
		}
		if _, err := client.WaitAuthorization(ctx, authz.URI); err != nil {
			return CertResult{}, fmt.Errorf("wait authorization for %s: %w", dom, err)
		}
	}

	if _, err := client.WaitOrder(ctx, order.URI); err != nil {
		return CertResult{}, fmt.Errorf("wait order: %w", err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return CertResult{}, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: req.Domains[0]},
		DNSNames: req.Domains,
	}, leafKey)
	if err != nil {
		return CertResult{}, err
	}

	derChain, _, err := client.CreateOrderCert(ctx, order.FinalizeURL, csr, true)
	if err != nil {
		return CertResult{}, fmt.Errorf("finalize order cert: %w", err)
	}

	var chainPEM bytes.Buffer
	var notBefore, notAfter int64
	var issuer string
	for i, der := range derChain {
		if i == 0 {
			if cert, perr := x509.ParseCertificate(der); perr == nil {
				notBefore = cert.NotBefore.Unix()
				notAfter = cert.NotAfter.Unix()
				issuer = cert.Issuer.CommonName
				if issuer == "" {
					issuer = "Let's Encrypt"
				}
			}
		}
		_ = pem.Encode(&chainPEM, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		return CertResult{}, err
	}
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	certPEM := chainPEM.String()

	certID := req.ID
	if certID == "" {
		certID = "crt_" + vault.RandomHex(6)
	}
	certDir := filepath.Join(s.st.DataDir, "certs", certID)
	_ = os.MkdirAll(certDir, 0o700)
	certPath := filepath.Join(certDir, "fullchain.pem")
	keyPath := filepath.Join(certDir, "privkey.pem")
	if _, werr := vault.WriteCertKeyPair(certPath, keyPath, []byte(certPEM), []byte(keyPEM)); werr != nil {
		return CertResult{}, werr
	}

	domJSON, _ := json.Marshal(req.Domains)
	keyEnc, _ := s.st.Vault.Encrypt(keyPEM)
	arInt := 0
	if req.AutoRenew {
		arInt = 1
	}
	var dnsRef any
	if req.DNSAccountID != "" {
		dnsRef = req.DNSAccountID
	}
	now := time.Now().Unix()
	_, err = s.st.DB.Exec(`INSERT INTO certificates(id, primary_domain, domains_json, source, challenge_type, dns_account_id, cert_pem, key_pem_enc, issuer, not_before, not_after, auto_renew, renew_status, renew_error, created_at, updated_at)
		VALUES (?, ?, ?, 'acme', ?, ?, ?, ?, ?, ?, ?, ?, 'ok', '', ?, ?)
		ON CONFLICT(id) DO UPDATE SET domains_json=excluded.domains_json, cert_pem=excluded.cert_pem, key_pem_enc=excluded.key_pem_enc, issuer=excluded.issuer, not_before=excluded.not_before, not_after=excluded.not_after, renew_status='ok', renew_error='', updated_at=excluded.updated_at`,
		certID, req.Domains[0], string(domJSON), chalType, dnsRef, certPEM, keyEnc, issuer, notBefore, notAfter, arInt, now, now)
	if err != nil {
		return CertResult{}, err
	}

	logf(fmt.Sprintf("[acme] issued certificate for %s (%s)\n", req.Domains[0], issuer))
	return CertResult{
		ID:            certID,
		PrimaryDomain: req.Domains[0],
		Issuer:        issuer,
		NotBefore:     notBefore,
		NotAfter:      notAfter,
		CertPath:      certPath,
		KeyPath:       keyPath,
	}, nil
}

func (s *Service) RenewByID(certID string, logf func(string)) error {
	s.renewMu.Lock()
	defer s.renewMu.Unlock()
	var domJSON, chal, dnsID string
	var ar int
	err := s.st.DB.QueryRow(`SELECT domains_json, challenge_type, COALESCE(dns_account_id,''), auto_renew FROM certificates WHERE id=?`, certID).
		Scan(&domJSON, &chal, &dnsID, &ar)
	if err != nil {
		return err
	}
	var email, caProv string
	_ = s.st.DB.QueryRow(`SELECT email, ca_provider FROM acme_accounts ORDER BY created_at DESC LIMIT 1`).Scan(&email, &caProv)
	var domains []string
	_ = json.Unmarshal([]byte(domJSON), &domains)
	_, err = s.Issue(IssueRequest{
		ID:            certID,
		Domains:       domains,
		ChallengeType: chal,
		DNSAccountID:  dnsID,
		CAProvider:    caProv,
		Email:         email,
		AutoRenew:     ar == 1,
	}, logf)
	if err != nil {
		_, _ = s.st.DB.Exec(`UPDATE certificates SET renew_status='failed', renew_error=?, updated_at=? WHERE id=?`, err.Error(), time.Now().Unix(), certID)
	}
	return err
}

// IsDueForRenewal determines whether an ACME certificate should be renewed now.
// Standard 90-day certs renew within 30 days of expiry; short-lived certs (<= 10d) renew at half-lifetime (min 24h).
func IsDueForRenewal(notBefore, notAfter, now int64) bool {
	if notAfter <= 0 {
		return false
	}
	if notAfter <= now {
		return true
	}
	thresh := int64(30 * 86400)
	if notBefore > 0 && notAfter > notBefore {
		life := notAfter - notBefore
		if life <= 10*86400 {
			thresh = life / 2
			if thresh < 86400 {
				thresh = 86400
			}
		}
	}
	return notAfter-now <= thresh
}

// CheckAndRenew renews all auto-renew ACME certificates that are within their renewal window.
func (s *Service) CheckAndRenew(onRenewed func(certID string), onFail func(domain string, err error)) {
	type item struct {
		id, dom string
		nb, na  int64
	}
	rows, err := s.st.DB.Query(`SELECT id, primary_domain, not_before, not_after FROM certificates WHERE auto_renew=1 AND source='acme' AND not_after > 0`)
	if err != nil {
		return
	}
	var due []item
	now := time.Now().Unix()
	for rows.Next() {
		var it item
		if rows.Scan(&it.id, &it.dom, &it.nb, &it.na) == nil && IsDueForRenewal(it.nb, it.na, now) {
			due = append(due, it)
		}
	}
	_ = rows.Close()

	for _, it := range due {
		if err := s.RenewByID(it.id, nil); err != nil {
			if onFail != nil {
				onFail(it.dom, err)
			}
		} else if onRenewed != nil {
			onRenewed(it.id)
		}
	}
}

func (s *Service) StartAutoRenew(onRenewed func(certID string), onFail func(domain string, err error)) {
	go func() {
		select {
		case <-s.stopCh:
			return
		case <-time.After(30 * time.Second):
		}
		s.CheckAndRenew(onRenewed, onFail)
		t := time.NewTicker(6 * time.Hour)
		defer t.Stop()
		for {
			select {
			case <-s.stopCh:
				return
			case <-t.C:
				s.CheckAndRenew(onRenewed, onFail)
			}
		}
	}()
}

func waitDNSPropagation(ctx context.Context, fqdn, expected string) {
	resolvers := []*net.Resolver{
		net.DefaultResolver,
		{PreferGo: true, Dial: func(c context.Context, network, address string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(c, "udp", "1.1.1.1:53")
		}},
	}
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		for _, res := range resolvers {
			lctx, cancel := context.WithTimeout(ctx, 4*time.Second)
			txts, err := res.LookupTXT(lctx, fqdn)
			cancel()
			if err == nil {
				for _, t := range txts {
					if strings.TrimSpace(t) == expected {
						return
					}
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}

func createDNSRecord(st *store.Store, prov string, creds map[string]string, domain, fqdn, txt string) (func(), error) {
	client := proxyhttp.Client(st, 15*time.Second)
	switch strings.ToLower(prov) {
	case "cloudflare":
		tok := creds["api_token"]
		if tok == "" {
			tok = creds["token"]
		}
		if tok == "" {
			return nil, errors.New("cloudflare api_token required")
		}
		zoneID, err := cfFindZone(client, tok, domain)
		if err != nil {
			return nil, err
		}
		body, _ := json.Marshal(map[string]any{"type": "TXT", "name": fqdn, "content": txt, "ttl": 60})
		req, _ := http.NewRequest("POST", fmt.Sprintf("https://api.cloudflare.com/client/v4/zones/%s/dns_records", zoneID), bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		var out struct {
			Success bool `json:"success"`
			Result  struct {
				ID string `json:"id"`
			} `json:"result"`
			Errors any `json:"errors"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		if !out.Success || out.Result.ID == "" {
			return nil, fmt.Errorf("cf create txt failed: %v", out.Errors)
		}
		recID := out.Result.ID
		return func() {
			dreq, _ := http.NewRequest("DELETE", fmt.Sprintf("https://api.cloudflare.com/client/v4/zones/%s/dns_records/%s", zoneID, recID), nil)
			dreq.Header.Set("Authorization", "Bearer "+tok)
			if r, e := client.Do(dreq); e == nil {
				_ = r.Body.Close()
			}
		}, nil

	case "dnspod":
		loginTok := creds["login_token"]
		if loginTok == "" && creds["id"] != "" && creds["token"] != "" {
			loginTok = creds["id"] + "," + creds["token"]
		}
		apex := apexDomain(domain)
		sub := strings.TrimSuffix(fqdn, "."+apex)
		form := url.Values{
			"login_token": {loginTok},
			"format":      {"json"},
			"domain":      {apex},
			"sub_domain":  {sub},
			"record_type": {"TXT"},
			"record_line": {"默认"},
			"value":       {txt},
		}
		resp, err := client.PostForm("https://dnsapi.cn/Record.Create", form)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		var out struct {
			Status struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"status"`
			Record struct {
				ID string `json:"id"`
			} `json:"record"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		if out.Status.Code != "1" {
			return nil, fmt.Errorf("dnspod error %s: %s", out.Status.Code, out.Status.Message)
		}
		recID := out.Record.ID
		return func() {
			df := url.Values{"login_token": {loginTok}, "format": {"json"}, "domain": {apex}, "record_id": {recID}}
			if r, e := client.PostForm("https://dnsapi.cn/Record.Remove", df); e == nil {
				_ = r.Body.Close()
			}
		}, nil

	case "alidns":
		ak := creds["access_key_id"]
		sk := creds["access_key_secret"]
		if ak == "" || sk == "" {
			return nil, errors.New("alidns access_key_id and access_key_secret required")
		}
		apex := apexDomain(domain)
		sub := strings.TrimSuffix(fqdn, "."+apex)
		respBytes, err := aliDNSRequest(client, ak, sk, map[string]string{
			"Action":     "AddDomainRecord",
			"DomainName": apex,
			"RR":         sub,
			"Type":       "TXT",
			"Value":      txt,
		})
		if err != nil {
			return nil, err
		}
		var out struct {
			RecordId string `json:"RecordId"`
			Message  string `json:"Message"`
		}
		_ = json.Unmarshal(respBytes, &out)
		if out.RecordId == "" {
			return nil, fmt.Errorf("alidns error: %s", out.Message)
		}
		recID := out.RecordId
		return func() {
			_, _ = aliDNSRequest(client, ak, sk, map[string]string{"Action": "DeleteDomainRecord", "RecordId": recID})
		}, nil

	default:
		return nil, fmt.Errorf("unsupported dns provider: %s", prov)
	}
}

func cfFindZone(client *http.Client, tok, domain string) (string, error) {
	parts := strings.Split(strings.TrimSuffix(domain, "."), ".")
	for i := 0; i <= len(parts)-2; i++ {
		cand := strings.Join(parts[i:], ".")
		req, _ := http.NewRequest("GET", "https://api.cloudflare.com/client/v4/zones?name="+url.QueryEscape(cand), nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		var out struct {
			Result []struct {
				ID string `json:"id"`
			} `json:"result"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		_ = resp.Body.Close()
		if len(out.Result) > 0 {
			return out.Result[0].ID, nil
		}
	}
	return "", fmt.Errorf("cloudflare zone not found for %s", domain)
}

var multiLevelTLDs = map[string]bool{
	"co.uk": true, "org.uk": true, "ac.uk": true, "gov.uk": true,
	"com.cn": true, "net.cn": true, "org.cn": true, "gov.cn": true, "edu.cn": true,
	"com.hk": true, "com.tw": true, "org.tw": true, "co.jp": true, "ne.jp": true,
	"com.au": true, "net.au": true, "org.au": true, "com.sg": true, "com.br": true,
}

func apexDomain(domain string) string {
	parts := strings.Split(strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), ".")), ".")
	if len(parts) >= 3 {
		lastTwo := parts[len(parts)-2] + "." + parts[len(parts)-1]
		if multiLevelTLDs[lastTwo] {
			return strings.Join(parts[len(parts)-3:], ".")
		}
	}
	if len(parts) >= 2 {
		return strings.Join(parts[len(parts)-2:], ".")
	}
	return domain
}

func aliDNSRequest(client *http.Client, ak, sk string, extra map[string]string) ([]byte, error) {
	params := map[string]string{
		"Format":           "JSON",
		"Version":          "2015-01-09",
		"AccessKeyId":      ak,
		"SignatureMethod":  "HMAC-SHA1",
		"Timestamp":        time.Now().UTC().Format("2006-01-02T15:04:05Z"),
		"SignatureVersion": "1.0",
		"SignatureNonce":   vault.RandomHex(8),
	}
	for k, v := range extra {
		params[k] = v
	}
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		parts = append(parts, aliEncode(k)+"="+aliEncode(params[k]))
	}
	canon := strings.Join(parts, "&")
	strToSign := "GET&" + aliEncode("/") + "&" + aliEncode(canon)
	mac := hmac.New(sha1.New, []byte(sk+"&"))
	mac.Write([]byte(strToSign))
	sig := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	fullURL := "https://alidns.aliyuncs.com/?" + canon + "&Signature=" + aliEncode(sig)
	resp, err := client.Get(fullURL)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(resp.Body)
}

func aliEncode(s string) string {
	esc := url.QueryEscape(s)
	esc = strings.ReplaceAll(esc, "+", "%20")
	esc = strings.ReplaceAll(esc, "*", "%2A")
	esc = strings.ReplaceAll(esc, "%7E", "~")
	return esc
}
