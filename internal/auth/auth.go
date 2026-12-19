package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"panel/internal/store"
	"panel/internal/vault"
)

const (
	SessionCookieName  = "panel_sid"
	EntranceCookieName = "panel_ent"
	SessionTTL         = 7 * 24 * time.Hour
	MaxFailedAttempts  = 5
	LockDuration       = 24 * time.Hour
)

var ErrIPBanned = errors.New("IP blacklisted for 24 hours due to repeated failed logins")

type BannedIP struct {
	IP             string `json:"ip"`
	FailedAttempts int    `json:"failed_attempts"`
	BannedUntil    int64  `json:"banned_until"`
	Reason         string `json:"reason"`
	LastAttemptAt  int64  `json:"last_attempt_at"`
	Active         bool   `json:"active"`
	RemainingSec   int64  `json:"remaining_sec"`
}

type Principal struct {
	UserID     string
	Username   string
	Role       string // "admin" | "viewer"
	SessionID  string
	ViaAPITok  bool
	TokenScope string
}

// NormalizeRole normalizes a user role to "admin" or "viewer" (fail-closed to "viewer").
func NormalizeRole(r string) string {
	if strings.EqualFold(strings.TrimSpace(r), "admin") {
		return "admin"
	}
	return "viewer"
}

func (p *Principal) IsAdmin() bool {
	return p != nil && NormalizeRole(p.Role) == "admin"
}

func (p *Principal) IsViewer() bool {
	return p != nil && NormalizeRole(p.Role) == "viewer"
}

// AllowsUserRole enforces read-only viewer restrictions before API token scopes.
func (p *Principal) AllowsUserRole(method, path string) bool {
	if p == nil {
		return false
	}
	if !p.IsViewer() {
		return true
	}
	isRead := method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions
	if isRead {
		if path == "/ws/agent" || path == "/ws/v1/ssh/terminal" {
			return false
		}
		if strings.HasPrefix(path, "/ws/v1/docker/containers/") && strings.HasSuffix(path, "/exec") {
			return false
		}
		denyPrefixes := []string{
			"/api/v1/auth/api-keys",
			"/api/v1/auth/users",
			"/api/v1/files",
			"/api/v1/snapshots",
			"/api/v1/settings",
			"/api/v1/ai/providers",
			"/api/v1/notifications/channels",
			"/api/v1/dns/accounts",
			"/api/v1/storages",
			"/api/v1/certs",
			"/api/v1/ssh/keys",
			"/api/v1/ssh/hosts",
			"/api/v1/ssh/known-hosts",
			"/api/v1/ssh/sshd-config",
			"/api/v1/security/ip-blacklist",
			"/api/v1/security/ssh-guard",
			"/api/v1/host/network-files",
			"/api/v1/host/packages",
			"/api/v1/host/users",
			"/api/v1/host/logs",
			"/api/v1/disks/remotes",
			"/api/v1/disks/fstab",
			"/api/v1/databases/sqlite",
			"/api/v1/tools/tunnels",
			"/api/v1/ddns",
			"/api/v1/snippets",
			"/api/v1/crons",
		}
		for _, pre := range denyPrefixes {
			if strings.HasPrefix(path, pre) {
				return false
			}
		}
		if strings.HasPrefix(path, "/api/v1/services/") && strings.HasSuffix(path, "/unit") {
			return false
		}
		if strings.HasPrefix(path, "/api/v1/databases/servers/") && strings.HasSuffix(path, "/config") {
			return false
		}
		if strings.HasSuffix(path, "/password") || strings.HasSuffix(path, "/export") || strings.HasSuffix(path, "/download") {
			return false
		}
		return true
	}

	if method == http.MethodPost && (path == "/api/v1/auth/logout" ||
		path == "/api/v1/auth/2fa/setup" ||
		path == "/api/v1/auth/2fa/enable" ||
		path == "/api/v1/auth/2fa/disable") {
		return true
	}
	if method == http.MethodPut && path == "/api/v1/settings/password" {
		return true
	}
	if method == http.MethodDelete && strings.HasPrefix(path, "/api/v1/auth/sessions/") {
		return true
	}
	return false
}

// AllowsRequest checks whether an API token's configured scopes allow the HTTP method and module.
func (p *Principal) AllowsRequest(method, module string) bool {
	return p.AllowsRequestPath(method, module, "")
}

// IsSecretReadPath reports whether a GET path returns sensitive secrets that generic "read" tokens must not read.
func IsSecretReadPath(path string) bool {
	if strings.HasSuffix(path, "/password") ||
		strings.HasSuffix(path, "/export") ||
		strings.HasSuffix(path, "/download") ||
		path == "/api/v1/files/content" ||
		path == "/api/v1/docker/stacks" ||
		(strings.HasPrefix(path, "/api/v1/services/") && strings.HasSuffix(path, "/unit")) {
		return true
	}
	return false
}

// IsAdminOnlyAuthPath reports whether a path modifies core credentials, users, migrations, or panel lifecycle
// and therefore requires an explicit wildcard "*" scope when accessed via API token.
func IsAdminOnlyAuthPath(path string) bool {
	for _, pre := range []string{
		"/api/v1/auth/users",
		"/api/v1/auth/api-keys",
		"/api/v1/auth/sessions",
		"/api/v1/auth/2fa/",
	} {
		if strings.HasPrefix(path, pre) {
			return true
		}
	}
	switch path {
	case "/api/v1/settings/password",
		"/api/v1/settings/migration/export",
		"/api/v1/settings/migration/import",
		"/api/v1/system/uninstall":
		return true
	}
	return false
}

// AllowsRequestPath checks whether an API token's configured scopes allow the HTTP method, module, and path.
func (p *Principal) AllowsRequestPath(method, module, path string) bool {
	if p == nil {
		return false
	}
	if !p.ViaAPITok {
		return true
	}
	raw := strings.TrimSpace(p.TokenScope)
	if raw == "" {
		return false
	}
	var scopes []string
	if err := json.Unmarshal([]byte(raw), &scopes); err != nil {
		return false
	}
	adminOnly := path != "" && IsAdminOnlyAuthPath(path)
	isRead := (method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions) && !IsInteractiveWSEndpoint(path)
	secretRead := isRead && path != "" && IsSecretReadPath(path)
	mod := strings.ToLower(strings.TrimSpace(module))
	for _, sc := range scopes {
		s := strings.ToLower(strings.TrimSpace(sc))
		if adminOnly {
			if s == "*" {
				return true
			}
			continue
		}
		switch {
		case s == "*":
			return true
		case s == "read" && isRead && !secretRead:
			return true
		case s == "write" && !isRead:
			return true
		case mod != "" && s == mod:
			return true
		case mod != "" && s == mod+":read" && isRead && !secretRead:
			return true
		case mod != "" && s == mod+":write" && !isRead:
			return true
		}
	}
	return false
}

type mfaTicket struct {
	UserID    string
	Username  string
	IP        string
	Attempts  int
	ExpiresAt time.Time
}

// Service handles login, brute-force IP blacklisting (24h after 5 fails), TOTP 2FA, sessions, and API tokens.
type Service struct {
	st          *store.Store
	mu          sync.Mutex
	tickets     map[string]mfaTicket
	OnIPBanned  func(ip, reason string)
	apiLimiter  *ipRateLimiter
	authLimiter *ipRateLimiter
}

func NewService(st *store.Store) *Service {
	return &Service{
		st:          st,
		tickets:     make(map[string]mfaTicket),
		apiLimiter:  newIPRateLimiter(40, 120),
		authLimiter: newIPRateLimiter(0.5, 20),
	}
}

type LoginResult struct {
	Require2FA bool   `json:"require_2fa"`
	MFATicket  string `json:"mfa_ticket,omitempty"`
	Token      string `json:"-"`
	Username   string `json:"username"`
}

// RecordEntranceFail records an invalid secret-entrance attempt against the IP brute-force limiter.
func (a *Service) RecordEntranceFail(ip, ua string) (int, int64) {
	now := time.Now()
	attempts, until := a.recordIPFail(ip, "bad_entrance", now)
	a.st.WriteAudit("", "", "security", "local", "auth", "entrance_fail", ip, ip, ua, http.StatusNotFound, 0, `{}`)
	if until > 0 {
		a.st.WriteAudit("", "", "security", "local", "auth", "ip_banned_24h", ip, ip, ua, http.StatusForbidden, 0, `{"reason":"bad_entrance"}`)
	}
	return attempts, until
}

func formatRemainingBan(until int64, now time.Time) string {
	rem := time.Until(time.Unix(until, 0))
	if !now.IsZero() {
		rem = time.Unix(until, 0).Sub(now)
	}
	if rem < time.Minute {
		return "不到 1 分钟"
	}
	h := int(rem.Hours())
	m := int(rem.Minutes()) % 60
	if h > 0 {
		return fmt.Sprintf("%d 小时 %d 分钟", h, m)
	}
	return fmt.Sprintf("%d 分钟", m)
}

const dummyArgon2Hash = "$argon2id$v=19$m=32768,t=2,p=2$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

func (a *Service) sweepExpiredTicketsLocked(now time.Time) {
	for k, tk := range a.tickets {
		if now.After(tk.ExpiresAt) {
			delete(a.tickets, k)
		}
	}
}

func (a *Service) Login(username, password, ip, ua string) (*LoginResult, error) {
	now := time.Now()
	if banned, until := a.IsIPBanned(ip); banned {
		a.st.WriteAudit("", username, "security", "local", "auth", "login_blocked_blacklist", username, ip, ua, http.StatusForbidden, 0, `{"reason":"ip_blacklisted"}`)
		return nil, fmt.Errorf("%w（剩余 %s）", ErrIPBanned, formatRemainingBan(until, now))
	}

	var id, pwHash, totpEnc string
	var totpEnabled int
	err := a.st.DB.QueryRow(`SELECT id, password_hash, totp_secret_enc, totp_enabled FROM users WHERE username = ?`, username).
		Scan(&id, &pwHash, &totpEnc, &totpEnabled)
	if err != nil {
		// Perform dummy Argon2id verification to mitigate username enumeration via timing
		_ = store.VerifyPassword(password, dummyArgon2Hash)
		attempts, until := a.recordIPFail(ip, "unknown_user:"+username, now)
		a.st.WriteAudit("", username, "security", "local", "auth", "login_fail", username, ip, ua, http.StatusUnauthorized, 0, `{"reason":"unknown_user"}`)
		if until > 0 {
			a.st.WriteAudit("", username, "security", "local", "auth", "ip_banned_24h", ip, ip, ua, http.StatusForbidden, 0, `{}`)
			return nil, fmt.Errorf("%w（已累计 %d 次失败，封禁 24 小时）", ErrIPBanned, attempts)
		}
		return nil, fmt.Errorf("用户名或密码错误（该 IP 剩余 %d 次尝试，累计 %d 次将封禁 24 小时）", MaxFailedAttempts-attempts, MaxFailedAttempts)
	}

	if !store.VerifyPassword(password, pwHash) {
		attempts, until := a.recordIPFail(ip, "bad_password:"+username, now)
		a.st.WriteAudit(id, username, "security", "local", "auth", "login_fail", username, ip, ua, http.StatusUnauthorized, 0, `{}`)
		if until > 0 {
			a.st.WriteAudit(id, username, "security", "local", "auth", "ip_banned_24h", ip, ip, ua, http.StatusForbidden, 0, `{}`)
			return nil, fmt.Errorf("%w（已累计 %d 次失败，封禁 24 小时）", ErrIPBanned, attempts)
		}
		return nil, fmt.Errorf("用户名或密码错误（该 IP 剩余 %d 次尝试，累计 %d 次将封禁 24 小时）", MaxFailedAttempts-attempts, MaxFailedAttempts)
	}

	// Reset counters on valid password
	_, _ = a.st.DB.Exec(`UPDATE users SET failed_attempts = 0, locked_until = 0, last_login_at = ?, last_login_ip = ?, updated_at = ? WHERE id = ?`,
		now.Unix(), ip, now.Unix(), id)

	if totpEnabled == 1 && totpEnc != "" {
		tkt := "mfa_" + vault.RandomHex(16)
		a.mu.Lock()
		a.sweepExpiredTicketsLocked(now)
		a.tickets[tkt] = mfaTicket{UserID: id, Username: username, IP: ip, ExpiresAt: now.Add(3 * time.Minute)}
		a.mu.Unlock()
		return &LoginResult{Require2FA: true, MFATicket: tkt, Username: username}, nil
	}

	a.clearIPFail(ip)
	tok, err := a.createSession(id, ip, ua)
	if err != nil {
		return nil, err
	}
	a.st.WriteAudit(id, username, "auth", "local", "auth", "login_ok", username, ip, ua, http.StatusOK, 0, `{}`)
	return &LoginResult{Require2FA: false, Token: tok, Username: username}, nil
}

func (a *Service) Verify2FALogin(ticket, code, ip, ua string) (*LoginResult, error) {
	now := time.Now()
	if banned, until := a.IsIPBanned(ip); banned {
		return nil, fmt.Errorf("%w（剩余 %s）", ErrIPBanned, formatRemainingBan(until, now))
	}
	a.mu.Lock()
	a.sweepExpiredTicketsLocked(now)
	tk, ok := a.tickets[ticket]
	if ok && tk.IP != "" && tk.IP != ip {
		ok = false
	}
	if ok {
		// Consume ticket immediately so concurrent replay requests cannot mint multiple sessions
		delete(a.tickets, ticket)
	}
	a.mu.Unlock()
	if !ok {
		attempts, until := a.recordIPFail(ip, "bad_mfa_ticket", now)
		a.st.WriteAudit("", "", "security", "local", "auth", "2fa_ticket_invalid", ip, ip, ua, http.StatusUnauthorized, 0, `{}`)
		if until > 0 {
			a.st.WriteAudit("", "", "security", "local", "auth", "ip_banned_24h", ip, ip, ua, http.StatusForbidden, 0, `{"reason":"bad_mfa_ticket"}`)
			return nil, fmt.Errorf("%w（已累计 %d 次失败，封禁 24 小时）", ErrIPBanned, attempts)
		}
		return nil, errors.New("expired or invalid mfa_ticket")
	}

	var totpEnc, recoveryJSON string
	var lastStep int64
	if err := a.st.DB.QueryRow(`SELECT totp_secret_enc, COALESCE(totp_recovery_codes_json,'[]'), COALESCE(totp_last_step,0) FROM users WHERE id = ?`, tk.UserID).
		Scan(&totpEnc, &recoveryJSON, &lastStep); err != nil {
		return nil, errors.New("user not found")
	}
	secret, err := a.st.Vault.Decrypt(totpEnc)
	cleanCode := strings.TrimSpace(code)

	verified := false
	matchedStep := int64(0)
	usedRecovery := false
	if err == nil {
		if okStep, stp := VerifyTOTPStep(secret, cleanCode, now); okStep {
			if stp <= lastStep {
				verified = false
			} else {
				verified = true
				matchedStep = stp
			}
		}
	}
	if !verified && cleanCode != "" {
		var hashes []string
		if json.Unmarshal([]byte(recoveryJSON), &hashes) == nil && len(hashes) > 0 {
			codeHash := vault.SHA256Hex(strings.ToUpper(cleanCode))
			kept := make([]string, 0, len(hashes))
			for _, h := range hashes {
				if !usedRecovery && h == codeHash {
					usedRecovery = true
					continue
				}
				kept = append(kept, h)
			}
			if usedRecovery {
				verified = true
				newJSON, _ := json.Marshal(kept)
				_, _ = a.st.DB.Exec(`UPDATE users SET totp_recovery_codes_json=? WHERE id=?`, string(newJSON), tk.UserID)
			}
		}
	}

	if !verified {
		tk.Attempts++
		if tk.Attempts < MaxFailedAttempts && now.Before(tk.ExpiresAt) {
			a.mu.Lock()
			a.tickets[ticket] = tk
			a.mu.Unlock()
		}
		attempts, until := a.recordIPFail(ip, "bad_2fa:"+tk.Username, now)
		a.st.WriteAudit(tk.UserID, tk.Username, "security", "local", "auth", "2fa_fail", tk.Username, ip, ua, http.StatusUnauthorized, 0, `{}`)
		if until > 0 {
			a.st.WriteAudit(tk.UserID, tk.Username, "security", "local", "auth", "ip_banned_24h", ip, ip, ua, http.StatusForbidden, 0, `{}`)
			return nil, fmt.Errorf("%w（已累计 %d 次失败，封禁 24 小时）", ErrIPBanned, attempts)
		}
		return nil, fmt.Errorf("2FA 验证码错误（该 IP 剩余 %d 次尝试）", MaxFailedAttempts-attempts)
	}

	if !usedRecovery && matchedStep > lastStep {
		_, _ = a.st.DB.Exec(`UPDATE users SET totp_last_step=? WHERE id=?`, matchedStep, tk.UserID)
	}
	a.clearIPFail(ip)

	tok, err := a.createSession(tk.UserID, ip, ua)
	if err != nil {
		return nil, err
	}
	a.st.WriteAudit(tk.UserID, tk.Username, "auth", "local", "auth", "login_2fa_ok", tk.Username, ip, ua, http.StatusOK, 0, `{}`)
	return &LoginResult{Require2FA: false, Token: tok, Username: tk.Username}, nil
}

func (a *Service) createSession(userID, ip, ua string) (string, error) {
	rawTok := "psid_" + vault.RandomHex(24)
	tokHash := vault.SHA256Hex(rawTok)
	now := time.Now()
	sid := "ses_" + vault.RandomHex(12)
	_, err := a.st.DB.Exec(`INSERT INTO sessions(id, user_id, token_hash, ip, user_agent, expires_at, last_seen_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		sid, userID, tokHash, ip, ua, now.Add(SessionTTL).Unix(), now.Unix(), now.Unix())
	return rawTok, err
}

func (a *Service) AuthenticateRequest(r *http.Request) (*Principal, bool) {
	tok := ""
	if authHdr := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(strings.ToLower(authHdr), "bearer ") {
		tok = strings.TrimSpace(authHdr[7:])
	} else if c, err := r.Cookie(SessionCookieName); err == nil {
		tok = strings.TrimSpace(c.Value)
	}
	if tok == "" {
		return nil, false
	}

	now := time.Now().Unix()
	if strings.HasPrefix(tok, "pnl_live_") {
		tokHash := vault.SHA256Hex(tok)
		var id, userID, username, role, scopes, allowedIPs string
		var expiresAt int64
		err := a.st.DB.QueryRow(`SELECT t.id, t.user_id, u.username, COALESCE(NULLIF(u.role,''), 'admin'), t.scopes_json, t.allowed_ips_json, t.expires_at
			FROM api_tokens t JOIN users u ON u.id = t.user_id WHERE t.token_hash = ?`, tokHash).
			Scan(&id, &userID, &username, &role, &scopes, &allowedIPs, &expiresAt)
		if err != nil || (expiresAt > 0 && expiresAt < now) {
			return nil, false
		}
		if trimmedIPs := strings.TrimSpace(allowedIPs); trimmedIPs != "" && trimmedIPs != "[]" {
			if !matchIPList(a.ClientIP(r), trimmedIPs) {
				return nil, false
			}
		}
		_, _ = a.st.DB.Exec(`UPDATE api_tokens SET last_used_at = ? WHERE id = ?`, now, id)
		return &Principal{UserID: userID, Username: username, Role: NormalizeRole(role), SessionID: id, ViaAPITok: true, TokenScope: scopes}, true
	}

	tokHash := vault.SHA256Hex(tok)
	var sid, userID, username, role string
	var expiresAt, lastSeen int64
	err := a.st.DB.QueryRow(`SELECT s.id, s.user_id, u.username, COALESCE(NULLIF(u.role,''), 'admin'), s.expires_at, s.last_seen_at
		FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?`, tokHash).
		Scan(&sid, &userID, &username, &role, &expiresAt, &lastSeen)
	if err != nil || expiresAt < now {
		return nil, false
	}
	if now-lastSeen >= 60 {
		_, _ = a.st.DB.Exec(`UPDATE sessions SET last_seen_at = ? WHERE id = ?`, now, sid)
	}
	return &Principal{UserID: userID, Username: username, Role: NormalizeRole(role), SessionID: sid}, true
}

func (a *Service) Logout(r *http.Request) {
	var tok string
	if authHdr := strings.TrimSpace(r.Header.Get("Authorization")); strings.HasPrefix(strings.ToLower(authHdr), "bearer ") {
		tok = strings.TrimSpace(authHdr[7:])
	} else if c, err := r.Cookie(SessionCookieName); err == nil {
		tok = strings.TrimSpace(c.Value)
	}
	if tok != "" {
		_, _ = a.st.DB.Exec(`DELETE FROM sessions WHERE token_hash = ?`, vault.SHA256Hex(tok))
	}
}

func (a *Service) IsIPBanned(ip string) (bool, int64) {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return false, 0
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	var until int64
	err := a.st.DB.QueryRow(`SELECT banned_until FROM ip_blacklist WHERE ip=?`, ip).Scan(&until)
	if err != nil || until == 0 {
		return false, 0
	}
	now := time.Now().Unix()
	if until <= now {
		_, _ = a.st.DB.Exec(`DELETE FROM ip_blacklist WHERE ip=?`, ip)
		return false, 0
	}
	return true, until
}

func (a *Service) recordIPFail(ip, reason string, now time.Time) (int, int64) {
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return 0, 0
	}
	a.mu.Lock()
	nowUnix := now.Unix()
	var attempts int
	var prevUntil, lastAt int64
	if err := a.st.DB.QueryRow(`SELECT failed_attempts, banned_until, last_attempt_at FROM ip_blacklist WHERE ip=?`, ip).Scan(&attempts, &prevUntil, &lastAt); err == nil {
		if (prevUntil > 0 && prevUntil <= nowUnix) || (prevUntil == 0 && lastAt > 0 && nowUnix-lastAt > 15*60) {
			attempts = 0
		}
	}
	attempts++
	var until int64
	if attempts >= MaxFailedAttempts {
		until = now.Add(LockDuration).Unix()
	}
	_, _ = a.st.DB.Exec(`INSERT INTO ip_blacklist(ip, failed_attempts, banned_until, reason, last_attempt_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(ip) DO UPDATE SET failed_attempts=excluded.failed_attempts, banned_until=excluded.banned_until, reason=excluded.reason, last_attempt_at=excluded.last_attempt_at`,
		ip, attempts, until, reason, nowUnix, nowUnix)
	cb := a.OnIPBanned
	a.mu.Unlock()
	if until > 0 && cb != nil {
		go cb(ip, reason)
	}
	return attempts, until
}

func (a *Service) clearIPFail(ip string) {
	if strings.TrimSpace(ip) == "" {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	_, _ = a.st.DB.Exec(`DELETE FROM ip_blacklist WHERE ip=?`, ip)
}

func (a *Service) ListBlacklist() ([]BannedIP, error) {
	now := time.Now().Unix()
	_, _ = a.st.DB.Exec(`DELETE FROM ip_blacklist WHERE banned_until > 0 AND banned_until <= ?`, now)
	rows, err := a.st.DB.Query(`SELECT ip, failed_attempts, banned_until, reason, last_attempt_at FROM ip_blacklist WHERE banned_until > ? ORDER BY banned_until DESC`, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]BannedIP, 0)
	for rows.Next() {
		var b BannedIP
		if rows.Scan(&b.IP, &b.FailedAttempts, &b.BannedUntil, &b.Reason, &b.LastAttemptAt) == nil {
			b.Active = true
			b.RemainingSec = b.BannedUntil - now
			out = append(out, b)
		}
	}
	return out, nil
}

func (a *Service) BanIP(ip, reason string, hours int) error {
	ip = strings.TrimSpace(ip)
	if net.ParseIP(ip) == nil {
		return errors.New("invalid IP address")
	}
	if hours <= 0 {
		hours = 24
	}
	if reason == "" {
		reason = "manual"
	}
	now := time.Now()
	until := now.Add(time.Duration(hours) * time.Hour).Unix()
	_, err := a.st.DB.Exec(`INSERT INTO ip_blacklist(ip, failed_attempts, banned_until, reason, last_attempt_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(ip) DO UPDATE SET failed_attempts=excluded.failed_attempts, banned_until=excluded.banned_until, reason=excluded.reason, last_attempt_at=excluded.last_attempt_at`,
		ip, MaxFailedAttempts, until, reason, now.Unix(), now.Unix())
	return err
}

func (a *Service) UnbanIP(ip string) error {
	_, err := a.st.DB.Exec(`DELETE FROM ip_blacklist WHERE ip=?`, strings.TrimSpace(ip))
	return err
}

func (a *Service) ClearBlacklist() error {
	_, err := a.st.DB.Exec(`DELETE FROM ip_blacklist`)
	return err
}

func ClientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
}
