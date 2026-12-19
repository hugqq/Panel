package auth

import (
	"bufio"
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

type ctxKey string

const PrincipalKey ctxKey = "panel_principal"

type auditDetailCtxKey struct{}

type auditDetail struct {
	mu     sync.Mutex
	fields map[string]any
}

var sensitiveAuditSubstrings = []string{
	"password",
	"passwd",
	"secret",
	"token",
	"key",
	"env",
	"passphrase",
	"private",
	"credential",
	"authorization",
	"cookie",
	"totp",
	"recovery_code",
	"pin",
}

func isSensitiveAuditKey(key string) bool {
	lk := strings.ToLower(strings.TrimSpace(key))
	if lk == "" {
		return false
	}
	for _, sub := range sensitiveAuditSubstrings {
		if strings.Contains(lk, sub) {
			return true
		}
	}
	return false
}

func truncateAuditStringUTF8(s string, maxChars int) string {
	if maxChars <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= maxChars {
		return s
	}
	var b strings.Builder
	count := 0
	for _, r := range s {
		if count >= maxChars {
			break
		}
		b.WriteRune(r)
		count++
	}
	b.WriteString("...")
	return b.String()
}

func sanitizeAuditValue(key string, val any) any {
	if isSensitiveAuditKey(key) {
		return "***"
	}
	lk := strings.ToLower(strings.TrimSpace(key))
	switch lk {
	case "content", "compose_yaml", "private_key", "cert_pem":
		if s, ok := val.(string); ok {
			return fmt.Sprintf("[redacted %d bytes]", len(s))
		}
	}
	switch v := val.(type) {
	case string:
		return truncateAuditStringUTF8(v, 512)
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, sub := range v {
			out[k] = sanitizeAuditValue(k, sub)
		}
		return out
	case []any:
		if len(v) > 20 {
			return fmt.Sprintf("[%d items]", len(v))
		}
		out := make([]any, 0, len(v))
		for _, item := range v {
			out = append(out, sanitizeAuditValue(key, item))
		}
		return out
	default:
		return val
	}
}

func (ad *auditDetail) setAll(fields map[string]any) {
	if ad == nil || len(fields) == 0 {
		return
	}
	ad.mu.Lock()
	defer ad.mu.Unlock()
	if ad.fields == nil {
		ad.fields = make(map[string]any, len(fields))
	}
	for k, v := range fields {
		ad.fields[k] = sanitizeAuditValue(k, v)
	}
}

func (ad *auditDetail) marshalJSON() string {
	if ad == nil {
		return `{}`
	}
	ad.mu.Lock()
	defer ad.mu.Unlock()
	if len(ad.fields) == 0 {
		return `{}`
	}
	b, err := json.Marshal(ad.fields)
	if err != nil {
		return `{}`
	}
	if len(b) <= 2048 {
		return string(b)
	}
	summary := map[string]any{
		"_truncated": true,
		"bytes":      len(b),
	}
	for _, keep := range []string{"path", "database", "action", "name", "filename", "id"} {
		if val, ok := ad.fields[keep]; ok {
			summary[keep] = val
		}
	}
	sb, err := json.Marshal(summary)
	if err != nil || len(sb) > 2048 {
		return fmt.Sprintf(`{"_truncated":true,"bytes":%d}`, len(b))
	}
	return string(sb)
}

// SetAuditDetail attaches sanitized key/value context to the current mutating request's audit log.
func SetAuditDetail(r *http.Request, fields map[string]any) {
	if r == nil || len(fields) == 0 {
		return
	}
	if ad, ok := r.Context().Value(auditDetailCtxKey{}).(*auditDetail); ok && ad != nil {
		ad.setAll(fields)
	}
}

func GetPrincipal(r *http.Request) (*Principal, bool) {
	p, ok := r.Context().Value(PrincipalKey).(*Principal)
	return p, ok
}

// WithPrincipal injects a Principal into the request context (used for trusted in-process agent RPC).
func WithPrincipal(r *http.Request, p *Principal) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), PrincipalKey, p))
}

// CheckSameOrigin verifies that browser WebSocket Upgrade requests originate from the same host.
// Non-browser clients without an Origin header are permitted (session/token auth still applies).
func CheckSameOrigin(r *http.Request) bool {
	return checkSameOrigin(r, r.TLS != nil)
}

func checkSameOrigin(r *http.Request, isHTTPS bool) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" || !strings.EqualFold(u.Host, r.Host) {
		return false
	}
	if isHTTPS && !strings.EqualFold(u.Scheme, "https") {
		return false
	}
	return true
}

// CheckSameOrigin verifies Origin matching host and TLS (including trusted proxy X-Forwarded-Proto).
func (a *Service) CheckSameOrigin(r *http.Request) bool {
	return checkSameOrigin(r, a.isEffectiveHTTPS(r))
}

func (a *Service) isEffectiveHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	if a != nil && a.IsTrustedProxy(r) {
		return strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
	}
	return false
}

// CheckCSRF enforces browser Fetch Metadata and Origin/Referer same-origin checks for state-changing requests.
func CheckCSRF(r *http.Request) bool {
	return checkCSRF(r, r.TLS != nil)
}

// CheckCSRF enforces Fetch Metadata and Origin/Referer checks honoring trusted proxy X-Forwarded-Proto.
func (a *Service) CheckCSRF(r *http.Request) bool {
	return checkCSRF(r, a.isEffectiveHTTPS(r))
}

func checkCSRF(r *http.Request, isHTTPS bool) bool {
	if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
		return true
	}
	if sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site"))); sfs != "" {
		if sfs != "same-origin" && sfs != "none" {
			return false
		}
	}
	if strings.TrimSpace(r.Header.Get("Origin")) != "" {
		return checkSameOrigin(r, isHTTPS)
	}
	if ref := strings.TrimSpace(r.Header.Get("Referer")); ref != "" {
		u, err := url.Parse(ref)
		if err != nil || u.Host == "" || !strings.EqualFold(u.Host, r.Host) {
			return false
		}
		if isHTTPS && !strings.EqualFold(u.Scheme, "https") {
			return false
		}
	}
	return true
}

func matchIPList(ipStr, rawJSON string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return false
	}
	var entries []string
	if err := json.Unmarshal([]byte(rawJSON), &entries); err != nil {
		return false
	}
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "/") {
			if _, cidr, err := net.ParseCIDR(entry); err == nil && cidr.Contains(ip) {
				return true
			}
		} else if parsed := net.ParseIP(entry); parsed != nil && parsed.Equal(ip) {
			return true
		}
	}
	return false
}

// IsTrustedProxy checks whether the direct TCP peer belongs to settings.trusted_proxies.
func (a *Service) IsTrustedProxy(r *http.Request) bool {
	raw := strings.TrimSpace(a.st.GetSetting("trusted_proxies"))
	if raw == "" || raw == "[]" {
		return false
	}
	return matchIPList(ClientIP(r), raw)
}

// ClientIP resolves the effective client IP, walking X-Forwarded-For right-to-left skipping trusted proxies.
func (a *Service) ClientIP(r *http.Request) string {
	direct := ClientIP(r)
	if !a.IsTrustedProxy(r) {
		return direct
	}
	trustedRaw := strings.TrimSpace(a.st.GetSetting("trusted_proxies"))
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		parts := strings.Split(xff, ",")
		for i := len(parts) - 1; i >= 0; i-- {
			cand := strings.TrimSpace(parts[i])
			if net.ParseIP(cand) == nil {
				continue
			}
			if !matchIPList(cand, trustedRaw) {
				return cand
			}
		}
	}
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); net.ParseIP(xri) != nil {
		return xri
	}
	return direct
}

// CheckIPWhitelist checks client IP against JSON CIDR/IP list when configured.
func (a *Service) CheckIPWhitelist(r *http.Request) bool {
	raw := strings.TrimSpace(a.st.GetSetting("ip_whitelist"))
	if raw == "" || raw == "[]" {
		return true
	}
	var entries []string
	if err := json.Unmarshal([]byte(raw), &entries); err != nil {
		return false
	}
	if len(entries) == 0 {
		return true
	}
	ipStr := a.ClientIP(r)
	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() {
		return true
	}
	return matchIPList(ipStr, raw)
}

// CheckEntrance returns true if no secret entrance is set or the request holds a valid entrance cookie.
func (a *Service) CheckEntrance(r *http.Request) bool {
	code := strings.Trim(strings.TrimSpace(a.st.GetSetting("entrance_code")), "/")
	if code == "" {
		return true
	}
	c, err := r.Cookie(EntranceCookieName)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(c.Value), []byte(code)) == 1
}

// CheckIPBlacklist returns true if the client IP is currently banned for 24h.
func (a *Service) CheckIPBlacklist(r *http.Request) (bool, int64) {
	return a.IsIPBanned(a.ClientIP(r))
}

// RequireAuth wraps authenticated API/WS handlers and logs mutating operations to audit_logs.
func (a *Service) RequireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !a.apiLimiter.allow(a.ClientIP(r)) {
			WriteJSON(w, http.StatusTooManyRequests, 42901, nil, "too many requests")
			return
		}
		if banned, _ := a.CheckIPBlacklist(r); banned {
			WriteJSON(w, http.StatusForbidden, 40302, nil, "IP blacklisted for 24 hours due to repeated failed logins")
			return
		}
		if !a.CheckIPWhitelist(r) {
			WriteJSON(w, http.StatusForbidden, 40301, nil, "IP not in whitelist")
			return
		}
		p, ok := a.AuthenticateRequest(r)
		if !ok {
			WriteJSON(w, http.StatusUnauthorized, 40101, nil, "authentication required")
			return
		}
		if !p.ViaAPITok && !a.CheckCSRF(r) {
			WriteJSON(w, http.StatusForbidden, 40305, nil, "CSRF validation failed: cross-origin request blocked")
			return
		}
		if !p.AllowsUserRole(r.Method, r.URL.Path) {
			WriteJSON(w, http.StatusForbidden, 40304, nil, "read-only role does not permit this operation")
			return
		}
		mod := inferModule(r.URL.Path)
		if p.ViaAPITok && !p.AllowsRequestPath(r.Method, mod, r.URL.Path) {
			WriteJSON(w, http.StatusForbidden, 40303, nil, "API token scope does not permit this operation")
			return
		}
		start := time.Now()
		rw := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		ctx := context.WithValue(r.Context(), PrincipalKey, p)
		isMutating := r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions
		var ad *auditDetail
		if isMutating {
			ad = &auditDetail{}
			ctx = context.WithValue(ctx, auditDetailCtxKey{}, ad)
			qFields := make(map[string]any)
			qv := r.URL.Query()
			for _, qk := range []string{"path", "id", "name", "kind", "force", "overwrite", "action", "unit", "cwd", "database"} {
				if val := strings.TrimSpace(qv.Get(qk)); val != "" {
					qFields[qk] = val
				}
			}
			ad.setAll(qFields)

			const maxAuditJSONPeek = 64 << 10
			ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type")))
			if strings.Contains(ct, "application/json") && r.Body != nil && r.ContentLength <= maxAuditJSONPeek {
				peek, rerr := io.ReadAll(io.LimitReader(r.Body, maxAuditJSONPeek+1))
				if rerr == nil && len(peek) > 0 {
					r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(peek), r.Body))
					if len(peek) <= maxAuditJSONPeek {
						var bodyMap map[string]any
						if json.Unmarshal(peek, &bodyMap) == nil && len(bodyMap) > 0 {
							ad.setAll(bodyMap)
						}
					}
				}
			}
		}

		next(rw, r.WithContext(ctx))

		if isMutating {
			nodeID := r.Header.Get("X-Node-ID")
			if nodeID == "" {
				nodeID = "local"
			}
			a.st.WriteAudit(p.UserID, p.Username, "operation", nodeID, mod, r.Method, r.URL.Path, a.ClientIP(r), r.UserAgent(), rw.status, time.Since(start).Milliseconds(), ad.marshalJSON())
		}
	}
}

// IsInteractiveWSEndpoint returns true for WebSocket endpoints that grant interactive shell access.
func IsInteractiveWSEndpoint(path string) bool {
	if path == "/ws/v1/ssh/terminal" {
		return true
	}
	if strings.HasPrefix(path, "/ws/v1/docker/containers/") && strings.HasSuffix(path, "/exec") {
		return true
	}
	return false
}

func inferModule(path string) string {
	trimmed := strings.TrimPrefix(path, "/api/v1/")
	if trimmed == path {
		trimmed = strings.TrimPrefix(path, "/ws/v1/")
	}
	if trimmed == path {
		return "system"
	}
	parts := strings.Split(trimmed, "/")
	if len(parts) > 0 && parts[0] != "" {
		return parts[0]
	}
	return "system"
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

func (sr *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h, ok := sr.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("hijacker unsupported")
	}
	return h.Hijack()
}

func (sr *statusRecorder) Flush() {
	if f, ok := sr.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func WriteJSON(w http.ResponseWriter, httpStatus, code int, data any, msg string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(httpStatus)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"code":    code,
		"data":    data,
		"message": msg,
	})
}

func RequireConfirm(w http.ResponseWriter, r *http.Request) bool {
	if strings.EqualFold(r.Header.Get("X-Confirm-Action"), "true") {
		return true
	}
	WriteJSON(w, http.StatusForbidden, 40301, nil, "high-risk action requires X-Confirm-Action: true")
	return false
}
