package api

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"panel/internal/server/proxyhttp"
)

type geoCacheEntry struct {
	Code      string `json:"code"`
	Name      string `json:"name,omitempty"`
	UpdatedAt int64  `json:"updated_at"`
	Failed    bool   `json:"failed,omitempty"`
}

var reservedIPCIDRs = func() []*net.IPNet {
	cidrs := []string{
		"100.64.0.0/10",
		"192.0.2.0/24",
		"198.51.100.0/24",
		"203.0.113.0/24",
		"2001:db8::/32",
	}
	out := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		if _, n, err := net.ParseCIDR(c); err == nil {
			out = append(out, n)
		}
	}
	return out
}()

func normalizeGeoProvider(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "ipinfo", "ipinfo.io":
		return "ipinfo"
	case "none", "off", "disabled":
		return "none"
	case "ip-api", "ip-api.com", "ipapi":
		return "ip-api"
	case "geojs", "geojs.io":
		return "geojs"
	default:
		return ""
	}
}

func isValidGeoProvider(raw string) bool {
	return normalizeGeoProvider(raw) != ""
}

func isPublicRoutableIP(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	if host, _, err := net.SplitHostPort(s); err == nil {
		s = host
	}
	s = strings.TrimPrefix(strings.TrimSuffix(s, "]"), "[")
	ip := net.ParseIP(s)
	if ip == nil {
		return "", false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return "", false
	}
	for _, netw := range reservedIPCIDRs {
		if netw.Contains(ip) {
			return "", false
		}
	}
	return ip.String(), true
}

func isValidCountryCode(cc string) bool {
	if len(cc) != 2 {
		return false
	}
	for i := 0; i < 2; i++ {
		if cc[i] < 'A' || cc[i] > 'Z' {
			return false
		}
	}
	switch cc {
	case "XX", "ZZ", "T1":
		return false
	}
	return true
}

func parseGeoIPResponse(provider string, body []byte) (string, string) {
	switch provider {
	case "ipinfo":
		var doc struct {
			Country string `json:"country"`
		}
		if json.Unmarshal(body, &doc) != nil {
			return "", ""
		}
		cc := strings.ToUpper(strings.TrimSpace(doc.Country))
		if !isValidCountryCode(cc) {
			return "", ""
		}
		return cc, cc
	case "ip-api":
		var doc struct {
			Status      string `json:"status"`
			CountryCode string `json:"countryCode"`
			Country     string `json:"country"`
		}
		if json.Unmarshal(body, &doc) != nil || strings.ToLower(strings.TrimSpace(doc.Status)) != "success" {
			return "", ""
		}
		cc := strings.ToUpper(strings.TrimSpace(doc.CountryCode))
		if !isValidCountryCode(cc) {
			return "", ""
		}
		name := strings.TrimSpace(doc.Country)
		if name == "" {
			name = cc
		}
		return cc, name
	case "geojs":
		var doc struct {
			Country string `json:"country"`
			Name    string `json:"name"`
		}
		if json.Unmarshal(body, &doc) != nil {
			return "", ""
		}
		cc := strings.ToUpper(strings.TrimSpace(doc.Country))
		if !isValidCountryCode(cc) {
			return "", ""
		}
		name := strings.TrimSpace(doc.Name)
		if name == "" {
			name = cc
		}
		return cc, name
	default:
		return "", ""
	}
}

func (s *Server) isMockProvider() bool {
	if s == nil || s.prov == nil {
		return false
	}
	drv, _, _, _ := s.prov.FirewallStatus()
	return strings.Contains(strings.ToLower(drv), "mock")
}

func (s *Server) geoIPProvider() string {
	if s == nil || s.st == nil {
		return "ipinfo"
	}
	if p := normalizeGeoProvider(s.st.GetSetting("geoip_provider")); p != "" {
		return p
	}
	return "ipinfo"
}

func (s *Server) clearNegativeGeoCache() {
	if s == nil {
		return
	}
	s.geoMu.Lock()
	for k, e := range s.geoCache {
		if e.Failed {
			delete(s.geoCache, k)
		}
	}
	s.geoMu.Unlock()
}

func (s *Server) lookupNodeGeo(rawIP string) (string, string) {
	if s == nil || s.st == nil {
		return "", ""
	}
	prov := s.geoIPProvider()
	if prov == "none" {
		return "", ""
	}
	ip, ok := isPublicRoutableIP(rawIP)
	if !ok {
		return "", ""
	}

	now := time.Now().Unix()
	key := prov + "|" + ip

	s.geoMu.Lock()
	if s.geoCache == nil {
		s.geoCache = make(map[string]geoCacheEntry)
	}
	if s.geoInflight == nil {
		s.geoInflight = make(map[string]bool)
	}
	if !s.geoLoaded {
		s.geoLoaded = true
		if raw := strings.TrimSpace(s.st.GetSetting("geoip_cache_json")); raw != "" {
			var persisted map[string]geoCacheEntry
			if json.Unmarshal([]byte(raw), &persisted) == nil {
				for k, v := range persisted {
					if !v.Failed && isValidCountryCode(v.Code) && now-v.UpdatedAt < 7*86400 {
						s.geoCache[k] = v
					}
				}
			}
		}
	}
	if entry, exists := s.geoCache[key]; exists {
		if !entry.Failed && now-entry.UpdatedAt < 7*86400 {
			s.geoMu.Unlock()
			return entry.Code, entry.Name
		}
		if entry.Failed && now-entry.UpdatedAt < 600 {
			s.geoMu.Unlock()
			return "", ""
		}
	}
	if s.geoInflight[key] || s.isMockProvider() {
		s.geoMu.Unlock()
		return "", ""
	}
	s.geoInflight[key] = true
	s.geoMu.Unlock()

	go s.fetchNodeGeoAsync(prov, ip, key)
	return "", ""
}

func geoEndpointURL(prov, ip string) string {
	esc := url.PathEscape(ip)
	switch prov {
	case "ipinfo":
		return "https://ipinfo.io/" + esc + "/json"
	case "ip-api":
		return "http://ip-api.com/json/" + esc + "?fields=status,countryCode,country"
	case "geojs":
		return "https://get.geojs.io/v1/ip/country/" + esc + ".json"
	default:
		return ""
	}
}

func (s *Server) fetchNodeGeoAsync(prov, ip, key string) {
	defer func() {
		s.geoMu.Lock()
		delete(s.geoInflight, key)
		s.geoMu.Unlock()
	}()

	endpoint := geoEndpointURL(prov, ip)
	if endpoint == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return
	}
	req.Header.Set("User-Agent", "Panel-GeoIP/1.0")
	req.Header.Set("Accept", "application/json")

	resp, err := proxyhttp.Client(s.st, 5*time.Second).Do(req)
	var cc, cn string
	if err == nil {
		body, rerr := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
		_ = resp.Body.Close()
		if rerr == nil && resp.StatusCode == http.StatusOK {
			cc, cn = parseGeoIPResponse(prov, body)
		}
	}

	now := time.Now().Unix()
	var persistPayload string

	s.geoMu.Lock()
	if cc != "" {
		s.geoCache[key] = geoCacheEntry{Code: cc, Name: cn, UpdatedAt: now}
		persistPayload = marshalGeoCacheLocked(s.geoCache)
	} else {
		s.geoCache[key] = geoCacheEntry{UpdatedAt: now, Failed: true}
	}
	s.geoMu.Unlock()

	if persistPayload != "" && s.st != nil {
		select {
		case <-s.pruneStop:
			return
		default:
			_ = s.st.SetSetting("geoip_cache_json", persistPayload, false)
		}
	}
}

func marshalGeoCacheLocked(cache map[string]geoCacheEntry) string {
	type kv struct {
		key   string
		entry geoCacheEntry
	}
	var items []kv
	for k, e := range cache {
		if !e.Failed && isValidCountryCode(e.Code) {
			items = append(items, kv{key: k, entry: e})
		}
	}
	if len(items) == 0 {
		return ""
	}
	if len(items) > 256 {
		sort.Slice(items, func(i, j int) bool {
			return items[i].entry.UpdatedAt > items[j].entry.UpdatedAt
		})
		items = items[:256]
	}
	trimmed := make(map[string]geoCacheEntry, len(items))
	for _, it := range items {
		trimmed[it.key] = it.entry
	}
	b, err := json.Marshal(trimmed)
	if err != nil {
		return ""
	}
	return string(b)
}
