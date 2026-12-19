package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"panel/internal/server/proxyhttp"
)

const (
	metaKeyIperf3PublicNodes    = "tool_iperf3_public_nodes"
	iperf3PublicFeedURL         = "https://export.iperf3serverlist.net/listed_iperf3_servers.json"
	iperf3PublicRefreshInterval = 24 * time.Hour
	iperf3PublicFeedMaxBytes    = 2 * 1024 * 1024
)

var (
	ErrIperf3PublicBusy = errors.New("public iperf3 node refresh is already in progress")

	_, cgnatNet, _ = net.ParseCIDR("100.64.0.0/10")

	preferredFeedProviders = []string{
		"leaseweb", "clouvider", "ovh", "scaleway", "online", "fdc",
		"hetzner", "vultr", "misaka", "xtom", "cdn77", "datacamp",
		"wtnet", "gsl", "serverius", "psychz", "digitalocean", "uztelecom", "dogado",
	}
)

type Iperf3PublicNode struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Region        string `json:"region"`
	RegionCode    string `json:"region_code"`
	Provider      string `json:"provider"`
	Host          string `json:"host"`
	PortMin       int    `json:"port_min"`
	PortMax       int    `json:"port_max"`
	HealthyPort   int    `json:"healthy_port"`
	Status        string `json:"status"` // "online" | "offline" | "unknown"
	LatencyMs     int    `json:"latency_ms"`
	LastCheckedAt int64  `json:"last_checked_at"`
	LastOKAt      int64  `json:"last_ok_at"`
	FailCount     int    `json:"fail_count"`
	LastError     string `json:"last_error,omitempty"`
	Source        string `json:"source"` // "builtin" | "feed"
}

type Iperf3PublicNodesState struct {
	UpdatedAt    int64              `json:"updated_at"`
	FeedSyncedAt int64              `json:"feed_synced_at"`
	FeedOK       bool               `json:"feed_ok"`
	FeedError    string             `json:"feed_error,omitempty"`
	NextCheckAt  int64              `json:"next_check_at"`
	Nodes        []Iperf3PublicNode `json:"nodes"`
}

// DefaultIperf3PublicNodes returns the 20 curated, live-verified global public iperf3 endpoints.
func DefaultIperf3PublicNodes() []Iperf3PublicNode {
	type seed struct {
		id, region, code, name, provider, host string
		pMin, pMax                             int
	}
	seeds := []seed{
		// Asia-Pacific
		{"pub_hk_lw", "亚太", "AP", "香港 · Leaseweb", "Leaseweb", "speedtest.hkg12.hk.leaseweb.net", 5201, 5210},
		{"pub_hk_fdc", "亚太", "AP", "香港 · FDCservers", "FDCservers", "lg-hkg.fdcservers.net", 5201, 5202},
		{"pub_sg_lw", "亚太", "AP", "新加坡 · Leaseweb", "Leaseweb", "speedtest.sin1.sg.leaseweb.net", 5201, 5210},
		{"pub_sg_ovh", "亚太", "AP", "新加坡 · OVH", "OVH", "sgp.proof.ovh.net", 5201, 5210},
		{"pub_jp_lw", "亚太", "AP", "日本 东京 · Leaseweb", "Leaseweb", "speedtest.tyo11.jp.leaseweb.net", 5201, 5210},
		{"pub_au_lw", "亚太", "AP", "澳大利亚 悉尼 · Leaseweb", "Leaseweb", "speedtest.syd12.au.leaseweb.net", 5201, 5210},
		// Europe
		{"pub_de_fra_cv", "欧洲", "EU", "德国 法兰克福 · Clouvider", "Clouvider", "fra.speedtest.clouvider.net", 5200, 5209},
		{"pub_de_wtnet", "欧洲", "EU", "德国 诺德施泰特 · WTNet", "WTNet", "speedtest.wtnet.de", 5200, 5209},
		{"pub_nl_ams_cv", "欧洲", "EU", "荷兰 阿姆斯特丹 · Clouvider", "Clouvider", "ams.speedtest.clouvider.net", 5200, 5209},
		{"pub_nl_ams_lw", "欧洲", "EU", "荷兰 阿姆斯特丹 · Leaseweb", "Leaseweb", "speedtest.ams1.nl.leaseweb.net", 5201, 5210},
		{"pub_uk_lon_cv", "欧洲", "EU", "英国 伦敦 · Clouvider", "Clouvider", "lon.speedtest.clouvider.net", 5200, 5209},
		{"pub_fr_par_online", "欧洲", "EU", "法国 巴黎 · Online/Scaleway", "Scaleway/Online", "ping.online.net", 5200, 5209},
		{"pub_fr_par_td", "欧洲", "EU", "法国 巴黎 · TestDebit", "TestDebit", "scaleway.testdebit.info", 5200, 5209},
		// North America
		{"pub_us_la_cv", "北美", "NA", "美国 洛杉矶 · Clouvider", "Clouvider", "la.speedtest.clouvider.net", 5200, 5209},
		{"pub_us_lax_lw", "北美", "NA", "美国 洛杉矶 · Leaseweb", "Leaseweb", "speedtest.lax12.us.leaseweb.net", 5201, 5210},
		{"pub_us_sfo_lw", "北美", "NA", "美国 旧金山 · Leaseweb", "Leaseweb", "speedtest.sfo12.us.leaseweb.net", 5201, 5210},
		{"pub_us_sea_lw", "北美", "NA", "美国 西雅图 · Leaseweb", "Leaseweb", "speedtest.sea11.us.leaseweb.net", 5201, 5210},
		{"pub_us_nyc_cv", "北美", "NA", "美国 纽约 · Clouvider", "Clouvider", "nyc.speedtest.clouvider.net", 5200, 5209},
		{"pub_us_atl_cv", "北美", "NA", "美国 亚特兰大 · Clouvider", "Clouvider", "atl.speedtest.clouvider.net", 5200, 5209},
		{"pub_us_dal_cv", "北美", "NA", "美国 达拉斯 · Clouvider", "Clouvider", "dal.speedtest.clouvider.net", 5200, 5209},
	}

	out := make([]Iperf3PublicNode, 0, len(seeds))
	for _, s := range seeds {
		out = append(out, Iperf3PublicNode{
			ID:          s.id,
			Name:        s.name,
			Region:      s.region,
			RegionCode:  s.code,
			Provider:    s.provider,
			Host:        s.host,
			PortMin:     s.pMin,
			PortMax:     s.pMax,
			HealthyPort: s.pMin,
			Status:      "unknown",
			Source:      "builtin",
		})
	}
	return out
}

func isDisallowedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil && cgnatNet != nil && cgnatNet.Contains(ip4) {
		return true
	}
	return false
}

// IsDisallowedPublicHost blocks loopback, RFC1918, CGNAT, link-local, and local domain hosts.
func IsDisallowedPublicHost(host string) bool {
	s := strings.ToLower(strings.TrimSpace(host))
	if s == "" || s == "localhost" {
		return true
	}
	for _, suf := range []string{".local", ".internal", ".localhost", ".lan"} {
		if strings.HasSuffix(s, suf) {
			return true
		}
	}
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") && len(s) > 2 {
		s = s[1 : len(s)-1]
	}
	if ip := net.ParseIP(s); ip != nil {
		return isDisallowedIP(ip)
	}
	return false
}

// ParseIperf3PortRange parses a single port ("5201") or inclusive range ("5200-5209").
func ParseIperf3PortRange(raw string) (int, int, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, 0, false
	}
	if strings.Contains(s, "-") {
		a, b, ok := strings.Cut(s, "-")
		if !ok {
			return 0, 0, false
		}
		pMin, err1 := strconv.Atoi(strings.TrimSpace(a))
		pMax, err2 := strconv.Atoi(strings.TrimSpace(b))
		if err1 != nil || err2 != nil || pMin < 1 || pMax > 65535 || pMin > pMax {
			return 0, 0, false
		}
		return pMin, pMax, true
	}
	p, err := strconv.Atoi(s)
	if err != nil || p < 1 || p > 65535 {
		return 0, 0, false
	}
	return p, p, true
}

// ParseIperf3FeedJSON parses the upstream listed_iperf3_servers.json feed with SSRF filtering.
func ParseIperf3FeedJSON(raw []byte) ([]Iperf3PublicNode, error) {
	var rows []struct {
		Host      string `json:"IP/HOST"`
		Port      string `json:"PORT"`
		Continent string `json:"CONTINENT"`
		Country   string `json:"COUNTRY"`
		Site      string `json:"SITE"`
		Provider  string `json:"PROVIDER"`
	}
	if err := json.Unmarshal(raw, &rows); err != nil {
		return nil, err
	}

	out := make([]Iperf3PublicNode, 0, len(rows))
	seenHost := make(map[string]bool)
	for _, r := range rows {
		host, err := ValidateIperf3Host(r.Host)
		if err != nil || IsDisallowedPublicHost(host) {
			continue
		}
		lowHost := strings.ToLower(host)
		if seenHost[lowHost] {
			continue
		}
		pMin, pMax, ok := ParseIperf3PortRange(r.Port)
		if !ok {
			continue
		}

		var region, code string
		switch strings.ToLower(strings.TrimSpace(r.Continent)) {
		case "asia":
			region, code = "亚太", "AP"
		case "europe":
			region, code = "欧洲", "EU"
		case "north america":
			region, code = "北美", "NA"
		default:
			continue
		}

		country := strings.TrimSpace(r.Country)
		site := strings.TrimSpace(r.Site)
		prov := strings.TrimSpace(r.Provider)
		loc := strings.TrimSpace(strings.TrimSpace(country + " " + site))
		name := loc
		if prov != "" {
			if name != "" {
				name = name + " · " + prov
			} else {
				name = prov
			}
		}
		if name == "" {
			name = host
		}

		idSan := strings.Map(func(ch rune) rune {
			if (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') {
				return ch
			}
			return '_'
		}, lowHost)
		if len(idSan) > 36 {
			idSan = idSan[:36]
		}

		seenHost[lowHost] = true
		out = append(out, Iperf3PublicNode{
			ID:          "feed_" + idSan,
			Name:        name,
			Region:      region,
			RegionCode:  code,
			Provider:    prov,
			Host:        host,
			PortMin:     pMin,
			PortMax:     pMax,
			HealthyPort: pMin,
			Status:      "unknown",
			Source:      "feed",
		})
	}
	return out, nil
}

func probeIperf3NodeTCP(ctx context.Context, n Iperf3PublicNode) (bool, int, int, string) {
	if IsDisallowedPublicHost(n.Host) {
		return false, n.PortMin, 0, "disallowed host"
	}

	var dialHost string
	if ip := net.ParseIP(n.Host); ip != nil {
		if isDisallowedIP(ip) {
			return false, n.PortMin, 0, "disallowed IP"
		}
		dialHost = ip.String()
	} else {
		resolveCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		addrs, err := net.DefaultResolver.LookupIPAddr(resolveCtx, n.Host)
		cancel()
		if err != nil || len(addrs) == 0 {
			if err != nil {
				return false, n.PortMin, 0, err.Error()
			}
			return false, n.PortMin, 0, "DNS resolved no addresses"
		}
		for _, a := range addrs {
			if isDisallowedIP(a.IP) {
				return false, n.PortMin, 0, "resolved to non-public IP"
			}
		}
		for _, a := range addrs {
			if a.IP.To4() != nil {
				dialHost = a.IP.String()
				break
			}
		}
		if dialHost == "" {
			dialHost = addrs[0].IP.String()
		}
	}

	pMin := n.PortMin
	pMax := n.PortMax
	if pMin < 1 || pMin > 65535 {
		pMin = DefaultIperf3Port
	}
	if pMax < pMin || pMax > 65535 {
		pMax = pMin
	}
	probePorts := make([]int, 0, 3)
	addPort := func(p int) {
		for _, existing := range probePorts {
			if existing == p {
				return
			}
		}
		probePorts = append(probePorts, p)
	}
	if n.HealthyPort >= pMin && n.HealthyPort <= pMax {
		addPort(n.HealthyPort)
	}
	addPort(pMin)
	addPort((pMin + pMax) / 2)
	addPort(pMax)

	var lastErr string
	for _, p := range probePorts {
		if ctx.Err() != nil {
			return false, pMin, 0, ctx.Err().Error()
		}
		dialCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		t0 := time.Now()
		conn, err := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(dialCtx, "tcp", net.JoinHostPort(dialHost, strconv.Itoa(p)))
		cancel()
		if err == nil {
			_ = conn.Close()
			ms := int(time.Since(t0).Milliseconds())
			if ms < 1 {
				ms = 1
			}
			return true, p, ms, ""
		}
		lastErr = err.Error()
	}
	return false, pMin, 0, lastErr
}

func sortPublicIperf3Nodes(nodes []Iperf3PublicNode) {
	statusRank := func(s string) int {
		switch s {
		case "online":
			return 0
		case "unknown":
			return 1
		default:
			return 2
		}
	}
	regionRank := func(c string) int {
		switch c {
		case "AP":
			return 0
		case "EU":
			return 1
		case "NA":
			return 2
		default:
			return 3
		}
	}
	sort.SliceStable(nodes, func(i, j int) bool {
		ri, rj := statusRank(nodes[i].Status), statusRank(nodes[j].Status)
		if ri != rj {
			return ri < rj
		}
		if nodes[i].Status == "online" && nodes[i].LatencyMs != nodes[j].LatencyMs {
			if nodes[i].LatencyMs == 0 {
				return false
			}
			if nodes[j].LatencyMs == 0 {
				return true
			}
			return nodes[i].LatencyMs < nodes[j].LatencyMs
		}
		regI, regJ := regionRank(nodes[i].RegionCode), regionRank(nodes[j].RegionCode)
		if regI != regJ {
			return regI < regJ
		}
		return nodes[i].Name < nodes[j].Name
	})
}

func mergeWithBuiltinPublicNodes(saved []Iperf3PublicNode) []Iperf3PublicNode {
	byID := make(map[string]Iperf3PublicNode, len(saved))
	byHost := make(map[string]Iperf3PublicNode, len(saved))
	for _, n := range saved {
		byID[n.ID] = n
		byHost[strings.ToLower(n.Host)] = n
	}

	builtins := DefaultIperf3PublicNodes()
	merged := make([]Iperf3PublicNode, 0, len(builtins)+len(saved))
	seenHost := make(map[string]bool)
	for _, b := range builtins {
		lowHost := strings.ToLower(b.Host)
		seenHost[lowHost] = true
		if prev, ok := byID[b.ID]; ok {
			b.HealthyPort = prev.HealthyPort
			if b.HealthyPort < b.PortMin || b.HealthyPort > b.PortMax {
				b.HealthyPort = b.PortMin
			}
			b.Status = prev.Status
			if b.Status == "" {
				b.Status = "unknown"
			}
			b.LatencyMs = prev.LatencyMs
			b.LastCheckedAt = prev.LastCheckedAt
			b.LastOKAt = prev.LastOKAt
			b.FailCount = prev.FailCount
			b.LastError = prev.LastError
		}
		merged = append(merged, b)
	}
	for _, n := range saved {
		if n.Source == "feed" && !seenHost[strings.ToLower(n.Host)] {
			seenHost[strings.ToLower(n.Host)] = true
			merged = append(merged, n)
		}
	}
	return merged
}

// GetIperf3PublicNodes loads saved public iperf3 nodes merged with builtin seeds.
func (m *Manager) GetIperf3PublicNodes() Iperf3PublicNodesState {
	var state Iperf3PublicNodesState
	if m != nil && m.st != nil {
		raw := strings.TrimSpace(m.st.GetSetting(metaKeyIperf3PublicNodes))
		if raw != "" {
			_ = json.Unmarshal([]byte(raw), &state)
		}
	}
	state.Nodes = mergeWithBuiltinPublicNodes(state.Nodes)
	sortPublicIperf3Nodes(state.Nodes)
	if state.NextCheckAt == 0 && state.UpdatedAt > 0 {
		state.NextCheckAt = state.UpdatedAt + int64(iperf3PublicRefreshInterval.Seconds())
	}
	return state
}

func isPreferredProvider(prov string) bool {
	low := strings.ToLower(prov)
	for _, p := range preferredFeedProviders {
		if strings.Contains(low, p) {
			return true
		}
	}
	return false
}

// RefreshIperf3PublicNodes syncs the upstream feed (best-effort) and probes all public iperf3 nodes.
func (m *Manager) RefreshIperf3PublicNodes(ctx context.Context) (Iperf3PublicNodesState, error) {
	m.ipfMu.Lock()
	if m.ipfPubBusy {
		m.ipfMu.Unlock()
		return Iperf3PublicNodesState{}, ErrIperf3PublicBusy
	}
	m.ipfPubBusy = true
	m.ipfMu.Unlock()
	defer func() {
		m.ipfMu.Lock()
		m.ipfPubBusy = false
		m.ipfMu.Unlock()
	}()

	state := m.GetIperf3PublicNodes()
	nodes := state.Nodes

	byHostIdx := make(map[string]int, len(nodes))
	for i, n := range nodes {
		byHostIdx[strings.ToLower(n.Host)] = i
	}

	// Best-effort upstream feed sync for port-range updates & extra multi-port candidates.
	feedCtx, feedCancel := context.WithTimeout(ctx, 10*time.Second)
	req, err := http.NewRequestWithContext(feedCtx, http.MethodGet, iperf3PublicFeedURL, nil)
	if err == nil {
		req.Header.Set("User-Agent", "Panel-iperf3/1.0")
		client := proxyhttp.Client(m.st, 10*time.Second)
		resp, derr := client.Do(req)
		if derr != nil {
			state.FeedOK = false
			state.FeedError = derr.Error()
		} else {
			body, rerr := io.ReadAll(io.LimitReader(resp.Body, iperf3PublicFeedMaxBytes))
			resp.Body.Close()
			if resp.StatusCode >= 400 || rerr != nil {
				state.FeedOK = false
				if rerr != nil {
					state.FeedError = rerr.Error()
				} else {
					state.FeedError = fmt.Sprintf("HTTP %d", resp.StatusCode)
				}
			} else if parsed, perr := ParseIperf3FeedJSON(body); perr != nil {
				state.FeedOK = false
				state.FeedError = perr.Error()
			} else {
				state.FeedOK = true
				state.FeedError = ""
				state.FeedSyncedAt = time.Now().Unix()

				// Update port ranges of matching existing nodes and collect new multi-port candidates.
				addedPerReg := map[string]int{"AP": 0, "EU": 0, "NA": 0}
				for _, fn := range parsed {
					lowHost := strings.ToLower(fn.Host)
					if idx, exists := byHostIdx[lowHost]; exists {
						if fn.PortMax >= fn.PortMin {
							nodes[idx].PortMin = fn.PortMin
							nodes[idx].PortMax = fn.PortMax
						}
						continue
					}
					if fn.PortMax <= fn.PortMin {
						continue
					}
					if !isPreferredProvider(fn.Provider) {
						continue
					}
					if addedPerReg[fn.RegionCode] >= 4 {
						continue
					}
					addedPerReg[fn.RegionCode]++
					byHostIdx[lowHost] = len(nodes)
					nodes = append(nodes, fn)
				}
			}
		}
	}
	feedCancel()

	// Concurrent TCP probe of all candidates.
	probeCtx, probeCancel := context.WithTimeout(ctx, 45*time.Second)
	defer probeCancel()

	results := make([]Iperf3PublicNode, len(nodes))
	sem := make(chan struct{}, 16)
	var wg sync.WaitGroup
	now := time.Now().Unix()

	for i, node := range nodes {
		wg.Add(1)
		go func(idx int, n Iperf3PublicNode) {
			defer wg.Done()
			sem <- struct{}{}
			ok, port, latMs, errMsg := probeIperf3NodeTCP(probeCtx, n)
			<-sem

			n.LastCheckedAt = now
			if ok {
				n.Status = "online"
				n.HealthyPort = port
				n.LatencyMs = latMs
				n.LastOKAt = now
				n.FailCount = 0
				n.LastError = ""
			} else {
				n.Status = "offline"
				n.LatencyMs = 0
				n.FailCount++
				n.LastError = errMsg
			}
			results[idx] = n
		}(i, node)
	}
	wg.Wait()

	kept := make([]Iperf3PublicNode, 0, len(results))
	for _, n := range results {
		if n.Source == "feed" {
			// Drop newly discovered offline feed nodes immediately; drop saved ones after 3 failures.
			if n.Status == "offline" && (n.LastOKAt == 0 || n.FailCount >= 3) {
				continue
			}
		}
		kept = append(kept, n)
	}

	sortPublicIperf3Nodes(kept)
	state.UpdatedAt = now
	state.NextCheckAt = now + int64(iperf3PublicRefreshInterval.Seconds())
	state.Nodes = kept

	if m != nil && m.st != nil {
		if b, err := json.Marshal(state); err == nil {
			_ = m.st.SetSetting(metaKeyIperf3PublicNodes, string(b), false)
		}
	}
	return state, nil
}

// StartIperf3PublicNodeScheduler probes public iperf3 nodes on startup if stale and every 24 hours thereafter.
func (m *Manager) StartIperf3PublicNodeScheduler() {
	m.ipfPubOnce.Do(func() {
		if runtime.GOOS != "linux" {
			return
		}
		go func() {
			timer := time.NewTimer(5 * time.Second)
			select {
			case <-m.stopCh:
				timer.Stop()
				return
			case <-timer.C:
			}
			st := m.GetIperf3PublicNodes()
			if st.UpdatedAt == 0 || time.Since(time.Unix(st.UpdatedAt, 0)) >= iperf3PublicRefreshInterval {
				ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
				_, _ = m.RefreshIperf3PublicNodes(ctx)
				cancel()
			}
			ticker := time.NewTicker(iperf3PublicRefreshInterval)
			defer ticker.Stop()
			for {
				select {
				case <-m.stopCh:
					return
				case <-ticker.C:
					ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
					_, _ = m.RefreshIperf3PublicNodes(ctx)
					cancel()
				}
			}
		}()
	})
}
