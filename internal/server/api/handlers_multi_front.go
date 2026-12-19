package api

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	gopsnet "github.com/shirou/gopsutil/v4/net"

	"panel/internal/agentcore/forward"
	"panel/internal/auth"
	"panel/internal/server/acme"
	"panel/internal/server/nodehub"
	"panel/internal/vault"
)

type ExposedPortInfo struct {
	Port              int      `json:"port"`
	Protocols         []string `json:"protocols"`
	BindScope         string   `json:"bind_scope"` // public | loopback | private
	Addrs             []string `json:"addrs"`
	Process           string   `json:"process"`
	Labels            []string `json:"labels"`
	IsForwardListener bool     `json:"is_forward_listener"`
	IsPanelInternal   bool     `json:"is_panel_internal"`
}

func classifyBindScope(addr string) string {
	a := strings.TrimSpace(addr)
	switch a {
	case "", "0.0.0.0", "::", "*", "[::]":
		return "public"
	case "127.0.0.1", "::1", "[::1]", "localhost":
		return "loopback"
	default:
		if strings.HasPrefix(a, "127.") {
			return "loopback"
		}
		return "private"
	}
}

func mergeScope(cur, next string) string {
	rank := map[string]int{"": 0, "loopback": 1, "private": 2, "public": 3}
	if rank[next] > rank[cur] {
		return next
	}
	return cur
}

func (s *Server) collectLocalExposedPorts() []ExposedPortInfo {
	type agg struct {
		port     int
		protos   map[string]bool
		scope    string
		addrs    map[string]bool
		proc     string
		labels   map[string]bool
		isFwd    bool
		isPanel  bool
	}
	m := make(map[int]*agg)
	ensure := func(port int) *agg {
		if a, ok := m[port]; ok {
			return a
		}
		a := &agg{
			port:   port,
			protos: make(map[string]bool),
			addrs:  make(map[string]bool),
			labels: make(map[string]bool),
		}
		m[port] = a
		return a
	}

	activeFwPorts := s.fw.ActiveListenPorts()
	webPort, _ := strconv.Atoi(s.st.GetSetting("web_port"))
	apiPort, _ := strconv.Atoi(s.st.GetSetting("api_port"))
	if webPort <= 0 {
		webPort = 18888
	}
	if apiPort <= 0 {
		apiPort = 19999
	}

	// 1. OSProvider ListeningPorts (ss -tulnp on Linux)
	if lps, err := s.prov.ListeningPorts(); err == nil {
		for _, lp := range lps {
			p, perr := strconv.Atoi(strings.TrimSpace(lp.Port))
			if perr != nil || p <= 0 || p > 65535 {
				continue
			}
			a := ensure(p)
			pr := strings.ToUpper(strings.TrimSpace(lp.Proto))
			if pr != "" {
				a.protos[pr] = true
			}
			a.scope = mergeScope(a.scope, classifyBindScope(lp.Addr))
			if lp.Addr != "" {
				a.addrs[lp.Addr] = true
			}
			if lp.Proc != "" && a.proc == "" {
				a.proc = lp.Proc
			}
		}
	}

	// 2. gopsutil socket connections (cross-platform fallback for Windows & minimal containers)
	if conns, err := gopsnet.Connections("inet"); err == nil {
		for _, c := range conns {
			p := int(c.Laddr.Port)
			if p <= 0 || p > 65535 {
				continue
			}
			if c.Type == 1 && !strings.EqualFold(c.Status, "LISTEN") {
				continue
			}
			a := ensure(p)
			if c.Type == 2 {
				a.protos["UDP"] = true
			} else {
				a.protos["TCP"] = true
			}
			a.scope = mergeScope(a.scope, classifyBindScope(c.Laddr.IP))
			if c.Laddr.IP != "" {
				a.addrs[c.Laddr.IP] = true
			}
		}
	}

	// 3. Websites
	if sites, err := s.wm.List(); err == nil {
		for _, st := range sites {
			if !st.Enabled {
				continue
			}
			a80 := ensure(80)
			a80.protos["TCP"] = true
			a80.scope = mergeScope(a80.scope, "public")
			a80.labels["Site: "+st.Name] = true
			if st.HTTPSEnabled {
				a443 := ensure(443)
				a443.protos["TCP"] = true
				a443.scope = mergeScope(a443.scope, "public")
				a443.labels["HTTPS: "+st.Name] = true
			}
		}
	}

	// 4. Databases
	if dbs, err := s.dbm.ListServers(""); err == nil {
		for _, d := range dbs {
			if d.Port <= 0 || d.Port > 65535 {
				continue
			}
			a := ensure(d.Port)
			a.protos["TCP"] = true
			a.scope = mergeScope(a.scope, classifyBindScope(d.Host))
			a.labels[strings.ToUpper(d.Engine)+": "+d.Name] = true
		}
	}

	// 5. Running Docker containers host published ports
	if s.dm.Available() {
		if cs, err := s.dm.ListContainers(); err == nil {
			for _, c := range cs {
				if !strings.EqualFold(c.State, "running") || c.Ports == "" {
					continue
				}
				for _, seg := range strings.Split(c.Ports, ",") {
					seg = strings.TrimSpace(seg)
					// formats: "0.0.0.0:8080->80/tcp", "[::]:8080->80/tcp", "8080:80/tcp", "80/tcp"
					proto := "TCP"
					if idx := strings.Index(seg, "/"); idx >= 0 {
						proto = strings.ToUpper(strings.TrimSpace(seg[idx+1:]))
						seg = seg[:idx]
					}
					hostSide := seg
					if arrow := strings.Index(seg, "->"); arrow >= 0 {
						hostSide = strings.TrimSpace(seg[:arrow])
					}
					portStr := ""
					if _, p, serr := net.SplitHostPort(hostSide); serr == nil {
						portStr = p
					} else if colon := strings.LastIndex(hostSide, ":"); colon >= 0 {
						portStr = strings.TrimSpace(hostSide[colon+1:])
					}
					if portStr != "" {
						hp, err := strconv.Atoi(portStr)
						if err == nil && hp > 0 && hp <= 65535 {
							a := ensure(hp)
							a.protos[proto] = true
							a.scope = mergeScope(a.scope, "public")
							a.labels["Docker: "+c.Name] = true
						}
					}
				}
			}
		}
	}

	wellKnown := map[int]string{
		22:    "SSH",
		80:    "HTTP",
		443:   "HTTPS",
		3306:  "MySQL",
		5432:  "PostgreSQL",
		6379:  "Redis",
		8080:  "Web/Proxy",
		8443:  "HTTPS Alt",
		8888:  "Web/App",
		18888: "Panel UI",
		19999: "Panel Agent Hub",
	}

	out := make([]ExposedPortInfo, 0, len(m))
	for port, a := range m {
		if a.proc == "" && len(a.labels) == 0 {
			if wk, ok := wellKnown[port]; ok {
				a.labels[wk] = true
			}
		}
		if port == webPort || port == apiPort {
			a.isPanel = true
		}
		if activeFwPorts[port] {
			a.isFwd = true
		}
		if a.scope == "" {
			a.scope = "public"
		}
		var protos []string
		for k := range a.protos {
			protos = append(protos, k)
		}
		sort.Strings(protos)
		var addrs []string
		for k := range a.addrs {
			addrs = append(addrs, k)
		}
		sort.Strings(addrs)
		var labels []string
		for k := range a.labels {
			labels = append(labels, k)
		}
		sort.Strings(labels)
		out = append(out, ExposedPortInfo{
			Port:              port,
			Protocols:         protos,
			BindScope:         a.scope,
			Addrs:             addrs,
			Process:           a.proc,
			Labels:            labels,
			IsForwardListener: a.isFwd,
			IsPanelInternal:   a.isPanel,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Port < out[j].Port })
	return out
}

func (s *Server) handleLocalExposedPorts(w http.ResponseWriter, r *http.Request) {
	auth.WriteJSON(w, 200, 0, s.collectLocalExposedPorts(), "ok")
}

func (s *Server) handleAgentSyncForwards(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Rules []forward.SyncedRule `json:"rules"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	res := s.fw.ApplySyncedRules(req.Rules)
	auth.WriteJSON(w, 200, 0, res, "ok")
}

func (s *Server) handleAgentForwardStats(w http.ResponseWriter, r *http.Request) {
	auth.WriteJSON(w, 200, 0, s.fw.CollectSyncedStats(), "ok")
}

func (s *Server) fetchNodeExposedPorts(nodeID string) ([]ExposedPortInfo, bool) {
	if nodeID == "" || nodeID == "local" {
		return s.collectLocalExposedPorts(), true
	}
	resp, err := s.hub.Forward(nodeID, http.MethodGet, "/api/v1/forwards/local-ports", nil)
	if err != nil || resp.Status >= 400 {
		return []ExposedPortInfo{}, false
	}
	var env struct {
		Code int               `json:"code"`
		Data []ExposedPortInfo `json:"data"`
	}
	if json.Unmarshal(resp.Body, &env) != nil || env.Code != 0 {
		return []ExposedPortInfo{}, false
	}
	if env.Data == nil {
		return []ExposedPortInfo{}, true
	}
	return env.Data, true
}

func (s *Server) syncNodeForwards(nodeID string) {
	rules, err := s.fw.List()
	if err != nil {
		return
	}

	var wgEnabled int
	_ = s.st.DB.QueryRow(`SELECT enabled FROM wg_networks LIMIT 1`).Scan(&wgEnabled)
	wgIPMap := make(map[string]string)
	if wgEnabled == 1 {
		if rows, qerr := s.st.DB.Query(`SELECT COALESCE(node_id,''), overlay_ip FROM wg_peers WHERE enabled=1 AND node_id!=''`); qerr == nil {
			for rows.Next() {
				var nid, oip string
				if rows.Scan(&nid, &oip) == nil && nid != "" && oip != "" {
					wgIPMap[nid] = oip
				}
			}
			_ = rows.Close()
		}
	}
	pubIPMap := make(map[string]string)
	if rows, qerr := s.st.DB.Query(`SELECT id, public_ip FROM nodes`); qerr == nil {
		for rows.Next() {
			var nid, pip string
			if rows.Scan(&nid, &pip) == nil {
				pubIPMap[nid] = pip
			}
		}
		_ = rows.Close()
	}

	// Build internal wg0 loopback bridge rules for target node when a loopback service is forwarded over wg0
	resolveRuleTarget := func(r forward.Rule) string {
		if r.TargetNodeID == "" || r.TargetNodeID == "local" || r.TargetNodeID == r.EntryNodeID {
			if r.TargetNodeID == "local" && r.EntryNodeID != "local" {
				// Forward from remote node -> Master local
				port := r.TargetPort
				if port <= 0 {
					if _, pstr, perr := net.SplitHostPort(r.TargetAddr); perr == nil {
						port, _ = strconv.Atoi(pstr)
					}
				}
				if port > 0 {
					if wgEnabled == 1 && wgIPMap["local"] != "" && wgIPMap[r.EntryNodeID] != "" {
						return net.JoinHostPort(wgIPMap["local"], strconv.Itoa(port))
					}
					if pip := pubIPMap["local"]; pip != "" && pip != "127.0.0.1" {
						return net.JoinHostPort(pip, strconv.Itoa(port))
					}
				}
			}
			return r.TargetAddr
		}
		port := r.TargetPort
		if port <= 0 {
			if _, pstr, perr := net.SplitHostPort(r.TargetAddr); perr == nil {
				port, _ = strconv.Atoi(pstr)
			}
		}
		if port > 0 {
			if wgEnabled == 1 && wgIPMap[r.TargetNodeID] != "" && wgIPMap[r.EntryNodeID] != "" {
				return net.JoinHostPort(wgIPMap[r.TargetNodeID], strconv.Itoa(port))
			}
			if pip := pubIPMap[r.TargetNodeID]; pip != "" {
				return net.JoinHostPort(pip, strconv.Itoa(port))
			}
		}
		return r.TargetAddr
	}

	var synced []forward.SyncedRule
	if nodeID != "local" {
		for _, r := range rules {
			if r.EntryNodeID == nodeID {
				synced = append(synced, forward.SyncedRule{
					ID:           r.ID,
					BindAddr:     r.BindAddr,
					ListenPort:   r.ListenPort,
					Protocol:     r.Protocol,
					TargetAddr:   resolveRuleTarget(r),
					AutoFirewall: r.AutoFirewall,
					Enabled:      r.Enabled,
				})
			}
		}
	}
	// If nodeID (including local master!) acts as a wg0 target for remote entry nodes, bridge loopback ports onto wg0 overlay IP
	if wgEnabled == 1 && wgIPMap[nodeID] != "" {
		bridgeSeen := make(map[int]bool)
		for _, r := range rules {
			if !r.Enabled || r.TargetNodeID != nodeID || r.EntryNodeID == nodeID || wgIPMap[r.EntryNodeID] == "" {
				continue
			}
			port := r.TargetPort
			if port <= 0 {
				if _, pstr, perr := net.SplitHostPort(r.TargetAddr); perr == nil {
					port, _ = strconv.Atoi(pstr)
				}
			}
			if port <= 0 || bridgeSeen[port] {
				continue
			}
			bridgeSeen[port] = true
			synced = append(synced, forward.SyncedRule{
				ID:         fmt.Sprintf("wgbridge_%s_%d", nodeID, port),
				BindAddr:   wgIPMap[nodeID],
				ListenPort: port,
				Protocol:   r.Protocol,
				TargetAddr: net.JoinHostPort("127.0.0.1", strconv.Itoa(port)),
				Enabled:    true,
			})
		}
	}

	if nodeID == "local" {
		_ = s.fw.Reconcile()
		if len(synced) > 0 || wgEnabled == 1 {
			s.fw.ApplySyncedRules(synced)
		}
		return
	}

	payload, _ := json.Marshal(map[string]any{"rules": synced})
	resp, err := s.hub.Forward(nodeID, http.MethodPost, "/api/v1/forwards/agent-sync", payload)
	if err != nil || resp.Status >= 400 {
		for _, sr := range synced {
			if strings.HasPrefix(sr.ID, "fwd_") {
				_, _ = s.st.DB.Exec(`UPDATE forward_rules SET runtime_status='pending_sync', runtime_error=? WHERE id=?`, "agent offline", sr.ID)
			}
		}
		return
	}
	var env struct {
		Code int                `json:"code"`
		Data forward.SyncResult `json:"data"`
	}
	if json.Unmarshal(resp.Body, &env) == nil && env.Code == 0 {
		for id, st := range env.Data.Statuses {
			if !strings.HasPrefix(id, "fwd_") {
				continue
			}
			_, _ = s.st.DB.Exec(`UPDATE forward_rules SET runtime_status=?, runtime_error=? WHERE id=?`, st, env.Data.Errors[id], id)
		}
		for id, pair := range env.Data.Stats {
			if strings.HasPrefix(id, "fwd_") && (pair[0] > 0 || pair[1] > 0) {
				_, _ = s.st.DB.Exec(`UPDATE forward_rules SET rx_bytes=rx_bytes+?, tx_bytes=tx_bytes+? WHERE id=?`, pair[0], pair[1], id)
			}
		}
	}
}

func (s *Server) syncAllForwards() {
	nodes, err := s.hub.ListNodes()
	if err != nil {
		_ = s.fw.Reconcile()
		return
	}
	var wg sync.WaitGroup
	for _, n := range nodes {
		wg.Add(1)
		go func(nid string) {
			defer wg.Done()
			s.syncNodeForwards(nid)
		}(n.ID)
	}
	wg.Wait()
}

func (s *Server) refreshAllForwardStats() {
	nodes, err := s.hub.ListNodes()
	if err != nil {
		return
	}
	for _, n := range nodes {
		if n.IsLocal || n.Status != "online" {
			continue
		}
		resp, ferr := s.hub.Forward(n.ID, http.MethodGet, "/api/v1/forwards/agent-stats", nil)
		if ferr != nil || resp.Status >= 400 {
			continue
		}
		var env struct {
			Code int                 `json:"code"`
			Data map[string][2]int64 `json:"data"`
		}
		if json.Unmarshal(resp.Body, &env) == nil && env.Code == 0 {
			for id, pair := range env.Data {
				if strings.HasPrefix(id, "fwd_") && (pair[0] > 0 || pair[1] > 0) {
					_, _ = s.st.DB.Exec(`UPDATE forward_rules SET rx_bytes=rx_bytes+?, tx_bytes=tx_bytes+? WHERE id=?`, pair[0], pair[1], id)
				}
			}
		}
	}
}

func (s *Server) handleExposedPortsMatrix(w http.ResponseWriter, r *http.Request) {
	targetID := strings.TrimSpace(r.URL.Query().Get("target_node_id"))
	if targetID == "" {
		targetID = "local"
	}
	nodes, err := s.hub.ListNodes()
	if err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	for i := range nodes {
		fillLocalNodeIP(r, &nodes[i])
	}

	var targetNodeOnline bool
	var exposedPorts []ExposedPortInfo
	type frontNodeItem struct {
		ID            string `json:"id"`
		Name          string `json:"name"`
		PublicIP      string `json:"public_ip"`
		Status        string `json:"status"`
		IsLocal       bool   `json:"is_local"`
		OccupiedPorts []int  `json:"occupied_ports"`
	}

	frontCandidates := make([]frontNodeItem, 0)
	var wg sync.WaitGroup
	var mu sync.Mutex

	wg.Add(1)
	go func() {
		defer wg.Done()
		ports, ok := s.fetchNodeExposedPorts(targetID)
		mu.Lock()
		exposedPorts = ports
		targetNodeOnline = ok
		mu.Unlock()
	}()

	frontIndices := make([]int, 0)
	for _, n := range nodes {
		if n.ID == targetID {
			continue
		}
		frontIndices = append(frontIndices, len(frontCandidates))
		frontCandidates = append(frontCandidates, frontNodeItem{
			ID:            n.ID,
			Name:          n.Name,
			PublicIP:      n.PublicIP,
			Status:        n.Status,
			IsLocal:       n.IsLocal,
			OccupiedPorts: []int{},
		})
	}

	for _, idx := range frontIndices {
		fn := frontCandidates[idx]
		if !fn.IsLocal && fn.Status != "online" {
			continue
		}
		wg.Add(1)
		go func(i int, nid string) {
			defer wg.Done()
			ports, ok := s.fetchNodeExposedPorts(nid)
			if !ok {
				return
			}
			var occ []int
			for _, p := range ports {
				if !p.IsForwardListener {
					occ = append(occ, p.Port)
				}
			}
			mu.Lock()
			frontCandidates[i].OccupiedPorts = occ
			mu.Unlock()
		}(idx, fn.ID)
	}
	wg.Wait()

	allRules, _ := s.fw.List()
	checkedRules := make([]forward.Rule, 0)
	for _, rl := range allRules {
		if rl.TargetNodeID == targetID {
			checkedRules = append(checkedRules, rl)
		}
	}

	auth.WriteJSON(w, 200, 0, map[string]any{
		"target_node_id":     targetID,
		"target_online":      targetNodeOnline,
		"exposed_ports":      exposedPorts,
		"front_nodes":        frontCandidates,
		"checked_rules":      checkedRules,
		"nodes":              nodes,
	}, "ok")
}

func (s *Server) handleSyncForwardSubscriptions(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TargetNodeID      string   `json:"target_node_id"`
		EntryNodeIDs      []string `json:"entry_node_ids"`
		AutoFirewall      bool     `json:"auto_firewall"`
		ReplaceForEntries bool     `json:"replace_for_entries"`
		Selections        []struct {
			TargetPort int    `json:"target_port"`
			ListenPort int    `json:"listen_port"`
			Protocol   string `json:"protocol"`
		} `json:"selections"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	req.TargetNodeID = strings.TrimSpace(req.TargetNodeID)
	if req.TargetNodeID == "" {
		req.TargetNodeID = "local"
	}
	if len(req.EntryNodeIDs) == 0 {
		auth.WriteJSON(w, 400, 40001, nil, "entry_node_ids is required")
		return
	}
	targetNode, err := s.hub.GetNode(req.TargetNodeID)
	if err != nil {
		auth.WriteJSON(w, 404, 40404, nil, "target node not found")
		return
	}

	// Validate & deduplicate selections by protocol:targetPort:listenPort
	type selSpec struct {
		key        string
		targetPort int
		listenPort int
		proto      string
	}
	selMap := make(map[string]selSpec)
	for _, sl := range req.Selections {
		if sl.TargetPort <= 0 || sl.TargetPort > 65535 {
			continue
		}
		lp := sl.ListenPort
		if lp <= 0 || lp > 65535 {
			lp = sl.TargetPort
		}
		pr := strings.ToUpper(strings.TrimSpace(sl.Protocol))
		if pr != "TCP" && pr != "UDP" && pr != "TCP+UDP" {
			pr = "TCP+UDP"
		}
		k := fmt.Sprintf("%s:%d:%d", pr, sl.TargetPort, lp)
		selMap[k] = selSpec{key: k, targetPort: sl.TargetPort, listenPort: lp, proto: pr}
	}

	now := time.Now().Unix()
	af := 0
	if req.AutoFirewall {
		af = 1
	}

	for _, entryID := range req.EntryNodeIDs {
		entryID = strings.TrimSpace(entryID)
		if entryID == "" || entryID == req.TargetNodeID {
			continue
		}
		existing := make(map[string]forward.Rule)
		allRules, _ := s.fw.List()
		for _, rl := range allRules {
			if rl.EntryNodeID == entryID && rl.TargetNodeID == req.TargetNodeID && rl.TargetPort > 0 {
				ek := fmt.Sprintf("%s:%d:%d", strings.ToUpper(rl.Protocol), rl.TargetPort, rl.ListenPort)
				existing[ek] = rl
			}
		}

		// Delete unselected rules when replace_for_entries=true
		if req.ReplaceForEntries {
			for ek, rl := range existing {
				if _, keep := selMap[ek]; !keep {
					if entryID == "local" {
						_ = s.fw.Delete(rl.ID)
					} else {
						_, _ = s.st.DB.Exec(`DELETE FROM forward_rules WHERE id=?`, rl.ID)
					}
				}
			}
		}

		for _, sp := range selMap {
			targetAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(sp.targetPort))
			remark := "front->" + targetNode.Name
			if prev, ok := existing[sp.key]; ok {
				_, _ = s.st.DB.Exec(`UPDATE forward_rules SET listen_port=?, protocol=?, target_addr=?, auto_firewall=?, enabled=1, remark=?, updated_at=? WHERE id=?`,
					sp.listenPort, sp.proto, targetAddr, af, remark, now, prev.ID)
			} else {
				id := "fwd_" + vault.RandomHex(6)
				_, err := s.st.DB.Exec(`INSERT INTO forward_rules(id, entry_node_id, listen_port, protocol, target_node_id, target_addr, target_port, bind_addr, auto_firewall, enabled, runtime_status, runtime_error, remark, created_at, updated_at)
					VALUES (?, ?, ?, ?, ?, ?, ?, '', ?, 1, 'pending_sync', '', ?, ?, ?)`,
					id, entryID, sp.listenPort, sp.proto, req.TargetNodeID, targetAddr, sp.targetPort, af, remark, now, now)
				if err != nil {
					// Handle unique conflict on (entry_node_id, protocol, listen_port)
					_, _ = s.st.DB.Exec(`UPDATE forward_rules SET target_node_id=?, target_addr=?, target_port=?, auto_firewall=?, enabled=1, remark=?, updated_at=? WHERE entry_node_id=? AND protocol=? AND listen_port=?`,
						req.TargetNodeID, targetAddr, sp.targetPort, af, remark, now, entryID, sp.proto, sp.listenPort)
				}
			}
		}
	}

	s.syncAllForwards()

	updatedRules, _ := s.fw.List()
	filtered := make([]forward.Rule, 0)
	for _, rl := range updatedRules {
		if rl.TargetNodeID == req.TargetNodeID {
			filtered = append(filtered, rl)
		}
	}
	auth.WriteJSON(w, 200, 0, map[string]any{
		"rules": filtered,
	}, "ok")
}

func (s *Server) handleProbeForwards(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TargetNodeID string   `json:"target_node_id"`
		RuleIDs      []string `json:"rule_ids"`
	}
	_ = decodeBody(r, &req)
	rules, err := s.fw.List()
	if err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	idSet := make(map[string]bool)
	for _, id := range req.RuleIDs {
		idSet[id] = true
	}

	nodes, _ := s.hub.ListNodes()
	nodeIPMap := make(map[string]string)
	for i := range nodes {
		fillLocalNodeIP(r, &nodes[i])
		nodeIPMap[nodes[i].ID] = nodes[i].PublicIP
	}

	type probeTarget struct {
		rule forward.Rule
		addr string
	}
	var targets []probeTarget
	for _, rl := range rules {
		if !rl.Enabled {
			continue
		}
		if req.TargetNodeID != "" && rl.TargetNodeID != req.TargetNodeID {
			continue
		}
		if len(idSet) > 0 && !idSet[rl.ID] {
			continue
		}
		ip := nodeIPMap[rl.EntryNodeID]
		if rl.EntryNodeID == "local" || ip == "" {
			ip = "127.0.0.1"
		}
		targets = append(targets, probeTarget{
			rule: rl,
			addr: net.JoinHostPort(ip, strconv.Itoa(rl.ListenPort)),
		})
	}

	type probeResult struct {
		RuleID     string `json:"rule_id"`
		EntryNode  string `json:"entry_node_id"`
		Address    string `json:"address"`
		TargetPort int    `json:"target_port"`
		Reachable  bool   `json:"reachable"`
		LatencyMs  int64  `json:"latency_ms"`
		Error      string `json:"error,omitempty"`
	}
	results := make([]probeResult, len(targets))
	var wg sync.WaitGroup
	for i, tg := range targets {
		wg.Add(1)
		go func(idx int, pt probeTarget) {
			defer wg.Done()
			start := time.Now()
			conn, derr := net.DialTimeout("tcp", pt.addr, 3*time.Second)
			lat := time.Since(start).Milliseconds()
			res := probeResult{
				RuleID:     pt.rule.ID,
				EntryNode:  pt.rule.EntryNodeID,
				Address:    pt.addr,
				TargetPort: pt.rule.TargetPort,
				LatencyMs:  lat,
			}
			if derr == nil {
				_ = conn.Close()
				res.Reachable = true
				_, _ = s.st.DB.Exec(`UPDATE forward_rules SET runtime_status='active', runtime_error='' WHERE id=?`, pt.rule.ID)
			} else {
				res.Error = derr.Error()
				_, _ = s.st.DB.Exec(`UPDATE forward_rules SET runtime_status='error', runtime_error=? WHERE id=?`, res.Error, pt.rule.ID)
			}
			results[idx] = res
		}(i, tg)
	}
	wg.Wait()
	auth.WriteJSON(w, 200, 0, results, "ok")
}

func (s *Server) handleSyncDNSLoadBalance(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DNSAccountID   string   `json:"dns_account_id"`
		Domain         string   `json:"domain"`
		RecordName     string   `json:"record_name"`
		EntryNodeIDs   []string `json:"entry_node_ids"`
		TTL            int      `json:"ttl"`
		Proxied        bool     `json:"proxied"`
		IncludeOffline bool     `json:"include_offline"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	req.Domain = strings.TrimSpace(req.Domain)
	req.RecordName = strings.TrimSpace(req.RecordName)
	if req.DNSAccountID == "" || req.Domain == "" || req.RecordName == "" || len(req.EntryNodeIDs) == 0 {
		auth.WriteJSON(w, 400, 40001, nil, "dns_account_id, domain, record_name and entry_node_ids are required")
		return
	}
	if req.TTL <= 0 {
		req.TTL = 60
	}

	nodes, _ := s.hub.ListNodes()
	nodeMap := make(map[string]nodehub.NodeInfo)
	for i := range nodes {
		fillLocalNodeIP(r, &nodes[i])
		nodeMap[nodes[i].ID] = nodes[i]
	}

	v4IPs := make([]string, 0)
	v6IPs := make([]string, 0)
	seenIP := make(map[string]bool)
	for _, nid := range req.EntryNodeIDs {
		n, ok := nodeMap[nid]
		if !ok {
			continue
		}
		if !req.IncludeOffline && !n.IsLocal && n.Status != "online" {
			continue
		}
		ip := strings.TrimSpace(n.PublicIP)
		parsed := net.ParseIP(ip)
		if ip == "" || ip == "127.0.0.1" || parsed == nil || seenIP[ip] {
			continue
		}
		seenIP[ip] = true
		if parsed.To4() != nil {
			v4IPs = append(v4IPs, ip)
		} else {
			v6IPs = append(v6IPs, ip)
		}
	}
	if len(v4IPs) == 0 && len(v6IPs) == 0 {
		auth.WriteJSON(w, 400, 40001, nil, "selected online entry nodes have no valid public IP addresses")
		return
	}

	fullName := req.RecordName + "." + req.Domain
	if req.RecordName == "@" || req.RecordName == req.Domain {
		fullName = req.Domain
	}

	existingA, err := acme.ListRecords(s.st, req.DNSAccountID, req.Domain, "A")
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	existingAAAA, _ := acme.ListRecords(s.st, req.DNSAccountID, req.Domain, "AAAA")

	// Create new records BEFORE deleting stale ones so partial failures don't leave zero records
	created := make([]acme.DNSRecord, 0, len(v4IPs)+len(v6IPs))
	createForType := func(recType string, list []string) error {
		for _, ip := range list {
			rec, cerr := acme.CreateRecord(s.st, req.DNSAccountID, req.Domain, acme.DNSRecord{
				Type:    recType,
				Name:    req.RecordName,
				Value:   ip,
				TTL:     req.TTL,
				Proxied: req.Proxied,
			})
			if cerr != nil {
				return cerr
			}
			created = append(created, rec)
		}
		return nil
	}
	if err := createForType("A", v4IPs); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if err := createForType("AAAA", v6IPs); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}

	for _, rec := range append(existingA, existingAAAA...) {
		rn := strings.TrimSuffix(rec.Name, ".")
		if rn == req.RecordName || rn == fullName {
			_ = acme.DeleteRecord(s.st, req.DNSAccountID, req.Domain, rec.ID)
		}
	}

	ips := append(append([]string{}, v4IPs...), v6IPs...)
	auth.WriteJSON(w, 200, 0, map[string]any{
		"fqdn":    fullName,
		"ips":     ips,
		"records": created,
	}, "ok")
}
