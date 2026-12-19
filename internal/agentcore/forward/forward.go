package forward

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"panel/internal/provider"
	"panel/internal/store"
	"panel/internal/vault"
)

const agentSyncedSettingKey = "agent_synced_forwards_json"

type Rule struct {
	ID            string `json:"id"`
	EntryNodeID   string `json:"entry_node_id"`
	ListenPort    int    `json:"listen_port"`
	Protocol      string `json:"protocol"`
	TargetNodeID  string `json:"target_node_id"`
	TargetAddr    string `json:"target_addr"`
	TargetPort    int    `json:"target_port"`
	BindAddr      string `json:"bind_addr"`
	AutoFirewall  bool   `json:"auto_firewall"`
	Enabled       bool   `json:"enabled"`
	RuntimeStatus string `json:"runtime_status"`
	RuntimeError  string `json:"runtime_error"`
	RxBytes       int64  `json:"rx_bytes"`
	TxBytes       int64  `json:"tx_bytes"`
	Remark        string `json:"remark"`
}

type SyncedRule struct {
	ID           string `json:"id"`
	BindAddr     string `json:"bind_addr"`
	ListenPort   int    `json:"listen_port"`
	Protocol     string `json:"protocol"`
	TargetAddr   string `json:"target_addr"`
	AutoFirewall bool   `json:"auto_firewall"`
	Enabled      bool   `json:"enabled"`
}

type SyncResult struct {
	Statuses map[string]string   `json:"statuses"`
	Errors   map[string]string   `json:"errors"`
	Stats    map[string][2]int64 `json:"stats"`
}

type activeListener struct {
	stopOnce sync.Once
	stopCh   chan struct{}
	tcpLn    net.Listener
	udpConn  *net.UDPConn
	port     int
	sig      string
	rx       atomic.Int64
	tx       atomic.Int64
}

func (a *activeListener) close() {
	a.stopOnce.Do(func() {
		close(a.stopCh)
		if a.tcpLn != nil {
			_ = a.tcpLn.Close()
		}
		if a.udpConn != nil {
			_ = a.udpConn.Close()
		}
	})
}

type Engine struct {
	st           *store.Store
	prov         provider.OSProvider
	mu           sync.Mutex
	active       map[string][]*activeListener
	syncedActive map[string][]*activeListener
	stopCh       chan struct{}
	stopOnce     sync.Once
}

func NewEngine(st *store.Store, prov provider.OSProvider) *Engine {
	return &Engine{
		st:           st,
		prov:         prov,
		active:       make(map[string][]*activeListener),
		syncedActive: make(map[string][]*activeListener),
		stopCh:       make(chan struct{}),
	}
}

func (e *Engine) StartAll() {
	_ = e.Reconcile()
	if e.st != nil {
		if raw := e.st.GetSetting(agentSyncedSettingKey); raw != "" {
			var rules []SyncedRule
			if json.Unmarshal([]byte(raw), &rules) == nil && len(rules) > 0 {
				e.ApplySyncedRules(rules)
			}
		}
	}
	go func() {
		t := time.NewTicker(10 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-e.stopCh:
				return
			case <-t.C:
				e.flushStats()
			}
		}
	}()
}

func (e *Engine) Stop() {
	e.stopOnce.Do(func() {
		if e.stopCh != nil {
			close(e.stopCh)
		}
		e.mu.Lock()
		for _, list := range e.active {
			for _, l := range list {
				l.close()
			}
		}
		e.active = make(map[string][]*activeListener)
		for _, list := range e.syncedActive {
			for _, l := range list {
				l.close()
			}
		}
		e.syncedActive = make(map[string][]*activeListener)
		e.mu.Unlock()
	})
}

func (e *Engine) ActiveListenPorts() map[int]bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make(map[int]bool)
	for _, list := range e.active {
		for _, l := range list {
			if l.port > 0 {
				out[l.port] = true
			}
		}
	}
	for _, list := range e.syncedActive {
		for _, l := range list {
			if l.port > 0 {
				out[l.port] = true
			}
		}
	}
	return out
}

func (e *Engine) flushStats() {
	e.mu.Lock()
	defer e.mu.Unlock()
	for id, listeners := range e.active {
		var rx, tx int64
		for _, l := range listeners {
			rx += l.rx.Swap(0)
			tx += l.tx.Swap(0)
		}
		if rx > 0 || tx > 0 {
			_, _ = e.st.DB.Exec(`UPDATE forward_rules SET rx_bytes = rx_bytes + ?, tx_bytes = tx_bytes + ? WHERE id = ?`, rx, tx, id)
		}
	}
}

func (e *Engine) CollectSyncedStats() map[string][2]int64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make(map[string][2]int64)
	for id, listeners := range e.syncedActive {
		var rx, tx int64
		for _, l := range listeners {
			rx += l.rx.Swap(0)
			tx += l.tx.Swap(0)
		}
		if rx > 0 || tx > 0 {
			out[id] = [2]int64{rx, tx}
		}
	}
	return out
}

func (e *Engine) List() ([]Rule, error) {
	rows, err := e.st.DB.Query(`SELECT id, entry_node_id, listen_port, protocol, COALESCE(target_node_id,''), target_addr, COALESCE(target_port,0), COALESCE(bind_addr,''), auto_firewall, enabled, COALESCE(runtime_status,'active'), COALESCE(runtime_error,''), rx_bytes, tx_bytes, remark FROM forward_rules ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Rule
	for rows.Next() {
		var r Rule
		var af, en int
		if rows.Scan(&r.ID, &r.EntryNodeID, &r.ListenPort, &r.Protocol, &r.TargetNodeID, &r.TargetAddr, &r.TargetPort, &r.BindAddr, &af, &en, &r.RuntimeStatus, &r.RuntimeError, &r.RxBytes, &r.TxBytes, &r.Remark) == nil {
			r.AutoFirewall = af == 1
			r.Enabled = en == 1
			if r.TargetPort == 0 && r.TargetAddr != "" {
				if _, pstr, perr := net.SplitHostPort(r.TargetAddr); perr == nil {
					_, _ = fmt.Sscanf(pstr, "%d", &r.TargetPort)
				}
			}
			out = append(out, r)
		}
	}
	return out, nil
}

func (e *Engine) addFirewallIfEnabled(proto string, port int, note string) {
	if e.prov == nil || port <= 0 {
		return
	}
	if _, on, _, err := e.prov.FirewallStatus(); err == nil && on {
		_ = e.prov.FirewallAddRule("ACCEPT", proto, fmt.Sprintf("%d", port), "0.0.0.0/0", note)
	}
}

func (e *Engine) removeFirewallByNoteOrPort(id, proto string, port int) {
	if e.prov == nil {
		return
	}
	if _, on, rules, ferr := e.prov.FirewallStatus(); ferr == nil && on {
		portStr := fmt.Sprintf("%d", port)
		for _, fr := range rules {
			if fr.Note == "forward:"+id {
				_ = e.prov.FirewallDeleteRule(fr.ID)
			} else if strings.HasPrefix(fr.Note, "forward:") && fr.Port == portStr && (proto == "" || strings.Contains(strings.ToUpper(proto), strings.ToUpper(fr.Proto))) {
				_ = e.prov.FirewallDeleteRule(fr.ID)
			}
		}
	}
}

func (e *Engine) Create(r Rule) (Rule, error) {
	r.ID = "fwd_" + vault.RandomHex(6)
	now := time.Now().Unix()
	af := 0
	if r.AutoFirewall {
		af = 1
	}
	var tNode any
	if r.TargetNodeID != "" && r.TargetNodeID != "external" {
		tNode = r.TargetNodeID
	}
	if r.TargetPort == 0 && r.TargetAddr != "" {
		if _, pstr, perr := net.SplitHostPort(r.TargetAddr); perr == nil {
			_, _ = fmt.Sscanf(pstr, "%d", &r.TargetPort)
		}
	}
	_, err := e.st.DB.Exec(`INSERT INTO forward_rules(id, entry_node_id, listen_port, protocol, target_node_id, target_addr, target_port, bind_addr, auto_firewall, enabled, runtime_status, runtime_error, remark, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 'active', '', ?, ?, ?)`,
		r.ID, r.EntryNodeID, r.ListenPort, r.Protocol, tNode, r.TargetAddr, r.TargetPort, r.BindAddr, af, r.Remark, now, now)
	if err != nil {
		return r, err
	}
	if r.AutoFirewall && r.EntryNodeID == "local" && r.BindAddr == "" {
		e.addFirewallIfEnabled(r.Protocol, r.ListenPort, "forward:"+r.ID)
	}
	r.Enabled = true
	r.RuntimeStatus = "active"
	_ = e.Reconcile()
	return r, nil
}

func (e *Engine) Update(id string, r Rule) (Rule, error) {
	var oldEntry, oldProto string
	var oldPort, oldAF, oldEn int
	if err := e.st.DB.QueryRow(`SELECT entry_node_id, protocol, listen_port, auto_firewall, enabled FROM forward_rules WHERE id = ?`, id).
		Scan(&oldEntry, &oldProto, &oldPort, &oldAF, &oldEn); err != nil {
		return r, err
	}
	if r.EntryNodeID == "" {
		r.EntryNodeID = oldEntry
	}
	if r.Protocol == "" {
		r.Protocol = "TCP+UDP"
	}
	if r.TargetPort == 0 && r.TargetAddr != "" {
		if _, pstr, perr := net.SplitHostPort(r.TargetAddr); perr == nil {
			_, _ = fmt.Sscanf(pstr, "%d", &r.TargetPort)
		}
	}
	af := 0
	if r.AutoFirewall {
		af = 1
	}
	var tNode any
	if r.TargetNodeID != "" && r.TargetNodeID != "external" {
		tNode = r.TargetNodeID
	}
	_, err := e.st.DB.Exec(`UPDATE forward_rules SET entry_node_id=?, listen_port=?, protocol=?, target_node_id=?, target_addr=?, target_port=?, bind_addr=?, auto_firewall=?, remark=?, updated_at=? WHERE id=?`,
		r.EntryNodeID, r.ListenPort, r.Protocol, tNode, r.TargetAddr, r.TargetPort, r.BindAddr, af, r.Remark, time.Now().Unix(), id)
	if err != nil {
		return r, err
	}
	changedFW := oldEntry != r.EntryNodeID || oldPort != r.ListenPort || !strings.EqualFold(oldProto, r.Protocol) || (oldAF == 1) != r.AutoFirewall
	if oldEntry == "local" && oldPort > 0 && oldAF == 1 && changedFW {
		e.removeFirewallByNoteOrPort(id, oldProto, oldPort)
	}
	if oldEn == 1 && r.AutoFirewall && r.EntryNodeID == "local" && r.BindAddr == "" && (changedFW || oldAF == 0) {
		e.addFirewallIfEnabled(r.Protocol, r.ListenPort, "forward:"+id)
	}
	r.ID = id
	_ = e.Reconcile()
	return r, nil
}

func (e *Engine) Toggle(id string) error {
	_, err := e.st.DB.Exec(`UPDATE forward_rules SET enabled = 1 - enabled, updated_at = ? WHERE id = ?`, time.Now().Unix(), id)
	if err != nil {
		return err
	}
	var entryNode, proto, bindAddr string
	var port, af, en int
	if e.st.DB.QueryRow(`SELECT entry_node_id, protocol, bind_addr, listen_port, auto_firewall, enabled FROM forward_rules WHERE id = ?`, id).
		Scan(&entryNode, &proto, &bindAddr, &port, &af, &en) == nil && entryNode == "local" && af == 1 && bindAddr == "" {
		if en == 1 {
			e.addFirewallIfEnabled(proto, port, "forward:"+id)
		} else {
			e.removeFirewallByNoteOrPort(id, proto, port)
		}
	}
	return e.Reconcile()
}

func (e *Engine) Delete(id string) error {
	var entryNode, proto string
	var port, af int
	_ = e.st.DB.QueryRow(`SELECT entry_node_id, protocol, listen_port, auto_firewall FROM forward_rules WHERE id = ?`, id).
		Scan(&entryNode, &proto, &port, &af)
	_, err := e.st.DB.Exec(`DELETE FROM forward_rules WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if af == 1 && entryNode == "local" && port > 0 {
		e.removeFirewallByNoteOrPort(id, proto, port)
	}
	return e.Reconcile()
}

// resolveTarget rewrites cross-node targets to use WireGuard overlay IP when enabled, falling back to node public_ip.
func (e *Engine) resolveTarget(r Rule) string {
	if r.TargetNodeID == "" || r.TargetNodeID == "local" || r.TargetNodeID == r.EntryNodeID {
		return r.TargetAddr
	}
	port := ""
	if r.TargetPort > 0 {
		port = fmt.Sprintf("%d", r.TargetPort)
	} else if _, pstr, err := net.SplitHostPort(r.TargetAddr); err == nil {
		port = pstr
	} else {
		port = r.TargetAddr
	}

	var wgEnabled int
	_ = e.st.DB.QueryRow(`SELECT enabled FROM wg_networks LIMIT 1`).Scan(&wgEnabled)
	if wgEnabled == 1 {
		var wgIP string
		if err := e.st.DB.QueryRow(`SELECT overlay_ip FROM wg_peers WHERE node_id = ? AND enabled = 1`, r.TargetNodeID).Scan(&wgIP); err == nil && wgIP != "" {
			return net.JoinHostPort(wgIP, port)
		}
	}
	var pubIP string
	if err := e.st.DB.QueryRow(`SELECT public_ip FROM nodes WHERE id = ?`, r.TargetNodeID).Scan(&pubIP); err == nil && pubIP != "" {
		return net.JoinHostPort(pubIP, port)
	}
	return r.TargetAddr
}

func makeListenerSig(proto, bindAddr string, port int, target string) string {
	return fmt.Sprintf("%s|%s:%d->%s", strings.ToUpper(proto), strings.TrimSpace(bindAddr), port, strings.TrimSpace(target))
}

func (e *Engine) Reconcile() error {
	rules, err := e.List()
	if err != nil {
		return err
	}
	e.mu.Lock()
	nextActive := make(map[string][]*activeListener)
	wanted := make(map[string]bool)

	type statusUpd struct {
		id, status, errMsg string
	}
	var upds []statusUpd

	for _, r := range rules {
		if r.EntryNodeID != "local" {
			continue
		}
		if !r.Enabled {
			upds = append(upds, statusUpd{id: r.ID, status: "stopped", errMsg: ""})
			continue
		}
		target := e.resolveTarget(r)
		protoUpper := strings.ToUpper(r.Protocol)
		if protoUpper == "" {
			protoUpper = "TCP+UDP"
		}
		wanted[r.ID] = true

		// Reuse existing listeners whose protocol/bind/port/target signature hasn't changed
		existing := make(map[string]*activeListener)
		for _, l := range e.active[r.ID] {
			existing[l.sig] = l
		}

		var kept []*activeListener
		var firstErr string
		for _, subProto := range []string{"TCP", "UDP"} {
			if !strings.Contains(protoUpper, subProto) {
				continue
			}
			sig := makeListenerSig(subProto, r.BindAddr, r.ListenPort, target)
			if l, ok := existing[sig]; ok {
				kept = append(kept, l)
				delete(existing, sig)
				continue
			}
			var l *activeListener
			var lerr error
			if subProto == "TCP" {
				l, lerr = startTCPForwardBind(r.BindAddr, r.ListenPort, target)
			} else {
				l, lerr = startUDPForwardBind(r.BindAddr, r.ListenPort, target)
			}
			if lerr == nil {
				l.sig = sig
				kept = append(kept, l)
			} else if firstErr == "" {
				firstErr = lerr.Error()
			}
		}
		for _, stale := range existing {
			stale.close()
		}
		if len(kept) > 0 {
			nextActive[r.ID] = kept
		}
		if firstErr != "" {
			st := "error"
			if len(kept) > 0 {
				st = "partial"
			}
			upds = append(upds, statusUpd{id: r.ID, status: st, errMsg: firstErr})
		} else {
			upds = append(upds, statusUpd{id: r.ID, status: "active", errMsg: ""})
		}
	}
	for id, list := range e.active {
		if !wanted[id] {
			for _, l := range list {
				l.close()
			}
		}
	}
	e.active = nextActive
	e.mu.Unlock()

	for _, u := range upds {
		_, _ = e.st.DB.Exec(`UPDATE forward_rules SET runtime_status=?, runtime_error=? WHERE id=?`, u.status, u.errMsg, u.id)
	}
	return nil
}

// ApplySyncedRules reconciles master-pushed rules on a panel-agent (diff-based) and persists them across restarts.
func (e *Engine) ApplySyncedRules(rules []SyncedRule) SyncResult {
	res := SyncResult{
		Statuses: make(map[string]string),
		Errors:   make(map[string]string),
		Stats:    e.CollectSyncedStats(),
	}
	if e.st != nil {
		b, _ := json.Marshal(rules)
		_ = e.st.SetSetting(agentSyncedSettingKey, string(b), false)
	}

	e.mu.Lock()
	nextSynced := make(map[string][]*activeListener)
	wanted := make(map[string]bool)
	desiredFW := make(map[string]SyncedRule)

	for _, r := range rules {
		if !r.Enabled {
			res.Statuses[r.ID] = "stopped"
			continue
		}
		wanted[r.ID] = true
		protoUpper := strings.ToUpper(r.Protocol)
		if protoUpper == "" {
			protoUpper = "TCP+UDP"
		}
		existing := make(map[string]*activeListener)
		for _, l := range e.syncedActive[r.ID] {
			existing[l.sig] = l
		}
		var kept []*activeListener
		var firstErr string
		for _, subProto := range []string{"TCP", "UDP"} {
			if !strings.Contains(protoUpper, subProto) {
				continue
			}
			sig := makeListenerSig(subProto, r.BindAddr, r.ListenPort, r.TargetAddr)
			if l, ok := existing[sig]; ok {
				kept = append(kept, l)
				delete(existing, sig)
				continue
			}
			var l *activeListener
			var lerr error
			if subProto == "TCP" {
				l, lerr = startTCPForwardBind(r.BindAddr, r.ListenPort, r.TargetAddr)
			} else {
				l, lerr = startUDPForwardBind(r.BindAddr, r.ListenPort, r.TargetAddr)
			}
			if lerr == nil {
				l.sig = sig
				kept = append(kept, l)
			} else if firstErr == "" {
				firstErr = lerr.Error()
			}
		}
		for _, stale := range existing {
			stale.close()
		}
		if len(kept) > 0 {
			nextSynced[r.ID] = kept
		}
		if firstErr != "" {
			res.Statuses[r.ID] = "error"
			res.Errors[r.ID] = firstErr
		} else {
			res.Statuses[r.ID] = "active"
		}
		if len(kept) > 0 && r.AutoFirewall && r.BindAddr == "" {
			desiredFW["forward:"+r.ID] = r
		}
	}
	for id, list := range e.syncedActive {
		if !wanted[id] {
			for _, l := range list {
				l.close()
			}
		}
	}
	e.syncedActive = nextSynced
	e.mu.Unlock()

	if e.prov != nil {
		if _, on, fwRules, ferr := e.prov.FirewallStatus(); ferr == nil && on {
			present := make(map[string]bool)
			for _, fr := range fwRules {
				if strings.HasPrefix(fr.Note, "forward:") {
					if _, keep := desiredFW[fr.Note]; !keep {
						_ = e.prov.FirewallDeleteRule(fr.ID)
					} else {
						present[fr.Note] = true
					}
				}
			}
			for note, r := range desiredFW {
				if !present[note] {
					_ = e.prov.FirewallAddRule("ACCEPT", r.Protocol, fmt.Sprintf("%d", r.ListenPort), "0.0.0.0/0", note)
				}
			}
		}
	}
	return res
}

type countWriter struct {
	w       io.Writer
	counter *atomic.Int64
}

func (cw *countWriter) Write(p []byte) (int, error) {
	n, err := cw.w.Write(p)
	if n > 0 {
		cw.counter.Add(int64(n))
	}
	return n, err
}

func closeWriteConn(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
		return
	}
	_ = c.Close()
}

func startTCPForwardBind(bindAddr string, listenPort int, target string) (*activeListener, error) {
	addr := fmt.Sprintf(":%d", listenPort)
	if strings.TrimSpace(bindAddr) != "" {
		addr = net.JoinHostPort(strings.TrimSpace(bindAddr), fmt.Sprintf("%d", listenPort))
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	al := &activeListener{stopCh: make(chan struct{}), tcpLn: ln, port: listenPort}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(src net.Conn) {
				defer src.Close()
				dst, err := net.DialTimeout("tcp", target, 5*time.Second)
				if err != nil {
					return
				}
				defer dst.Close()
				var wg sync.WaitGroup
				wg.Add(1)
				go func() {
					defer wg.Done()
					_, _ = io.Copy(&countWriter{w: dst, counter: &al.rx}, src)
					closeWriteConn(dst)
				}()
				_, _ = io.Copy(&countWriter{w: src, counter: &al.tx}, dst)
				closeWriteConn(src)
				wg.Wait()
			}(c)
		}
	}()
	return al, nil
}

type udpSession struct {
	up       *net.UDPConn
	lastSeen atomic.Int64
}

func startUDPForwardBind(bindAddr string, listenPort int, target string) (*activeListener, error) {
	addr := fmt.Sprintf(":%d", listenPort)
	if strings.TrimSpace(bindAddr) != "" {
		addr = net.JoinHostPort(strings.TrimSpace(bindAddr), fmt.Sprintf("%d", listenPort))
	}
	laddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	if _, err := net.ResolveUDPAddr("udp", target); err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp", laddr)
	if err != nil {
		return nil, err
	}
	al := &activeListener{stopCh: make(chan struct{}), udpConn: conn, port: listenPort}

	var mu sync.Mutex
	sessions := make(map[string]*udpSession)

	go func() {
		<-al.stopCh
		mu.Lock()
		for k, s := range sessions {
			_ = s.up.Close()
			delete(sessions, k)
		}
		mu.Unlock()
	}()

	go func() {
		buf := make([]byte, 65535)
		const maxUDPSessions = 4096
		for {
			n, clientAddr, err := conn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			al.rx.Add(int64(n))
			key := clientAddr.String()
			nowSec := time.Now().Unix()

			mu.Lock()
			sess, ok := sessions[key]
			if !ok {
				if len(sessions) >= maxUDPSessions {
					var oldestK string
					var oldestT int64 = nowSec + 1
					for k, s := range sessions {
						if t := s.lastSeen.Load(); t < oldestT {
							oldestT = t
							oldestK = k
						}
					}
					if oldestK != "" {
						_ = sessions[oldestK].up.Close()
						delete(sessions, oldestK)
					}
				}
				raddr, rerr := net.ResolveUDPAddr("udp", target)
				if rerr != nil {
					mu.Unlock()
					continue
				}
				up, derr := net.DialUDP("udp", nil, raddr)
				if derr != nil {
					mu.Unlock()
					continue
				}
				sess = &udpSession{up: up}
				sess.lastSeen.Store(nowSec)
				sessions[key] = sess
				go func(cAddr *net.UDPAddr, s *udpSession, k string) {
					rbuf := make([]byte, 65535)
					for {
						_ = s.up.SetReadDeadline(time.Now().Add(60 * time.Second))
						rn, rerr := s.up.Read(rbuf)
						if rerr != nil {
							mu.Lock()
							if cur, exists := sessions[k]; exists && cur == s {
								delete(sessions, k)
							}
							mu.Unlock()
							_ = s.up.Close()
							return
						}
						s.lastSeen.Store(time.Now().Unix())
						al.tx.Add(int64(rn))
						_, _ = conn.WriteToUDP(rbuf[:rn], cAddr)
					}
				}(clientAddr, sess, key)
			}
			sess.lastSeen.Store(nowSec)
			_ = sess.up.SetReadDeadline(time.Now().Add(60 * time.Second))
			mu.Unlock()
			_, _ = sess.up.Write(buf[:n])
		}
	}()
	return al, nil
}
