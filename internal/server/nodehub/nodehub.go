package nodehub

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gorilla/websocket"

	"panel/internal/auth"
	"panel/internal/store"
	"panel/internal/vault"
)

var (
	ErrNodeNotFound   = errors.New("node not found")
	ErrNodeNameExists = errors.New("node name already exists")
)

type NodeMetricSnapshot struct {
	NodeID    string    `json:"node_id"`
	NodeName  string    `json:"node_name,omitempty"`
	CPUPct    float64   `json:"cpu_pct"`
	MemPct    float64   `json:"mem_pct"`
	DiskPct   float64   `json:"disk_pct"`
	Load1     float64   `json:"load1"`
	NetRxBps  int64     `json:"net_rx_bps"`
	NetTxBps  int64     `json:"net_tx_bps"`
	UpdatedAt time.Time `json:"-"`
}

type NodeInfo struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	IsLocal       bool     `json:"is_local"`
	PublicIP      string   `json:"public_ip"`
	RegionMode    string   `json:"region_mode"`
	OS            string   `json:"os"`
	Arch          string   `json:"arch"`
	KernelVersion string   `json:"kernel_version"`
	AgentVersion  string   `json:"agent_version"`
	Status        string   `json:"status"`
	LatencyMs     int      `json:"latency_ms"`
	Tags          []string `json:"tags"`
	LastSeenAt    int64    `json:"last_seen_at"`
	CountryCode   string   `json:"country_code,omitempty"`
	CountryName   string   `json:"country_name,omitempty"`
}

type UpdateNodeReq struct {
	Name       *string   `json:"name"`
	PublicIP   *string   `json:"public_ip"`
	RegionMode *string   `json:"region_mode"`
	Tags       *[]string `json:"tags"`
}

type RPCRequest struct {
	Type      string            `json:"type,omitempty"` // "" | "rpc" | "stream_open" | "stream_data" | "stream_eof" | "stream_resize" | "stream_close" | "rotate_secret"
	ReqID     string            `json:"req_id,omitempty"`
	Method    string            `json:"method,omitempty"`
	Path      string            `json:"path,omitempty"`
	Headers   map[string]string `json:"headers,omitempty"`
	Body      json.RawMessage   `json:"body,omitempty"`
	BodyB64   string            `json:"body_b64,omitempty"`
	TimeoutMs int               `json:"timeout_ms,omitempty"`
	StreamID  string            `json:"stream_id,omitempty"`
	Kind      string            `json:"kind,omitempty"`
	Target    string            `json:"target,omitempty"`
	DataB64   string            `json:"data_b64,omitempty"`
	Cols      int               `json:"cols,omitempty"`
	Rows      int               `json:"rows,omitempty"`
}

type RPCResponse struct {
	Type     string            `json:"type,omitempty"` // "" | "rpc" | "stream_data" | "stream_close"
	ReqID    string            `json:"req_id,omitempty"`
	Kind     string            `json:"kind,omitempty"` // "" | "http_head"
	Status   int               `json:"status,omitempty"`
	Headers  map[string]string `json:"headers,omitempty"`
	Body     json.RawMessage   `json:"body,omitempty"`
	BodyB64  string            `json:"body_b64,omitempty"`
	Error    string            `json:"error,omitempty"`
	StreamID string            `json:"stream_id,omitempty"`
	DataB64  string            `json:"data_b64,omitempty"`
}

type AgentStream struct {
	id        string
	ac        *agentConn
	recvCh    chan []byte
	headCh    chan RPCResponse
	closeOnce sync.Once
	closedCh  chan struct{}
}

func (s *AgentStream) Recv() <-chan []byte {
	return s.recvCh
}

func (s *AgentStream) Head() <-chan RPCResponse {
	return s.headCh
}

func (s *AgentStream) Done() <-chan struct{} {
	return s.closedCh
}

func (s *AgentStream) Send(data []byte) error {
	select {
	case <-s.closedCh:
		return errors.New("stream closed")
	default:
	}
	return s.ac.writeJSON(RPCRequest{
		Type:     "stream_data",
		StreamID: s.id,
		DataB64:  base64.StdEncoding.EncodeToString(data),
	})
}

func (s *AgentStream) SendEOF() error {
	select {
	case <-s.closedCh:
		return errors.New("stream closed")
	default:
	}
	return s.ac.writeJSON(RPCRequest{
		Type:     "stream_eof",
		StreamID: s.id,
	})
}

func (s *AgentStream) Resize(cols, rows int) error {
	select {
	case <-s.closedCh:
		return errors.New("stream closed")
	default:
	}
	return s.ac.writeJSON(RPCRequest{
		Type:     "stream_resize",
		StreamID: s.id,
		Cols:     cols,
		Rows:     rows,
	})
}

func (s *AgentStream) closeLocal() {
	s.closeOnce.Do(func() {
		close(s.closedCh)
		close(s.recvCh)
		close(s.headCh)
	})
}

func (s *AgentStream) Close() error {
	s.ac.mu.Lock()
	delete(s.ac.streams, s.id)
	s.ac.mu.Unlock()
	_ = s.ac.writeJSON(RPCRequest{Type: "stream_close", StreamID: s.id})
	s.closeLocal()
	return nil
}

type agentConn struct {
	nodeID    string
	ws        *websocket.Conn
	wmu       sync.Mutex
	mu        sync.Mutex
	wait      map[string]chan RPCResponse
	streams   map[string]*AgentStream
	closed    chan struct{}
	closeOnce sync.Once
	pingSent  time.Time
}

func (ac *agentConn) markClosed() {
	ac.closeOnce.Do(func() {
		close(ac.closed)
	})
}

func (ac *agentConn) writeJSON(v any) error {
	ac.wmu.Lock()
	defer ac.wmu.Unlock()
	_ = ac.ws.SetWriteDeadline(time.Now().Add(15 * time.Second))
	return ac.ws.WriteJSON(v)
}

func (ac *agentConn) writeControlPing() error {
	ac.wmu.Lock()
	defer ac.wmu.Unlock()
	ac.pingSent = time.Now()
	return ac.ws.WriteControl(websocket.PingMessage, []byte("p"), time.Now().Add(10*time.Second))
}

type Hub struct {
	st        *store.Store
	mu        sync.RWMutex
	conns     map[string]*agentConn
	stats     map[string]NodeMetricSnapshot
	up        websocket.Upgrader
	onConnect func(nodeID string)
}

func (h *Hub) SetOnAgentConnected(fn func(nodeID string)) {
	h.mu.Lock()
	h.onConnect = fn
	h.mu.Unlock()
}

func NewHub(st *store.Store) *Hub {
	return &Hub{
		st:    st,
		conns: make(map[string]*agentConn),
		stats: make(map[string]NodeMetricSnapshot),
		up: websocket.Upgrader{
			CheckOrigin: auth.CheckSameOrigin,
		},
	}
}

// Close closes all active agent WebSocket connections cleanly.
func (h *Hub) Close() {
	h.mu.Lock()
	conns := make([]*agentConn, 0, len(h.conns))
	for id, ac := range h.conns {
		conns = append(conns, ac)
		delete(h.conns, id)
		delete(h.stats, id)
	}
	h.mu.Unlock()
	for _, ac := range conns {
		ac.markClosed()
		_ = ac.ws.Close()
	}
}

// NodeStats returns recently reported metrics from connected remote agents.
func (h *Hub) NodeStats() []NodeMetricSnapshot {
	names := make(map[string]string)
	if rows, err := h.st.DB.Query(`SELECT id, name FROM nodes WHERE is_local=0`); err == nil {
		defer rows.Close()
		for rows.Next() {
			var id, nm string
			if rows.Scan(&id, &nm) == nil {
				names[id] = nm
			}
		}
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make([]NodeMetricSnapshot, 0, len(h.stats))
	for id, st := range h.stats {
		if time.Since(st.UpdatedAt) >= 3*time.Minute {
			continue
		}
		if nm := names[id]; nm != "" {
			st.NodeName = nm
		}
		out = append(out, st)
	}
	return out
}

func parseTagsJSON(raw string) []string {
	var tags []string
	if strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &tags)
	}
	if tags == nil {
		tags = []string{}
	}
	return tags
}

func (h *Hub) ListNodes() ([]NodeInfo, error) {
	rows, err := h.st.DB.Query(`SELECT id, name, is_local, public_ip, region_mode, os, arch, kernel_version, agent_version, status, latency_ms, tags_json, last_seen_at FROM nodes ORDER BY is_local DESC, created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []NodeInfo
	for rows.Next() {
		var n NodeInfo
		var loc int
		var tagsRaw string
		if rows.Scan(&n.ID, &n.Name, &loc, &n.PublicIP, &n.RegionMode, &n.OS, &n.Arch, &n.KernelVersion, &n.AgentVersion, &n.Status, &n.LatencyMs, &tagsRaw, &n.LastSeenAt) == nil {
			n.IsLocal = loc == 1
			n.Tags = parseTagsJSON(tagsRaw)
			out = append(out, n)
		}
	}
	return out, nil
}

func (h *Hub) GetNode(id string) (NodeInfo, error) {
	var n NodeInfo
	var loc int
	var tagsRaw string
	err := h.st.DB.QueryRow(`SELECT id, name, is_local, public_ip, region_mode, os, arch, kernel_version, agent_version, status, latency_ms, tags_json, last_seen_at FROM nodes WHERE id=?`, id).
		Scan(&n.ID, &n.Name, &loc, &n.PublicIP, &n.RegionMode, &n.OS, &n.Arch, &n.KernelVersion, &n.AgentVersion, &n.Status, &n.LatencyMs, &tagsRaw, &n.LastSeenAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return NodeInfo{}, ErrNodeNotFound
		}
		return NodeInfo{}, err
	}
	n.IsLocal = loc == 1
	n.Tags = parseTagsJSON(tagsRaw)
	return n, nil
}

func validateNodeName(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", errors.New("node name cannot be empty")
	}
	if utf8.RuneCountInString(name) > 64 {
		return "", errors.New("node name must be 64 characters or fewer")
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return "", errors.New("node name contains invalid control characters")
		}
	}
	return name, nil
}

func (h *Hub) RenameNode(id, name string) (NodeInfo, error) {
	return h.UpdateNodeMeta(id, UpdateNodeReq{Name: &name})
}

func (h *Hub) UpdateNodeMeta(id string, req UpdateNodeReq) (NodeInfo, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return NodeInfo{}, ErrNodeNotFound
	}
	if req.Name == nil && req.PublicIP == nil && req.RegionMode == nil && req.Tags == nil {
		return NodeInfo{}, errors.New("no node fields to update")
	}
	cur, err := h.GetNode(id)
	if err != nil {
		return NodeInfo{}, err
	}
	nextName := cur.Name
	if req.Name != nil {
		valid, verr := validateNodeName(*req.Name)
		if verr != nil {
			return NodeInfo{}, verr
		}
		nextName = valid
	}
	nextIP := cur.PublicIP
	if req.PublicIP != nil {
		nextIP = strings.TrimSpace(*req.PublicIP)
	}
	nextRegion := cur.RegionMode
	if req.RegionMode != nil {
		rm := strings.ToLower(strings.TrimSpace(*req.RegionMode))
		switch rm {
		case "", "inherit":
			nextRegion = "inherit"
		case "global", "cn":
			nextRegion = rm
		default:
			return NodeInfo{}, errors.New("invalid region_mode (expected inherit|global|cn)")
		}
	}
	nextTags := cur.Tags
	if req.Tags != nil {
		seen := make(map[string]bool)
		cleaned := make([]string, 0, len(*req.Tags))
		for _, tg := range *req.Tags {
			tg = strings.TrimSpace(tg)
			if tg == "" || seen[tg] {
				continue
			}
			seen[tg] = true
			cleaned = append(cleaned, tg)
		}
		nextTags = cleaned
	}
	tagsBytes, _ := json.Marshal(nextTags)
	res, err := h.st.DB.Exec(`UPDATE nodes SET name=?, public_ip=?, region_mode=?, tags_json=?, updated_at=? WHERE id=?`,
		nextName, nextIP, nextRegion, string(tagsBytes), time.Now().Unix(), id)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return NodeInfo{}, ErrNodeNameExists
		}
		return NodeInfo{}, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return NodeInfo{}, err
	}
	if affected == 0 {
		return NodeInfo{}, ErrNodeNotFound
	}
	return h.GetNode(id)
}

func (h *Hub) CreatePendingNode(name, publicIP string) (id, enrollToken string, err error) {
	id = "node_" + vault.RandomHex(6)
	enrollToken = "enr_" + vault.RandomHex(16)
	now := time.Now().Unix()
	_, err = h.st.DB.Exec(`INSERT INTO nodes(id, name, is_local, public_ip, enroll_token_hash, status, created_at, updated_at)
		VALUES (?, ?, 0, ?, ?, 'pending', ?, ?)`,
		id, name, publicIP, vault.SHA256Hex(enrollToken), now, now)
	return id, enrollToken, err
}

// RotateNodeToken generates a fresh enrollment token for an existing remote node and disconnects any active socket.
func (h *Hub) RotateNodeToken(id string) (string, error) {
	if id == "" || id == "local" {
		return "", errors.New("cannot rotate token for local node")
	}
	newTok := "enr_" + vault.RandomHex(16)
	res, err := h.st.DB.Exec(`UPDATE nodes SET enroll_token_hash=?, agent_secret_hash='', updated_at=? WHERE id=? AND is_local=0`,
		vault.SHA256Hex(newTok), time.Now().Unix(), id)
	if err != nil {
		return "", err
	}
	aff, _ := res.RowsAffected()
	if aff == 0 {
		return "", ErrNodeNotFound
	}
	h.mu.Lock()
	if ac, ok := h.conns[id]; ok {
		ac.markClosed()
		_ = ac.ws.Close()
		delete(h.conns, id)
	}
	h.mu.Unlock()
	return newTok, nil
}

func (h *Hub) DeleteNode(id string) error {
	if id == "local" {
		return errors.New("cannot delete local master node")
	}
	h.mu.Lock()
	if ac, ok := h.conns[id]; ok {
		ac.markClosed()
		_ = ac.ws.Close()
		delete(h.conns, id)
	}
	h.mu.Unlock()
	_, _ = h.st.DB.Exec(`UPDATE wg_networks SET hub_node_id='local', updated_at=? WHERE hub_node_id=?`, time.Now().Unix(), id)
	_, err := h.st.DB.Exec(`DELETE FROM nodes WHERE id=?`, id)
	return err
}

// VerifyNodeToken verifies that a remote node enroll token or rotated agent secret matches the stored hash.
func (h *Hub) VerifyNodeToken(nodeID, token string) (string, bool) {
	token = strings.TrimSpace(token)
	nodeID = strings.TrimSpace(nodeID)
	if token == "" {
		return "", false
	}
	tokHash := vault.SHA256Hex(token)
	var dbNodeID string
	var err error
	if nodeID != "" {
		err = h.st.DB.QueryRow(
			`SELECT id FROM nodes WHERE ((enroll_token_hash=? AND enroll_token_hash!='') OR (COALESCE(agent_secret_hash,'')=? AND COALESCE(agent_secret_hash,'')!='')) AND id=? AND is_local=0`,
			tokHash, tokHash, nodeID,
		).Scan(&dbNodeID)
	} else {
		err = h.st.DB.QueryRow(
			`SELECT id FROM nodes WHERE ((enroll_token_hash=? AND enroll_token_hash!='') OR (COALESCE(agent_secret_hash,'')=? AND COALESCE(agent_secret_hash,'')!='')) AND is_local=0`,
			tokHash, tokHash,
		).Scan(&dbNodeID)
	}
	if err != nil || dbNodeID == "" {
		return "", false
	}
	return dbNodeID, true
}

func (h *Hub) HandleAgentWS(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimSpace(r.Header.Get("X-Enroll-Token"))
	if token == "" {
		token = strings.TrimSpace(r.URL.Query().Get("token"))
	}
	nodeID := strings.TrimSpace(r.URL.Query().Get("node_id"))
	if token == "" {
		http.Error(w, "missing token", http.StatusUnauthorized)
		return
	}
	dbNodeID, ok := h.VerifyNodeToken(nodeID, token)
	if !ok {
		http.Error(w, "invalid node token", http.StatusUnauthorized)
		return
	}

	ws, err := h.up.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	ws.SetReadLimit(64 << 20)
	_ = ws.SetReadDeadline(time.Now().Add(45 * time.Second))

	ac := &agentConn{
		nodeID:  dbNodeID,
		ws:      ws,
		wait:    make(map[string]chan RPCResponse),
		streams: make(map[string]*AgentStream),
		closed:  make(chan struct{}),
	}
	ws.SetPongHandler(func(string) error {
		_ = ws.SetReadDeadline(time.Now().Add(45 * time.Second))
		ac.wmu.Lock()
		sent := ac.pingSent
		ac.wmu.Unlock()
		if !sent.IsZero() {
			rtt := int(time.Since(sent).Milliseconds())
			if rtt < 1 {
				rtt = 1
			}
			_, _ = h.st.DB.Exec(`UPDATE nodes SET latency_ms=?, last_seen_at=? WHERE id=?`, rtt, time.Now().Unix(), dbNodeID)
		}
		return nil
	})
	ws.SetPingHandler(func(appData string) error {
		_ = ws.SetReadDeadline(time.Now().Add(45 * time.Second))
		ac.wmu.Lock()
		defer ac.wmu.Unlock()
		return ws.WriteControl(websocket.PongMessage, []byte(appData), time.Now().Add(10*time.Second))
	})

	h.mu.Lock()
	if old, ok := h.conns[dbNodeID]; ok {
		old.markClosed()
		_ = old.ws.Close()
	}
	h.conns[dbNodeID] = ac
	h.mu.Unlock()

	now := time.Now().Unix()
	osName := r.URL.Query().Get("os")
	arch := r.URL.Query().Get("arch")
	ver := r.URL.Query().Get("version")
	_, _ = h.st.DB.Exec(`UPDATE nodes SET status='online', os=COALESCE(NULLIF(?,''),os), arch=COALESCE(NULLIF(?,''),arch), agent_version=COALESCE(NULLIF(?,''),agent_version), last_seen_at=?, updated_at=? WHERE id=?`,
		osName, arch, ver, now, now, dbNodeID)

	// Optional one-time secret rotation when agent advertises cap=rotate and still uses enroll token
	var pendingRotatedSecret string
	if r.URL.Query().Get("cap") == "rotate" && strings.HasPrefix(token, "enr_") {
		var enrHash string
		if h.st.DB.QueryRow(`SELECT COALESCE(enroll_token_hash,'') FROM nodes WHERE id=?`, dbNodeID).Scan(&enrHash) == nil && enrHash == vault.SHA256Hex(token) {
			pendingRotatedSecret = "agt_" + vault.RandomHex(24)
			_ = ac.writeJSON(RPCRequest{
				Type:    "rotate_secret",
				ReqID:   "rot_" + vault.RandomHex(6),
				DataB64: base64.StdEncoding.EncodeToString([]byte(pendingRotatedSecret)),
			})
		}
	}

	h.mu.RLock()
	onConn := h.onConnect
	h.mu.RUnlock()
	if onConn != nil {
		nid := dbNodeID
		go func() {
			time.Sleep(300 * time.Millisecond)
			onConn(nid)
		}()
	}

	// Periodic ping keepalive
	go func() {
		t := time.NewTicker(20 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ac.closed:
				return
			case <-t.C:
				if err := ac.writeControlPing(); err != nil {
					return
				}
			}
		}
	}()

	defer func() {
		ac.markClosed()
		ac.mu.Lock()
		for id, ch := range ac.wait {
			delete(ac.wait, id)
			close(ch)
		}
		for id, st := range ac.streams {
			delete(ac.streams, id)
			st.closeLocal()
		}
		ac.mu.Unlock()

		h.mu.Lock()
		if cur, ok := h.conns[dbNodeID]; ok && cur == ac {
			delete(h.conns, dbNodeID)
			delete(h.stats, dbNodeID)
			_, _ = h.st.DB.Exec(`UPDATE nodes SET status='offline', updated_at=? WHERE id=?`, time.Now().Unix(), dbNodeID)
		}
		h.mu.Unlock()
		_ = ws.Close()
	}()

	for {
		var resp RPCResponse
		if err := ws.ReadJSON(&resp); err != nil {
			return
		}
		_ = ws.SetReadDeadline(time.Now().Add(45 * time.Second))

		if resp.ReqID == "rotate_ack" && resp.Status == 200 && pendingRotatedSecret != "" {
			_, _ = h.st.DB.Exec(`UPDATE nodes SET agent_secret_hash=?, enroll_token_hash='', updated_at=? WHERE id=?`,
				vault.SHA256Hex(pendingRotatedSecret), time.Now().Unix(), dbNodeID)
			pendingRotatedSecret = ""
			continue
		}
		if resp.ReqID == "heartbeat" {
			_, _ = h.st.DB.Exec(`UPDATE nodes SET status='online', last_seen_at=? WHERE id=?`, time.Now().Unix(), dbNodeID)
			if len(resp.Body) > 0 {
				var snap NodeMetricSnapshot
				if json.Unmarshal(resp.Body, &snap) == nil {
					snap.NodeID = dbNodeID
					snap.UpdatedAt = time.Now()
					h.mu.Lock()
					h.stats[dbNodeID] = snap
					h.mu.Unlock()
				}
			}
			continue
		}
		if resp.Type == "stream_data" || resp.Type == "stream_close" {
			ac.mu.Lock()
			st, ok := ac.streams[resp.StreamID]
			if resp.Type == "stream_close" && ok {
				delete(ac.streams, resp.StreamID)
			}
			ac.mu.Unlock()
			if !ok {
				continue
			}
			if resp.Type == "stream_data" && resp.Kind == "http_head" {
				func() {
					defer func() { _ = recover() }()
					select {
					case st.headCh <- resp:
					case <-st.closedCh:
					default:
					}
				}()
				continue
			}
			if resp.Type == "stream_data" && resp.DataB64 != "" {
				if raw, derr := base64.StdEncoding.DecodeString(resp.DataB64); derr == nil && len(raw) > 0 {
					func() {
						defer func() { _ = recover() }()
						select {
						case st.recvCh <- raw:
						case <-st.closedCh:
						case <-time.After(15 * time.Second):
						}
					}()
				}
			} else if resp.Type == "stream_close" {
				st.closeLocal()
			}
			continue
		}

		if len(resp.Body) == 0 && resp.BodyB64 != "" {
			if raw, derr := base64.StdEncoding.DecodeString(resp.BodyB64); derr == nil {
				resp.Body = raw
			}
		}

		ac.mu.Lock()
		ch, ok := ac.wait[resp.ReqID]
		if ok {
			delete(ac.wait, resp.ReqID)
		}
		ac.mu.Unlock()
		if ok {
			ch <- resp
		}
	}
}

// Forward performs a remote agent RPC with the default 25s timeout.
func (h *Hub) Forward(nodeID, method, path string, body []byte) (RPCResponse, error) {
	return h.ForwardWithOptions(context.Background(), nodeID, method, path, nil, body, 25*time.Second)
}

// ForwardWithOptions performs a remote agent RPC forwarding headers, binary-safe bodies, and a custom timeout.
func (h *Hub) ForwardWithOptions(ctx context.Context, nodeID, method, path string, headers map[string]string, body []byte, timeout time.Duration) (RPCResponse, error) {
	if timeout <= 0 {
		timeout = 25 * time.Second
	}
	h.mu.RLock()
	ac, ok := h.conns[nodeID]
	h.mu.RUnlock()
	if !ok {
		return RPCResponse{}, fmt.Errorf("node %s is offline", nodeID)
	}
	reqID := "rpc_" + vault.RandomHex(8)
	ch := make(chan RPCResponse, 1)
	ac.mu.Lock()
	ac.wait[reqID] = ch
	ac.mu.Unlock()

	rpcReq := RPCRequest{
		ReqID:     reqID,
		Method:    method,
		Path:      path,
		Headers:   headers,
		TimeoutMs: int(timeout.Milliseconds()),
	}
	if len(body) > 0 {
		trimmed := strings.TrimSpace(string(body))
		isJSONHeader := headers != nil && strings.Contains(strings.ToLower(headers["Content-Type"]), "json")
		if (isJSONHeader || headers == nil || headers["Content-Type"] == "") && json.Valid(body) && (strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")) {
			rpcReq.Body = body
		} else {
			rpcReq.BodyB64 = base64.StdEncoding.EncodeToString(body)
		}
	}

	if err := ac.writeJSON(rpcReq); err != nil {
		ac.mu.Lock()
		delete(ac.wait, reqID)
		ac.mu.Unlock()
		return RPCResponse{}, err
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case resp, open := <-ch:
		if !open {
			return RPCResponse{}, errors.New("agent disconnected")
		}
		if resp.Error != "" && resp.Status == 0 {
			return resp, errors.New(resp.Error)
		}
		return resp, nil
	case <-ac.closed:
		ac.mu.Lock()
		delete(ac.wait, reqID)
		ac.mu.Unlock()
		return RPCResponse{}, errors.New("agent disconnected")
	case <-ctx.Done():
		ac.mu.Lock()
		delete(ac.wait, reqID)
		ac.mu.Unlock()
		return RPCResponse{}, ctx.Err()
	case <-timer.C:
		ac.mu.Lock()
		delete(ac.wait, reqID)
		ac.mu.Unlock()
		return RPCResponse{}, errors.New("agent RPC timeout")
	}
}

// OpenStream opens a multiplexed bidirectional stream (PTY, docker exec, docker logs) to a connected agent.
func (h *Hub) OpenStream(nodeID, kind, target string) (*AgentStream, error) {
	return h.openStreamReq(nodeID, RPCRequest{
		Type:   "stream_open",
		Kind:   kind,
		Target: target,
	})
}

// OpenHTTPStream opens a streaming binary HTTP tunnel over the agent WebSocket connection.
func (h *Hub) OpenHTTPStream(nodeID, method, path string, headers map[string]string) (*AgentStream, error) {
	return h.openStreamReq(nodeID, RPCRequest{
		Type:    "stream_open",
		Kind:    "http_stream",
		Method:  method,
		Path:    path,
		Headers: headers,
	})
}

func (h *Hub) openStreamReq(nodeID string, rq RPCRequest) (*AgentStream, error) {
	h.mu.RLock()
	ac, ok := h.conns[nodeID]
	h.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("node %s is offline", nodeID)
	}
	sid := "stm_" + vault.RandomHex(8)
	st := &AgentStream{
		id:       sid,
		ac:       ac,
		recvCh:   make(chan []byte, 64),
		headCh:   make(chan RPCResponse, 1),
		closedCh: make(chan struct{}),
	}
	rq.StreamID = sid
	ac.mu.Lock()
	ac.streams[sid] = st
	ac.mu.Unlock()

	if err := ac.writeJSON(rq); err != nil {
		ac.mu.Lock()
		delete(ac.streams, sid)
		ac.mu.Unlock()
		st.closeLocal()
		return nil, err
	}
	return st, nil
}
