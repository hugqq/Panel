package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"math/rand"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gorilla/websocket"

	"panel/internal/agentcore/docker"
	toolsmgr "panel/internal/agentcore/tools"
	"panel/internal/provider"
	"panel/internal/server/api"
	"panel/internal/server/nodehub"
	"panel/internal/store"
	"panel/internal/vault"
	"panel/internal/version"
)

func main() {
	masterURL := flag.String("master", os.Getenv("PANEL_MASTER_URL"), "Master WebSocket URL, e.g. wss://198.51.100.10:19999/ws/agent")
	token := flag.String("token", os.Getenv("PANEL_ENROLL_TOKEN"), "Node enroll token")
	nodeID := flag.String("node-id", os.Getenv("PANEL_NODE_ID"), "Assigned node ID")
	dataDir := flag.String("data", "./agent-data", "Agent state dir")
	tlsSHA256 := flag.String("tls-sha256", os.Getenv("PANEL_TLS_SHA256"), "Pinned master TLS leaf certificate SHA-256 hex")
	showVersion := flag.Bool("version", false, "Print agent version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println(version.Version)
		os.Exit(0)
	}

	if *masterURL == "" || *token == "" {
		log.Fatal("panel-agent requires --master and --token")
	}

	prov := provider.New(*dataDir)
	v, verr := vault.LoadOrInit(*dataDir)
	if verr != nil {
		log.Fatalf("agent vault init: %v", verr)
	}
	st, err := store.Open(*dataDir, v)
	if err != nil {
		log.Fatalf("agent store init: %v", err)
	}
	defer st.Close()

	sigCtx, stopSig := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSig()

	agentSrv := api.NewAgentServer(st, prov)
	defer agentSrv.Close()
	nqJobs := newNQAgentJobs()

	localMux := http.NewServeMux()
	localMux.Handle("/", agentSrv.AgentLocalRouter())
	localMux.HandleFunc("/api/v1/agent/config-sync", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			NetworkRegion string `json:"network_region"`
			OutboundProxy string `json:"outbound_proxy"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, 400, 40001, nil, err.Error())
			return
		}
		if req.NetworkRegion != "" {
			_ = st.SetSetting("network_region", req.NetworkRegion, false)
		}
		_ = st.SetSetting("outbound_proxy", req.OutboundProxy, req.OutboundProxy != "")
		writeJSON(w, 200, 0, nil, "ok")
	})

	localMux.HandleFunc("/api/v1/agent/nodequality/start", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			JobID  string `json:"job_id"`
			Script string `json:"script"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.JobID == "" || req.Script == "" {
			writeJSON(w, 400, 40001, nil, "job_id and script required")
			return
		}
		if err := nqJobs.start(req.JobID, req.Script); err != nil {
			writeJSON(w, 409, 40901, nil, err.Error())
			return
		}
		writeJSON(w, 200, 0, map[string]string{"job_id": req.JobID, "status": "running"}, "ok")
	})
	localMux.HandleFunc("/api/v1/agent/nodequality/status", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		cleanup := r.URL.Query().Get("cleanup") == "1"
		snap, ok := nqJobs.status(id, offset, cleanup)
		if !ok {
			writeJSON(w, 404, 40404, nil, "job not found")
			return
		}
		writeJSON(w, 200, 0, snap, "ok")
	})
	localMux.HandleFunc("/api/v1/agent/nodequality/cancel", func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		if !nqJobs.cancel(id) {
			writeJSON(w, 404, 40404, nil, "job not found")
			return
		}
		writeJSON(w, 200, 0, map[string]string{"job_id": id}, "ok")
	})

	u, err := url.Parse(*masterURL)
	if err != nil {
		log.Fatalf("invalid master url: %v", err)
	}
	isWSS := strings.EqualFold(u.Scheme, "wss")

	localMux.HandleFunc("/api/v1/agent/self-upgrade", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			URL       string `json:"url"`
			SHA256    string `json:"sha256"`
			TLSSHA256 string `json:"tls_sha256"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.URL == "" {
			writeJSON(w, 400, 40001, nil, "url required")
			return
		}
		if isWSS && !strings.HasPrefix(strings.ToLower(strings.TrimSpace(req.URL)), "https://") {
			writeJSON(w, 400, 40001, nil, "wss agent requires https upgrade URL")
			return
		}
		if req.SHA256 == "" {
			writeJSON(w, 400, 40001, nil, "sha256 is required for self-upgrade")
			return
		}
		dlU, dlErr := url.Parse(req.URL)
		if dlErr != nil || (dlU.Scheme != "http" && dlU.Scheme != "https") {
			writeJSON(w, 400, 40001, nil, "invalid upgrade URL")
			return
		}
		pin := strings.TrimSpace(req.TLSSHA256)
		if pin == "" && strings.EqualFold(dlU.Hostname(), u.Hostname()) {
			pin = strings.TrimSpace(*tlsSHA256)
		}
		var tlsCfg *tls.Config
		if pin != "" {
			tlsCfg = vault.NewPinnedTLSConfig(pin)
		} else {
			tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		httpClient := &http.Client{
			Timeout: 2 * time.Minute,
			Transport: &http.Transport{
				TLSClientConfig: tlsCfg,
			},
		}
		resp, err := httpClient.Get(req.URL)
		if err != nil {
			writeJSON(w, 400, 40001, nil, err.Error())
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode >= 400 {
			writeJSON(w, 400, 40001, nil, "upgrade download HTTP "+strconv.Itoa(resp.StatusCode))
			return
		}
		exe, _ := os.Executable()
		tmp := exe + ".new"
		f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
		if err != nil {
			writeJSON(w, 400, 40001, nil, err.Error())
			return
		}
		h := sha256.New()
		const maxUpgradeBytes = 256 << 20
		written, copyErr := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, maxUpgradeBytes+1))
		_ = f.Close()
		if copyErr != nil {
			_ = os.Remove(tmp)
			writeJSON(w, 400, 40001, nil, copyErr.Error())
			return
		}
		if written > maxUpgradeBytes {
			_ = os.Remove(tmp)
			writeJSON(w, 400, 40001, nil, "upgrade binary exceeds 256 MiB limit")
			return
		}
		if runtime.GOOS == "linux" {
			hdr := make([]byte, 4)
			if rf, rerr := os.Open(tmp); rerr == nil {
				_, _ = io.ReadFull(rf, hdr)
				_ = rf.Close()
			}
			if hdr[0] != 0x7f || hdr[1] != 'E' || hdr[2] != 'L' || hdr[3] != 'F' {
				_ = os.Remove(tmp)
				writeJSON(w, 400, 40001, nil, "downloaded upgrade is not a valid Linux ELF binary")
				return
			}
		}
		got := hex.EncodeToString(h.Sum(nil))
		if !strings.EqualFold(got, strings.TrimSpace(req.SHA256)) {
			_ = os.Remove(tmp)
			writeJSON(w, 400, 40001, nil, "sha256 mismatch")
			return
		}
		if runtime.GOOS == "linux" {
			vctx, vcancel := context.WithTimeout(context.Background(), 5*time.Second)
			verr := exec.CommandContext(vctx, tmp, "--version").Run()
			vcancel()
			if verr != nil {
				_ = os.Remove(tmp)
				writeJSON(w, 400, 40001, nil, "downloaded upgrade binary failed --version self-check")
				return
			}
		}
		_ = copySimpleFile(exe, exe+".bak")
		pendingPath := filepath.Join(*dataDir, "upgrade.pending")
		_ = os.WriteFile(pendingPath, []byte(fmt.Sprintf("%d\n", time.Now().Unix())), 0o600)
		if err := os.Rename(tmp, exe); err != nil {
			_ = os.Remove(tmp)
			_ = os.Remove(pendingPath)
			writeJSON(w, 400, 40001, nil, err.Error())
			return
		}
		writeJSON(w, 200, 0, map[string]string{"sha256": got}, "upgraded")
		go func() {
			time.Sleep(500 * time.Millisecond)
			stopSig()
		}()
	})

	secretFile := filepath.Join(*dataDir, "agent.secret")
	q := u.Query()
	q.Set("node_id", *nodeID)
	q.Set("os", runtime.GOOS)
	q.Set("arch", runtime.GOARCH)
	q.Set("version", version.Version)
	q.Set("cap", "rotate")
	u.RawQuery = q.Encode()

	dialer := websocket.Dialer{
		HandshakeTimeout: 12 * time.Second,
	}
	if isWSS {
		dialer.TLSClientConfig = vault.NewPinnedTLSConfig(*tlsSHA256)
	}

	pendingFile := filepath.Join(*dataDir, "upgrade.pending")
	exePath, _ := os.Executable()
	var verifyOnce sync.Once
	var rollbackTimer *time.Timer
	if exePath != "" {
		if _, perr := os.Stat(pendingFile); perr == nil {
			bakPath := exePath + ".bak"
			if _, berr := os.Stat(bakPath); berr == nil {
				rollbackTimer = time.AfterFunc(90*time.Second, func() {
					if rerr := os.Rename(bakPath, exePath); rerr == nil {
						_ = os.Remove(pendingFile)
						log.Printf("[agent] upgrade health-check timed out after 90s; rolled back to previous binary")
					} else {
						log.Printf("[agent] upgrade rollback rename failed: %v", rerr)
					}
					stopSig()
				})
			}
		}
	}
	onConnected := func() {
		verifyOnce.Do(func() {
			if rollbackTimer != nil {
				rollbackTimer.Stop()
				log.Printf("[agent] upgrade verified after successful master connection")
			}
			_ = os.Remove(pendingFile)
		})
	}

	backoff := 2 * time.Second
	for {
		if sigCtx.Err() != nil {
			return
		}
		authTok := *token
		if b, rerr := os.ReadFile(secretFile); rerr == nil {
			if s := strings.TrimSpace(string(b)); s != "" {
				authTok = s
			}
		}
		startConn := time.Now()
		err := runAgentLoop(sigCtx, u.String(), authTok, secretFile, dialer, localMux, prov, agentSrv.MetricsSnapshot, onConnected)
		if sigCtx.Err() != nil {
			return
		}
		if time.Since(startConn) > 30*time.Second {
			backoff = 2 * time.Second
		}
		jitter := time.Duration(rand.Intn(1000)) * time.Millisecond
		log.Printf("[agent] disconnected: %v, reconnecting in %s", err, backoff+jitter)
		select {
		case <-sigCtx.Done():
			return
		case <-time.After(backoff + jitter):
		}
		backoff *= 2
		if backoff > 60*time.Second {
			backoff = 60 * time.Second
		}
	}
}

func copySimpleFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	_ = out.Close()
	return err
}

type agentStreamHandle struct {
	writeFn  func([]byte) error
	eofFn    func() error
	resizeFn func(int, int) error
	closeFn  func()
}

type streamHTTPWriter struct {
	headers  http.Header
	code     int
	headSent bool
	sendHead func(int, http.Header) error
	sendBody func([]byte) error
}

func (w *streamHTTPWriter) Header() http.Header { return w.headers }
func (w *streamHTTPWriter) WriteHeader(c int) {
	if w.headSent {
		return
	}
	w.code = c
	w.headSent = true
	_ = w.sendHead(c, w.headers)
}
func (w *streamHTTPWriter) Write(p []byte) (int, error) {
	if !w.headSent {
		w.WriteHeader(http.StatusOK)
	}
	if len(p) == 0 {
		return 0, nil
	}
	const chunk = 256 * 1024
	total := 0
	for len(p) > 0 {
		n := len(p)
		if n > chunk {
			n = chunk
		}
		if err := w.sendBody(p[:n]); err != nil {
			return total, err
		}
		total += n
		p = p[n:]
	}
	return total, nil
}

func runAgentLoop(ctx context.Context, wsURL, authToken, secretFile string, dialer websocket.Dialer, handler http.Handler, prov provider.OSProvider, metricsFn func() nodehub.NodeMetricSnapshot, onConnected func()) error {
	hdr := http.Header{"X-Enroll-Token": []string{authToken}}
	conn, _, err := dialer.DialContext(ctx, wsURL, hdr)
	if err != nil {
		return err
	}
	defer conn.Close()
	if onConnected != nil {
		onConnected()
	}
	conn.SetReadLimit(64 << 20)
	_ = conn.SetReadDeadline(time.Now().Add(45 * time.Second))
	if parsed, perr := url.Parse(wsURL); perr == nil {
		log.Printf("[agent] connected to %s://%s%s", parsed.Scheme, parsed.Host, parsed.Path)
	}

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()

	var wmu sync.Mutex
	sendJSON := func(v any) error {
		wmu.Lock()
		defer wmu.Unlock()
		_ = conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
		return conn.WriteJSON(v)
	}
	conn.SetPingHandler(func(appData string) error {
		_ = conn.SetReadDeadline(time.Now().Add(45 * time.Second))
		wmu.Lock()
		defer wmu.Unlock()
		return conn.WriteControl(websocket.PongMessage, []byte(appData), time.Now().Add(10*time.Second))
	})
	conn.SetPongHandler(func(string) error {
		_ = conn.SetReadDeadline(time.Now().Add(45 * time.Second))
		return nil
	})

	var smu sync.Mutex
	streams := make(map[string]*agentStreamHandle)
	defer func() {
		smu.Lock()
		for id, h := range streams {
			delete(streams, id)
			if h.closeFn != nil {
				h.closeFn()
			}
		}
		smu.Unlock()
	}()

	closeStream := func(sid string) {
		smu.Lock()
		h, ok := streams[sid]
		if ok {
			delete(streams, sid)
		}
		smu.Unlock()
		if ok && h.closeFn != nil {
			h.closeFn()
		}
	}

	openStream := func(rq nodehub.RPCRequest) {
		sid := rq.StreamID
		sendData := func(b []byte) {
			if len(b) == 0 {
				return
			}
			_ = sendJSON(nodehub.RPCResponse{
				Type:     "stream_data",
				StreamID: sid,
				DataB64:  base64.StdEncoding.EncodeToString(b),
			})
		}
		sendClosed := func() {
			closeStream(sid)
			_ = sendJSON(nodehub.RPCResponse{Type: "stream_close", StreamID: sid})
		}

		switch rq.Kind {
		case "docker_logs":
			cleanID, verr := docker.ValidateContainerRef(rq.Target)
			if verr != nil {
				sendData([]byte("invalid container: " + verr.Error() + "\n"))
				sendClosed()
				return
			}
			ctx, cancel := context.WithCancel(context.Background())
			cmd := exec.CommandContext(ctx, "docker", "logs", "-f", "--tail", "200", cleanID)
			stdout, perr := cmd.StdoutPipe()
			if perr != nil {
				cancel()
				sendData([]byte("logs error: " + perr.Error() + "\n"))
				sendClosed()
				return
			}
			cmd.Stderr = cmd.Stdout
			if serr := cmd.Start(); serr != nil {
				cancel()
				sendData([]byte("logs error: " + serr.Error() + "\n"))
				sendClosed()
				return
			}
			smu.Lock()
			streams[sid] = &agentStreamHandle{closeFn: cancel}
			smu.Unlock()
			go func() {
				defer cancel()
				defer sendClosed()
				buf := make([]byte, 4096)
				for {
					n, rerr := stdout.Read(buf)
					if n > 0 {
						sendData(buf[:n])
					}
					if rerr != nil {
						break
					}
				}
				_ = cmd.Wait()
			}()

		case "docker_exec", "pty":
			var ptySess provider.PTYSession
			var perr error
			if rq.Kind == "docker_exec" {
				cleanID, verr := docker.ValidateContainerRef(rq.Target)
				if verr != nil {
					sendData([]byte("invalid container: " + verr.Error() + "\r\n"))
					sendClosed()
					return
				}
				ptySess, perr = prov.SpawnExecPTY("docker", "exec", "-it", cleanID, "/bin/sh", "-c", "command -v bash >/dev/null 2>&1 && exec bash || exec sh")
			} else {
				ptySess, perr = prov.SpawnPTYInDir(rq.Target)
			}
			if perr != nil {
				sendData([]byte("PTY error: " + perr.Error() + "\r\n"))
				sendClosed()
				return
			}
			smu.Lock()
			streams[sid] = &agentStreamHandle{
				writeFn: func(p []byte) error {
					_, werr := ptySess.Write(p)
					return werr
				},
				resizeFn: func(cols, rows int) error {
					return ptySess.Resize(uint16(cols), uint16(rows))
				},
				closeFn: func() {
					_ = ptySess.Close()
				},
			}
			smu.Unlock()
			go func() {
				defer sendClosed()
				buf := make([]byte, 4096)
				for {
					n, rerr := ptySess.Read(buf)
					if n > 0 {
						sendData(buf[:n])
					}
					if rerr != nil {
						return
					}
				}
			}()

		case "http_stream":
			pr, pw := io.Pipe()
			smu.Lock()
			streams[sid] = &agentStreamHandle{
				writeFn: func(b []byte) error {
					_, werr := pw.Write(b)
					return werr
				},
				eofFn: func() error {
					return pw.Close()
				},
				closeFn: func() {
					_ = pw.CloseWithError(io.ErrClosedPipe)
				},
			}
			smu.Unlock()
			go func() {
				defer sendClosed()
				defer pr.Close()
				httpReq, rerr := http.NewRequest(rq.Method, rq.Path, pr)
				if rerr != nil {
					_ = sendJSON(nodehub.RPCResponse{
						Type:     "stream_data",
						StreamID: sid,
						Kind:     "http_head",
						Status:   400,
						Error:    rerr.Error(),
					})
					return
				}
				for k, v := range rq.Headers {
					httpReq.Header.Set(k, v)
				}
				sw := &streamHTTPWriter{
					headers: http.Header{},
					code:    200,
					sendHead: func(code int, hdr http.Header) error {
						flat := make(map[string]string)
						for _, hk := range []string{"Content-Type", "Content-Disposition", "Content-Length", "Content-Security-Policy", "X-Content-Type-Options"} {
							if hv := hdr.Get(hk); hv != "" {
								flat[hk] = hv
							}
						}
						return sendJSON(nodehub.RPCResponse{
							Type:     "stream_data",
							StreamID: sid,
							Kind:     "http_head",
							Status:   code,
							Headers:  flat,
						})
					},
					sendBody: func(b []byte) error {
						return sendJSON(nodehub.RPCResponse{
							Type:     "stream_data",
							StreamID: sid,
							DataB64:  base64.StdEncoding.EncodeToString(b),
						})
					},
				}
				handler.ServeHTTP(sw, httpReq)
				if !sw.headSent {
					sw.WriteHeader(http.StatusOK)
				}
			}()

		default:
			sendData([]byte("unsupported stream kind: " + rq.Kind + "\n"))
			sendClosed()
		}
	}

	go func() {
		t := time.NewTicker(10 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				var snap []byte
				if metricsFn != nil {
					snap, _ = json.Marshal(metricsFn())
				}
				_ = sendJSON(nodehub.RPCResponse{ReqID: "heartbeat", Status: 200, Body: snap})
			}
		}
	}()

	for {
		var req nodehub.RPCRequest
		if err := conn.ReadJSON(&req); err != nil {
			return err
		}
		_ = conn.SetReadDeadline(time.Now().Add(45 * time.Second))
		switch req.Type {
		case "rotate_secret":
			if req.DataB64 != "" {
				if rawSec, derr := base64.StdEncoding.DecodeString(req.DataB64); derr == nil && len(rawSec) > 0 {
					tmpSec := secretFile + ".tmp"
					if werr := os.WriteFile(tmpSec, append(rawSec, '\n'), 0o600); werr == nil {
						if rerr := os.Rename(tmpSec, secretFile); rerr == nil {
							_ = sendJSON(nodehub.RPCResponse{ReqID: "rotate_ack", Status: 200})
						} else {
							_ = os.Remove(tmpSec)
						}
					}
				}
			}
			continue
		case "stream_open":
			go openStream(req)
			continue
		case "stream_data":
			smu.Lock()
			h := streams[req.StreamID]
			smu.Unlock()
			if h != nil && h.writeFn != nil && req.DataB64 != "" {
				if raw, derr := base64.StdEncoding.DecodeString(req.DataB64); derr == nil {
					_ = h.writeFn(raw)
				}
			}
			continue
		case "stream_eof":
			smu.Lock()
			h := streams[req.StreamID]
			smu.Unlock()
			if h != nil && h.eofFn != nil {
				_ = h.eofFn()
			}
			continue
		case "stream_resize":
			smu.Lock()
			h := streams[req.StreamID]
			smu.Unlock()
			if h != nil && h.resizeFn != nil && req.Cols > 0 && req.Rows > 0 {
				_ = h.resizeFn(req.Cols, req.Rows)
			}
			continue
		case "stream_close":
			closeStream(req.StreamID)
			continue
		}

		go func(rq nodehub.RPCRequest) {
			reqBody := []byte(rq.Body)
			if len(reqBody) == 0 && rq.BodyB64 != "" {
				if dec, derr := base64.StdEncoding.DecodeString(rq.BodyB64); derr == nil {
					reqBody = dec
				}
			}
			httpReq, _ := http.NewRequest(rq.Method, rq.Path, bytes.NewReader(reqBody))
			for k, v := range rq.Headers {
				httpReq.Header.Set(k, v)
			}
			rec := &memRecorder{headers: http.Header{}, code: 200, maxBytes: 48 << 20}
			handler.ServeHTTP(rec, httpReq)
			if rec.overflow {
				_ = sendJSON(nodehub.RPCResponse{
					ReqID:  rq.ReqID,
					Status: http.StatusRequestEntityTooLarge,
					Error:  "agent response exceeded 48 MiB buffer",
				})
				return
			}
			flatHdr := make(map[string]string)
			for _, hk := range []string{"Content-Type", "Content-Disposition", "Content-Length", "Content-Security-Policy", "X-Content-Type-Options"} {
				if hv := rec.headers.Get(hk); hv != "" {
					flatHdr[hk] = hv
				}
			}
			respMsg := nodehub.RPCResponse{
				ReqID:   rq.ReqID,
				Status:  rec.code,
				Headers: flatHdr,
			}
			raw := rec.buf.Bytes()
			ct := strings.ToLower(rec.headers.Get("Content-Type"))
			if len(raw) > 0 {
				trimmed := strings.TrimSpace(string(raw))
				if (ct == "" || strings.Contains(ct, "json")) && json.Valid(raw) && (strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")) {
					respMsg.Body = raw
				} else {
					respMsg.BodyB64 = base64.StdEncoding.EncodeToString(raw)
				}
			}
			if err := sendJSON(respMsg); err != nil {
				_ = sendJSON(nodehub.RPCResponse{
					ReqID:  rq.ReqID,
					Status: http.StatusBadGateway,
					Error:  "encode agent response: " + err.Error(),
				})
			}
		}(req)
	}
}

type memRecorder struct {
	headers  http.Header
	buf      bytes.Buffer
	code     int
	maxBytes int
	overflow bool
}

func (m *memRecorder) Header() http.Header { return m.headers }
func (m *memRecorder) Write(b []byte) (int, error) {
	if m.maxBytes > 0 && m.buf.Len()+len(b) > m.maxBytes {
		m.overflow = true
		return 0, io.ErrShortBuffer
	}
	return m.buf.Write(b)
}
func (m *memRecorder) WriteHeader(c int) { m.code = c }

func writeJSON(w http.ResponseWriter, httpStatus, code int, data any, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(httpStatus)
	_ = json.NewEncoder(w).Encode(map[string]any{"code": code, "data": data, "message": msg})
	_ = io.Discard
}

type nqAgentJob struct {
	mu         sync.Mutex
	id         string
	status     string // running | done | failed | cancelled
	exitCode   int
	errMsg     string
	buf        []byte
	finishedAt time.Time
	cancelFn   context.CancelFunc
}

type nqAgentJobManager struct {
	mu   sync.Mutex
	jobs map[string]*nqAgentJob
}

func newNQAgentJobs() *nqAgentJobManager {
	return &nqAgentJobManager{jobs: make(map[string]*nqAgentJob)}
}

func (m *nqAgentJobManager) sweepLocked() {
	cutoff := time.Now().Add(-10 * time.Minute)
	for id, j := range m.jobs {
		j.mu.Lock()
		doneOld := j.status != "running" && !j.finishedAt.IsZero() && j.finishedAt.Before(cutoff)
		j.mu.Unlock()
		if doneOld {
			delete(m.jobs, id)
		}
	}
}

func (m *nqAgentJobManager) start(id, script string) error {
	m.mu.Lock()
	m.sweepLocked()
	if _, exists := m.jobs[id]; exists {
		m.mu.Unlock()
		return os.ErrExist
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Minute)
	j := &nqAgentJob{
		id:       id,
		status:   "running",
		cancelFn: cancel,
	}
	m.jobs[id] = j
	m.mu.Unlock()

	go func() {
		defer cancel()
		const maxBuf = 16 * 1024 * 1024
		code, err := toolsmgr.RunLocalScript(ctx, script, func(chunk []byte) {
			j.mu.Lock()
			rem := maxBuf - len(j.buf)
			if rem > 0 {
				if len(chunk) > rem {
					chunk = chunk[:rem]
				}
				j.buf = append(j.buf, chunk...)
			}
			j.mu.Unlock()
		})
		j.mu.Lock()
		j.exitCode = code
		j.finishedAt = time.Now()
		if ctx.Err() == context.Canceled {
			j.status = "cancelled"
			j.errMsg = "cancelled"
		} else if err != nil {
			j.status = "failed"
			j.errMsg = err.Error()
		} else {
			j.status = "done"
		}
		j.mu.Unlock()
	}()
	return nil
}

func (m *nqAgentJobManager) status(id string, offset int, cleanup bool) (map[string]any, bool) {
	m.mu.Lock()
	j, ok := m.jobs[id]
	m.mu.Unlock()
	if !ok {
		return nil, false
	}

	j.mu.Lock()
	if offset < 0 {
		offset = 0
	}
	if offset > len(j.buf) {
		offset = len(j.buf)
	}
	end := len(j.buf)
	const maxChunk = 256 * 1024
	if end-offset > maxChunk {
		end = offset + maxChunk
	}
	chunkB64 := base64.StdEncoding.EncodeToString(j.buf[offset:end])
	resp := map[string]any{
		"job_id":      j.id,
		"status":      j.status,
		"exit_code":   j.exitCode,
		"error":       j.errMsg,
		"chunk_b64":   chunkB64,
		"next_offset": end,
	}
	finished := j.status != "running"
	j.mu.Unlock()

	if cleanup && finished && end == offset {
		m.mu.Lock()
		delete(m.jobs, id)
		m.mu.Unlock()
	}
	return resp, true
}

func (m *nqAgentJobManager) cancel(id string) bool {
	m.mu.Lock()
	j, ok := m.jobs[id]
	m.mu.Unlock()
	if !ok {
		return false
	}
	j.mu.Lock()
	fn := j.cancelFn
	j.mu.Unlock()
	if fn != nil {
		fn()
	}
	return true
}
