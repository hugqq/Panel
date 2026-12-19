package api

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	toolsmgr "panel/internal/agentcore/tools"
	"panel/internal/auth"
	"panel/internal/server/nodehub"
	"panel/internal/vault"
)

type iperf3TargetMeta struct {
	targetType string
	targetID   string
	name       string
	hostIP     string
	taskNodeID string
	targetKey  string
}

func isLoopbackOrEmptyHost(h string) bool {
	s := strings.ToLower(strings.TrimSpace(h))
	if s == "" || s == "localhost" || s == "::1" || s == "127.0.0.1" {
		return true
	}
	if ip := net.ParseIP(s); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}

func (s *Server) resolveIperf3ExecTarget(targetType, targetID string, requireLinuxLocal bool) (iperf3TargetMeta, int, error) {
	switch targetType {
	case "local":
		if requireLinuxLocal && runtime.GOOS != "linux" {
			return iperf3TargetMeta{}, http.StatusBadRequest, errors.New("本机 iperf3 执行仅支持 Linux 系统，请选择 Linux Agent 节点或 SSH 主机")
		}
		meta := iperf3TargetMeta{
			targetType: "local",
			targetID:   "local",
			name:       "local",
			taskNodeID: "local",
			targetKey:  "local:local",
		}
		if n, err := s.hub.GetNode("local"); err == nil {
			if strings.TrimSpace(n.Name) != "" {
				meta.name = n.Name
			}
			meta.hostIP = strings.TrimSpace(n.PublicIP)
		}
		return meta, http.StatusOK, nil

	case "node":
		n, err := s.hub.GetNode(targetID)
		if err != nil {
			if errors.Is(err, nodehub.ErrNodeNotFound) {
				return iperf3TargetMeta{}, http.StatusNotFound, err
			}
			return iperf3TargetMeta{}, http.StatusInternalServerError, err
		}
		if n.IsLocal {
			if requireLinuxLocal && runtime.GOOS != "linux" {
				return iperf3TargetMeta{}, http.StatusBadRequest, errors.New("本机 iperf3 执行仅支持 Linux 系统，请选择 Linux Agent 节点或 SSH 主机")
			}
			name := strings.TrimSpace(n.Name)
			if name == "" {
				name = "local"
			}
			return iperf3TargetMeta{
				targetType: "local",
				targetID:   "local",
				name:       name,
				hostIP:     strings.TrimSpace(n.PublicIP),
				taskNodeID: "local",
				targetKey:  "local:local",
			}, http.StatusOK, nil
		}
		if n.Status != "online" {
			return iperf3TargetMeta{}, http.StatusBadRequest, errors.New("节点当前离线，请等待上线或改用 SSH 主机")
		}
		if n.OS != "" && n.OS != "linux" {
			return iperf3TargetMeta{}, http.StatusBadRequest, fmt.Errorf("仅支持 Linux 节点，当前节点系统为 %s", n.OS)
		}
		return iperf3TargetMeta{
			targetType: "node",
			targetID:   n.ID,
			name:       n.Name,
			hostIP:     strings.TrimSpace(n.PublicIP),
			taskNodeID: n.ID,
			targetKey:  "node:" + n.ID,
		}, http.StatusOK, nil

	case "ssh_host":
		h, err := s.sshm.GetHost(targetID)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return iperf3TargetMeta{}, http.StatusNotFound, errors.New("SSH host not found")
			}
			return iperf3TargetMeta{}, http.StatusInternalServerError, err
		}
		return iperf3TargetMeta{
			targetType: "ssh_host",
			targetID:   h.ID,
			name:       h.Name,
			hostIP:     strings.TrimSpace(h.Host),
			taskNodeID: "local",
			targetKey:  "ssh_host:" + h.ID,
		}, http.StatusOK, nil

	default:
		return iperf3TargetMeta{}, http.StatusBadRequest, fmt.Errorf("unsupported target_type: %s", targetType)
	}
}

func (s *Server) resolveIperf3Peer(peerType, peerID, reqName, reqHost string) (iperf3TargetMeta, int, error) {
	switch peerType {
	case "custom", "public":
		name := strings.TrimSpace(reqName)
		if name == "" {
			name = reqHost
		}
		return iperf3TargetMeta{
			targetType: peerType,
			targetID:   "",
			name:       name,
			hostIP:     reqHost,
		}, http.StatusOK, nil

	case "local":
		meta := iperf3TargetMeta{
			targetType: "local",
			targetID:   "local",
			name:       "local",
		}
		if n, err := s.hub.GetNode("local"); err == nil {
			if strings.TrimSpace(n.Name) != "" {
				meta.name = n.Name
			}
			meta.hostIP = strings.TrimSpace(n.PublicIP)
		}
		if reqHost != "" {
			meta.hostIP = reqHost
		}
		if reqName != "" {
			meta.name = reqName
		}
		return meta, http.StatusOK, nil

	case "node":
		n, err := s.hub.GetNode(peerID)
		if err != nil {
			if errors.Is(err, nodehub.ErrNodeNotFound) {
				return iperf3TargetMeta{}, http.StatusNotFound, err
			}
			return iperf3TargetMeta{}, http.StatusInternalServerError, err
		}
		pType := "node"
		pID := n.ID
		if n.IsLocal {
			pType = "local"
			pID = "local"
		}
		host := strings.TrimSpace(reqHost)
		if host == "" {
			host = strings.TrimSpace(n.PublicIP)
		}
		name := strings.TrimSpace(reqName)
		if name == "" {
			name = n.Name
		}
		return iperf3TargetMeta{
			targetType: pType,
			targetID:   pID,
			name:       name,
			hostIP:     host,
		}, http.StatusOK, nil

	case "ssh_host":
		h, err := s.sshm.GetHost(peerID)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return iperf3TargetMeta{}, http.StatusNotFound, errors.New("SSH host not found")
			}
			return iperf3TargetMeta{}, http.StatusInternalServerError, err
		}
		host := strings.TrimSpace(reqHost)
		if host == "" {
			host = strings.TrimSpace(h.Host)
		}
		name := strings.TrimSpace(reqName)
		if name == "" {
			name = h.Name
		}
		return iperf3TargetMeta{
			targetType: "ssh_host",
			targetID:   h.ID,
			name:       name,
			hostIP:     host,
		}, http.StatusOK, nil

	default:
		return iperf3TargetMeta{}, http.StatusBadRequest, fmt.Errorf("unsupported peer_type: %s", peerType)
	}
}

func (s *Server) runIperf3Script(ctx context.Context, targetType, targetID, jobID, script string, onChunk func([]byte)) error {
	switch targetType {
	case "local":
		_, err := toolsmgr.RunLocalScript(ctx, script, onChunk)
		return err
	case "ssh_host":
		return s.runNQOverSSHHost(ctx, targetID, script, onChunk)
	case "node":
		return s.runNQOverAgent(ctx, targetID, jobID, script, onChunk)
	default:
		return fmt.Errorf("unsupported target_type: %s", targetType)
	}
}

func (s *Server) handleIperf3ServerStatus(w http.ResponseWriter, r *http.Request) {
	targetType := strings.TrimSpace(r.URL.Query().Get("target_type"))
	targetID := strings.TrimSpace(r.URL.Query().Get("target_id"))
	if targetType == "" {
		targetType = "local"
	}
	if targetType == "local" && targetID == "" {
		targetID = "local"
	}
	if (targetType == "node" || targetType == "ssh_host") && targetID == "" {
		auth.WriteJSON(w, 400, 40001, nil, "target_id is required")
		return
	}

	meta, code, err := s.resolveIperf3ExecTarget(targetType, targetID, false)
	if err != nil {
		errCode := 40001
		if code == http.StatusNotFound {
			errCode = 40404
		} else if code >= 500 {
			errCode = 50001
		}
		auth.WriteJSON(w, code, errCode, nil, err.Error())
		return
	}

	if meta.targetType == "local" {
		st := s.tm.LocalIperf3ServerStatus()
		st.TargetName = meta.name
		if meta.hostIP != "" {
			st.HostIP = meta.hostIP
		}
		auth.WriteJSON(w, 200, 0, st, "ok")
		return
	}

	pref := s.tm.GetIperf3Pref(meta.targetKey)
	script := toolsmgr.BuildIperf3ServerStatusScript(pref.Port)
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	var buf bytes.Buffer
	var bufMu sync.Mutex
	jobID := "ipf_st_" + vault.RandomHex(6)
	runErr := s.runIperf3Script(ctx, meta.targetType, meta.targetID, jobID, script, func(p []byte) {
		bufMu.Lock()
		buf.Write(p)
		bufMu.Unlock()
	})
	rawOut := buf.String()
	st, ok := toolsmgr.ParseIperf3ServerStatus(rawOut, pref.Port)
	if !ok {
		msg := "failed to inspect remote iperf3 server status"
		if runErr != nil {
			msg = fmt.Sprintf("%s: %v", msg, runErr)
		}
		auth.WriteJSON(w, 502, 50201, nil, msg)
		return
	}
	st.TargetType = meta.targetType
	st.TargetID = meta.targetID
	st.TargetName = meta.name
	st.HostIP = meta.hostIP
	st.AutoFirewall = pref.AutoFirewall
	auth.WriteJSON(w, 200, 0, st, "ok")
}

func (s *Server) handleIperf3ServerToggle(w http.ResponseWriter, r *http.Request) {
	var req toolsmgr.Iperf3ServerToggleReq
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if err := toolsmgr.ValidateIperf3ServerReq(&req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}

	meta, code, err := s.resolveIperf3ExecTarget(req.TargetType, req.TargetID, true)
	if err != nil {
		errCode := 40001
		if code == http.StatusNotFound {
			errCode = 40404
		} else if code >= 500 {
			errCode = 50001
		}
		auth.WriteJSON(w, code, errCode, nil, err.Error())
		return
	}

	release, locked := s.tm.AcquireIperf3ServerLock(meta.targetKey)
	if !locked {
		auth.WriteJSON(w, 409, 40901, nil, toolsmgr.ErrIperf3ServerBusy.Error())
		return
	}
	defer release()

	autoFW := *req.AutoFirewall
	script := toolsmgr.BuildIperf3ServerToggleScript(req.Enabled, req.Port, autoFW)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	var buf bytes.Buffer
	var bufMu sync.Mutex
	jobID := "ipf_srv_" + vault.RandomHex(6)
	runErr := s.runIperf3Script(ctx, meta.targetType, meta.targetID, jobID, script, func(p []byte) {
		bufMu.Lock()
		buf.Write(p)
		bufMu.Unlock()
	})
	rawOut := buf.String()
	if runErr != nil {
		cleanErr := strings.TrimSpace(toolsmgr.CleanTerminalText(rawOut))
		if len(cleanErr) > 600 {
			cleanErr = cleanErr[len(cleanErr)-600:]
		}
		msg := runErr.Error()
		if cleanErr != "" {
			msg = cleanErr
		}
		auth.WriteJSON(w, 502, 50201, nil, msg)
		return
	}

	_ = s.tm.SaveIperf3Pref(meta.targetKey, toolsmgr.Iperf3ServerPref{
		Port:         req.Port,
		AutoFirewall: autoFW,
	})

	st, ok := toolsmgr.ParseIperf3ServerStatus(rawOut, req.Port)
	if !ok && meta.targetType == "local" {
		st = s.tm.LocalIperf3ServerStatus()
	}
	st.TargetType = meta.targetType
	st.TargetID = meta.targetID
	st.TargetName = meta.name
	if meta.hostIP != "" {
		st.HostIP = meta.hostIP
	}
	st.AutoFirewall = autoFW

	action := "iperf3_server_stop"
	if req.Enabled {
		action = "iperf3_server_start"
	}
	uid, uname := s.actor(r)
	s.st.WriteAudit(uid, uname, "ops", meta.taskNodeID, "tools", action, fmt.Sprintf("%s:%d", meta.name, req.Port), s.authSvc.ClientIP(r), r.UserAgent(), 200, 0, "")
	auth.WriteJSON(w, 200, 0, st, "ok")
}

func (s *Server) handleIperf3PublicNodes(w http.ResponseWriter, r *http.Request) {
	auth.WriteJSON(w, 200, 0, s.tm.GetIperf3PublicNodes(), "ok")
}

func (s *Server) handleIperf3PublicNodesRefresh(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	st, err := s.tm.RefreshIperf3PublicNodes(ctx)
	if err != nil {
		if errors.Is(err, toolsmgr.ErrIperf3PublicBusy) {
			auth.WriteJSON(w, 409, 40901, nil, err.Error())
			return
		}
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	uid, uname := s.actor(r)
	s.st.WriteAudit(uid, uname, "ops", "local", "tools", "iperf3_public_refresh", fmt.Sprintf("nodes=%d", len(st.Nodes)), s.authSvc.ClientIP(r), r.UserAgent(), 200, 0, "")
	auth.WriteJSON(w, 200, 0, st, "ok")
}

func (s *Server) handleIperf3ListRuns(w http.ResponseWriter, r *http.Request) {
	limit := 30
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil {
			limit = n
		}
	}
	runs, err := s.tm.ListIperf3Runs(limit)
	if err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, runs, "ok")
}

func (s *Server) handleIperf3GetRun(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	detail, err := s.tm.GetIperf3Run(id)
	if err != nil {
		if errors.Is(err, toolsmgr.ErrIperf3NotFound) {
			auth.WriteJSON(w, 404, 40404, nil, err.Error())
			return
		}
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, detail, "ok")
}

func (s *Server) handleIperf3StartRun(w http.ResponseWriter, r *http.Request) {
	var req toolsmgr.Iperf3StartReq
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if err := toolsmgr.ValidateIperf3StartReq(&req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}

	sourceMeta, code, err := s.resolveIperf3ExecTarget(req.SourceType, req.SourceID, true)
	if err != nil {
		errCode := 40001
		if code == http.StatusNotFound {
			errCode = 40404
		} else if code >= 500 {
			errCode = 50001
		}
		auth.WriteJSON(w, code, errCode, nil, err.Error())
		return
	}

	peerMeta, code, err := s.resolveIperf3Peer(req.PeerType, req.PeerID, req.PeerName, req.PeerHost)
	if err != nil {
		errCode := 40001
		if code == http.StatusNotFound {
			errCode = 40404
		} else if code >= 500 {
			errCode = 50001
		}
		auth.WriteJSON(w, code, errCode, nil, err.Error())
		return
	}

	if peerMeta.hostIP == "" {
		auth.WriteJSON(w, 400, 40001, nil, "对端节点未配置 IP/主机地址，请手动填写对端主机地址")
		return
	}
	cleanPeerHost, err := toolsmgr.ValidateIperf3Host(peerMeta.hostIP)
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if sourceMeta.targetType != "local" && isLoopbackOrEmptyHost(cleanPeerHost) {
		auth.WriteJSON(w, 400, 40001, nil, "远程节点测速不能使用回环地址 (127.0.0.1/localhost)，请填写发起端可达的公网或内网 IP/域名")
		return
	}
	peerMeta.hostIP = cleanPeerHost

	runID := "ipf_" + vault.RandomHex(6)
	token := vault.RandomHex(12)
	startedAt := time.Now().Unix()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	if !s.tm.RegisterIperf3Cancel(runID, sourceMeta.targetKey, cancel) {
		cancel()
		auth.WriteJSON(w, 409, 40901, nil, toolsmgr.ErrIperf3AlreadyRunning.Error())
		return
	}

	summary := toolsmgr.Iperf3RunSummary{
		ID:         runID,
		SourceType: sourceMeta.targetType,
		SourceID:   sourceMeta.targetID,
		SourceName: sourceMeta.name,
		SourceHost: sourceMeta.hostIP,
		PeerType:   peerMeta.targetType,
		PeerID:     peerMeta.targetID,
		PeerName:   peerMeta.name,
		PeerHost:   peerMeta.hostIP,
		PeerPort:   req.PeerPort,
		Options:    req.Options,
		Status:     "running",
		Summary: toolsmgr.Iperf3Summary{
			Protocol:  req.Options.Protocol,
			Direction: req.Options.Direction,
		},
		StartedAt: startedAt,
	}
	if err := s.tm.CreateIperf3Run(summary); err != nil {
		s.tm.UnregisterIperf3Cancel(runID)
		cancel()
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}

	script := toolsmgr.BuildIperf3ClientScript(peerMeta.hostIP, req.PeerPort, req.PeerPortMin, req.PeerPortMax, req.Options, token)
	optsCopy := req.Options

	tsk := s.taskMgr.StartAsyncStreamContext(sourceMeta.taskNodeID, "iperf3", fmt.Sprintf("iperf3 测速: %s → %s (%s)", sourceMeta.name, peerMeta.name, runID), func(taskCtx context.Context, appendLog func(string)) error {
		stopAfter := context.AfterFunc(taskCtx, cancel)
		defer stopAfter()
		defer cancel()
		defer s.tm.UnregisterIperf3Cancel(runID)

		var logMu sync.Mutex
		var logBuf strings.Builder
		lastFlush := time.Now()

		writeLog := func(chunk string, force bool) {
			appendLog(chunk)
			logMu.Lock()
			logBuf.WriteString(chunk)
			if logBuf.Len() > 64*1024 {
				s := logBuf.String()
				logBuf.Reset()
				logBuf.WriteString(s[len(s)-64*1024:])
			}
			shouldFlush := force || time.Since(lastFlush) >= 600*time.Millisecond
			if shouldFlush {
				lastFlush = time.Now()
			}
			tail := logBuf.String()
			logMu.Unlock()
			if shouldFlush {
				s.tm.UpdateIperf3Live(runID, tail)
			}
		}

		collector := toolsmgr.NewIperf3StreamCollector(token, func(chunk string) {
			writeLog(chunk, false)
		})

		writeLog(fmt.Sprintf("[panel-iperf3] 发起端: %s | 对端: %s (%s:%d)\n", sourceMeta.name, peerMeta.name, peerMeta.hostIP, req.PeerPort), true)
		execErr := s.runIperf3Script(ctx, sourceMeta.targetType, sourceMeta.targetID, runID, script, collector.WriteChunk)
		collector.Flush()

		cancelled := errors.Is(ctx.Err(), context.Canceled)
		files := toolsmgr.ParseIperf3Bundle(collector.BundleRaw(), token)
		status, repSum, res, errMsg := toolsmgr.BuildIperf3Result(optsCopy, files, cancelled)

		if len(files) == 0 && execErr != nil && !cancelled {
			status = "failed"
			errMsg = execErr.Error()
			repSum.Headline = "测试失败"
		}

		var summaryLines strings.Builder
		if res.Upload != nil {
			if res.Upload.Error != "" {
				summaryLines.WriteString(fmt.Sprintf("[panel-iperf3] 上行失败: %s\n", res.Upload.Error))
			} else {
				summaryLines.WriteString(fmt.Sprintf("[panel-iperf3] 上行结果: 发送 %s / 接收 %s (retrans=%d, jitter=%.2fms, loss=%.2f%%)\n",
					toolsmgr.FormatBitrate(res.Upload.SenderBPS), toolsmgr.FormatBitrate(res.Upload.ReceiverBPS),
					res.Upload.Retransmits, res.Upload.JitterMs, res.Upload.LostPercent))
			}
		}
		if res.Download != nil {
			if res.Download.Error != "" {
				summaryLines.WriteString(fmt.Sprintf("[panel-iperf3] 下行失败: %s\n", res.Download.Error))
			} else {
				summaryLines.WriteString(fmt.Sprintf("[panel-iperf3] 下行结果: 发送 %s / 接收 %s (retrans=%d, jitter=%.2fms, loss=%.2f%%)\n",
					toolsmgr.FormatBitrate(res.Download.SenderBPS), toolsmgr.FormatBitrate(res.Download.ReceiverBPS),
					res.Download.Retransmits, res.Download.JitterMs, res.Download.LostPercent))
			}
		}
		if summaryLines.Len() > 0 {
			writeLog(summaryLines.String(), false)
		}

		finishedAt := time.Now().Unix()
		durSec := finishedAt - startedAt
		if durSec < 0 {
			durSec = 0
		}

		writeLog(fmt.Sprintf("[panel-iperf3] 测速结束: status=%s, summary=%s\n", status, repSum.Headline), true)
		logMu.Lock()
		finalTail := logBuf.String()
		logMu.Unlock()

		_ = s.tm.FinishIperf3Run(runID, status, repSum, &res, finalTail, errMsg, finishedAt, durSec)

		if status == "failed" || status == "cancelled" {
			if errMsg != "" {
				return errors.New(errMsg)
			}
			return fmt.Errorf("iperf3 %s", status)
		}
		return nil
	})

	summary.TaskID = tsk.ID
	s.tm.UpdateIperf3TaskID(runID, tsk.ID)
	uid, uname := s.actor(r)
	s.st.WriteAudit(uid, uname, "ops", sourceMeta.taskNodeID, "tools", "iperf3_start", fmt.Sprintf("%s->%s:%d", sourceMeta.name, peerMeta.hostIP, req.PeerPort), s.authSvc.ClientIP(r), r.UserAgent(), 200, 0, "")
	auth.WriteJSON(w, 200, 0, map[string]any{"run": summary, "task": tsk}, "ok")
}

func (s *Server) handleIperf3CancelRun(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if err := s.tm.CancelIperf3Run(id); err != nil {
		if errors.Is(err, toolsmgr.ErrIperf3NotFound) {
			auth.WriteJSON(w, 404, 40404, nil, err.Error())
			return
		}
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	uid, uname := s.actor(r)
	s.st.WriteAudit(uid, uname, "ops", "local", "tools", "iperf3_cancel", id, s.authSvc.ClientIP(r), r.UserAgent(), 200, 0, "")
	auth.WriteJSON(w, 200, 0, map[string]string{"id": id}, "ok")
}

func (s *Server) handleIperf3DeleteRun(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if err := s.tm.DeleteIperf3Run(id); err != nil {
		switch {
		case errors.Is(err, toolsmgr.ErrIperf3NotFound):
			auth.WriteJSON(w, 404, 40404, nil, err.Error())
		case errors.Is(err, toolsmgr.ErrIperf3Running):
			auth.WriteJSON(w, 409, 40901, nil, err.Error())
		default:
			auth.WriteJSON(w, 500, 50001, nil, err.Error())
		}
		return
	}
	uid, uname := s.actor(r)
	s.st.WriteAudit(uid, uname, "ops", "local", "tools", "iperf3_delete", id, s.authSvc.ClientIP(r), r.UserAgent(), 200, 0, "")
	auth.WriteJSON(w, 200, 0, nil, "ok")
}
