package api

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	sshmgr "panel/internal/agentcore/ssh"
	toolsmgr "panel/internal/agentcore/tools"
	"panel/internal/auth"
	"panel/internal/server/nodehub"
	"panel/internal/vault"

	cryptossh "golang.org/x/crypto/ssh"
)

func (s *Server) handleNQListRuns(w http.ResponseWriter, r *http.Request) {
	limit := 30
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil {
			limit = n
		}
	}
	runs, err := s.tm.ListNodeQualityRuns(limit)
	if err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, runs, "ok")
}

func (s *Server) handleNQGetRun(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	detail, err := s.tm.GetNodeQualityRun(id)
	if err != nil {
		if errors.Is(err, toolsmgr.ErrNQNotFound) {
			auth.WriteJSON(w, 404, 40404, nil, err.Error())
			return
		}
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, detail, "ok")
}

func (s *Server) handleNQStartRun(w http.ResponseWriter, r *http.Request) {
	var req toolsmgr.NodeQualityStartReq
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if err := toolsmgr.ValidateNodeQualityRequest(&req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}

	var (
		sshCfg     *toolsmgr.NodeQualitySSHInput
		targetType = req.TargetType
		targetID   = req.TargetID
		targetName = req.TargetName
		targetHost string
		taskNodeID = "local"
		targetKey  string
	)

	if req.SSH != nil {
		cp := *req.SSH
		sshCfg = &cp
		req.SSH = nil
	}

	switch targetType {
	case "local":
		if runtime.GOOS != "linux" {
			auth.WriteJSON(w, 400, 40001, nil, "本机检测仅支持 Linux 系统，请选择 SSH 主机、临时 SSH 或 Linux Agent 节点")
			return
		}
		targetID = "local"
		if n, err := s.hub.GetNode("local"); err == nil {
			if targetName == "" {
				targetName = n.Name
			}
			targetHost = n.PublicIP
		}
		if targetName == "" {
			targetName = "local"
		}
		targetKey = "local:local"

	case "ssh_host":
		h, err := s.sshm.GetHost(targetID)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				auth.WriteJSON(w, 404, 40404, nil, "SSH host not found")
				return
			}
			auth.WriteJSON(w, 500, 50001, nil, err.Error())
			return
		}
		if targetName == "" {
			targetName = h.Name
		}
		targetHost = fmt.Sprintf("%s@%s:%d", h.Username, h.Host, h.Port)
		targetKey = "ssh_host:" + h.ID

	case "ssh_custom":
		if targetName == "" {
			targetName = sshCfg.Host
		}
		targetHost = fmt.Sprintf("%s@%s:%d", sshCfg.Username, sshCfg.Host, sshCfg.Port)
		targetKey = fmt.Sprintf("ssh_custom:%s@%s:%d", sshCfg.Username, sshCfg.Host, sshCfg.Port)

	case "node":
		n, err := s.hub.GetNode(targetID)
		if err != nil {
			if errors.Is(err, nodehub.ErrNodeNotFound) {
				auth.WriteJSON(w, 404, 40404, nil, err.Error())
				return
			}
			auth.WriteJSON(w, 500, 50001, nil, err.Error())
			return
		}
		if n.IsLocal {
			if runtime.GOOS != "linux" {
				auth.WriteJSON(w, 400, 40001, nil, "本机检测仅支持 Linux 系统，请选择 SSH 主机、临时 SSH 或 Linux Agent 节点")
				return
			}
			targetType = "local"
			targetID = "local"
			if targetName == "" {
				targetName = n.Name
			}
			targetHost = n.PublicIP
			targetKey = "local:local"
		} else {
			if n.Status != "online" {
				auth.WriteJSON(w, 400, 40001, nil, "节点当前离线，请等待上线或改用 SSH 方式测试")
				return
			}
			if n.OS != "" && n.OS != "linux" {
				auth.WriteJSON(w, 400, 40001, nil, fmt.Sprintf("仅支持 Linux 节点测试，当前节点系统为 %s", n.OS))
				return
			}
			if targetName == "" {
				targetName = n.Name
			}
			targetHost = n.PublicIP
			taskNodeID = n.ID
			targetKey = "node:" + n.ID
		}
	}

	runID := "nq_" + vault.RandomHex(6)
	token := vault.RandomHex(12)
	startedAt := time.Now().Unix()
	progress := toolsmgr.InitialProgress(req.Options)

	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Minute)
	if !s.tm.RegisterNQCancel(runID, targetKey, cancel) {
		cancel()
		auth.WriteJSON(w, 409, 40901, nil, toolsmgr.ErrNQAlreadyRunning.Error())
		return
	}

	summary := toolsmgr.NodeQualityRunSummary{
		ID:         runID,
		TargetType: targetType,
		TargetID:   targetID,
		TargetName: targetName,
		TargetHost: targetHost,
		Options:    req.Options,
		Status:     "running",
		Progress:   progress,
		StartedAt:  startedAt,
	}
	if err := s.tm.CreateNodeQualityRun(summary); err != nil {
		s.tm.UnregisterNQCancel(runID)
		cancel()
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}

	script := toolsmgr.BuildNodeQualityScript(req.Options, token)
	optsCopy := req.Options

	tsk := s.taskMgr.StartAsyncStreamContext(taskNodeID, "node_quality", fmt.Sprintf("节点质量检测: %s (%s)", targetName, runID), func(taskCtx context.Context, appendLog func(string)) error {
		stopAfter := context.AfterFunc(taskCtx, cancel)
		defer stopAfter()
		defer cancel()
		defer s.tm.UnregisterNQCancel(runID)

		var stateMu sync.Mutex
		prog := toolsmgr.InitialProgress(optsCopy)
		var logBuf strings.Builder
		lastFlush := time.Now()

		flushLocked := func(force bool) {
			if !force && time.Since(lastFlush) < 800*time.Millisecond {
				return
			}
			lastFlush = time.Now()
			pCopy := toolsmgr.NodeQualityProgress{
				Modules:   make(map[string]string, len(prog.Modules)),
				Current:   prog.Current,
				Completed: prog.Completed,
				Total:     prog.Total,
			}
			for k, v := range prog.Modules {
				pCopy.Modules[k] = v
			}
			tail := logBuf.String()
			stateMu.Unlock()
			s.tm.UpdateNodeQualityLive(runID, pCopy, tail)
			stateMu.Lock()
		}

		collector := toolsmgr.NewNodeQualityStreamCollector(token,
			func(mod, state string) {
				stateMu.Lock()
				prog.Modules[mod] = state
				if state == "running" {
					prog.Current = mod
				} else if prog.Current == mod {
					prog.Current = ""
				}
				doneCnt := 0
				for _, st := range prog.Modules {
					if st == "done" || st == "failed" {
						doneCnt++
					}
				}
				prog.Completed = doneCnt
				flushLocked(true)
				stateMu.Unlock()
			},
			func(chunk string) {
				appendLog(chunk)
				stateMu.Lock()
				logBuf.WriteString(chunk)
				if logBuf.Len() > 64*1024 {
					s := logBuf.String()
					logBuf.Reset()
					logBuf.WriteString(s[len(s)-64*1024:])
				}
				flushLocked(false)
				stateMu.Unlock()
			},
		)

		appendLog(fmt.Sprintf("[panel-nq] 目标: %s (%s)\n", targetName, targetHost))

		var execErr error
		switch targetType {
		case "local":
			_, execErr = toolsmgr.RunLocalScript(ctx, script, collector.WriteChunk)
		case "ssh_host":
			execErr = s.runNQOverSSHHost(ctx, targetID, script, collector.WriteChunk)
		case "ssh_custom":
			execErr = s.runNQOverSSHCustom(ctx, sshCfg, script, collector.WriteChunk)
		case "node":
			execErr = s.runNQOverAgent(ctx, targetID, runID, script, collector.WriteChunk)
		}
		collector.Flush()

		cancelled := errors.Is(ctx.Err(), context.Canceled)
		files := toolsmgr.ParseNodeQualityBundle(collector.BundleRaw(), token)
		status, repSummary, report := toolsmgr.ParseNodeQualityReport(optsCopy, targetName, targetHost, files, cancelled)

		stateMu.Lock()
		finalProg := prog
		for k, meta := range report.Modules {
			if meta.Status != "" {
				finalProg.Modules[k] = meta.Status
			}
		}
		finalProg.Current = ""
		finalProg.Completed = repSummary.ModulesOK + repSummary.ModulesFailed
		logTail := logBuf.String()
		stateMu.Unlock()

		finishedAt := time.Now().Unix()
		durSec := finishedAt - startedAt
		if durSec < 0 {
			durSec = 0
		}

		errMsg := ""
		if execErr != nil && status == "failed" {
			errMsg = execErr.Error()
		} else if cancelled {
			errMsg = "已手动停止测试"
		} else if len(files) == 0 && execErr != nil {
			errMsg = execErr.Error()
		}

		md := toolsmgr.RenderNodeQualityMarkdown(targetName, targetHost, startedAt, durSec, optsCopy, repSummary, report)
		_ = s.tm.FinishNodeQualityRun(runID, status, finalProg, repSummary, &report, md, logTail, errMsg, finishedAt, durSec)

		appendLog(fmt.Sprintf("[panel-nq] 检测结束: status=%s, headline=%s\n", status, repSummary.Headline))
		if status == "failed" || status == "cancelled" {
			if errMsg != "" {
				return errors.New(errMsg)
			}
			return fmt.Errorf("node quality %s", status)
		}
		return nil
	})

	summary.TaskID = tsk.ID
	s.tm.UpdateNodeQualityTaskID(runID, tsk.ID)
	uid, uname := s.actor(r)
	s.st.WriteAudit(uid, uname, "ops", taskNodeID, "tools", "nodequality_start", targetType+":"+targetName, s.authSvc.ClientIP(r), r.UserAgent(), 200, 0, "")
	auth.WriteJSON(w, 200, 0, map[string]any{"run": summary, "task": tsk}, "ok")
}

func (s *Server) handleNQCancelRun(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if err := s.tm.CancelNodeQualityRun(id); err != nil {
		if errors.Is(err, toolsmgr.ErrNQNotFound) {
			auth.WriteJSON(w, 404, 40404, nil, err.Error())
			return
		}
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	uid, uname := s.actor(r)
	s.st.WriteAudit(uid, uname, "ops", "local", "tools", "nodequality_cancel", id, s.authSvc.ClientIP(r), r.UserAgent(), 200, 0, "")
	auth.WriteJSON(w, 200, 0, map[string]string{"id": id}, "ok")
}

func (s *Server) handleNQDeleteRun(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if err := s.tm.DeleteNodeQualityRun(id); err != nil {
		switch {
		case errors.Is(err, toolsmgr.ErrNQNotFound):
			auth.WriteJSON(w, 404, 40404, nil, err.Error())
		case errors.Is(err, toolsmgr.ErrNQRunning):
			auth.WriteJSON(w, 409, 40901, nil, err.Error())
		default:
			auth.WriteJSON(w, 500, 50001, nil, err.Error())
		}
		return
	}
	uid, uname := s.actor(r)
	s.st.WriteAudit(uid, uname, "ops", "local", "tools", "nodequality_delete", id, s.authSvc.ClientIP(r), r.UserAgent(), 200, 0, "")
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) runNQOverSSHHost(ctx context.Context, hostID, script string, onChunk func([]byte)) error {
	client, err := s.sshm.DialHost(hostID)
	if err != nil {
		return err
	}
	defer client.Close()
	return runNQSSHSession(ctx, client, script, onChunk)
}

func (s *Server) runNQOverSSHCustom(ctx context.Context, cfg *toolsmgr.NodeQualitySSHInput, script string, onChunk func([]byte)) error {
	client, err := s.sshm.DialCustom(sshmgr.CustomDialOpts{
		Host:       cfg.Host,
		Port:       cfg.Port,
		Username:   cfg.Username,
		AuthType:   cfg.AuthType,
		Password:   cfg.Password,
		PrivateKey: cfg.PrivateKey,
		Passphrase: cfg.Passphrase,
		SSHKeyID:   cfg.SSHKeyID,
	})
	if err != nil {
		return err
	}
	defer client.Close()
	return runNQSSHSession(ctx, client, script, onChunk)
}

func runNQSSHSession(ctx context.Context, client *cryptossh.Client, script string, onChunk func([]byte)) error {
	doneKA := make(chan struct{})
	defer close(doneKA)
	go func() {
		t := time.NewTicker(25 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-doneKA:
				return
			case <-ctx.Done():
				return
			case <-t.C:
				_, _, _ = client.SendRequest("keepalive@openssh.com", true, nil)
			}
		}
	}()

	sess, err := client.NewSession()
	if err != nil {
		return err
	}
	defer sess.Close()

	stdout, err := sess.StdoutPipe()
	if err != nil {
		return err
	}
	stderr, err := sess.StderrPipe()
	if err != nil {
		return err
	}
	sess.Stdin = strings.NewReader(script)

	if err := sess.Start(toolsmgr.NodeQualityBootstrapCmd); err != nil {
		return err
	}

	var wg sync.WaitGroup
	readPipe := func(r io.Reader) {
		defer wg.Done()
		buf := make([]byte, 8192)
		for {
			n, rerr := r.Read(buf)
			if n > 0 && onChunk != nil {
				cp := make([]byte, n)
				copy(cp, buf[:n])
				onChunk(cp)
			}
			if rerr != nil {
				return
			}
		}
	}
	wg.Add(2)
	go readPipe(stdout)
	go readPipe(stderr)

	waitCh := make(chan error, 1)
	go func() {
		wg.Wait()
		waitCh <- sess.Wait()
	}()

	select {
	case werr := <-waitCh:
		return werr
	case <-ctx.Done():
		_ = sess.Signal(cryptossh.SIGTERM)
		_ = sess.Close()
		select {
		case werr := <-waitCh:
			if werr != nil {
				return werr
			}
		case <-time.After(2 * time.Second):
		}
		return ctx.Err()
	}
}

func (s *Server) runNQOverAgent(ctx context.Context, nodeID, runID, script string, onChunk func([]byte)) error {
	startBody, _ := json.Marshal(map[string]string{
		"job_id": runID,
		"script": script,
	})
	resp, err := s.hub.Forward(nodeID, http.MethodPost, "/api/v1/agent/nodequality/start", startBody)
	if err != nil {
		return err
	}
	if resp.Status == http.StatusNotFound {
		return errors.New("该节点 Agent 版本过旧，请升级 Agent 或改用 SSH 主机方式测试")
	}
	if resp.Status >= 400 {
		return fmt.Errorf("agent start error (HTTP %d): %s", resp.Status, string(resp.Body))
	}

	offset := 0
	cancelSent := false
	for {
		if ctx.Err() != nil && !cancelSent {
			cancelSent = true
			_, _ = s.hub.Forward(nodeID, http.MethodPost, "/api/v1/agent/nodequality/cancel?id="+runID, nil)
		}

		stResp, err := s.hub.Forward(nodeID, http.MethodGet, fmt.Sprintf("/api/v1/agent/nodequality/status?id=%s&offset=%d", runID, offset), nil)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			time.Sleep(1500 * time.Millisecond)
			continue
		}
		if stResp.Status >= 400 {
			return fmt.Errorf("agent status error (HTTP %d): %s", stResp.Status, string(stResp.Body))
		}

		var env struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
			Data    struct {
				Status     string `json:"status"`
				ExitCode   int    `json:"exit_code"`
				Error      string `json:"error"`
				ChunkB64   string `json:"chunk_b64"`
				NextOffset int    `json:"next_offset"`
			} `json:"data"`
		}
		if err := json.Unmarshal(stResp.Body, &env); err != nil {
			return err
		}
		if env.Data.ChunkB64 != "" {
			if raw, derr := base64.StdEncoding.DecodeString(env.Data.ChunkB64); derr == nil && len(raw) > 0 {
				onChunk(raw)
			}
		}
		morePending := env.Data.NextOffset > offset && (env.Data.NextOffset-offset) >= 256*1024
		offset = env.Data.NextOffset

		if env.Data.Status != "running" && !morePending {
			_, _ = s.hub.Forward(nodeID, http.MethodGet, fmt.Sprintf("/api/v1/agent/nodequality/status?id=%s&offset=%d&cleanup=1", runID, offset), nil)
			if env.Data.Status == "done" {
				return nil
			}
			if env.Data.Error != "" {
				return errors.New(env.Data.Error)
			}
			return fmt.Errorf("agent job %s (exit=%d)", env.Data.Status, env.Data.ExitCode)
		}

		if morePending {
			continue
		}
		select {
		case <-ctx.Done():
			if !cancelSent {
				cancelSent = true
				_, _ = s.hub.Forward(nodeID, http.MethodPost, "/api/v1/agent/nodequality/cancel?id="+runID, nil)
			}
			time.Sleep(400 * time.Millisecond)
		case <-time.After(1200 * time.Millisecond):
		}
	}
}
