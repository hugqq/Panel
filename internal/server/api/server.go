package api

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"panel/internal/agentcore/cron"
	"panel/internal/agentcore/dbclient"
	"panel/internal/agentcore/disk"
	"panel/internal/agentcore/docker"
	"panel/internal/agentcore/files"
	"panel/internal/agentcore/forward"
	"panel/internal/agentcore/metrics"
	rtmgr "panel/internal/agentcore/runtime"
	sshmgr "panel/internal/agentcore/ssh"
	"panel/internal/agentcore/sshguard"
	toolsmgr "panel/internal/agentcore/tools"
	"panel/internal/agentcore/traffic"
	"panel/internal/agentcore/website"
	"panel/internal/agentcore/wireguard"
	"panel/internal/auth"
	"panel/internal/embedfs"
	"panel/internal/provider"
	"panel/internal/server/acme"
	"panel/internal/server/ai"
	"panel/internal/server/alerts"
	"panel/internal/server/catalog"
	"panel/internal/server/cve"
	"panel/internal/server/ddns"
	"panel/internal/server/monitors"
	"panel/internal/server/nodehub"
	"panel/internal/server/notify"
	"panel/internal/server/tasks"
	"panel/internal/store"
	"panel/internal/vault"
)

type Server struct {
	st        *store.Store
	authSvc   *auth.Service
	prov      provider.OSProvider
	mc        *metrics.Collector
	dm        *docker.Manager
	fm        *files.Manager
	wm        *website.Manager
	dbm       *dbclient.Manager
	cm        *cronmgr.Manager
	rm        *rtmgr.Manager
	fw        *forward.Engine
	wg        *wireguard.Manager
	sshm      *sshmgr.Manager
	sshg      *sshguard.Manager
	tm        *toolsmgr.Manager
	trf       *traffic.Manager
	hub       *nodehub.Hub
	cat       *catalog.Service
	cveSvc    *cve.Service
	aiSvc     *ai.Service
	notifySvc *notify.Service
	taskMgr   *tasks.Manager
	acmeSvc   *acme.Service
	alertSvc  *alerts.Engine
	monSvc    *monitors.Service
	ddnsSvc   *ddns.Service

	tlsMu          sync.RWMutex
	tlsEnabled     bool
	tlsSelfSigned  bool
	tlsFingerprint string
	tlsReloadFn    func() (string, bool)
	tlsStatusFn    func() vault.CertMeta

	fwMu         sync.Mutex
	fwPending    bool
	fwRollbackFn func()
	fwTimer      *time.Timer

	dlMu      sync.Mutex
	dlTickets map[string]time.Time

	pruneStop chan struct{}
	closeOnce sync.Once
	onExit    func()

	geoMu       sync.Mutex
	geoCache    map[string]geoCacheEntry
	geoInflight map[string]bool
	geoLoaded   bool
}

func (s *Server) exitFn() {
	if s.onExit != nil {
		s.onExit()
		return
	}
	os.Exit(0)
}

func newBaseServer(st *store.Store, prov provider.OSProvider) *Server {
	s := &Server{
		st:        st,
		authSvc:   auth.NewService(st),
		prov:      prov,
		mc:        metrics.NewCollector(prov, st),
		dm:        docker.NewManager(prov, st),
		fm:        files.NewManager(st),
		wm:        website.NewManager(st),
		dbm:       dbclient.NewManager(st),
		cm:        cronmgr.NewManager(st),
		rm:        rtmgr.NewManager(st),
		fw:        forward.NewEngine(st, prov),
		wg:        func() *wireguard.Manager { m := wireguard.NewManager(st); m.SetProvider(prov); return m }(),
		sshm:      sshmgr.NewManager(st),
		sshg:      sshguard.NewManager(st, prov),
		tm:        toolsmgr.NewManager(st),
		trf:       traffic.NewManager(st),
		hub:       nodehub.NewHub(st),
		cat:       catalog.NewService(st),
		cveSvc:    cve.NewService(st),
		aiSvc:     ai.NewService(st),
		notifySvc: notify.NewService(st),
		taskMgr:   tasks.NewManager(st),
		acmeSvc:   acme.NewService(st),
		dlTickets: make(map[string]time.Time),
		pruneStop: make(chan struct{}),
	}
	s.mc.SetTrafficRecorder(s.trf.AddDelta)
	s.trf.OnQuotaAction = func(stage string, usedBytes, limitBytes int64, cfg traffic.Config) {
		usedGiB := float64(usedBytes) / (1024 * 1024 * 1024)
		limitGiB := float64(limitBytes) / (1024 * 1024 * 1024)
		if stage == "warn_80" {
			title := "[Panel Alert] 月流量使用已超 80%"
			msg := "本周期流量已使用 " + formatGB(usedGiB) + " / " + formatGB(limitGiB)
			s.notifySvc.Broadcast("alert", title, msg)
			s.st.RecordAlertEvent("local", "traffic", "warn", title, msg)
			return
		}
		if stage == "protect_95" {
			title := "[Panel Alert] 月流量触发配额保护 (>=95%)"
			msg := "本周期流量已达 " + formatGB(usedGiB) + " / " + formatGB(limitGiB)
			if cfg.ActionPauseForwards {
				_, _ = s.st.DB.Exec(`UPDATE forward_rules SET enabled=0 WHERE entry_node_id='local'`)
				_ = s.fw.Reconcile()
				_ = s.fw.ApplySyncedRules(nil)
				msg += "；已自动暂停端口转发"
			}
			if cfg.ActionPauseQB {
				_ = s.tm.ActionQB("stop")
				msg += "；已自动停止 qBittorrent"
			}
			s.notifySvc.Broadcast("alert", title, msg)
			s.st.RecordAlertEvent("local", "traffic", "critical", title, msg)
		}
	}
	s.sshg.OnBan = func(ip, user string, count, banHours int) {
		title := "[Panel 安全] SSH 防爆破已封禁 IP: " + ip
		msg := "检测到异常 SSH 登录尝试（用户 " + user + "），已通过防火墙拦截"
		s.notifySvc.Broadcast("security", title, msg)
		s.st.RecordAlertEvent("local", "ssh_guard", "warn", title, msg)
		s.st.WriteAudit("system", "sshguard", "security", "local", "sshguard", "ban_ip", ip, ip, "sshguard", 200, 0, "{}")
	}
	s.authSvc.OnIPBanned = func(ip, reason string) {
		title := "[Panel 安全] 登录防爆破已封禁 IP: " + ip
		msg := fmt.Sprintf("IP %s 触发防爆破策略被封禁 24 小时（原因: %s）", ip, reason)
		s.notifySvc.Broadcast("security", title, msg)
		s.st.RecordAlertEvent("local", "auth", "warn", title, msg)
	}
	s.monSvc = monitors.NewService(st, s.notifySvc)
	s.ddnsSvc = ddns.NewService(st)
	s.alertSvc = alerts.NewEngine(st, s.mc, s.notifySvc)
	s.alertSvc.SetNodeStatsProvider(func() []alerts.NodeMetric {
		stats := s.hub.NodeStats()
		out := make([]alerts.NodeMetric, 0, len(stats))
		for _, n := range stats {
			out = append(out, alerts.NodeMetric{
				NodeID:   n.NodeID,
				NodeName: n.NodeName,
				CPUPct:   n.CPUPct,
				MemPct:   n.MemPct,
				DiskPct:  n.DiskPct,
				Load1:    n.Load1,
			})
		}
		return out
	})
	s.alertSvc.SetContainerProvider(func() ([]alerts.ContainerState, error) {
		list, err := s.dm.ListContainers()
		if err != nil {
			return nil, err
		}
		out := make([]alerts.ContainerState, 0, len(list))
		for _, c := range list {
			out = append(out, alerts.ContainerState{
				ID:     c.ID,
				Name:   c.Name,
				State:  c.State,
				Status: c.Status,
			})
		}
		return out, nil
	})
	return s
}

// MetricsSnapshot returns current host resource utilization for agent heartbeat reporting.
func (s *Server) MetricsSnapshot() nodehub.NodeMetricSnapshot {
	ov := s.mc.Overview()
	return nodehub.NodeMetricSnapshot{
		CPUPct:   ov.Latest.CPUPct,
		MemPct:   ov.Latest.MemPct,
		DiskPct:  ov.DiskPct,
		Load1:    ov.Latest.Load1,
		NetRxBps: int64(ov.Latest.NetRxBps),
		NetTxBps: int64(ov.Latest.NetTxBps),
	}
}

// NewServer initializes the full Master control plane server with background schedulers.
func NewServer(st *store.Store, prov provider.OSProvider) *Server {
	s := newBaseServer(st, prov)
	// Clear stale online markers from unclean exits
	_, _ = st.DB.Exec(`UPDATE nodes SET status='offline' WHERE is_local=0 AND status='online'`)
	s.mc.Start()
	s.trf.Start()
	s.sshg.Start()
	s.cm.Start()
	s.fw.StartAll()
	if cfg, _, err := s.wg.Topology(); err == nil && cfg.Enabled {
		_ = s.wg.ReconcileLocal()
	}
	go disk.AutoMountAll(st)
	go func() {
		t := time.NewTicker(6 * time.Hour)
		defer t.Stop()
		for {
			select {
			case <-s.pruneStop:
				return
			case <-t.C:
				s.st.PruneRetention()
			}
		}
	}()
	s.hub.SetOnAgentConnected(func(nid string) {
		s.syncNodeForwards(nid)
		s.syncNodeConfig(nid)
	})
	s.ddnsSvc.OnFail = func(t ddns.Task, errMsg string) {
		title := "[Panel DDNS] 解析更新失败: " + t.Name
		msg := fmt.Sprintf("域名 %s.%s (%s) 更新失败: %s", t.RecordName, t.Domain, t.RecordType, errMsg)
		s.notifySvc.Broadcast("ddns", title, msg)
		s.st.RecordAlertEvent("local", "ddns", "warn", title, msg)
	}
	s.cm.OnJobFail = func(j cronmgr.Job, rec cronmgr.RunRecord) {
		title := "[Panel Cron] 计划任务失败: " + j.Name
		msg := fmt.Sprintf("任务 %s (%s) 退出码 %d\n%s", j.Name, j.JobType, rec.ExitCode, rec.OutputLog)
		s.notifySvc.Broadcast("cron", title, msg)
		s.st.RecordAlertEvent(j.NodeID, "cron", "warn", title, msg)
	}
	s.cm.OnBackupJob = func(jobType, storageID string, payload map[string]any) (string, error) {
		strVal := func(k string) string {
			if payload == nil {
				return ""
			}
			if v, ok := payload[k]; ok && v != nil {
				return strings.TrimSpace(fmt.Sprintf("%v", v))
			}
			return ""
		}
		cat := "panel"
		switch jobType {
		case "db_backup":
			cat = "database"
		case "site_backup":
			cat = "website"
		case "dir_backup":
			cat = "directory"
		case "panel_backup":
			cat = "panel"
		}
		ret, _ := strconv.Atoi(strVal("retention"))
		enc := strVal("encrypt") == "true" || strVal("encrypt") == "1"
		req := backupRunReq{
			NodeID:     strVal("node_id"),
			Category:   cat,
			ServerID:   strVal("server_id"),
			WebsiteID:  strVal("website_id"),
			SourcePath: strVal("source_path"),
			Source:     strVal("source_name"),
			StorageID:  storageID,
			Retention:  ret,
			Encrypt:    enc,
		}
		if req.NodeID == "" {
			req.NodeID = "local"
		}
		if req.StorageID == "" {
			req.StorageID = strVal("storage_id")
		}
		var logBuf strings.Builder
		err := s.executeBackup(req, func(line string) { logBuf.WriteString(line) })
		return logBuf.String(), err
	}
	s.alertSvc.Start()
	s.monSvc.Start()
	s.ddnsSvc.Start()
	s.tm.StartIperf3PublicNodeScheduler()
	s.acmeSvc.StartAutoRenew(func(certID string) {
		s.onCertReplaced(certID, "auto_renew")
	}, func(dom string, err error) {
		s.notifySvc.Broadcast("cert", "[Panel] 证书自动续签失败: "+dom, err.Error())
		s.st.RecordAlertEvent("local", "cert", "critical", "[Panel] 证书自动续签失败: "+dom, err.Error())
	})
	return s
}

// NewAgentServer initializes a lightweight node-scoped server for panel-agent without master-only schedulers.
func NewAgentServer(st *store.Store, prov provider.OSProvider) *Server {
	s := newBaseServer(st, prov)
	s.mc.Start()
	s.trf.Start()
	s.sshg.Start()
	s.cm.Start()
	s.fw.StartAll()
	go disk.AutoMountAll(st)
	return s
}

func (s *Server) SetTLSInfo(enabled, selfSigned bool, fingerprint string) {
	s.tlsMu.Lock()
	s.tlsEnabled = enabled
	s.tlsSelfSigned = selfSigned
	s.tlsFingerprint = fingerprint
	s.tlsMu.Unlock()
}

func (s *Server) tlsInfo() (bool, bool, string) {
	s.tlsMu.RLock()
	defer s.tlsMu.RUnlock()
	return s.tlsEnabled, s.tlsSelfSigned, s.tlsFingerprint
}

func (s *Server) SetTLSReloader(fn func() (string, bool)) {
	s.tlsMu.Lock()
	s.tlsReloadFn = fn
	s.tlsMu.Unlock()
}

func (s *Server) SetTLSStatusFunc(fn func() vault.CertMeta) {
	s.tlsMu.Lock()
	s.tlsStatusFn = fn
	s.tlsMu.Unlock()
}

func (s *Server) reloadTLS() (string, bool) {
	s.tlsMu.RLock()
	fn := s.tlsReloadFn
	_, self, fp := s.tlsEnabled, s.tlsSelfSigned, s.tlsFingerprint
	s.tlsMu.RUnlock()
	if fn != nil {
		return fn()
	}
	return fp, self
}

func (s *Server) tlsStatusFunc() func() vault.CertMeta {
	s.tlsMu.RLock()
	defer s.tlsMu.RUnlock()
	return s.tlsStatusFn
}

func (s *Server) Close() {
	s.closeOnce.Do(func() {
		if s.pruneStop != nil {
			close(s.pruneStop)
		}
		s.fwMu.Lock()
		if s.fwTimer != nil {
			s.fwTimer.Stop()
		}
		s.fwMu.Unlock()
		if s.fw != nil {
			s.fw.Stop()
		}
		if s.mc != nil {
			s.mc.Stop()
		}
		if s.trf != nil {
			s.trf.Stop()
		}
		if s.sshg != nil {
			s.sshg.Stop()
		}
		if s.cm != nil {
			s.cm.Stop()
		}
		if s.acmeSvc != nil {
			s.acmeSvc.Stop()
		}
		if s.tm != nil {
			s.tm.Stop()
		}
		if s.taskMgr != nil {
			s.taskMgr.Stop()
		}
		if s.alertSvc != nil {
			s.alertSvc.Stop()
		}
		if s.monSvc != nil {
			s.monSvc.Stop()
		}
		if s.ddnsSvc != nil {
			s.ddnsSvc.Stop()
		}
		if s.hub != nil {
			s.hub.Close()
		}
	})
}

func (s *Server) isHTTPSRequest(r *http.Request) bool {
	if r != nil && r.TLS != nil {
		return true
	}
	if r != nil && s.authSvc != nil && s.authSvc.IsTrustedProxy(r) {
		if strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") {
			return true
		}
	}
	return false
}

func (s *Server) actor(r *http.Request) (string, string) {
	if p, ok := auth.GetPrincipal(r); ok && p != nil {
		uid := p.UserID
		if uid == "" {
			uid = "admin"
		}
		uname := p.Username
		if uname == "" {
			uname = "admin"
		}
		return uid, uname
	}
	return "admin", "admin"
}

func (s *Server) issueAgentDownloadTicket(ttl time.Duration) string {
	tkt := "dl_" + vault.RandomHex(16)
	now := time.Now()
	s.dlMu.Lock()
	if s.dlTickets == nil {
		s.dlTickets = make(map[string]time.Time)
	}
	for k, exp := range s.dlTickets {
		if now.After(exp) {
			delete(s.dlTickets, k)
		}
	}
	s.dlTickets[tkt] = now.Add(ttl)
	s.dlMu.Unlock()
	return tkt
}

func (s *Server) validAgentDownloadTicket(tkt string) bool {
	tkt = strings.TrimSpace(tkt)
	if tkt == "" {
		return false
	}
	now := time.Now()
	s.dlMu.Lock()
	defer s.dlMu.Unlock()
	exp, ok := s.dlTickets[tkt]
	if !ok {
		return false
	}
	if now.After(exp) {
		delete(s.dlTickets, tkt)
		return false
	}
	return true
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "same-origin")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self' ws: wss:; worker-src 'self' blob:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'")
		_, selfSigned, _ := s.tlsInfo()
		if r.TLS != nil && !selfSigned {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}

// AgentRouter exposes only agent enrollment, binary download, WS hub, and health on :19999 in production.
func (s *Server) AgentRouter() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, r *http.Request) {
		auth.WriteJSON(w, 200, 0, map[string]any{"status": "ok"}, "ok")
	})
	mux.HandleFunc("GET /ws/agent", s.hub.HandleAgentWS)
	mux.HandleFunc("GET /api/v1/agent/install.sh", s.handleAgentInstallScript)
	mux.HandleFunc("GET /api/v1/agent/binary", s.handleAgentBinary)
	return s.securityHeaders(mux)
}

// AgentLocalRouter serves all node-scoped API routes for in-memory execution inside panel-agent.
func (s *Server) AgentLocalRouter() http.Handler {
	mux := http.NewServeMux()
	reg := func(pattern string, h http.HandlerFunc) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			req := auth.WithPrincipal(r, &auth.Principal{UserID: "usr_agent", Username: "agent", Role: "admin"})
			h(w, req)
		})
	}
	s.registerNodeAPIRoutes(reg)
	reg("POST /api/v1/backups/agent-archive", s.handleAgentBackupArchive)
	reg("POST /api/v1/backups/agent-restore", s.handleAgentBackupRestore)
	reg("POST /api/v1/agent/cert-sync", s.handleAgentCertSync)
	reg("POST /api/v1/agent/wg-apply", s.handleAgentWGApply)
	return mux
}

func (s *Server) registerNodeAPIRoutes(reg func(string, http.HandlerFunc)) {
	// Metrics
	reg("GET /api/v1/metrics/overview", s.handleMetricsOverview)
	reg("GET /api/v1/metrics/history", s.handleMetricsHistory)

	// Containers, Run, Compose, Apps & Registries
	reg("GET /api/v1/docker/containers", s.handleListContainers)
	reg("POST /api/v1/docker/containers", s.handleCreateContainer)
	reg("GET /api/v1/docker/containers/{id}", s.handleInspectContainer)
	reg("PUT /api/v1/docker/containers/{id}", s.handleUpdateContainer)
	reg("POST /api/v1/docker/containers/{id}/{action}", s.handleContainerAction)
	reg("DELETE /api/v1/docker/containers/{id}", s.handleDeleteContainer)
	reg("POST /api/v1/docker/run/parse", s.handleParseDockerRun)
	reg("POST /api/v1/docker/run/exec", s.handleCreateContainer)
	reg("POST /api/v1/docker/install", s.handleInstallDocker)
	reg("GET /api/v1/docker/images", s.handleListImages)
	reg("POST /api/v1/docker/images/pull", s.handlePullImage)
	reg("DELETE /api/v1/docker/images/{id}", s.handleDeleteImage)
	reg("GET /api/v1/docker/images/export", s.handleExportImage)
	reg("POST /api/v1/docker/images/import", s.handleImportImage)
	reg("GET /api/v1/docker/volumes", s.handleListVolumes)
	reg("POST /api/v1/docker/volumes", s.handleCreateVolume)
	reg("DELETE /api/v1/docker/volumes/{name}", s.handleDeleteVolume)
	reg("GET /api/v1/docker/networks", s.handleListNetworks)
	reg("POST /api/v1/docker/networks", s.handleCreateNetwork)
	reg("DELETE /api/v1/docker/networks/{id}", s.handleDeleteNetwork)
	reg("POST /api/v1/docker/prune", s.handleDockerPrune)
	reg("GET /api/v1/docker/stats", s.handleContainerStats)
	reg("GET /api/v1/docker/mirrors", s.handleGetDockerMirrors)
	reg("GET /api/v1/docker/registries", s.handleListRegistries)
	reg("POST /api/v1/docker/registries", s.handleSaveRegistries)
	reg("PUT /api/v1/docker/registries/{id}", s.handleSaveRegistries)
	reg("DELETE /api/v1/docker/registries/{id}", s.handleSaveRegistries)
	reg("GET /api/v1/docker/stacks", s.handleListStacks)
	reg("POST /api/v1/docker/stacks", s.handleSaveStack)
	reg("POST /api/v1/docker/stacks/{name}/{action}", s.handleStackAction)
	reg("DELETE /api/v1/docker/stacks/{id}", s.handleDeleteStack)
	reg("GET /api/v1/apps/templates", s.handleListAppTemplates)
	reg("POST /api/v1/apps/templates", s.handleSaveAppTemplate)
	reg("DELETE /api/v1/apps/templates/{id}", s.handleDeleteAppTemplate)
	reg("POST /api/v1/apps/install", s.handleInstallApp)

	// Websites, Certs & DNS
	reg("GET /api/v1/websites", s.handleListWebsites)
	reg("POST /api/v1/websites/engine/install", s.handleInstallWebEngine)
	reg("POST /api/v1/websites/engine/uninstall", s.handleUninstallWebEngine)
	reg("POST /api/v1/websites/default-block", s.handleDefaultBlock)
	reg("POST /api/v1/websites", s.handleCreateWebsite)
	reg("POST /api/v1/websites/{id}/toggle", s.handleToggleWebsite)
	reg("DELETE /api/v1/websites/{id}", s.handleDeleteWebsite)
	reg("POST /api/v1/websites/{id}/ssl", s.handleWebsiteSSL)
	reg("GET /api/v1/websites/{id}/security", s.handleWebsiteGetSecurity)
	reg("PUT /api/v1/websites/{id}/security", s.handleWebsiteSaveSecurity)
	reg("GET /api/v1/websites/{id}/logs", s.handleWebsiteGetLogs)
	reg("DELETE /api/v1/websites/{id}/logs", s.handleWebsiteClearLogs)
	reg("GET /api/v1/websites/{id}/conf", s.handleWebsiteGetConf)
	reg("PUT /api/v1/websites/{id}/conf", s.handleWebsiteSaveConf)
	reg("POST /api/v1/websites/preview-conf", s.handleWebsitePreviewConf)
	reg("POST /api/v1/websites/nginx/test", s.handleNginxTest)
	reg("POST /api/v1/websites/nginx/reload", s.handleNginxReload)
	reg("GET /api/v1/certs", s.handleListCerts)
	reg("POST /api/v1/certs/upload", s.handleUploadCert)
	reg("POST /api/v1/certs/issue", s.handleIssueCert)
	reg("POST /api/v1/certs/{id}/renew", s.handleRenewCert)
	reg("DELETE /api/v1/certs/{id}", s.handleDeleteCert)
	reg("GET /api/v1/dns/accounts", s.handleListDNSAccounts)
	reg("POST /api/v1/dns/accounts", s.handleCreateDNSAccount)
	reg("DELETE /api/v1/dns/accounts/{id}", s.handleDeleteDNSAccount)
	reg("GET /api/v1/dns/accounts/{id}/zones", s.handleListDNSZones)
	reg("GET /api/v1/dns/accounts/{id}/records", s.handleListDNSRecords)
	reg("POST /api/v1/dns/accounts/{id}/records", s.handleCreateDNSRecord)
	reg("PUT /api/v1/dns/accounts/{id}/records/{rid}", s.handleUpdateDNSRecord)
	reg("DELETE /api/v1/dns/accounts/{id}/records/{rid}", s.handleDeleteDNSRecord)

	// Databases, Backups & Storages
	reg("GET /api/v1/databases/env", s.handleDBEnv)
	reg("GET /api/v1/databases/servers", s.handleListDBServers)
	reg("POST /api/v1/databases/engine/install", s.handleInstallDBEngine)
	reg("DELETE /api/v1/databases/servers/{id}", s.handleDeleteDBServer)
	reg("GET /api/v1/databases/servers/{id}/password", s.handleDBRevealPassword)
	reg("GET /api/v1/databases/servers/{id}/dbs", s.handleDBListDatabases)
	reg("POST /api/v1/databases/servers/{id}/dbs", s.handleDBCreateDatabase)
	reg("DELETE /api/v1/databases/servers/{id}/dbs/{name}", s.handleDBDeleteDatabase)
	reg("GET /api/v1/databases/servers/{id}/dbs/{name}/password", s.handleDBRevealDatabasePassword)
	reg("GET /api/v1/databases/servers/{id}/redis", s.handleDBRedisInspect)
	reg("GET /api/v1/databases/servers/{id}/config", s.handleDBGetConfig)
	reg("PUT /api/v1/databases/servers/{id}/config", s.handleDBUpdateConfig)
	reg("POST /api/v1/databases/servers/{id}/query", s.handleDBExecSQL)
	reg("GET /api/v1/databases/sqlite/inspect", s.handleSQLiteInspect)
	reg("POST /api/v1/databases/sqlite/query", s.handleSQLiteQuery)
	reg("GET /api/v1/storages", s.handleListStorages)
	reg("POST /api/v1/storages", s.handleSaveStorage)
	reg("POST /api/v1/storages/{id}/test", s.handleTestStorage)
	reg("DELETE /api/v1/storages/{id}", s.handleDeleteStorage)
	reg("GET /api/v1/backups", s.handleListBackups)
	reg("POST /api/v1/backups/run", s.handleRunBackup)
	reg("GET /api/v1/backups/{id}/download", s.handleDownloadBackup)
	reg("POST /api/v1/backups/{id}/restore", s.handleRestoreBackup)
	reg("DELETE /api/v1/backups/{id}", s.handleDeleteBackup)

	// Catalog & Runtimes (Node / Python / Go)
	reg("GET /api/v1/catalog/versions", s.handleCatalogVersions)
	reg("GET /api/v1/runtimes/{lang}", s.handleRuntimeOverview)
	reg("POST /api/v1/runtimes/{lang}/install", s.handleRuntimeInstall)
	reg("POST /api/v1/runtimes/{lang}/use", s.handleRuntimeUse)
	reg("DELETE /api/v1/runtimes/{lang}/{version}", s.handleRuntimeDelete)
	reg("PUT /api/v1/runtimes/{lang}/mirror", s.handleRuntimeMirror)
	reg("POST /api/v1/runtimes/python/venvs", s.handleCreateVenv)
	reg("DELETE /api/v1/runtimes/python/venvs/{id}", s.handleDeleteVenv)

	// Node-local Tools (qBittorrent & Vertex)
	reg("GET /api/v1/tools/catalog", s.handleToolsCatalog)
	reg("GET /api/v1/tools/status", s.handleToolsStatus)
	reg("POST /api/v1/tools/qbittorrent/install", s.handleToolQBInstall)
	reg("POST /api/v1/tools/qbittorrent/uninstall", s.handleToolQBUninstall)
	reg("POST /api/v1/tools/qbittorrent/{action}", s.handleToolQBAction)
	reg("GET /api/v1/tools/qbittorrent/logs", s.handleToolQBLogs)
	reg("GET /api/v1/tools/qbittorrent/password", s.handleToolQBPassword)
	reg("POST /api/v1/tools/vertex/install", s.handleToolVertexInstall)
	reg("POST /api/v1/tools/vertex/uninstall", s.handleToolVertexUninstall)
	reg("POST /api/v1/tools/vertex/{action}", s.handleToolVertexAction)
	reg("GET /api/v1/tools/vertex/logs", s.handleToolVertexLogs)
	reg("GET /api/v1/tools/vertex/password", s.handleToolVertexPassword)
	reg("POST /api/v1/tools/stack/install", s.handleToolStackInstall)
	reg("POST /api/v1/tools/emby/install", s.handleToolEmbyInstall)
	reg("POST /api/v1/tools/emby/uninstall", s.handleToolEmbyUninstall)
	reg("POST /api/v1/tools/emby/{action}", s.handleToolEmbyAction)
	reg("GET /api/v1/tools/emby/logs", s.handleToolEmbyLogs)
	reg("POST /api/v1/tools/qmediasync/install", s.handleToolQMSInstall)
	reg("POST /api/v1/tools/qmediasync/uninstall", s.handleToolQMSUninstall)
	reg("POST /api/v1/tools/qmediasync/{action}", s.handleToolQMSAction)
	reg("GET /api/v1/tools/qmediasync/logs", s.handleToolQMSLogs)
	reg("POST /api/v1/tools/emby-stack/install", s.handleToolEmbyStackInstall)
	reg("POST /api/v1/tools/diag", s.handleToolDiag)
	reg("GET /api/v1/tools/tunnels", s.handleListTunnels)
	reg("POST /api/v1/tools/tunnels/{id}/install", s.handleInstallTunnel)
	reg("PUT /api/v1/tools/tunnels/{id}/config", s.handleSaveTunnelConfig)
	reg("POST /api/v1/tools/tunnels/{id}/{action}", s.handleTunnelAction)
	reg("GET /api/v1/tools/tunnels/{id}/logs", s.handleTunnelLogs)
	reg("DELETE /api/v1/tools/tunnels/{id}", s.handleUninstallTunnel)

	// Files, Snapshots & Trash
	reg("GET /api/v1/files/list", s.handleFilesList)
	reg("GET /api/v1/files/content", s.handleFilesRead)
	reg("PUT /api/v1/files/content", s.handleFilesWrite)
	reg("POST /api/v1/files/mkdir", s.handleFilesMkdir)
	reg("POST /api/v1/files/rename", s.handleFilesRename)
	reg("POST /api/v1/files/copy", s.handleFilesCopy)
	reg("POST /api/v1/files/move", s.handleFilesMove)
	reg("POST /api/v1/files/chmod", s.handleFilesChmod)
	reg("POST /api/v1/files/chown", s.handleFilesChown)
	reg("POST /api/v1/files/compress", s.handleFilesCompress)
	reg("POST /api/v1/files/extract", s.handleFilesExtract)
	reg("POST /api/v1/files/upload", s.handleFilesUpload)
	reg("GET /api/v1/files/download", s.handleFilesDownload)
	reg("POST /api/v1/files/delete", s.handleFilesDelete)
	reg("GET /api/v1/files/search", s.handleFilesSearch)
	reg("GET /api/v1/files/checksum", s.handleFilesChecksum)
	reg("POST /api/v1/files/remote-download", s.handleFilesRemoteDownload)
	reg("GET /api/v1/files/trash", s.handleFilesTrash)
	reg("POST /api/v1/files/trash/{id}/restore", s.handleFilesRestoreTrash)
	reg("DELETE /api/v1/files/trash/{id}", s.handleFilesDeleteTrash)
	reg("DELETE /api/v1/files/trash", s.handleFilesEmptyTrash)
	reg("POST /api/v1/files/transfer-node", s.handleTransferNodeFile)
	reg("POST /api/v1/files/receive", s.handleReceiveNodeFile)
	reg("GET /api/v1/snapshots", s.handleListSnapshots)
	reg("GET /api/v1/snapshots/all", s.handleListAllSnapshots)
	reg("POST /api/v1/snapshots/rollback", s.handleRollbackSnapshot)

	// Firewall & Forwards & Traffic & Host Network
	reg("GET /api/v1/forwards/local-ports", s.handleLocalExposedPorts)
	reg("POST /api/v1/forwards/agent-sync", s.handleAgentSyncForwards)
	reg("GET /api/v1/forwards/agent-stats", s.handleAgentForwardStats)
	reg("GET /api/v1/forwards", s.handleListForwards)
	reg("POST /api/v1/forwards", s.handleCreateForward)
	reg("PUT /api/v1/forwards/{id}", s.handleUpdateForward)
	reg("POST /api/v1/forwards/{id}/toggle", s.handleToggleForward)
	reg("DELETE /api/v1/forwards/{id}", s.handleDeleteForward)
	reg("GET /api/v1/network/interfaces", s.handleNetworkInterfaces)
	reg("GET /api/v1/network/tables", s.handleNetworkTables)
	reg("GET /api/v1/network/traffic", s.handleTrafficSummary)
	reg("PUT /api/v1/network/traffic/config", s.handleTrafficSaveConfig)
	reg("POST /api/v1/network/traffic/reset", s.handleTrafficReset)
	reg("GET /api/v1/firewall/status", s.handleFirewallStatus)
	reg("POST /api/v1/firewall/toggle", s.handleFirewallToggle)
	reg("POST /api/v1/firewall/rules", s.handleFirewallAddRule)
	reg("DELETE /api/v1/firewall/rules", s.handleFirewallDeleteRule)
	reg("POST /api/v1/firewall/confirm", s.handleFirewallConfirm)
	reg("POST /api/v1/firewall/rollback", s.handleFirewallRollback)
	reg("GET /api/v1/firewall/listening-ports", s.handleListeningPorts)

	// Processes, Services, Disks, Swap
	reg("GET /api/v1/processes", s.handleListProcesses)
	reg("POST /api/v1/processes/{pid}/kill", s.handleKillProcess)
	reg("GET /api/v1/services", s.handleListServices)
	reg("POST /api/v1/services/daemon-reload", s.handleServiceDaemonReload)
	reg("POST /api/v1/services/custom", s.handleCreateCustomService)
	reg("DELETE /api/v1/services/custom/{name}", s.handleDeleteCustomService)
	reg("GET /api/v1/services/{name}/unit", s.handleGetServiceUnit)
	reg("GET /api/v1/services/{name}/logs", s.handleServiceLogs)
	reg("POST /api/v1/services/{name}/{action}", s.handleServiceAction)
	reg("GET /api/v1/journal", s.handleQueryJournal)
	reg("GET /api/v1/disks/mounts", s.handleDiskMounts)
	reg("GET /api/v1/disks/analyze", s.handleDiskAnalyze)
	reg("POST /api/v1/disks/swap", s.handleDiskSwap)
	reg("POST /api/v1/disks/clean/scan", s.handleDiskCleanScan)
	reg("POST /api/v1/disks/clean/execute", s.handleDiskCleanExec)
	reg("GET /api/v1/disks/smart", s.handleDiskSmart)
	reg("POST /api/v1/disks/smart/install", s.handleDiskSmartInstall)
	reg("GET /api/v1/disks/remotes", s.handleListRemoteMounts)
	reg("POST /api/v1/disks/remotes", s.handleSaveRemoteMount)
	reg("POST /api/v1/disks/remotes/{id}/mount", s.handleMountRemote)
	reg("POST /api/v1/disks/remotes/{id}/unmount", s.handleUnmountRemote)
	reg("DELETE /api/v1/disks/remotes/{id}", s.handleDeleteRemoteMount)
	reg("GET /api/v1/disks/fstab", s.handleDiskListFstab)
	reg("POST /api/v1/disks/fstab", s.handleDiskAddFstab)
	reg("DELETE /api/v1/disks/fstab/{lineNo}", s.handleDiskDeleteFstab)
	reg("POST /api/v1/disks/fstab/verify", s.handleDiskVerifyFstab)
	reg("POST /api/v1/disks/fstab/mount-all", s.handleDiskMountAllFstab)

	// SSH Keys/Hosts/SSHD
	reg("GET /api/v1/ssh/keys", s.handleListSSHKeys)
	reg("POST /api/v1/ssh/keys", s.handleGenSSHKey)
	reg("POST /api/v1/ssh/keys/{id}/authorize", s.handleAuthorizeSSHKey)
	reg("DELETE /api/v1/ssh/keys/{id}", s.handleDeleteSSHKey)
	reg("GET /api/v1/ssh/hosts", s.handleListSSHHosts)
	reg("POST /api/v1/ssh/hosts", s.handleSaveSSHHost)
	reg("PUT /api/v1/ssh/hosts/{id}", s.handleSaveSSHHost)
	reg("DELETE /api/v1/ssh/hosts/{id}", s.handleDeleteSSHHost)
	reg("GET /api/v1/ssh/sshd-config", s.handleGetSSHDConfig)
	reg("PUT /api/v1/ssh/sshd-config", s.handlePutSSHDConfig)

	// Crons, CVE, Tuning, Tasks
	reg("GET /api/v1/crons", s.handleListCrons)
	reg("POST /api/v1/crons", s.handleCreateCron)
	reg("PUT /api/v1/crons/{id}", s.handleUpdateCron)
	reg("POST /api/v1/crons/{id}/run", s.handleRunCron)
	reg("POST /api/v1/crons/{id}/toggle", s.handleToggleCron)
	reg("DELETE /api/v1/crons/{id}", s.handleDeleteCron)
	reg("GET /api/v1/crons/{id}/runs", s.handleCronRuns)

	reg("POST /api/v1/security/cve/scan", s.handleCVEScan)
	reg("GET /api/v1/security/cve/latest", s.handleCVELatest)
	reg("POST /api/v1/security/cve/fix", s.handleCVEFix)
	reg("POST /api/v1/security/cve/fix-all", s.handleCVEFixAll)
	reg("POST /api/v1/security/cve/fix-security", s.handleCVEFixSecurity)
	reg("GET /api/v1/security/baseline/node", s.handleSecurityBaselineNode)

	reg("GET /api/v1/tasks", s.handleListTasks)
	reg("POST /api/v1/tasks/{id}/cancel", s.handleCancelTask)
	reg("DELETE /api/v1/tasks", s.handleClearTasks)
	reg("GET /api/v1/host/tuning", s.handleGetTuning)
	reg("PUT /api/v1/host/tuning", s.handlePutTuning)
	reg("GET /api/v1/host/system", s.handleGetHostSystem)
	reg("PUT /api/v1/host/system", s.handlePutHostSystem)
	reg("GET /api/v1/host/network-files", s.handleGetNetworkFiles)
	reg("PUT /api/v1/host/network-files", s.handlePutNetworkFiles)
	reg("POST /api/v1/host/power", s.handleHostPower)
	reg("POST /api/v1/host/exec", s.handleHostExec)
	reg("GET /api/v1/host/packages", s.handleHostListPackages)
	reg("POST /api/v1/host/packages/action", s.handleHostPackageAction)
	reg("GET /api/v1/host/users", s.handleHostListUsers)
	reg("POST /api/v1/host/users", s.handleHostCreateUser)
	reg("PUT /api/v1/host/users/{username}", s.handleHostUpdateUser)
	reg("DELETE /api/v1/host/users/{username}", s.handleHostDeleteUser)
	reg("GET /api/v1/host/logs", s.handleHostListLogs)
	reg("GET /api/v1/host/logs/read", s.handleHostReadLog)
	reg("GET /api/v1/security/ssh-guard", s.handleGetSSHGuard)
	reg("PUT /api/v1/security/ssh-guard/config", s.handlePutSSHGuardConfig)
	reg("POST /api/v1/security/ssh-guard/scan", s.handleScanSSHGuard)
	reg("POST /api/v1/security/ssh-guard/bans", s.handleBanSSHGuard)
	reg("DELETE /api/v1/security/ssh-guard/bans/{ip}", s.handleUnbanSSHGuard)
	reg("DELETE /api/v1/security/ssh-guard/bans", s.handleClearSSHGuard)
}

func (s *Server) Router(withUI bool) http.Handler {
	mux := http.NewServeMux()

	// Public / Entrance / Agent WS
	mux.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, r *http.Request) {
		if withUI && !s.authSvc.CheckEntrance(r) {
			ip := net.ParseIP(s.authSvc.ClientIP(r))
			if ip == nil || !ip.IsLoopback() {
				w.WriteHeader(http.StatusNotFound)
				return
			}
		}
		auth.WriteJSON(w, 200, 0, map[string]any{"status": "ok"}, "ok")
	})
	mux.HandleFunc("GET /entrance/{code}", s.authSvc.RateLimit(true, s.handleEntrance))
	mux.HandleFunc("GET /entrance/{code}/", s.authSvc.RateLimit(true, s.handleEntrance))
	mux.HandleFunc("POST /api/v1/auth/login", s.authSvc.RateLimit(true, s.handleLogin))
	mux.HandleFunc("POST /api/v1/auth/2fa/verify", s.authSvc.RateLimit(true, s.handleVerify2FA))
	mux.HandleFunc("POST /api/v1/auth/logout", s.handleLogout)
	mux.HandleFunc("GET /ws/agent", s.hub.HandleAgentWS)
	mux.HandleFunc("GET /api/v1/agent/install.sh", s.handleAgentInstallScript)
	mux.HandleFunc("GET /api/v1/agent/binary", s.handleAgentBinary)
	mux.HandleFunc("GET /api/v1/public/status/{slug}", s.handlePublicStatusJSON)
	if withUI {
		mux.HandleFunc("GET /status/{slug}", s.handlePublicStatusHTML)
		mux.HandleFunc("GET /status/{slug}/", s.handlePublicStatusHTML)
	}

	// Authenticated routes
	reg := func(pattern string, h http.HandlerFunc) {
		mux.HandleFunc(pattern, s.authSvc.RequireAuth(s.withNodeProxy(h)))
	}

	s.registerNodeAPIRoutes(reg)

	// Auth / Sessions / API Keys / Users
	reg("GET /api/v1/auth/me", s.handleAuthMe)
	reg("POST /api/v1/auth/2fa/setup", s.handle2FASetup)
	reg("POST /api/v1/auth/2fa/enable", s.handle2FAEnable)
	reg("POST /api/v1/auth/2fa/disable", s.handle2FADisable)
	reg("GET /api/v1/auth/sessions", s.handleListSessions)
	reg("DELETE /api/v1/auth/sessions/{id}", s.handleRevokeSession)
	reg("GET /api/v1/auth/api-keys", s.handleListAPIKeys)
	reg("POST /api/v1/auth/api-keys", s.handleCreateAPIKey)
	reg("DELETE /api/v1/auth/api-keys/{id}", s.handleDeleteAPIKey)
	reg("GET /api/v1/auth/users", s.handleListUsers)
	reg("POST /api/v1/auth/users", s.handleCreateUser)
	reg("PUT /api/v1/auth/users/{id}", s.handleUpdateUser)
	reg("DELETE /api/v1/auth/users/{id}", s.handleDeleteUser)

	// WebSocket streams (browser <-> master or master <-> remote agent)
	mux.HandleFunc("GET /ws/v1/metrics/live", s.authSvc.RequireAuth(s.handleMetricsWS))
	mux.HandleFunc("GET /ws/v1/docker/containers/{id}/logs", s.authSvc.RequireAuth(s.handleDockerLogsWS))
	mux.HandleFunc("GET /ws/v1/docker/containers/{id}/exec", s.authSvc.RequireAuth(s.handleDockerExecWS))
	mux.HandleFunc("GET /ws/v1/ssh/terminal", s.authSvc.RequireAuth(s.handleSSHTerminalWS))

	// Master-coordinated Tools (NodeQuality & iperf3)
	reg("GET /api/v1/tools/nodequality/runs", s.handleNQListRuns)
	reg("GET /api/v1/tools/nodequality/runs/{id}", s.handleNQGetRun)
	reg("POST /api/v1/tools/nodequality/runs", s.handleNQStartRun)
	reg("POST /api/v1/tools/nodequality/runs/{id}/cancel", s.handleNQCancelRun)
	reg("DELETE /api/v1/tools/nodequality/runs/{id}", s.handleNQDeleteRun)
	reg("GET /api/v1/tools/iperf3/server", s.handleIperf3ServerStatus)
	reg("POST /api/v1/tools/iperf3/server", s.handleIperf3ServerToggle)
	reg("GET /api/v1/tools/iperf3/public-nodes", s.handleIperf3PublicNodes)
	reg("POST /api/v1/tools/iperf3/public-nodes/refresh", s.handleIperf3PublicNodesRefresh)
	reg("GET /api/v1/tools/iperf3/runs", s.handleIperf3ListRuns)
	reg("GET /api/v1/tools/iperf3/runs/{id}", s.handleIperf3GetRun)
	reg("POST /api/v1/tools/iperf3/runs", s.handleIperf3StartRun)
	reg("POST /api/v1/tools/iperf3/runs/{id}/cancel", s.handleIperf3CancelRun)
	reg("DELETE /api/v1/tools/iperf3/runs/{id}", s.handleIperf3DeleteRun)

	// Master-only Network, Security, AI, Notify, Audits, Settings & System
	reg("GET /api/v1/wg/topology", s.handleWGTopology)
	reg("POST /api/v1/wg/deploy-ssh", s.handleWGDeploySSH)
	reg("POST /api/v1/wg/reconcile", s.handleWGReconcile)
	reg("POST /api/v1/wg/sync", s.handleWGSyncNodes)
	reg("POST /api/v1/wg/clients", s.handleWGAddClient)
	reg("GET /api/v1/wg/clients/{id}/export", s.handleWGExportClient)
	reg("DELETE /api/v1/wg/clients/{id}", s.handleWGDeletePeer)
	reg("GET /api/v1/nodes", s.handleListNodes)
	reg("GET /api/v1/nodes/overview", s.handleNodesOverview)
	reg("GET /api/v1/forwards/exposed-ports", s.handleExposedPortsMatrix)
	reg("POST /api/v1/forwards/sync-subscriptions", s.handleSyncForwardSubscriptions)
	reg("POST /api/v1/forwards/probe", s.handleProbeForwards)
	reg("POST /api/v1/forwards/dns-lb", s.handleSyncDNSLoadBalance)
	reg("POST /api/v1/nodes", s.handleCreateNode)
	reg("PUT /api/v1/nodes/{id}", s.handleUpdateNode)
	reg("POST /api/v1/nodes/{id}/rotate-token", s.handleRotateNodeToken)
	reg("POST /api/v1/nodes/upgrade-all", s.handleNodesUpgradeAll)
	reg("POST /api/v1/nodes/batch-exec", s.handleNodesBatchExec)
	reg("POST /api/v1/nodes/batch-file", s.handleNodesBatchFile)
	reg("DELETE /api/v1/nodes/{id}", s.handleDeleteNode)
	reg("GET /api/v1/ssh/known-hosts", s.handleListSSHKnownHosts)
	reg("DELETE /api/v1/ssh/known-hosts/{host}", s.handleDeleteSSHKnownHost)

	reg("GET /api/v1/security/ip-blacklist", s.handleListIPBlacklist)
	reg("POST /api/v1/security/ip-blacklist", s.handleBanIP)
	reg("DELETE /api/v1/security/ip-blacklist/{ip}", s.handleUnbanIP)
	reg("DELETE /api/v1/security/ip-blacklist", s.handleClearIPBlacklist)

	reg("GET /api/v1/ai/providers", s.handleListAIProviders)
	reg("POST /api/v1/ai/providers", s.handleSaveAIProvider)
	reg("DELETE /api/v1/ai/providers/{id}", s.handleDeleteAIProvider)
	reg("POST /api/v1/ai/providers/models", s.handleFetchAIModels)
	reg("POST /api/v1/ai/chat/stream", s.handleAIChatStream)

	reg("GET /api/v1/notifications/channels", s.handleListNotifyChannels)
	reg("POST /api/v1/notifications/channels", s.handleSaveNotifyChannel)
	reg("DELETE /api/v1/notifications/channels/{id}", s.handleDeleteNotifyChannel)
	reg("POST /api/v1/notifications/channels/{id}/test", s.handleTestNotifyChannel)

	reg("GET /api/v1/monitors/uptime", s.handleListUptimeMonitors)
	reg("POST /api/v1/monitors/uptime", s.handleSaveUptimeMonitor)
	reg("POST /api/v1/monitors/uptime/{id}/probe", s.handleProbeUptimeMonitor)
	reg("GET /api/v1/monitors/uptime/{id}/history", s.handleUptimeMonitorHistory)
	reg("DELETE /api/v1/monitors/uptime/{id}", s.handleDeleteUptimeMonitor)
	reg("GET /api/v1/monitors/rules", s.handleListAlertRules)
	reg("POST /api/v1/monitors/rules", s.handleSaveAlertRule)
	reg("DELETE /api/v1/monitors/rules/{id}", s.handleDeleteAlertRule)
	reg("GET /api/v1/monitors/events", s.handleListAlertEvents)
	reg("DELETE /api/v1/monitors/events", s.handleClearAlertEvents)
	reg("GET /api/v1/monitors/status-pages", s.handleListStatusPages)
	reg("POST /api/v1/monitors/status-pages", s.handleSaveStatusPage)
	reg("DELETE /api/v1/monitors/status-pages/{id}", s.handleDeleteStatusPage)

	reg("GET /api/v1/security/baseline", s.handleSecurityBaseline)
	reg("GET /api/v1/ddns", s.handleListDDNS)
	reg("POST /api/v1/ddns", s.handleSaveDDNS)
	reg("POST /api/v1/ddns/{id}/run", s.handleRunDDNS)
	reg("POST /api/v1/ddns/{id}/toggle", s.handleToggleDDNS)
	reg("DELETE /api/v1/ddns/{id}", s.handleDeleteDDNS)
	reg("GET /api/v1/ddns/detect-ip", s.handleDetectDDNSIP)
	reg("GET /api/v1/snippets", s.handleListSnippets)
	reg("POST /api/v1/snippets", s.handleSaveSnippet)
	reg("DELETE /api/v1/snippets/{id}", s.handleDeleteSnippet)

	reg("GET /api/v1/audits", s.handleListAudits)
	reg("GET /api/v1/settings", s.handleGetSettings)
	reg("PUT /api/v1/settings", s.handlePutSettings)
	reg("PUT /api/v1/settings/password", s.handleChangePassword)
	reg("GET /api/v1/settings/tls", s.handleGetPanelTLS)
	reg("POST /api/v1/settings/tls/upload", s.handleUploadPanelTLS)
	reg("POST /api/v1/settings/tls/issue", s.handleIssuePanelTLS)
	reg("DELETE /api/v1/settings/tls/custom", s.handleDeletePanelTLSCustom)
	reg("POST /api/v1/settings/migration/export", s.handleExportMigration)
	reg("POST /api/v1/settings/migration/import", s.handleImportMigration)
	reg("GET /api/v1/system/version", s.handleSystemVersion)
	reg("GET /api/v1/system/update/status", s.handleSystemUpdateStatus)
	reg("POST /api/v1/system/update", s.handleSystemUpdate)
	reg("POST /api/v1/system/update/upload", s.handleSystemUpdateUpload)
	reg("POST /api/v1/system/uninstall", s.handleSystemUninstall)

	if withUI {
		uiHandler := embedfs.Handler()
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/ws/") {
				http.NotFound(w, r)
				return
			}
			if banned, _ := s.authSvc.CheckIPBlacklist(r); banned {
				http.Error(w, "403 Forbidden: IP blacklisted for 24 hours due to repeated failed logins", http.StatusForbidden)
				return
			}
			if !s.authSvc.CheckIPWhitelist(r) {
				http.Error(w, "403 Forbidden: IP not in whitelist", http.StatusForbidden)
				return
			}
			if expected := strings.Trim(strings.TrimSpace(s.st.GetSetting("entrance_code")), "/"); expected != "" {
				trimmed := strings.Trim(r.URL.Path, "/")
				if r.Method == http.MethodGet && subtle.ConstantTimeCompare([]byte(trimmed), []byte(expected)) == 1 {
					s.setEntranceCookie(w, r, expected)
					http.Redirect(w, r, "/", http.StatusFound)
					return
				}
				if !s.authSvc.CheckEntrance(r) {
					if trimmed != "" && trimmed != "favicon.ico" && trimmed != "robots.txt" && !strings.HasPrefix(trimmed, "apple-touch-icon") {
						s.authSvc.RecordEntranceFail(s.authSvc.ClientIP(r), r.UserAgent())
					}
					w.WriteHeader(http.StatusNotFound)
					return
				}
			}
			if !s.authSvc.CheckEntrance(r) {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			uiHandler.ServeHTTP(w, r)
		})
	}

	return s.securityHeaders(mux)
}

func (s *Server) syncNodeConfig(nid string) {
	if nid == "" || nid == "local" {
		return
	}
	region := s.st.GetSetting("network_region")
	if n, err := s.hub.GetNode(nid); err == nil && (n.RegionMode == "global" || n.RegionMode == "cn") {
		region = n.RegionMode
	}
	proxyURL := s.st.GetSetting("outbound_proxy")
	payload, _ := json.Marshal(map[string]string{
		"network_region": region,
		"outbound_proxy": proxyURL,
	})
	_, _ = s.hub.ForwardWithOptions(context.Background(), nid, http.MethodPost, "/api/v1/agent/config-sync", map[string]string{"Content-Type": "application/json"}, payload, 10*time.Second)
}

func isNodeProxyBypass(path string) bool {
	if path == "/api/v1/security/baseline" {
		return true
	}
	if strings.HasPrefix(path, "/api/v1/websites/") && strings.HasSuffix(path, "/ssl") {
		return true
	}
	prefixes := []string{
		"/api/v1/nodes",
		"/api/v1/auth",
		"/api/v1/settings",
		"/api/v1/wg",
		"/api/v1/forwards",
		"/api/v1/ai",
		"/api/v1/tools/nodequality",
		"/api/v1/tools/iperf3",
		"/api/v1/system",
		"/api/v1/audits",
		"/api/v1/notifications",
		"/api/v1/monitors",
		"/api/v1/ssh/known-hosts",
		"/api/v1/ddns",
		"/api/v1/snippets",
		"/api/v1/security/ip-blacklist",
		"/api/v1/certs",
		"/api/v1/dns",
		"/api/v1/storages",
		"/api/v1/backups",
		"/api/v1/apps/templates",
		"/api/v1/apps/install",
		"/api/v1/ssh/keys",
		"/api/v1/ssh/hosts",
		"/api/v1/files/transfer-node",
	}
	for _, pre := range prefixes {
		if strings.HasPrefix(path, pre) {
			return true
		}
	}
	return false
}

func isStreamProxyPath(path string) bool {
	return path == "/api/v1/files/upload" ||
		path == "/api/v1/files/download" ||
		path == "/api/v1/docker/images/import" ||
		path == "/api/v1/docker/images/export"
}

func rpcTimeoutForPath(path string) time.Duration {
	switch {
	case strings.HasPrefix(path, "/api/v1/crons/") && strings.HasSuffix(path, "/run"):
		return 310 * time.Second
	case strings.HasPrefix(path, "/api/v1/host/exec") || strings.HasPrefix(path, "/api/v1/agent/self-upgrade"):
		return 150 * time.Second
	case strings.HasPrefix(path, "/api/v1/security/cve") || strings.HasPrefix(path, "/api/v1/host/packages") || path == "/api/v1/tools/diag":
		return 90 * time.Second
	default:
		return 25 * time.Second
	}
}

func (s *Server) withNodeProxy(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		nodeID := strings.TrimSpace(r.Header.Get("X-Node-ID"))
		if nodeID == "" && r.Method == http.MethodGet {
			if qn := strings.TrimSpace(r.URL.Query().Get("node_id")); qn != "" {
				nodeID = qn
			}
		}
		if nodeID == "" || nodeID == "local" || isNodeProxyBypass(r.URL.Path) {
			next(w, r)
			return
		}

		fwdHeaders := make(map[string]string)
		for _, hk := range []string{"Content-Type", "X-Confirm-Action", "Accept", "Range"} {
			if hv := r.Header.Get(hk); hv != "" {
				fwdHeaders[hk] = hv
			}
		}
		if p, ok := auth.GetPrincipal(r); ok && p != nil {
			fwdHeaders["X-Panel-Role"] = auth.NormalizeRole(p.Role)
		}

		if isStreamProxyPath(r.URL.Path) {
			s.proxyHTTPStream(w, r, nodeID, fwdHeaders)
			return
		}

		const maxRPCReq = 16 << 20
		var body []byte
		if r.Body != nil {
			var rerr error
			body, rerr = io.ReadAll(io.LimitReader(r.Body, maxRPCReq+1))
			if rerr != nil {
				auth.WriteJSON(w, 400, 40001, nil, rerr.Error())
				return
			}
			if len(body) > maxRPCReq {
				auth.WriteJSON(w, http.StatusRequestEntityTooLarge, 41301, nil, "request body too large (max 16 MiB)")
				return
			}
		}
		resp, err := s.hub.ForwardWithOptions(r.Context(), nodeID, r.Method, r.URL.RequestURI(), fwdHeaders, body, rpcTimeoutForPath(r.URL.Path))
		if err != nil {
			auth.WriteJSON(w, http.StatusBadGateway, 50201, nil, err.Error())
			return
		}
		for _, hk := range []string{"Content-Type", "Content-Disposition", "Content-Length", "Content-Security-Policy", "X-Content-Type-Options"} {
			if hv := resp.Headers[hk]; hv != "" {
				w.Header().Set(hk, hv)
			}
		}
		if w.Header().Get("Content-Type") == "" {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
		}
		status := resp.Status
		if status == 0 {
			status = http.StatusOK
		}
		w.WriteHeader(status)
		_, _ = w.Write(resp.Body)
	}
}

func (s *Server) proxyHTTPStream(w http.ResponseWriter, r *http.Request, nodeID string, fwdHeaders map[string]string) {
	st, err := s.hub.OpenHTTPStream(nodeID, r.Method, r.URL.RequestURI(), fwdHeaders)
	if err != nil {
		auth.WriteJSON(w, http.StatusBadGateway, 50201, nil, err.Error())
		return
	}
	defer st.Close()

	// Pipe request body to remote agent in 256 KiB chunks
	go func() {
		if r.Body != nil {
			buf := make([]byte, 256*1024)
			for {
				n, rerr := r.Body.Read(buf)
				if n > 0 {
					if serr := st.Send(buf[:n]); serr != nil {
						return
					}
				}
				if rerr != nil {
					break
				}
			}
		}
		_ = st.SendEOF()
	}()

	var head nodehub.RPCResponse
	select {
	case h, ok := <-st.Head():
		if !ok {
			auth.WriteJSON(w, http.StatusBadGateway, 50201, nil, "agent stream closed before response")
			return
		}
		head = h
	case <-r.Context().Done():
		return
	case <-time.After(10 * time.Minute):
		auth.WriteJSON(w, http.StatusGatewayTimeout, 50401, nil, "agent stream response timeout")
		return
	}
	if head.Error != "" && head.Status == 0 {
		auth.WriteJSON(w, http.StatusBadGateway, 50201, nil, head.Error)
		return
	}
	for _, hk := range []string{"Content-Type", "Content-Disposition", "Content-Length", "Content-Security-Policy", "X-Content-Type-Options"} {
		if hv := head.Headers[hk]; hv != "" {
			w.Header().Set(hk, hv)
		}
	}
	status := head.Status
	if status == 0 {
		status = http.StatusOK
	}
	w.WriteHeader(status)
	fl, _ := w.(http.Flusher)
	for {
		select {
		case chunk, ok := <-st.Recv():
			if !ok {
				return
			}
			if _, werr := w.Write(chunk); werr != nil {
				return
			}
			if fl != nil {
				fl.Flush()
			}
		case <-r.Context().Done():
			return
		}
	}
}

func decodeBody(r *http.Request, dst any) error {
	defer r.Body.Close()
	if ct := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Type"))); ct != "" && !strings.HasPrefix(ct, "application/json") {
		return errors.New("Content-Type must be application/json")
	}
	const maxJSONBody = 8 << 20
	dec := json.NewDecoder(io.LimitReader(r.Body, maxJSONBody+1))
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra [1]byte
	if n, _ := dec.Buffered().Read(extra[:]); n > 0 {
		// buffered bytes exist; ok if trailing whitespace, actual overflow checked below
	}
	if n, _ := r.Body.Read(extra[:]); n > 0 {
		return errors.New("request body too large (max 8 MiB)")
	}
	return nil
}

func serveSafeAttachment(w http.ResponseWriter, r *http.Request, filePath, downloadName string) {
	filePath = strings.TrimSpace(filePath)
	if filePath == "" {
		auth.WriteJSON(w, 400, 40001, nil, "path is required")
		return
	}
	f, err := os.Open(filePath)
	if err != nil {
		if os.IsNotExist(err) {
			auth.WriteJSON(w, 404, 40404, nil, "file not found")
			return
		}
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if fi.IsDir() {
		auth.WriteJSON(w, 400, 40001, nil, "cannot download directory")
		return
	}
	name := strings.TrimSpace(downloadName)
	if name == "" {
		name = filepath.Base(filePath)
	}
	name = strings.NewReplacer("\r", "", "\n", "", `"`, "", `\`, "_", "/", "_").Replace(filepath.Base(name))
	if name == "" || name == "." || name == ".." {
		name = "download.bin"
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q; filename*=UTF-8''%s", name, url.PathEscape(name)))
	w.Header().Set("Content-Security-Policy", "sandbox")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	http.ServeContent(w, r, "", fi.ModTime(), f)
}

func newID(prefix string) string {
	return prefix + "_" + vault.RandomHex(6)
}
