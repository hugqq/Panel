package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"panel/internal/agentcore/disk"
	"panel/internal/agentcore/docker"
	"panel/internal/agentcore/forward"
	"panel/internal/agentcore/hostsys"
	"panel/internal/agentcore/traffic"
	"panel/internal/agentcore/website"
	"panel/internal/auth"
	"panel/internal/server/acme"
	"panel/internal/server/monitors"
	"panel/internal/server/nodehub"
	"panel/internal/server/storage"
	"panel/internal/vault"
)

func formatGB(gb float64) string {
	return fmt.Sprintf("%.2f GiB", gb)
}

// ==================== MULTI-NODE OVERVIEW & BATCH OPS ====================

type NodeOverviewItem struct {
	nodehub.NodeInfo
	CPUPct       float64 `json:"cpu_pct"`
	MemPct       float64 `json:"mem_pct"`
	MemUsedBytes uint64  `json:"mem_used_bytes"`
	MemTotalBytes uint64 `json:"mem_total_bytes"`
	DiskPct      float64 `json:"disk_pct"`
	Load1        float64 `json:"load1"`
	NetRxBps     int64   `json:"net_rx_bps"`
	NetTxBps     int64   `json:"net_tx_bps"`
	UptimeText   string  `json:"uptime_text"`
}

func (s *Server) handleNodesOverview(w http.ResponseWriter, r *http.Request) {
	nodes, err := s.hub.ListNodes()
	if err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	statsMap := make(map[string]nodehub.NodeMetricSnapshot)
	for _, st := range s.hub.NodeStats() {
		statsMap[st.NodeID] = st
	}
	localOv := s.mc.Overview()

	out := make([]NodeOverviewItem, 0, len(nodes))
	for i := range nodes {
		fillLocalNodeIP(r, &nodes[i])
		if cc, cn := s.lookupNodeGeo(nodes[i].PublicIP); cc != "" {
			nodes[i].CountryCode = cc
			nodes[i].CountryName = cn
		}
		item := NodeOverviewItem{NodeInfo: nodes[i]}
		if nodes[i].IsLocal {
			item.OS = localOv.OS
			item.Arch = localOv.Arch
			item.KernelVersion = localOv.Kernel
			item.CPUPct = localOv.Latest.CPUPct
			item.MemPct = localOv.Latest.MemPct
			item.MemUsedBytes = localOv.Latest.MemUsedBytes
			item.MemTotalBytes = localOv.Latest.MemTotalBytes
			item.DiskPct = localOv.DiskPct
			item.Load1 = localOv.Latest.Load1
			item.NetRxBps = int64(localOv.Latest.NetRxBps)
			item.NetTxBps = int64(localOv.Latest.NetTxBps)
			item.UptimeText = localOv.UptimeText
		} else if st, ok := statsMap[nodes[i].ID]; ok {
			item.CPUPct = st.CPUPct
			item.MemPct = st.MemPct
			item.DiskPct = st.DiskPct
			item.Load1 = st.Load1
			item.NetRxBps = st.NetRxBps
			item.NetTxBps = st.NetTxBps
		}
		out = append(out, item)
	}
	auth.WriteJSON(w, 200, 0, out, "ok")
}

func runLocalCommand(command string, timeoutSec int) (int, string, int64) {
	if timeoutSec <= 0 || timeoutSec > 120 {
		timeoutSec = 30
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutSec)*time.Second)
	defer cancel()
	start := time.Now()
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-Command", command)
	} else {
		cmd = exec.CommandContext(ctx, "sh", "-c", command)
	}
	out, err := cmd.CombinedOutput()
	dur := time.Since(start).Milliseconds()
	exitCode := 0
	if err != nil {
		exitCode = 1
		if ee, ok := err.(*exec.ExitError); ok {
			exitCode = ee.ExitCode()
		}
		if len(out) == 0 {
			out = []byte(err.Error())
		}
	}
	return exitCode, string(out), dur
}

func (s *Server) handleHostExec(w http.ResponseWriter, r *http.Request) {
	if !auth.RequireConfirm(w, r) {
		return
	}
	var req struct {
		Command    string `json:"command"`
		TimeoutSec int    `json:"timeout_sec"`
	}
	if err := decodeBody(r, &req); err != nil || strings.TrimSpace(req.Command) == "" {
		auth.WriteJSON(w, 400, 40001, nil, "command is required")
		return
	}
	code, out, dur := runLocalCommand(req.Command, req.TimeoutSec)
	auth.WriteJSON(w, 200, 0, map[string]any{
		"exit_code":   code,
		"output":      out,
		"duration_ms": dur,
	}, "ok")
}

func (s *Server) handleNodesBatchExec(w http.ResponseWriter, r *http.Request) {
	if !auth.RequireConfirm(w, r) {
		return
	}
	var req struct {
		NodeIDs    []string `json:"node_ids"`
		Command    string   `json:"command"`
		TimeoutSec int      `json:"timeout_sec"`
	}
	if err := decodeBody(r, &req); err != nil || strings.TrimSpace(req.Command) == "" || len(req.NodeIDs) == 0 {
		auth.WriteJSON(w, 400, 40001, nil, "node_ids and command are required")
		return
	}
	type batchRes struct {
		NodeID     string `json:"node_id"`
		NodeName   string `json:"node_name"`
		OK         bool   `json:"ok"`
		ExitCode   int    `json:"exit_code"`
		Output     string `json:"output"`
		DurationMs int64  `json:"duration_ms"`
	}
	nodes, _ := s.hub.ListNodes()
	nameMap := make(map[string]string)
	for _, n := range nodes {
		nameMap[n.ID] = n.Name
	}

	results := make([]batchRes, len(req.NodeIDs))
	var wg sync.WaitGroup
	payload, _ := json.Marshal(map[string]any{"command": req.Command, "timeout_sec": req.TimeoutSec})
	for i, nid := range req.NodeIDs {
		wg.Add(1)
		go func(idx int, id string) {
			defer wg.Done()
			res := batchRes{NodeID: id, NodeName: nameMap[id]}
			if id == "local" {
				code, out, dur := runLocalCommand(req.Command, req.TimeoutSec)
				res.ExitCode = code
				res.Output = out
				res.DurationMs = dur
				res.OK = code == 0
			} else {
				start := time.Now()
				tmo := time.Duration(max(req.TimeoutSec+15, 30)) * time.Second
				hdrs := map[string]string{"Content-Type": "application/json", "X-Confirm-Action": "true"}
				resp, err := s.hub.ForwardWithOptions(r.Context(), id, http.MethodPost, "/api/v1/host/exec", hdrs, payload, tmo)
				res.DurationMs = time.Since(start).Milliseconds()
				if err != nil {
					res.ExitCode = -1
					res.Output = err.Error()
				} else {
					var env struct {
						Code int `json:"code"`
						Data struct {
							ExitCode   int    `json:"exit_code"`
							Output     string `json:"output"`
							DurationMs int64  `json:"duration_ms"`
						} `json:"data"`
						Message string `json:"message"`
					}
					if json.Unmarshal(resp.Body, &env) == nil && env.Code == 0 {
						res.ExitCode = env.Data.ExitCode
						res.Output = env.Data.Output
						res.DurationMs = env.Data.DurationMs
						res.OK = env.Data.ExitCode == 0
					} else {
						res.ExitCode = -1
						res.Output = string(resp.Body)
					}
				}
			}
			results[idx] = res
		}(i, nid)
	}
	wg.Wait()
	auth.WriteJSON(w, 200, 0, results, "ok")
}

func (s *Server) handleNodesBatchFile(w http.ResponseWriter, r *http.Request) {
	if !auth.RequireConfirm(w, r) {
		return
	}
	var req struct {
		NodeIDs  []string `json:"node_ids"`
		DestPath string   `json:"dest_path"`
		Content  string   `json:"content"`
	}
	if err := decodeBody(r, &req); err != nil || len(req.NodeIDs) == 0 || strings.TrimSpace(req.DestPath) == "" {
		auth.WriteJSON(w, 400, 40001, nil, "node_ids and dest_path are required")
		return
	}
	type fileRes struct {
		NodeID string `json:"node_id"`
		OK     bool   `json:"ok"`
		Error  string `json:"error,omitempty"`
	}
	results := make([]fileRes, len(req.NodeIDs))
	p, _ := auth.GetPrincipal(r)
	actor := "admin"
	if p != nil {
		actor = p.Username
	}
	var wg sync.WaitGroup
	payload, _ := json.Marshal(map[string]string{"path": req.DestPath, "content": req.Content})
	for i, nid := range req.NodeIDs {
		wg.Add(1)
		go func(idx int, id string) {
			defer wg.Done()
			if id == "local" {
				err := s.fm.WriteText(req.DestPath, req.Content, actor)
				if err != nil {
					results[idx] = fileRes{NodeID: id, OK: false, Error: err.Error()}
				} else {
					results[idx] = fileRes{NodeID: id, OK: true}
				}
				return
			}
			resp, err := s.hub.Forward(id, http.MethodPut, "/api/v1/files/content", payload)
			if err != nil || resp.Status >= 400 {
				msg := ""
				if err != nil {
					msg = err.Error()
				} else {
					msg = string(resp.Body)
				}
				results[idx] = fileRes{NodeID: id, OK: false, Error: msg}
			} else {
				results[idx] = fileRes{NodeID: id, OK: true}
			}
		}(i, nid)
	}
	wg.Wait()
	auth.WriteJSON(w, 200, 0, results, "ok")
}

// ==================== DOCKER IMAGES / VOLUMES / NETWORKS / TEMPLATES ====================

func (s *Server) handlePullImage(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Image string `json:"image"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if _, err := docker.ValidateImageRef(req.Image); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	tsk := s.taskMgr.StartAsyncStreamContext("local", "docker_pull", "拉取镜像 "+req.Image, func(ctx context.Context, appendLog func(string)) error {
		return s.dm.PullImageStreamContext(ctx, req.Image, appendLog)
	})
	auth.WriteJSON(w, 200, 0, tsk, "ok")
}

func (s *Server) handleDeleteImage(w http.ResponseWriter, r *http.Request) {
	if !auth.RequireConfirm(w, r) {
		return
	}
	force := r.URL.Query().Get("force") == "1"
	if err := s.dm.RemoveImage(r.PathValue("id"), force); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleExportImage(w http.ResponseWriter, r *http.Request) {
	ref := strings.TrimSpace(r.URL.Query().Get("ref"))
	if _, err := docker.ValidateImageRef(ref); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	fn := strings.NewReplacer("/", "_", ":", "_").Replace(ref) + ".tar"
	w.Header().Set("Content-Type", "application/x-tar")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", fn))
	w.Header().Set("Content-Security-Policy", "sandbox")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	if err := s.dm.ExportImage(ref, w); err != nil {
		http.Error(w, err.Error(), 500)
	}
}

func (s *Server) handleImportImage(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 2*1024*1024*1024)
	if err := r.ParseMultipartForm(64 << 20); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if r.MultipartForm != nil {
		defer r.MultipartForm.RemoveAll()
	}
	f, _, err := r.FormFile("file")
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	defer f.Close()
	out, err := s.dm.ImportImage(f)
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, map[string]string{"output": out}, "ok")
}

func (s *Server) handleListVolumes(w http.ResponseWriter, r *http.Request) {
	list, err := s.dm.ListVolumes()
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, list, "ok")
}

func (s *Server) handleCreateVolume(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name   string `json:"name"`
		Driver string `json:"driver"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if err := s.dm.CreateVolume(req.Name, req.Driver); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleDeleteVolume(w http.ResponseWriter, r *http.Request) {
	if !auth.RequireConfirm(w, r) {
		return
	}
	force := r.URL.Query().Get("force") == "1"
	if err := s.dm.RemoveVolume(r.PathValue("name"), force); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleListNetworks(w http.ResponseWriter, r *http.Request) {
	list, err := s.dm.ListNetworks()
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, list, "ok")
}

func (s *Server) handleCreateNetwork(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name     string `json:"name"`
		Driver   string `json:"driver"`
		Subnet   string `json:"subnet"`
		Gateway  string `json:"gateway"`
		Internal bool   `json:"internal"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if err := s.dm.CreateNetwork(req.Name, req.Driver, req.Subnet, req.Gateway, req.Internal); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleDeleteNetwork(w http.ResponseWriter, r *http.Request) {
	if !auth.RequireConfirm(w, r) {
		return
	}
	if err := s.dm.RemoveNetwork(r.PathValue("id")); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleSaveAppTemplate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Slug        string `json:"slug"`
		Name        string `json:"name"`
		Category    string `json:"category"`
		Version     string `json:"version"`
		ComposeYAML string `json:"compose_yaml"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	req.ComposeYAML = strings.TrimSpace(req.ComposeYAML)
	if req.Name == "" || req.ComposeYAML == "" {
		auth.WriteJSON(w, 400, 40001, nil, "name and compose_yaml are required")
		return
	}
	if req.Slug == "" {
		req.Slug = strings.ToLower(strings.ReplaceAll(req.Name, " ", "-")) + "-" + vault.RandomHex(3)
	}
	if req.Category == "" {
		req.Category = "自定义"
	}
	if req.Version == "" {
		req.Version = "custom"
	}
	now := time.Now().Unix()
	id := newID("tpl")
	_, err := s.st.DB.Exec(`INSERT INTO app_templates(id, slug, name, category, version, compose_yaml, env_schema_json, is_builtin, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, '[]', 0, ?, ?)
		ON CONFLICT(slug) DO UPDATE SET name=excluded.name, category=excluded.category, version=excluded.version, compose_yaml=excluded.compose_yaml, updated_at=excluded.updated_at WHERE app_templates.is_builtin=0`,
		id, req.Slug, req.Name, req.Category, req.Version, req.ComposeYAML, now, now)
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, map[string]string{"id": id, "slug": req.Slug}, "ok")
}

func (s *Server) handleDeleteAppTemplate(w http.ResponseWriter, r *http.Request) {
	res, err := s.st.DB.Exec(`DELETE FROM app_templates WHERE id=? AND is_builtin=0`, r.PathValue("id"))
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if aff, _ := res.RowsAffected(); aff == 0 {
		auth.WriteJSON(w, 400, 40001, nil, "cannot delete built-in or missing template")
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

// ==================== WEBSITES SECURITY, LOGS & DNS RECORDS ====================

func (s *Server) handleWebsiteGetSecurity(w http.ResponseWriter, r *http.Request) {
	cfg := s.wm.LoadSiteSecurity(r.PathValue("id"))
	cfg.BasicAuthHasPass = cfg.BasicAuthPass != ""
	cfg.BasicAuthPass = ""
	auth.WriteJSON(w, 200, 0, cfg, "ok")
}

func (s *Server) handleWebsiteSaveSecurity(w http.ResponseWriter, r *http.Request) {
	var cfg website.SiteSecurityConfig
	if err := decodeBody(r, &cfg); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	saved, err := s.wm.SaveSiteSecurity(r.PathValue("id"), cfg)
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, saved, "ok")
}

func (s *Server) handleWebsiteGetLogs(w http.ResponseWriter, r *http.Request) {
	kind := r.URL.Query().Get("kind")
	if kind == "" {
		kind = "access"
	}
	lines, _ := strconv.Atoi(r.URL.Query().Get("lines"))
	grep := r.URL.Query().Get("grep")
	path, txt, err := s.wm.ReadSiteLogs(r.PathValue("id"), kind, lines, grep)
	if err != nil {
		auth.WriteJSON(w, 404, 40404, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, map[string]string{"path": path, "logs": txt}, "ok")
}

func (s *Server) handleWebsiteClearLogs(w http.ResponseWriter, r *http.Request) {
	kind := r.URL.Query().Get("kind")
	if kind == "" {
		kind = "access"
	}
	if err := s.wm.ClearSiteLogs(r.PathValue("id"), kind); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleListDNSZones(w http.ResponseWriter, r *http.Request) {
	zones, err := acme.ListZones(s.st, r.PathValue("id"))
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, zones, "ok")
}

func (s *Server) handleListDNSRecords(w http.ResponseWriter, r *http.Request) {
	dom := strings.TrimSpace(r.URL.Query().Get("domain"))
	if dom == "" {
		auth.WriteJSON(w, 400, 40001, nil, "domain is required")
		return
	}
	recs, err := acme.ListRecords(s.st, r.PathValue("id"), dom, r.URL.Query().Get("type"))
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, recs, "ok")
}

func (s *Server) handleCreateDNSRecord(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Domain string `json:"domain"`
		acme.DNSRecord
	}
	if err := decodeBody(r, &req); err != nil || strings.TrimSpace(req.Domain) == "" {
		auth.WriteJSON(w, 400, 40001, nil, "domain and record fields required")
		return
	}
	rec, err := acme.CreateRecord(s.st, r.PathValue("id"), req.Domain, req.DNSRecord)
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, rec, "ok")
}

func (s *Server) handleUpdateDNSRecord(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Domain string `json:"domain"`
		acme.DNSRecord
	}
	if err := decodeBody(r, &req); err != nil || strings.TrimSpace(req.Domain) == "" {
		auth.WriteJSON(w, 400, 40001, nil, "domain and record fields required")
		return
	}
	if err := acme.UpdateRecord(s.st, r.PathValue("id"), req.Domain, r.PathValue("rid"), req.DNSRecord); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleDeleteDNSRecord(w http.ResponseWriter, r *http.Request) {
	dom := strings.TrimSpace(r.URL.Query().Get("domain"))
	if dom == "" {
		auth.WriteJSON(w, 400, 40001, nil, "domain is required")
		return
	}
	if err := acme.DeleteRecord(s.st, r.PathValue("id"), dom, r.PathValue("rid")); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

// ==================== BACKUPS, STORAGES & SNAPSHOTS ====================

func (s *Server) handleTestStorage(w http.ResponseWriter, r *http.Request) {
	if err := storage.TestTarget(s.st, r.PathValue("id")); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleDownloadBackup(w http.ResponseWriter, r *http.Request) {
	var sid, objPath, srcName, expectedSHA string
	var isEnc int
	if err := s.st.DB.QueryRow(`SELECT storage_id, object_path, source_name, COALESCE(sha256,''), is_encrypted FROM backup_records WHERE id=?`, r.PathValue("id")).
		Scan(&sid, &objPath, &srcName, &expectedSHA, &isEnc); err != nil {
		auth.WriteJSON(w, 404, 40404, nil, "backup not found")
		return
	}
	tmpF, err := os.CreateTemp("", "panel-dl-*")
	if err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	tmp := tmpF.Name()
	_ = tmpF.Close()
	defer os.Remove(tmp)

	if err := storage.DownloadToFile(s.st, sid, objPath, tmp); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if expectedSHA != "" {
		if got, serr := fileSHA256Hex(tmp); serr == nil && !strings.EqualFold(got, expectedSHA) {
			auth.WriteJSON(w, 500, 50001, nil, "backup SHA-256 verification failed")
			return
		}
	}
	dlName := filepath.Base(objPath)
	if isEnc == 1 {
		plainF, perr := os.CreateTemp("", "panel-dl-dec-*")
		if perr != nil {
			auth.WriteJSON(w, 500, 50001, nil, perr.Error())
			return
		}
		plainPath := plainF.Name()
		_ = plainF.Close()
		defer os.Remove(plainPath)
		if derr := storage.DecryptFile(s.st.Vault, tmp, plainPath); derr != nil {
			auth.WriteJSON(w, 500, 50001, nil, "decrypt backup failed: "+derr.Error())
			return
		}
		tmp = plainPath
		dlName = strings.TrimSuffix(dlName, ".enc")
	}
	serveSafeAttachment(w, r, tmp, dlName)
}

func (s *Server) handleRestoreBackup(w http.ResponseWriter, r *http.Request) {
	if !auth.RequireConfirm(w, r) {
		return
	}
	var nodeID, cat, srcID, srcName, sid, objPath, expectedSHA string
	var isEnc int
	if err := s.st.DB.QueryRow(`SELECT node_id, category, source_id, source_name, storage_id, object_path, COALESCE(sha256,''), is_encrypted FROM backup_records WHERE id=?`, r.PathValue("id")).
		Scan(&nodeID, &cat, &srcID, &srcName, &sid, &objPath, &expectedSHA, &isEnc); err != nil {
		auth.WriteJSON(w, 404, 40404, nil, "backup not found")
		return
	}
	if nodeID == "" {
		nodeID = "local"
	}
	tsk := s.taskMgr.StartAsyncStreamContext(nodeID, "backup", "恢复备份 "+srcName, func(ctx context.Context, appendLog func(string)) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		tmpF, err := os.CreateTemp("", "panel-restore-*")
		if err != nil {
			return err
		}
		tmp := tmpF.Name()
		_ = tmpF.Close()
		defer os.Remove(tmp)

		appendLog("[restore] downloading archive from storage...\n")
		if err := storage.DownloadToFile(s.st, sid, objPath, tmp); err != nil {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if expectedSHA != "" {
			if got, serr := fileSHA256Hex(tmp); serr == nil && !strings.EqualFold(got, expectedSHA) {
				return fmt.Errorf("backup SHA-256 mismatch (expected=%s, got=%s)", expectedSHA, got)
			}
		}
		archivePath := tmp
		if isEnc == 1 {
			appendLog("[restore] decrypting archive...\n")
			decF, derr := os.CreateTemp("", "panel-restore-dec-*")
			if derr != nil {
				return derr
			}
			decPath := decF.Name()
			_ = decF.Close()
			defer os.Remove(decPath)
			if derr := storage.DecryptFile(s.st.Vault, tmp, decPath); derr != nil {
				return derr
			}
			archivePath = decPath
		}
		if err := ctx.Err(); err != nil {
			return err
		}

		if nodeID != "local" && cat != "panel" {
			return s.restoreRemoteBackupArchiveContext(ctx, nodeID, cat, srcID, archivePath, appendLog)
		}
		return s.restoreLocalBackupArchive(cat, srcID, archivePath, appendLog)
	})
	auth.WriteJSON(w, 200, 0, tsk, "ok")
}

func (s *Server) restoreLocalBackupArchive(cat, srcID, archivePath string, appendLog func(string)) error {
	if srcID != "" && (cat == "postgresql" || cat == "mysql" || cat == "mariadb" || cat == "redis" || cat == "database" || cat == "db") {
		appendLog("[restore] restoring database server " + srcID + "...\n")
		if err := s.dbm.RestoreServer(srcID, archivePath); err != nil {
			return err
		}
		appendLog("[restore] database restore completed\n")
		return nil
	}
	if cat == "website" {
		stageDir, err := os.MkdirTemp("", "panel-webrestore-*")
		if err != nil {
			return err
		}
		defer os.RemoveAll(stageDir)
		if err := s.fm.Extract(archivePath, stageDir); err != nil {
			return err
		}
		var manifest struct {
			WebsiteID string `json:"website_id"`
			VhostPath string `json:"vhost_path"`
			RootDir   string `json:"root_dir"`
		}
		if b, rerr := os.ReadFile(filepath.Join(stageDir, "manifest.json")); rerr == nil {
			_ = json.Unmarshal(b, &manifest)
		}
		if manifest.VhostPath == "" && manifest.RootDir == "" && srcID != "" {
			_ = s.st.DB.QueryRow(`SELECT root_dir, vhost_path FROM websites WHERE id=?`, srcID).Scan(&manifest.RootDir, &manifest.VhostPath)
		}
		if manifest.VhostPath != "" && fileExists(filepath.Join(stageDir, "vhost.conf")) {
			_ = copyStreamFile(filepath.Join(stageDir, "vhost.conf"), manifest.VhostPath, 0o644)
		}
		if manifest.RootDir != "" && fileExists(filepath.Join(stageDir, "site")) {
			_ = copyDirTree(filepath.Join(stageDir, "site"), manifest.RootDir)
		}
		_, _ = s.wm.Reload()
		appendLog("[restore] website restored & web engine reloaded\n")
		return nil
	}
	if cat == "directory" || cat == "volume" {
		rawTarget := strings.TrimSpace(srcID)
		validAbs := rawTarget != "" && ((runtime.GOOS != "windows" && strings.HasPrefix(filepath.ToSlash(rawTarget), "/")) || (runtime.GOOS == "windows" && filepath.IsAbs(rawTarget)))
		if !validAbs {
			return fmt.Errorf("refusing to restore directory backup without a valid non-root target path: %q", srcID)
		}
		cleanTarget := filepath.Clean(rawTarget)
		slashTarget := filepath.ToSlash(cleanTarget)
		if slashTarget == "/" || slashTarget == "." {
			return fmt.Errorf("refusing to restore directory backup without a valid non-root target path: %q", srcID)
		}
		stageDir, err := os.MkdirTemp("", "panel-dirrestore-*")
		if err != nil {
			return err
		}
		defer os.RemoveAll(stageDir)
		if err := s.fm.Extract(archivePath, stageDir); err != nil {
			return err
		}
		entries, err := os.ReadDir(stageDir)
		if err != nil {
			return err
		}
		base := filepath.Base(cleanTarget)
		srcCopy := stageDir
		if len(entries) == 1 && entries[0].Name() == base {
			srcCopy = filepath.Join(stageDir, base)
		}
		info, serr := os.Stat(srcCopy)
		if serr != nil {
			return serr
		}
		appendLog("[restore] restoring directory backup to " + cleanTarget + "...\n")
		if !info.IsDir() {
			return copyStreamFile(srcCopy, cleanTarget, 0o644)
		}
		return copyDirTree(srcCopy, cleanTarget)
	}
	// Panel backup restore
	stageDir, err := os.MkdirTemp("", "panel-sysrestore-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stageDir)
	if err := s.fm.Extract(archivePath, stageDir); err != nil {
		return err
	}
	dbSrc := filepath.Join(stageDir, "panel.db")
	if !fileExists(dbSrc) {
		return fmt.Errorf("panel backup archive missing panel.db")
	}
	if err := s.replacePanelDataDir(stageDir, dbSrc); err != nil {
		return err
	}
	appendLog("[restore] panel database & keys restored (pre-restore backup saved); restarting...\n")
	go func() {
		time.Sleep(600 * time.Millisecond)
		s.exitFn()
	}()
	return nil
}

func (s *Server) restoreRemoteBackupArchive(nodeID, cat, srcID, localArchive string, appendLog func(string)) error {
	return s.restoreRemoteBackupArchiveContext(context.Background(), nodeID, cat, srcID, localArchive, appendLog)
}

func (s *Server) restoreRemoteBackupArchiveContext(ctx context.Context, nodeID, cat, srcID, localArchive string, appendLog func(string)) error {
	remoteTmp := fmt.Sprintf("/tmp/panel-restore-%s.tar.gz", vault.RandomHex(6))
	f, err := os.Open(localArchive)
	if err != nil {
		return err
	}
	defer f.Close()
	appendLog("[restore] streaming archive to remote node " + nodeID + "...\n")
	if err := s.uploadStreamToRemote(ctx, nodeID, remoteTmp, f); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	payload, _ := json.Marshal(map[string]string{
		"category":     cat,
		"source_id":    srcID,
		"archive_path": remoteTmp,
	})
	resp, err := s.hub.ForwardWithOptions(ctx, nodeID, http.MethodPost, "/api/v1/backups/agent-restore",
		map[string]string{"Content-Type": "application/json"}, payload, 5*time.Minute)
	if err != nil {
		return err
	}
	if resp.Status >= 400 {
		return fmt.Errorf("remote restore failed: %s", string(resp.Body))
	}
	appendLog("[restore] remote node restore completed\n")
	return nil
}

func (s *Server) handleAgentBackupArchive(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Category   string `json:"category"`
		ServerID   string `json:"server_id"`
		WebsiteID  string `json:"website_id"`
		SourcePath string `json:"source_path"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	tmpF, err := os.CreateTemp("", "panel-agent-bak-*")
	if err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	tmp := tmpF.Name()
	_ = tmpF.Close()
	if err := s.buildLocalBackupArchive(req.ServerID, req.WebsiteID, req.SourcePath, tmp); err != nil {
		_ = os.Remove(tmp)
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, map[string]string{"path": tmp}, "ok")
}

func (s *Server) handleAgentBackupRestore(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Category    string `json:"category"`
		SourceID    string `json:"source_id"`
		ArchivePath string `json:"archive_path"`
	}
	if err := decodeBody(r, &req); err != nil || req.ArchivePath == "" {
		auth.WriteJSON(w, 400, 40001, nil, "archive_path is required")
		return
	}
	defer os.Remove(req.ArchivePath)
	if err := s.restoreLocalBackupArchive(req.Category, req.SourceID, req.ArchivePath, func(string) {}); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleDeleteBackup(w http.ResponseWriter, r *http.Request) {
	if !auth.RequireConfirm(w, r) {
		return
	}
	var sid, objPath string
	if err := s.st.DB.QueryRow(`SELECT storage_id, object_path FROM backup_records WHERE id=?`, r.PathValue("id")).Scan(&sid, &objPath); err != nil {
		auth.WriteJSON(w, 404, 40404, nil, "backup not found")
		return
	}
	_ = storage.DeleteObject(s.st, sid, objPath)
	_, _ = s.st.DB.Exec(`DELETE FROM backup_records WHERE id=?`, r.PathValue("id"))
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleListAllSnapshots(w http.ResponseWriter, r *http.Request) {
	rows, err := s.st.DB.Query(`SELECT id, target_path, content, created_by, created_at FROM config_snapshots WHERE node_id='local' ORDER BY created_at DESC LIMIT 60`)
	if err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	defer rows.Close()
	list := make([]map[string]any, 0)
	for rows.Next() {
		var id, p, c, cb string
		var ca int64
		if rows.Scan(&id, &p, &c, &cb, &ca) == nil {
			list = append(list, map[string]any{"id": id, "target_path": p, "content": c, "created_by": cb, "created_at": ca})
		}
	}
	auth.WriteJSON(w, 200, 0, list, "ok")
}

// ==================== HOST SYSTEM, NETWORK INTERFACES, TRAFFIC & FORWARDS ====================

func (s *Server) handleUpdateForward(w http.ResponseWriter, r *http.Request) {
	var rule forward.Rule
	if err := decodeBody(r, &rule); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	updated, err := s.fw.Update(r.PathValue("id"), rule)
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	s.syncAllForwards()
	auth.WriteJSON(w, 200, 0, updated, "ok")
}

func (s *Server) handleNetworkInterfaces(w http.ResponseWriter, r *http.Request) {
	auth.WriteJSON(w, 200, 0, hostsys.NetworkInfo(), "ok")
}

func (s *Server) handleTrafficSummary(w http.ResponseWriter, r *http.Request) {
	auth.WriteJSON(w, 200, 0, s.trf.Summary(), "ok")
}

func (s *Server) handleTrafficSaveConfig(w http.ResponseWriter, r *http.Request) {
	var cfg traffic.Config
	if err := decodeBody(r, &cfg); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	saved, err := s.trf.SaveConfig(cfg)
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, saved, "ok")
}

func (s *Server) handleTrafficReset(w http.ResponseWriter, r *http.Request) {
	if err := s.trf.ResetCurrentCycle(); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, s.trf.Summary(), "ok")
}

func (s *Server) handleGetHostSystem(w http.ResponseWriter, r *http.Request) {
	auth.WriteJSON(w, 200, 0, hostsys.GetSystemInfo(s.st), "ok")
}

func (s *Server) handlePutHostSystem(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Hostname string `json:"hostname"`
		Timezone string `json:"timezone"`
		NTP      *bool  `json:"ntp_enabled"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if err := hostsys.UpdateSystemInfo(s.st, req.Hostname, req.Timezone, req.NTP); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, hostsys.GetSystemInfo(s.st), "ok")
}

func (s *Server) handleGetNetworkFiles(w http.ResponseWriter, r *http.Request) {
	res, err := hostsys.ReadNetworkFiles(s.st)
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, res, "ok")
}

func (s *Server) handlePutNetworkFiles(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Kind    string `json:"kind"` // resolv | hosts
		Content string `json:"content"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	_, actor := s.actor(r)
	p, err := hostsys.WriteNetworkFile(s.st, req.Kind, req.Content, actor)
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, map[string]string{"path": p}, "ok")
}

func (s *Server) handleHostPower(w http.ResponseWriter, r *http.Request) {
	if !auth.RequireConfirm(w, r) {
		return
	}
	var req struct {
		Action string `json:"action"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	msg, err := hostsys.PowerAction(req.Action)
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, map[string]string{"message": msg}, "ok")
}

// ==================== DISKS SMART & REMOTE MOUNTS ====================

func (s *Server) handleDiskSmart(w http.ResponseWriter, r *http.Request) {
	items, hasTool := disk.ScanSMART()
	auth.WriteJSON(w, 200, 0, map[string]any{"smartctl_installed": hasTool, "items": items}, "ok")
}

func (s *Server) handleDiskSmartInstall(w http.ResponseWriter, r *http.Request) {
	tsk := s.taskMgr.StartAsyncStreamContext("local", "install_tool", "安装 smartmontools", func(ctx context.Context, appendLog func(string)) error {
		return disk.InstallSmartmontoolsContext(ctx, appendLog)
	})
	auth.WriteJSON(w, 200, 0, tsk, "ok")
}

func (s *Server) handleListRemoteMounts(w http.ResponseWriter, r *http.Request) {
	list, err := disk.ListRemoteMounts(s.st)
	if err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, list, "ok")
}

func (s *Server) handleSaveRemoteMount(w http.ResponseWriter, r *http.Request) {
	var item disk.RemoteMount
	if err := decodeBody(r, &item); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	saved, err := disk.SaveRemoteMount(s.st, item)
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, saved, "ok")
}

func (s *Server) handleMountRemote(w http.ResponseWriter, r *http.Request) {
	if err := disk.MountRemote(s.st, r.PathValue("id")); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleUnmountRemote(w http.ResponseWriter, r *http.Request) {
	if err := disk.UnmountRemote(s.st, r.PathValue("id")); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleDeleteRemoteMount(w http.ResponseWriter, r *http.Request) {
	if err := disk.DeleteRemoteMount(s.st, r.PathValue("id")); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

// ==================== SSH GUARD ====================

func (s *Server) handleGetSSHGuard(w http.ResponseWriter, r *http.Request) {
	auth.WriteJSON(w, 200, 0, s.sshg.Status(), "ok")
}

func (s *Server) handlePutSSHGuardConfig(w http.ResponseWriter, r *http.Request) {
	var cfg struct {
		Enabled   bool     `json:"enabled"`
		WindowSec int      `json:"window_sec"`
		MaxFails  int      `json:"max_fails"`
		BanHours  int      `json:"ban_hours"`
		Whitelist []string `json:"whitelist"`
	}
	if err := decodeBody(r, &cfg); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	saved, err := s.sshg.SaveConfig(cfg)
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, saved, "ok")
}

func (s *Server) handleScanSSHGuard(w http.ResponseWriter, r *http.Request) {
	banned, err := s.sshg.ScanOnce(true)
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, map[string]any{"banned": banned, "status": s.sshg.Status()}, "ok")
}

func (s *Server) handleBanSSHGuard(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IP     string `json:"ip"`
		Reason string `json:"reason"`
		Hours  int    `json:"hours"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if err := s.sshg.BanIP(req.IP, "", 1, req.Hours, req.Reason); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleUnbanSSHGuard(w http.ResponseWriter, r *http.Request) {
	ip, err := url.PathUnescape(r.PathValue("ip"))
	if err != nil || ip == "" {
		ip = r.PathValue("ip")
	}
	_ = s.sshg.UnbanIP(ip)
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleClearSSHGuard(w http.ResponseWriter, r *http.Request) {
	if !auth.RequireConfirm(w, r) {
		return
	}
	_ = s.sshg.ClearAll()
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

// ==================== UPTIME MONITORS, ALERT RULES & EVENTS ====================

func (s *Server) handleListUptimeMonitors(w http.ResponseWriter, r *http.Request) {
	list, err := s.monSvc.ListMonitors()
	if err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, list, "ok")
}

func (s *Server) handleSaveUptimeMonitor(w http.ResponseWriter, r *http.Request) {
	var m monitors.UptimeMonitor
	if err := decodeBody(r, &m); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	saved, err := s.monSvc.SaveMonitor(m)
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, saved, "ok")
}

func (s *Server) handleProbeUptimeMonitor(w http.ResponseWriter, r *http.Request) {
	res, err := s.monSvc.ProbeByID(r.PathValue("id"))
	if err != nil {
		auth.WriteJSON(w, 404, 40404, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, res, "ok")
}

func (s *Server) handleDeleteUptimeMonitor(w http.ResponseWriter, r *http.Request) {
	_ = s.monSvc.DeleteMonitor(r.PathValue("id"))
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleUptimeMonitorHistory(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	items, err := s.monSvc.ListHistory(r.PathValue("id"), limit)
	if err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, items, "ok")
}

func (s *Server) handleListAlertRules(w http.ResponseWriter, r *http.Request) {
	list, err := s.monSvc.ListAlertRules()
	if err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, list, "ok")
}

func (s *Server) handleSaveAlertRule(w http.ResponseWriter, r *http.Request) {
	var rule monitors.AlertRule
	if err := decodeBody(r, &rule); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	saved, err := s.monSvc.SaveAlertRule(rule)
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, saved, "ok")
}

func (s *Server) handleDeleteAlertRule(w http.ResponseWriter, r *http.Request) {
	_ = s.monSvc.DeleteAlertRule(r.PathValue("id"))
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleListAlertEvents(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	list, err := s.monSvc.ListAlertEvents(limit)
	if err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, list, "ok")
}

func (s *Server) handleClearAlertEvents(w http.ResponseWriter, r *http.Request) {
	_ = s.monSvc.ClearAlertEvents()
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

// ==================== TUNNEL & RELAY TOOLS ====================

func (s *Server) handleListTunnels(w http.ResponseWriter, r *http.Request) {
	auth.WriteJSON(w, 200, 0, s.tm.TunnelStatuses(), "ok")
}

func (s *Server) handleInstallTunnel(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var req struct {
		ConfigText string `json:"config_text"`
		ExtraArgs  string `json:"extra_args"`
	}
	_ = decodeBody(r, &req)
	tsk := s.taskMgr.StartAsyncStreamContext("local", "install_engine", "安装穿透/中转工具 "+id, func(ctx context.Context, appendLog func(string)) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return s.tm.InstallTunnel(id, req.ConfigText, req.ExtraArgs, appendLog)
	})
	auth.WriteJSON(w, 200, 0, tsk, "ok")
}

func (s *Server) handleSaveTunnelConfig(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ConfigText string `json:"config_text"`
		ExtraArgs  string `json:"extra_args"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if err := s.tm.SaveTunnelConfig(r.PathValue("id"), req.ConfigText, req.ExtraArgs); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleTunnelAction(w http.ResponseWriter, r *http.Request) {
	if err := s.tm.ActionTunnel(r.PathValue("id"), r.PathValue("action")); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleTunnelLogs(w http.ResponseWriter, r *http.Request) {
	txt, err := s.tm.LogsTunnel(r.PathValue("id"))
	if err != nil && txt == "" {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, map[string]string{"logs": txt}, "ok")
}

func (s *Server) handleUninstallTunnel(w http.ResponseWriter, r *http.Request) {
	if !auth.RequireConfirm(w, r) {
		return
	}
	purge := r.URL.Query().Get("purge") == "1"
	if err := s.tm.UninstallTunnel(r.PathValue("id"), purge); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}
