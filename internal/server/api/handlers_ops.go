package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"panel/internal/agentcore/dbclient"
	"panel/internal/agentcore/docker"
	"panel/internal/agentcore/website"
	"panel/internal/auth"
	"panel/internal/server/acme"
	"panel/internal/server/nodehub"
	"panel/internal/server/storage"
	"panel/internal/server/tasks"
	"panel/internal/vault"
)

// ==================== CONTAINERS & DOCKER ====================

func (s *Server) handleListContainers(w http.ResponseWriter, r *http.Request) {
	installed := s.dm.Available()
	var list []docker.ContainerSummary
	if installed {
		list, _ = s.dm.ListContainers()
	}
	auth.WriteJSON(w, 200, 0, map[string]any{"installed": installed, "items": list}, "ok")
}

func (s *Server) handleCreateContainer(w http.ResponseWriter, r *http.Request) {
	var spec docker.ContainerCreateSpec
	if err := decodeBody(r, &spec); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	id, err := s.dm.CreateContainer(spec)
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, map[string]string{"id": id}, "ok")
}

func (s *Server) handleInspectContainer(w http.ResponseWriter, r *http.Request) {
	info, err := s.dm.InspectContainer(r.PathValue("id"))
	if err != nil {
		if errors.Is(err, docker.ErrContainerNotFound) {
			auth.WriteJSON(w, 404, 40404, nil, err.Error())
			return
		}
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if p, ok := auth.GetPrincipal(r); (ok && p.IsViewer()) || strings.EqualFold(r.Header.Get("X-Panel-Role"), "viewer") {
		masked := make([]string, 0, len(info.Spec.Env))
		for _, kv := range info.Spec.Env {
			if idx := strings.IndexByte(kv, '='); idx >= 0 {
				masked = append(masked, kv[:idx+1]+"••••••••")
			} else {
				masked = append(masked, "••••••••")
			}
		}
		info.Spec.Env = masked
	}
	auth.WriteJSON(w, 200, 0, info, "ok")
}

func (s *Server) handleUpdateContainer(w http.ResponseWriter, r *http.Request) {
	if !auth.RequireConfirm(w, r) {
		return
	}
	var spec docker.ContainerCreateSpec
	if err := decodeBody(r, &spec); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	newID, err := s.dm.RecreateContainer(r.PathValue("id"), spec)
	if err != nil {
		if errors.Is(err, docker.ErrContainerNotFound) {
			auth.WriteJSON(w, 404, 40404, nil, err.Error())
			return
		}
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	uid, uname := s.actor(r)
	s.st.WriteAudit(uid, uname, "operation", "local", "docker", "container_recreate", spec.Name, s.authSvc.ClientIP(r), r.UserAgent(), 200, 0, "")
	auth.WriteJSON(w, 200, 0, map[string]string{"id": newID}, "ok")
}

func (s *Server) handleContainerAction(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	action := r.PathValue("action")
	if err := s.dm.ContainerAction(id, action); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleDeleteContainer(w http.ResponseWriter, r *http.Request) {
	if !auth.RequireConfirm(w, r) {
		return
	}
	id := r.PathValue("id")
	force := r.URL.Query().Get("force") == "1"
	vol := r.URL.Query().Get("remove_volumes") == "1"
	if err := s.dm.RemoveContainer(id, force, vol); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleParseDockerRun(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Command string `json:"command"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, docker.ParseDockerRun(req.Command), "ok")
}

func (s *Server) handleInstallDocker(w http.ResponseWriter, r *http.Request) {
	region := s.st.GetSetting("network_region")
	tsk := s.taskMgr.StartAsyncStreamContext("local", "install_engine", "安装 Docker Engine", func(ctx context.Context, appendLog func(string)) error {
		if runtime.GOOS != "linux" {
			appendLog("[win-mock] Docker ready\n")
			return nil
		}
		cmd := "export DEBIAN_FRONTEND=noninteractive; curl -fsSL https://get.docker.com | sh && systemctl enable --now docker"
		if region == "cn" {
			cmd = "export DEBIAN_FRONTEND=noninteractive; curl -fsSL https://get.docker.com | sh -s docker --mirror Aliyun && systemctl enable --now docker"
		}
		return tasks.RunShellStreamContext(ctx, cmd, appendLog)
	})
	auth.WriteJSON(w, 200, 0, tsk, "ok")
}

func (s *Server) handleListImages(w http.ResponseWriter, r *http.Request) {
	imgs, err := s.dm.ListImages()
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, imgs, "ok")
}

func (s *Server) handleDockerPrune(w http.ResponseWriter, r *http.Request) {
	if !auth.RequireConfirm(w, r) {
		return
	}
	out, err := s.dm.Prune()
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, out)
		return
	}
	auth.WriteJSON(w, 200, 0, map[string]string{"output": out}, "ok")
}

func (s *Server) handleGetDockerMirrors(w http.ResponseWriter, r *http.Request) {
	auth.WriteJSON(w, 200, 0, map[string]any{"mirrors": s.dm.ReadDaemonMirrors()}, "ok")
}

func (s *Server) handleListRegistries(w http.ResponseWriter, r *http.Request) {
	rows, err := s.st.DB.Query(`SELECT id, name, registry_url, username, is_mirror FROM docker_registries ORDER BY created_at DESC`)
	if err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, nm, u, usr string
		var mir int
		if rows.Scan(&id, &nm, &u, &usr, &mir) == nil {
			list = append(list, map[string]any{"id": id, "name": nm, "registry_url": u, "username": usr, "is_mirror": mir == 1})
		}
	}
	auth.WriteJSON(w, 200, 0, list, "ok")
}

func (s *Server) handleSaveRegistries(w http.ResponseWriter, r *http.Request) {
	idParam := strings.TrimSpace(r.PathValue("id"))
	if r.Method == http.MethodDelete && idParam != "" {
		res, err := s.st.DB.Exec(`DELETE FROM docker_registries WHERE id=?`, idParam)
		if err != nil {
			auth.WriteJSON(w, 500, 50001, nil, err.Error())
			return
		}
		if n, _ := res.RowsAffected(); n == 0 {
			auth.WriteJSON(w, 404, 40404, nil, "registry not found")
			return
		}
		auth.WriteJSON(w, 200, 0, nil, "ok")
		return
	}
	var req struct {
		Mirrors  []string `json:"mirrors"`
		Name     string   `json:"name"`
		URL      string   `json:"registry_url"`
		Username string   `json:"username"`
		Password string   `json:"password"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if req.Mirrors != nil {
		if err := s.dm.WriteDaemonMirrors(req.Mirrors); err != nil {
			auth.WriteJSON(w, 400, 40001, nil, err.Error())
			return
		}
	}
	if idParam != "" {
		if req.URL == "" {
			auth.WriteJSON(w, 400, 40001, nil, "registry_url is required")
			return
		}
		nm := strings.TrimSpace(req.Name)
		if nm == "" {
			nm = req.URL
		}
		if req.Password != "" && req.Password != "••••••••" {
			pwEnc, err := s.st.Vault.Encrypt(req.Password)
			if err != nil {
				auth.WriteJSON(w, 500, 50001, nil, err.Error())
				return
			}
			_, err = s.st.DB.Exec(`UPDATE docker_registries SET name=?, registry_url=?, username=?, password_enc=? WHERE id=?`,
				nm, req.URL, req.Username, pwEnc, idParam)
			if err != nil {
				auth.WriteJSON(w, 400, 40001, nil, err.Error())
				return
			}
		} else {
			_, err := s.st.DB.Exec(`UPDATE docker_registries SET name=?, registry_url=?, username=? WHERE id=?`,
				nm, req.URL, req.Username, idParam)
			if err != nil {
				auth.WriteJSON(w, 400, 40001, nil, err.Error())
				return
			}
		}
		auth.WriteJSON(w, 200, 0, nil, "ok")
		return
	}
	if req.URL != "" {
		pwEnc, _ := s.st.Vault.Encrypt(req.Password)
		nm := req.Name
		if nm == "" {
			nm = req.URL
		}
		if _, err := s.st.DB.Exec(`INSERT INTO docker_registries(id, name, registry_url, username, password_enc, is_mirror, created_at)
			VALUES (?, ?, ?, ?, ?, 0, ?) ON CONFLICT(name) DO UPDATE SET registry_url=excluded.registry_url, username=excluded.username, password_enc=excluded.password_enc`,
			newID("reg"), nm, req.URL, req.Username, pwEnc, time.Now().Unix()); err != nil {
			auth.WriteJSON(w, 400, 40001, nil, err.Error())
			return
		}
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleDeleteStack(w http.ResponseWriter, r *http.Request) {
	if !auth.RequireConfirm(w, r) {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		auth.WriteJSON(w, 400, 40001, nil, "stack id is required")
		return
	}
	if err := s.dm.DeleteStack(id); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleContainerStats(w http.ResponseWriter, r *http.Request) {
	stats, err := s.dm.ContainerStats()
	if err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, stats, "ok")
}

func (s *Server) handleListStacks(w http.ResponseWriter, r *http.Request) {
	isViewer := false
	if p, ok := auth.GetPrincipal(r); ok && p.IsViewer() {
		isViewer = true
	} else if strings.EqualFold(r.Header.Get("X-Panel-Role"), "viewer") {
		isViewer = true
	}
	rows, err := s.st.DB.Query(`SELECT id, name, work_dir, compose_yaml, env_enc, status, updated_at FROM compose_stacks WHERE node_id='local' ORDER BY updated_at DESC`)
	if err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, nm, wd, yml, envEnc, st string
		var up int64
		if rows.Scan(&id, &nm, &wd, &yml, &envEnc, &st, &up) == nil {
			envPlain := ""
			composeOut := yml
			if !isViewer {
				envPlain, _ = s.st.Vault.Decrypt(envEnc)
			} else {
				composeOut = ""
			}
			list = append(list, map[string]any{
				"id":               id,
				"name":             nm,
				"work_dir":         wd,
				"compose_yaml":     composeOut,
				"compose_redacted": isViewer && yml != "",
				"env":              envPlain,
				"env_redacted":     isViewer && envEnc != "",
				"status":           st,
				"updated_at":       up,
			})
		}
	}
	auth.WriteJSON(w, 200, 0, list, "ok")
}

func (s *Server) handleSaveStack(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name        string `json:"name"`
		ComposeYAML string `json:"compose_yaml"`
		Env         string `json:"env"`
		Action      string `json:"action"`
		PurgeData   bool   `json:"purge_data"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if req.PurgeData && !auth.RequireConfirm(w, r) {
		return
	}
	out, err := s.dm.SaveAndRunStackWithOptions(req.Name, req.ComposeYAML, req.Env, req.Action, req.PurgeData)
	if err != nil {
		auth.WriteJSON(w, 400, 40001, map[string]string{"output": out}, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, map[string]string{"output": out}, "ok")
}

func (s *Server) handleStackAction(w http.ResponseWriter, r *http.Request) {
	nm := r.PathValue("name")
	act := r.PathValue("action")
	var yml, envEnc string
	if err := s.st.DB.QueryRow(`SELECT compose_yaml, env_enc FROM compose_stacks WHERE node_id='local' AND name=?`, nm).Scan(&yml, &envEnc); err != nil {
		auth.WriteJSON(w, 404, 40404, nil, "stack not found")
		return
	}
	envPlain, _ := s.st.Vault.Decrypt(envEnc)
	out, err := s.dm.SaveAndRunStack(nm, yml, envPlain, act)
	if err != nil {
		auth.WriteJSON(w, 400, 40001, map[string]string{"output": out}, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, map[string]string{"output": out}, "ok")
}

func (s *Server) handleListAppTemplates(w http.ResponseWriter, r *http.Request) {
	rows, err := s.st.DB.Query(`SELECT id, slug, name, category, version, compose_yaml, is_builtin FROM app_templates ORDER BY is_builtin DESC, name ASC`)
	if err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	defer rows.Close()
	var out []map[string]any
	for rows.Next() {
		var id, slug, nm, cat, ver, yml string
		var builtin int
		if rows.Scan(&id, &slug, &nm, &cat, &ver, &yml, &builtin) == nil {
			out = append(out, map[string]any{"id": id, "slug": slug, "name": nm, "category": cat, "version": ver, "compose_yaml": yml, "is_builtin": builtin == 1})
		}
	}
	auth.WriteJSON(w, 200, 0, out, "ok")
}

var reEnvKey = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func (s *Server) handleInstallApp(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Slug      string          `json:"slug"`
		Name      string          `json:"name"`
		NodeID    string          `json:"node_id"`
		Env       json.RawMessage `json:"env"`
		PurgeData bool            `json:"purge_data"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if req.PurgeData && !auth.RequireConfirm(w, r) {
		return
	}
	var yml, envSchema string
	if err := s.st.DB.QueryRow(`SELECT compose_yaml, env_schema_json FROM app_templates WHERE slug=?`, req.Slug).Scan(&yml, &envSchema); err != nil {
		auth.WriteJSON(w, 404, 40404, nil, "template not found")
		return
	}
	stackName := strings.TrimSpace(req.Name)
	if stackName == "" {
		stackName = req.Slug + "-1"
	}
	envMap := map[string]string{"TZ": "Asia/Shanghai"}
	var schemaItems []struct {
		Key     string `json:"key"`
		Default string `json:"default"`
	}
	if json.Unmarshal([]byte(envSchema), &schemaItems) == nil {
		for _, item := range schemaItems {
			if reEnvKey.MatchString(item.Key) && item.Default != "" {
				envMap[item.Key] = item.Default
			}
		}
	}
	if len(req.Env) > 0 && string(req.Env) != "null" {
		var rawMap map[string]string
		var rawStr string
		if json.Unmarshal(req.Env, &rawMap) == nil {
			for k, v := range rawMap {
				if reEnvKey.MatchString(k) {
					v = strings.ReplaceAll(strings.ReplaceAll(v, "\r", ""), "\n", "")
					envMap[k] = v
				}
			}
		} else if json.Unmarshal(req.Env, &rawStr) == nil {
			for _, ln := range strings.Split(rawStr, "\n") {
				ln = strings.TrimSpace(ln)
				if ln == "" || strings.HasPrefix(ln, "#") {
					continue
				}
				if eq := strings.IndexByte(ln, '='); eq > 0 {
					k := strings.TrimSpace(ln[:eq])
					if reEnvKey.MatchString(k) {
						envMap[k] = strings.TrimSpace(strings.ReplaceAll(ln[eq+1:], "\r", ""))
					}
				}
			}
		}
	}
	keys := make([]string, 0, len(envMap))
	for k := range envMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var envBuf strings.Builder
	for _, k := range keys {
		envBuf.WriteString(k)
		envBuf.WriteByte('=')
		envBuf.WriteString(envMap[k])
		envBuf.WriteByte('\n')
	}
	envText := envBuf.String()
	targetNode := strings.TrimSpace(req.NodeID)
	if targetNode == "" {
		targetNode = strings.TrimSpace(r.Header.Get("X-Node-ID"))
	}
	if targetNode != "" && targetNode != "local" {
		payload, _ := json.Marshal(map[string]any{
			"name":         stackName,
			"compose_yaml": yml,
			"env":          envText,
			"action":       "up",
			"purge_data":   req.PurgeData,
		})
		fwdHeaders := map[string]string{"Content-Type": "application/json"}
		if req.PurgeData {
			fwdHeaders["X-Confirm-Action"] = "true"
		}
		tsk := s.taskMgr.StartAsyncStreamContext(targetNode, "install_app", "远程部署应用 "+stackName, func(ctx context.Context, appendLog func(string)) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			appendLog(fmt.Sprintf("正在向节点 %s 下发应用 %s ...\n", targetNode, stackName))
			resp, err := s.hub.ForwardWithOptions(ctx, targetNode, http.MethodPost, "/api/v1/docker/stacks", fwdHeaders, payload, 180*time.Second)
			if err != nil {
				return err
			}
			if resp.Error != "" {
				return errors.New(resp.Error)
			}
			appendLog(string(resp.Body) + "\n")
			if resp.Status >= 400 {
				return fmt.Errorf("remote deploy failed (%d)", resp.Status)
			}
			return nil
		})
		auth.WriteJSON(w, 200, 0, tsk, "ok")
		return
	}
	tsk := s.taskMgr.StartAsyncStreamContext("local", "install_app", "部署应用 "+stackName, func(ctx context.Context, appendLog func(string)) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return s.dm.SaveAndRunStackStreamWithOptions(stackName, yml, envText, "up", req.PurgeData, appendLog)
	})
	auth.WriteJSON(w, 200, 0, tsk, "ok")
}

// ==================== WEBSITES, CERTS & DNS ====================

func (s *Server) handleListWebsites(w http.ResponseWriter, r *http.Request) {
	installed, eng, ver := s.wm.EngineStatus()
	sites, _ := s.wm.List()
	block := s.st.GetSetting("block_unmatched_domains") == "true"
	auth.WriteJSON(w, 200, 0, map[string]any{
		"engine_installed":        installed,
		"engine":                  eng,
		"version":                 ver,
		"block_unmatched_domains": block,
		"items":                   sites,
	}, "ok")
}

func (s *Server) handleInstallWebEngine(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Engine  string `json:"engine"`
		Version string `json:"version"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	tsk := s.taskMgr.StartAsyncStreamContext("local", "install_engine", "安装 Web 引擎 "+req.Engine+" "+req.Version, func(ctx context.Context, appendLog func(string)) error {
		return s.wm.InstallEngineStreamContext(ctx, req.Engine, req.Version, appendLog)
	})
	auth.WriteJSON(w, 200, 0, tsk, "ok")
}

func (s *Server) handleUninstallWebEngine(w http.ResponseWriter, r *http.Request) {
	if !auth.RequireConfirm(w, r) {
		return
	}
	tsk := s.taskMgr.StartAsyncStreamContext("local", "install_engine", "卸载 Web 引擎", func(ctx context.Context, appendLog func(string)) error {
		return s.wm.UninstallEngineStreamContext(ctx, appendLog)
	})
	auth.WriteJSON(w, 200, 0, tsk, "ok")
}

func (s *Server) handleDefaultBlock(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if err := s.wm.SetDefaultBlock(req.Enabled); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, map[string]bool{"enabled": req.Enabled}, "ok")
}

func (s *Server) handleCreateWebsite(w http.ResponseWriter, r *http.Request) {
	var site website.Site
	if err := decodeBody(r, &site); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	created, err := s.wm.Create(site)
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, created, "ok")
}

func (s *Server) handleToggleWebsite(w http.ResponseWriter, r *http.Request) {
	if err := s.wm.Toggle(r.PathValue("id")); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleDeleteWebsite(w http.ResponseWriter, r *http.Request) {
	if !auth.RequireConfirm(w, r) {
		return
	}
	_ = s.wm.Delete(r.PathValue("id"))
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleNginxTest(w http.ResponseWriter, r *http.Request) {
	out, err := s.wm.Test()
	if err != nil {
		auth.WriteJSON(w, 400, 40001, map[string]string{"output": out}, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, map[string]string{"output": out}, "ok")
}

func (s *Server) handleNginxReload(w http.ResponseWriter, r *http.Request) {
	out, err := s.wm.Reload()
	if err != nil {
		auth.WriteJSON(w, 400, 40001, map[string]string{"output": out}, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, map[string]string{"output": out}, "ok")
}

func (s *Server) handleListCerts(w http.ResponseWriter, r *http.Request) {
	rows, err := s.st.DB.Query(`SELECT id, primary_domain, domains_json, source, challenge_type, issuer, not_after, auto_renew, renew_status FROM certificates ORDER BY created_at DESC`)
	if err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, dom, doms, src, chal, iss, rst string
		var notAfter int64
		var ar int
		if rows.Scan(&id, &dom, &doms, &src, &chal, &iss, &notAfter, &ar, &rst) == nil {
			list = append(list, map[string]any{"id": id, "primary_domain": dom, "domains_json": doms, "source": src, "challenge_type": chal, "issuer": iss, "not_after": notAfter, "auto_renew": ar == 1, "renew_status": rst})
		}
	}
	auth.WriteJSON(w, 200, 0, list, "ok")
}

func (s *Server) handleUploadCert(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID      string `json:"id"`
		Domain  string `json:"primary_domain"`
		CertPEM string `json:"cert_pem"`
		KeyPEM  string `json:"key_pem"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	id := strings.TrimSpace(req.ID)
	isUpdate := id != ""
	if id == "" {
		id = newID("crt")
	} else if !regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`).MatchString(id) {
		auth.WriteJSON(w, 400, 40001, nil, "invalid certificate id")
		return
	}
	certDir := filepath.Join(s.st.DataDir, "certs", id)
	meta, err := vault.WriteCertKeyPair(
		filepath.Join(certDir, "fullchain.pem"),
		filepath.Join(certDir, "privkey.pem"),
		[]byte(strings.TrimSpace(req.CertPEM)+"\n"),
		[]byte(strings.TrimSpace(req.KeyPEM)+"\n"),
	)
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	dom := strings.TrimSpace(req.Domain)
	if dom == "" {
		if len(meta.DNSNames) > 0 {
			dom = meta.DNSNames[0]
		} else if len(meta.IPAddresses) > 0 {
			dom = meta.IPAddresses[0]
		}
	}
	issuer := meta.Issuer
	if issuer == "" {
		issuer = "Manual PEM"
	}
	keyEnc, _ := s.st.Vault.Encrypt(req.KeyPEM)
	now := time.Now().Unix()
	if isUpdate {
		res, uerr := s.st.DB.Exec(`UPDATE certificates SET primary_domain=COALESCE(NULLIF(?,''),primary_domain), cert_pem=?, key_pem_enc=?, issuer=?, not_before=?, not_after=?, renew_status='active', renew_error='', updated_at=? WHERE id=?`,
			dom, req.CertPEM, keyEnc, issuer, meta.NotBefore, meta.NotAfter, now, id)
		if uerr != nil {
			auth.WriteJSON(w, 400, 40001, nil, uerr.Error())
			return
		}
		if aff, _ := res.RowsAffected(); aff > 0 {
			s.onCertReplaced(id, "manual_upload")
			auth.WriteJSON(w, 200, 0, map[string]string{"id": id}, "ok")
			return
		}
	}
	_, err = s.st.DB.Exec(`INSERT INTO certificates(id, primary_domain, domains_json, source, challenge_type, cert_pem, key_pem_enc, issuer, not_before, not_after, auto_renew, created_at, updated_at)
		VALUES (?, ?, ?, 'upload', 'manual', ?, ?, ?, ?, ?, 0, ?, ?)`,
		id, dom, fmt.Sprintf("[%q]", dom), req.CertPEM, keyEnc, issuer, meta.NotBefore, meta.NotAfter, now, now)
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, map[string]string{"id": id}, "ok")
}

func (s *Server) handleDeleteCert(w http.ResponseWriter, r *http.Request) {
	if !auth.RequireConfirm(w, r) {
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if !regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`).MatchString(id) {
		auth.WriteJSON(w, 400, 40001, nil, "invalid certificate id")
		return
	}
	_, _ = s.st.DB.Exec(`DELETE FROM certificates WHERE id=?`, id)
	_ = os.RemoveAll(filepath.Join(s.st.DataDir, "certs", id))
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleIssueCert(w http.ResponseWriter, r *http.Request) {
	var req acme.IssueRequest
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if len(req.Domains) == 0 {
		auth.WriteJSON(w, 400, 40001, nil, "domains required")
		return
	}
	tsk := s.taskMgr.StartAsyncStreamContext("local", "acme_issue", "ACME 申请证书 "+req.Domains[0], func(ctx context.Context, appendLog func(string)) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		_, err := s.acmeSvc.Issue(req, appendLog)
		return err
	})
	auth.WriteJSON(w, 200, 0, tsk, "ok")
}

func (s *Server) handleRenewCert(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	tsk := s.taskMgr.StartAsyncStreamContext("local", "acme_renew", "ACME 续签证书 "+id, func(ctx context.Context, appendLog func(string)) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := s.acmeSvc.RenewByID(id, appendLog)
		if err == nil {
			s.onCertReplaced(id, "manual_renew")
		}
		return err
	})
	auth.WriteJSON(w, 200, 0, tsk, "ok")
}

func (s *Server) handleWebsiteSSL(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CertID       string `json:"cert_id"`
		HTTPSEnabled bool   `json:"https_enabled"`
		ForceHTTPS   bool   `json:"force_https"`
		CertPEM      string `json:"cert_pem,omitempty"`
		KeyPEM       string `json:"key_pem,omitempty"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	nodeID := strings.TrimSpace(r.Header.Get("X-Node-ID"))
	if nodeID != "" && nodeID != "local" {
		if req.CertID != "" {
			var cPEM, kEnc string
			if err := s.st.DB.QueryRow(`SELECT cert_pem, key_pem_enc FROM certificates WHERE id=?`, req.CertID).Scan(&cPEM, &kEnc); err == nil {
				if kPEM, derr := s.st.Vault.Decrypt(kEnc); derr == nil {
					req.CertPEM = cPEM
					req.KeyPEM = kPEM
				}
			}
		}
		payload, _ := json.Marshal(req)
		resp, err := s.hub.ForwardWithOptions(r.Context(), nodeID, http.MethodPost, r.URL.RequestURI(),
			map[string]string{"Content-Type": "application/json"}, payload, 25*time.Second)
		if err != nil {
			auth.WriteJSON(w, http.StatusBadGateway, 50201, nil, err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(resp.Status)
		_, _ = w.Write(resp.Body)
		return
	}
	if req.CertID != "" && req.CertPEM != "" && req.KeyPEM != "" && regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`).MatchString(req.CertID) {
		certDir := filepath.Join(s.st.DataDir, "certs", req.CertID)
		if _, err := vault.WriteCertKeyPair(filepath.Join(certDir, "fullchain.pem"), filepath.Join(certDir, "privkey.pem"), []byte(strings.TrimSpace(req.CertPEM)+"\n"), []byte(strings.TrimSpace(req.KeyPEM)+"\n")); err != nil {
			auth.WriteJSON(w, 400, 40001, nil, err.Error())
			return
		}
	}
	if err := s.wm.BindCert(r.PathValue("id"), req.CertID, req.HTTPSEnabled, req.ForceHTTPS); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleWebsitePreviewConf(w http.ResponseWriter, r *http.Request) {
	var site website.Site
	if err := decodeBody(r, &site); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	prev, err := s.wm.Preview(site)
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, prev, "ok")
}

func (s *Server) handleWebsiteGetConf(w http.ResponseWriter, r *http.Request) {
	vp, conf, ep, ec, inc, err := s.wm.GetConfDetail(r.PathValue("id"))
	if err != nil {
		auth.WriteJSON(w, 404, 40404, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, map[string]string{
		"path":              vp,
		"content":           conf,
		"extra_path":        ep,
		"extra_content":     ec,
		"include_directive": inc,
	}, "ok")
}

func (s *Server) handleWebsiteSaveConf(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Content      string  `json:"content"`
		ExtraContent *string `json:"extra_content"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	p, _ := auth.GetPrincipal(r)
	actor := "admin"
	if p != nil {
		actor = p.Username
	}
	if err := s.wm.SaveConfWithExtra(r.PathValue("id"), req.Content, req.ExtraContent, actor); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleListDNSAccounts(w http.ResponseWriter, r *http.Request) {
	rows, err := s.st.DB.Query(`SELECT id, name, provider, created_at FROM dns_accounts ORDER BY created_at DESC`)
	if err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, nm, pr string
		var ca int64
		if rows.Scan(&id, &nm, &pr, &ca) == nil {
			list = append(list, map[string]any{"id": id, "name": nm, "provider": pr, "created_at": ca})
		}
	}
	auth.WriteJSON(w, 200, 0, list, "ok")
}

func (s *Server) handleCreateDNSAccount(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name        string `json:"name"`
		Provider    string `json:"provider"`
		Credentials string `json:"credentials"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	enc, _ := s.st.Vault.Encrypt(req.Credentials)
	now := time.Now().Unix()
	id := newID("dns")
	_, err := s.st.DB.Exec(`INSERT INTO dns_accounts(id, name, provider, credentials_enc, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)`,
		id, req.Name, req.Provider, enc, now, now)
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, map[string]string{"id": id}, "ok")
}

func (s *Server) handleDeleteDNSAccount(w http.ResponseWriter, r *http.Request) {
	_, _ = s.st.DB.Exec(`DELETE FROM dns_accounts WHERE id=?`, r.PathValue("id"))
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

// ==================== DATABASES, BACKUPS & STORAGES ====================

func (s *Server) handleListDBServers(w http.ResponseWriter, r *http.Request) {
	list, err := s.dbm.ListServers(r.URL.Query().Get("engine"))
	if err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, list, "ok")
}

func (s *Server) handleInstallDBEngine(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Engine     string `json:"engine"`
		Version    string `json:"version"`
		DeployMode string `json:"deploy_mode"`
		BindAddr   string `json:"bind_addr"`
		Port       int    `json:"port"`
		External   bool   `json:"external"`
		Host       string `json:"host"`
		User       string `json:"admin_user"`
		Password   string `json:"password"`
		PurgeData  bool   `json:"purge_data"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	mode := strings.ToLower(strings.TrimSpace(req.DeployMode))
	if req.External {
		mode = "external"
	}
	if mode == "" {
		mode = "container"
	}
	if mode != "container" && mode != "native" && mode != "external" {
		auth.WriteJSON(w, 400, 40001, nil, "deploy_mode must be container, native, or external")
		return
	}
	if mode == "container" && req.PurgeData && !auth.RequireConfirm(w, r) {
		return
	}
	opts := dbclient.InstallOptions{
		Engine:     req.Engine,
		Version:    req.Version,
		DeployMode: mode,
		BindAddr:   req.BindAddr,
		Port:       req.Port,
		External:   mode == "external",
		Host:       req.Host,
		AdminUser:  req.User,
		Password:   req.Password,
		PurgeData:  mode == "container" && req.PurgeData,
	}
	if mode == "external" {
		srv, err := s.dbm.Install(opts, nil)
		if err != nil {
			auth.WriteJSON(w, 400, 40001, nil, err.Error())
			return
		}
		auth.WriteJSON(w, 200, 0, srv, "ok")
		return
	}
	taskType := "install_db"
	modeLabel := "容器"
	if mode == "native" {
		taskType = "install_db_native"
		modeLabel = "原生 systemd"
	}
	title := fmt.Sprintf("安装数据库 %s %s [%s] (:%d)", req.Engine, req.Version, modeLabel, req.Port)
	tsk := s.taskMgr.StartAsyncStreamContext("local", taskType, title, func(ctx context.Context, appendLog func(string)) error {
		srv, err := s.dbm.InstallContext(ctx, opts, appendLog)
		if err != nil {
			return err
		}
		appendLog(fmt.Sprintf("installed %s [%s] (%s:%d)\n", srv.Name, srv.DeployMode, srv.Host, srv.Port))
		return nil
	})
	auth.WriteJSON(w, 200, 0, tsk, "ok")
}

func (s *Server) handleDeleteDBServer(w http.ResponseWriter, r *http.Request) {
	if !auth.RequireConfirm(w, r) {
		return
	}
	removeVol := r.URL.Query().Get("remove_volume") == "1"
	_ = s.dbm.DeleteServer(r.PathValue("id"), removeVol)
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleDBRevealPassword(w http.ResponseWriter, r *http.Request) {
	pw, err := s.dbm.RevealPassword(r.PathValue("id"))
	if err != nil {
		auth.WriteJSON(w, 404, 40404, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, map[string]string{"password": pw}, "ok")
}

func (s *Server) handleDBListDatabases(w http.ResponseWriter, r *http.Request) {
	list, err := s.dbm.ListDatabases(r.PathValue("id"))
	if err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, list, "ok")
}

func (s *Server) handleDBCreateDatabase(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DBName   string `json:"db_name"`
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	item, err := s.dbm.CreateDatabase(r.PathValue("id"), req.DBName, req.Username, req.Password)
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, item, "ok")
}

func (s *Server) handleDBDeleteDatabase(w http.ResponseWriter, r *http.Request) {
	if !auth.RequireConfirm(w, r) {
		return
	}
	if err := s.dbm.DeleteDatabase(r.PathValue("id"), r.PathValue("name")); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleDBRevealDatabasePassword(w http.ResponseWriter, r *http.Request) {
	if p, ok := auth.GetPrincipal(r); (ok && p.IsViewer()) || strings.EqualFold(r.Header.Get("X-Panel-Role"), "viewer") {
		auth.WriteJSON(w, http.StatusForbidden, 40304, nil, "read-only role does not permit viewing database passwords")
		return
	}
	serverID := r.PathValue("id")
	dbName := r.PathValue("name")
	pw, err := s.dbm.RevealDatabasePassword(serverID, dbName)
	if err != nil {
		auth.WriteJSON(w, 404, 40404, nil, err.Error())
		return
	}
	uid, uname := s.actor(r)
	s.st.WriteAudit(uid, uname, "security", "local", "databases", "db_reveal_password", serverID+"/"+dbName, s.authSvc.ClientIP(r), r.UserAgent(), 200, 0, "{}")
	auth.WriteJSON(w, 200, 0, map[string]string{"password": pw}, "ok")
}

func (s *Server) handleDBRedisInspect(w http.ResponseWriter, r *http.Request) {
	res, err := s.dbm.RedisInspect(r.PathValue("id"), r.URL.Query().Get("pattern"))
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, res, "ok")
}

func (s *Server) handleListStorages(w http.ResponseWriter, r *http.Request) {
	rows, err := s.st.DB.Query(`SELECT id, name, type, is_default, status FROM storage_targets ORDER BY is_default DESC, created_at DESC`)
	if err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, nm, tp, st string
		var def int
		if rows.Scan(&id, &nm, &tp, &def, &st) == nil {
			list = append(list, map[string]any{"id": id, "name": nm, "type": tp, "is_default": def == 1, "status": st})
		}
	}
	auth.WriteJSON(w, 200, 0, list, "ok")
}

func (s *Server) handleSaveStorage(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID        string `json:"id"`
		Name      string `json:"name"`
		Type      string `json:"type"`
		Config    string `json:"config"`
		IsDefault bool   `json:"is_default"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	req.Type = strings.ToLower(strings.TrimSpace(req.Type))
	if req.Name == "" {
		auth.WriteJSON(w, 400, 40001, nil, "storage name is required")
		return
	}
	switch req.Type {
	case "local", "s3", "sftp", "webdav":
	default:
		auth.WriteJSON(w, 400, 40001, nil, "type must be local, s3, sftp, or webdav")
		return
	}
	var enc string
	if strings.TrimSpace(req.Config) != "" {
		var eerr error
		enc, eerr = s.st.Vault.Encrypt(req.Config)
		if eerr != nil {
			auth.WriteJSON(w, 500, 50001, nil, eerr.Error())
			return
		}
	} else if strings.TrimSpace(req.ID) == "" {
		enc, _ = s.st.Vault.Encrypt("{}")
	}
	if req.IsDefault {
		_, _ = s.st.DB.Exec(`UPDATE storage_targets SET is_default = 0`)
	}
	defInt := 0
	if req.IsDefault {
		defInt = 1
	}
	now := time.Now().Unix()
	if strings.TrimSpace(req.ID) != "" {
		res, err := s.st.DB.Exec(`UPDATE storage_targets SET name=?, type=?, config_enc=COALESCE(NULLIF(?,''), config_enc), is_default=?, updated_at=? WHERE id=?`,
			req.Name, req.Type, enc, defInt, now, strings.TrimSpace(req.ID))
		if err != nil {
			auth.WriteJSON(w, 400, 40001, nil, err.Error())
			return
		}
		if aff, _ := res.RowsAffected(); aff > 0 {
			auth.WriteJSON(w, 200, 0, map[string]string{"id": strings.TrimSpace(req.ID)}, "ok")
			return
		}
	}
	id := newID("st")
	_, err := s.st.DB.Exec(`INSERT INTO storage_targets(id, name, type, config_enc, is_default, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, 'unknown', ?, ?)`,
		id, req.Name, req.Type, enc, defInt, now, now)
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, map[string]string{"id": id}, "ok")
}

func (s *Server) handleDeleteStorage(w http.ResponseWriter, r *http.Request) {
	if !auth.RequireConfirm(w, r) {
		return
	}
	id := r.PathValue("id")
	if id == "st_local" {
		auth.WriteJSON(w, 400, 40001, nil, "cannot delete built-in local storage")
		return
	}
	if _, err := s.st.DB.Exec(`DELETE FROM storage_targets WHERE id=?`, id); err != nil {
		auth.WriteJSON(w, 409, 40901, nil, "storage target is in use by backup records or cannot be deleted: "+err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleListBackups(w http.ResponseWriter, r *http.Request) {
	rows, err := s.st.DB.Query(`SELECT id, node_id, category, source_id, source_name, storage_id, object_path, size_bytes, COALESCE(sha256,''), is_encrypted, status, COALESCE(error_msg,''), created_at FROM backup_records ORDER BY created_at DESC LIMIT 80`)
	if err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	defer rows.Close()
	list := make([]map[string]any, 0)
	for rows.Next() {
		var id, nid, cat, srcID, src, sid, obj, sum, st, emsg string
		var sz, encFlag, ca int64
		if rows.Scan(&id, &nid, &cat, &srcID, &src, &sid, &obj, &sz, &sum, &encFlag, &st, &emsg, &ca) == nil {
			list = append(list, map[string]any{
				"id": id, "node_id": nid, "category": cat, "source_id": srcID,
				"source_name": src, "storage_id": sid, "object_path": obj,
				"size_bytes": sz, "sha256": sum, "is_encrypted": encFlag == 1,
				"status": st, "error_msg": emsg, "created_at": ca,
			})
		}
	}
	auth.WriteJSON(w, 200, 0, list, "ok")
}

type backupRunReq struct {
	NodeID     string `json:"node_id"`
	Category   string `json:"category"`
	ServerID   string `json:"server_id"`
	Source     string `json:"source_name"`
	SourcePath string `json:"source_path"`
	WebsiteID  string `json:"website_id"`
	StorageID  string `json:"storage_id"`
	Retention  int    `json:"retention"`
	Encrypt    bool   `json:"encrypt"`
}

func (s *Server) handleRunBackup(w http.ResponseWriter, r *http.Request) {
	var req backupRunReq
	_ = decodeBody(r, &req)
	if strings.TrimSpace(req.NodeID) == "" {
		req.NodeID = strings.TrimSpace(r.Header.Get("X-Node-ID"))
	}
	if strings.TrimSpace(req.NodeID) == "" {
		req.NodeID = "local"
	}
	if req.Source == "" {
		req.Source = "panel.db"
	}
	tsk := s.taskMgr.StartAsyncStreamContext(req.NodeID, "backup", "备份 "+req.Source, func(ctx context.Context, appendLog func(string)) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		return s.executeBackup(req, appendLog)
	})
	auth.WriteJSON(w, 200, 0, tsk, "ok")
}

func (s *Server) executeBackup(req backupRunReq, appendLog func(string)) error {
	if appendLog == nil {
		appendLog = func(string) {}
	}
	nodeID := strings.TrimSpace(req.NodeID)
	if nodeID == "" {
		nodeID = "local"
	}
	if strings.TrimSpace(req.Category) == "" {
		req.Category = "panel"
	}
	switch req.Category {
	case "db", "database", "postgresql", "mysql", "mariadb", "redis":
		if strings.TrimSpace(req.ServerID) == "" {
			return errors.New("server_id is required for database backup")
		}
	case "website":
		if strings.TrimSpace(req.WebsiteID) == "" {
			return errors.New("website_id is required for website backup")
		}
	case "directory":
		if strings.TrimSpace(req.SourcePath) == "" {
			return errors.New("source_path is required for directory backup")
		}
	}
	if req.Source == "" {
		req.Source = "panel.db"
	}
	if req.Retention <= 0 {
		req.Retention = 7
	}
	bakDir := filepath.Join(s.st.DataDir, "backups")
	_ = os.MkdirAll(bakDir, 0o700)
	ext := ".tar.gz"
	if req.ServerID != "" {
		ext = ".sql.gz"
	}
	safeSrc := strings.NewReplacer("/", "_", "\\", "_", " ", "_").Replace(req.Source)
	objName := fmt.Sprintf("%s_%d%s", safeSrc, time.Now().Unix(), ext)
	if req.Encrypt {
		objName += ".enc"
	}
	dst := filepath.Join(bakDir, objName)

	srcID := req.ServerID
	if srcID == "" && req.SourcePath != "" {
		srcID = req.SourcePath
	} else if srcID == "" && req.WebsiteID != "" {
		srcID = req.WebsiteID
	} else if srcID == "" {
		srcID = "panel"
	}

	recordFail := func(started int64, err error) {
		sid := req.StorageID
		if sid == "" {
			sid = "st_local"
		}
		encInt := 0
		if req.Encrypt {
			encInt = 1
		}
		now := time.Now().Unix()
		_, _ = s.st.DB.Exec(`INSERT INTO backup_records(id, node_id, category, source_id, source_name, storage_id, object_path, size_bytes, sha256, is_encrypted, status, error_msg, started_at, finished_at, created_at)
			VALUES (?, ?, ?, ?, ?, ?, '', 0, '', ?, 'failed', ?, ?, ?, ?)`,
			newID("bak"), nodeID, req.Category, srcID, req.Source, sid, encInt, err.Error(), started, now, now)
	}

	started := time.Now().Unix()
	appendLog("[backup] creating archive " + objName + "...\n")
	rawDst := dst
	if req.Encrypt {
		rawDst = dst + ".plain"
		defer os.Remove(rawDst)
	}

	var err error
	if nodeID != "local" && req.Category != "panel" {
		err = s.fetchRemoteBackupArchive(nodeID, req.Category, req.ServerID, req.WebsiteID, req.SourcePath, rawDst)
	} else {
		err = s.buildLocalBackupArchive(req.ServerID, req.WebsiteID, req.SourcePath, rawDst)
	}
	if err != nil {
		recordFail(started, err)
		s.notifySvc.Broadcast("backup", "[Panel] 备份失败: "+req.Source, err.Error())
		s.st.RecordAlertEvent(nodeID, "backup", "critical", "[Panel] 备份失败: "+req.Source, err.Error())
		return err
	}
	if req.Encrypt {
		appendLog("[backup] encrypting archive with AES-256-GCM...\n")
		if eerr := storage.EncryptFile(s.st.Vault, rawDst, dst); eerr != nil {
			recordFail(started, eerr)
			return eerr
		}
		_ = os.Remove(rawDst)
	}

	sum, _ := fileSHA256Hex(dst)
	var sz int64
	if fi, serr := os.Stat(dst); serr == nil {
		sz = fi.Size()
	}
	resolvedID, remoteObj, uerr := storage.Upload(s.st, req.StorageID, dst, objName)
	if uerr != nil {
		_ = os.Remove(dst)
		recordFail(started, uerr)
		s.notifySvc.Broadcast("backup", "[Panel] 异地上传失败: "+req.Source, uerr.Error())
		s.st.RecordAlertEvent(nodeID, "backup", "critical", "[Panel] 异地上传失败: "+req.Source, uerr.Error())
		return uerr
	}
	if filepath.Clean(remoteObj) != filepath.Clean(dst) {
		_ = os.Remove(dst)
	}
	encInt := 0
	if req.Encrypt {
		encInt = 1
	}
	now := time.Now().Unix()
	_, _ = s.st.DB.Exec(`INSERT INTO backup_records(id, node_id, category, source_id, source_name, storage_id, object_path, size_bytes, sha256, is_encrypted, status, error_msg, started_at, finished_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'success', '', ?, ?, ?)`,
		newID("bak"), nodeID, req.Category, srcID, req.Source, resolvedID, remoteObj, sz, sum, encInt, started, now, now)
	storage.EnforceRetention(s.st, nodeID, req.Category, srcID, req.Retention)
	appendLog("[backup] stored at " + remoteObj + " (sha256=" + sum + ")\n")
	return nil
}

func (s *Server) buildLocalBackupArchive(serverID, websiteID, sourcePath, dst string) error {
	switch {
	case serverID != "":
		return s.dbm.DumpServer(serverID, dst)
	case websiteID != "":
		var rootDir, vhostPath string
		if err := s.st.DB.QueryRow(`SELECT root_dir, vhost_path FROM websites WHERE id=?`, websiteID).Scan(&rootDir, &vhostPath); err != nil {
			return err
		}
		stageDir, err := os.MkdirTemp("", "panel-webbak-*")
		if err != nil {
			return err
		}
		defer os.RemoveAll(stageDir)
		manBytes, _ := json.Marshal(map[string]string{
			"website_id": websiteID,
			"vhost_path": vhostPath,
			"root_dir":   rootDir,
		})
		_ = os.WriteFile(filepath.Join(stageDir, "manifest.json"), manBytes, 0o600)
		var compressList []string
		compressList = append(compressList, filepath.Join(stageDir, "manifest.json"))
		if vhostPath != "" {
			if _, serr := os.Stat(vhostPath); serr == nil {
				vc := filepath.Join(stageDir, "vhost.conf")
				if copyStreamFile(vhostPath, vc, 0o644) == nil {
					compressList = append(compressList, vc)
				}
			}
		}
		if rootDir != "" {
			if _, serr := os.Stat(rootDir); serr == nil {
				siteCopy := filepath.Join(stageDir, "site")
				_ = copyDirTree(rootDir, siteCopy)
				compressList = append(compressList, siteCopy)
			}
		}
		return s.fm.Compress(compressList, dst)
	case sourcePath != "":
		return s.fm.Compress([]string{sourcePath}, dst)
	default:
		stageDir, err := os.MkdirTemp("", "panel-sysbak-*")
		if err != nil {
			return err
		}
		defer os.RemoveAll(stageDir)
		dbSnap := filepath.Join(stageDir, "panel.db")
		if err := s.st.SafeBackup(dbSnap); err != nil {
			return err
		}
		paths := []string{dbSnap}
		if kp := vault.KeyFilePath(s.st.DataDir); fileExists(kp) {
			paths = append(paths, kp)
		}
		if certsDir := filepath.Join(s.st.DataDir, "certs"); fileExists(certsDir) {
			paths = append(paths, certsDir)
		}
		for _, fn := range []string{"panel-acme.crt", "panel-acme.key", "panel-tls.crt", "panel-tls.key"} {
			if fp := filepath.Join(s.st.DataDir, fn); fileExists(fp) {
				paths = append(paths, fp)
			}
		}
		return s.fm.Compress(paths, dst)
	}
}

func copyDirTree(src, dst string) error {
	return filepath.Walk(src, func(cur string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, cur)
		target := filepath.Join(dst, rel)
		if info.IsDir() {
			return os.MkdirAll(target, info.Mode())
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil
		}
		return copyStreamFile(cur, target, info.Mode())
	})
}

func (s *Server) fetchRemoteBackupArchive(nodeID, category, serverID, websiteID, sourcePath, localDst string) error {
	payload, _ := json.Marshal(map[string]string{
		"category":    category,
		"server_id":   serverID,
		"website_id":  websiteID,
		"source_path": sourcePath,
	})
	resp, err := s.hub.ForwardWithOptions(context.Background(), nodeID, http.MethodPost, "/api/v1/backups/agent-archive",
		map[string]string{"Content-Type": "application/json"}, payload, 5*time.Minute)
	if err != nil {
		return err
	}
	if resp.Status >= 400 {
		return fmt.Errorf("remote backup archive failed: %s", string(resp.Body))
	}
	var env struct {
		Code int `json:"code"`
		Data struct {
			Path string `json:"path"`
		} `json:"data"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(resp.Body, &env); err != nil || env.Code != 0 || env.Data.Path == "" {
		return fmt.Errorf("remote backup archive error: %s", env.Message)
	}
	remoteArchive := env.Data.Path
	defer func() {
		delBody, _ := json.Marshal(map[string]any{"paths": []string{remoteArchive}, "permanent": true})
		_, _ = s.hub.ForwardWithOptions(context.Background(), nodeID, http.MethodPost, "/api/v1/files/delete",
			map[string]string{"Content-Type": "application/json", "X-Confirm-Action": "true"}, delBody, 15*time.Second)
	}()

	return s.downloadRemoteFileToLocal(context.Background(), nodeID, remoteArchive, localDst)
}

func (s *Server) downloadRemoteFileToLocal(ctx context.Context, nodeID, remotePath, localDst string) error {
	st, err := s.hub.OpenHTTPStream(nodeID, http.MethodGet, "/api/v1/files/download?path="+url.QueryEscape(remotePath), map[string]string{"X-Panel-Role": "admin"})
	if err != nil {
		return err
	}
	defer st.Close()
	_ = st.SendEOF()

	var head nodehub.RPCResponse
	select {
	case h, ok := <-st.Head():
		if !ok {
			return errors.New("remote download stream closed")
		}
		head = h
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(60 * time.Second):
		return errors.New("remote download stream timeout")
	}
	if head.Status >= 400 {
		return fmt.Errorf("remote download HTTP %d", head.Status)
	}
	if err := os.MkdirAll(filepath.Dir(localDst), 0o700); err != nil {
		return err
	}
	out, err := os.OpenFile(localDst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	for {
		select {
		case chunk, ok := <-st.Recv():
			if !ok {
				return out.Close()
			}
			if _, werr := out.Write(chunk); werr != nil {
				_ = out.Close()
				return werr
			}
		case <-ctx.Done():
			_ = out.Close()
			return ctx.Err()
		}
	}
}

// ==================== CATALOG & RUNTIMES ====================

func (s *Server) handleCatalogVersions(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Query().Get("target")
	refresh := r.URL.Query().Get("refresh") == "1"
	vers := s.cat.GetVersions(target, refresh)
	auth.WriteJSON(w, 200, 0, map[string]any{"target": target, "versions": vers}, "ok")
}

func (s *Server) handleRuntimeOverview(w http.ResponseWriter, r *http.Request) {
	lang := r.PathValue("lang")
	auth.WriteJSON(w, 200, 0, s.rm.Overview(lang), "ok")
}

func (s *Server) handleRuntimeInstall(w http.ResponseWriter, r *http.Request) {
	lang := r.PathValue("lang")
	var req struct {
		Version string `json:"version"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	tsk := s.taskMgr.StartAsyncStreamContext("local", "install_runtime", "安装 "+lang+" "+req.Version, func(ctx context.Context, appendLog func(string)) error {
		return s.rm.InstallStreamContext(ctx, lang, req.Version, appendLog)
	})
	auth.WriteJSON(w, 200, 0, tsk, "ok")
}

func (s *Server) handleRuntimeUse(w http.ResponseWriter, r *http.Request) {
	lang := r.PathValue("lang")
	var req struct {
		Version string `json:"version"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if err := s.rm.UseGlobal(lang, req.Version); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleRuntimeDelete(w http.ResponseWriter, r *http.Request) {
	_ = s.rm.Uninstall(r.PathValue("lang"), r.PathValue("version"))
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleRuntimeMirror(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Mirror   string `json:"mirror"`
		Corepack *bool  `json:"corepack"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	_ = s.rm.SetMirror(r.PathValue("lang"), req.Mirror, req.Corepack)
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleCreateVenv(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path    string `json:"venv_path"`
		Version string `json:"version"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	vi, err := s.rm.CreateVenv(req.Path, req.Version)
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, vi, "ok")
}

func (s *Server) handleDeleteVenv(w http.ResponseWriter, r *http.Request) {
	_ = s.rm.DeleteVenv(r.PathValue("id"))
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

// ==================== FILES & SNAPSHOTS ====================

func (s *Server) handleFilesList(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Query().Get("path")
	if p == "" {
		if runtime.GOOS == "windows" {
			p = s.st.DataDir
		} else if st, err := os.Stat("/root"); err == nil && st.IsDir() {
			p = "/root"
		} else {
			p = "/"
		}
	}
	hidden := r.URL.Query().Get("hidden") == "1"
	items, err := s.fm.List(p, hidden)
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, map[string]any{"path": p, "items": items}, "ok")
}

func (s *Server) handleFilesRead(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	offset, _ := strconv.ParseInt(q.Get("offset"), 10, 64)
	tailLines, _ := strconv.Atoi(q.Get("tail"))
	txt, size, truncated, err := s.fm.ReadTextRange(q.Get("path"), offset, tailLines)
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, map[string]any{
		"content":   txt,
		"size":      size,
		"truncated": truncated,
	}, "ok")
}

func (s *Server) handleFilesWrite(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	p, _ := auth.GetPrincipal(r)
	user := "admin"
	if p != nil {
		user = p.Username
	}
	auth.SetAuditDetail(r, map[string]any{"path": req.Path, "bytes": len(req.Content)})
	if err := s.fm.WriteText(req.Path, req.Content, user); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleFilesMkdir(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path   string `json:"path"`
		IsFile bool   `json:"is_file"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if err := s.fm.Mkdir(req.Path, req.IsFile); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleFilesRename(w http.ResponseWriter, r *http.Request) {
	var req struct {
		OldPath string `json:"old_path"`
		NewPath string `json:"new_path"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if err := s.fm.Rename(req.OldPath, req.NewPath); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleFilesCopy(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Src     string   `json:"src"`
		Dst     string   `json:"dst"`
		Paths   []string `json:"paths"`
		DestDir string   `json:"dest_dir"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if req.Src != "" && req.Dst != "" {
		if err := s.fm.Copy(req.Src, req.Dst); err != nil {
			auth.WriteJSON(w, 400, 40001, nil, err.Error())
			return
		}
		auth.WriteJSON(w, 200, 0, nil, "ok")
		return
	}
	for _, src := range req.Paths {
		dst := filepath.Join(req.DestDir, filepath.Base(src))
		if err := s.fm.Copy(src, dst); err != nil {
			auth.WriteJSON(w, 400, 40001, nil, err.Error())
			return
		}
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleFilesMove(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Paths   []string `json:"paths"`
		DestDir string   `json:"dest_dir"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if err := s.fm.MoveBatch(req.Paths, req.DestDir); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleFilesChmod(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path      string `json:"path"`
		Mode      string `json:"mode"`
		Recursive bool   `json:"recursive"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if err := s.fm.Chmod(req.Path, req.Mode, req.Recursive); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleFilesCompress(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Paths []string `json:"paths"`
		Dest  string   `json:"dest"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if err := s.fm.Compress(req.Paths, req.Dest); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleFilesExtract(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Archive string `json:"archive"`
		DestDir string `json:"dest_dir"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if err := s.fm.Extract(req.Archive, req.DestDir); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleFilesUpload(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 512<<20)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if r.MultipartForm != nil {
		defer r.MultipartForm.RemoveAll()
	}
	dir := strings.TrimSpace(r.FormValue("dir"))
	if dir == "" {
		dir = "/"
	}
	absDir, derr := filepath.Abs(filepath.Clean(dir))
	if derr != nil {
		auth.WriteJSON(w, 400, 40001, nil, derr.Error())
		return
	}
	rel := strings.TrimSpace(r.FormValue("rel_path"))
	f, hdr, err := r.FormFile("file")
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	defer f.Close()

	var dst string
	if rel != "" {
		cleanRel := filepath.Clean(filepath.FromSlash(strings.TrimLeft(rel, "/\\")))
		if cleanRel == "." || strings.HasPrefix(cleanRel, "..") || filepath.IsAbs(cleanRel) {
			auth.WriteJSON(w, 400, 40001, nil, "invalid rel_path")
			return
		}
		dst = filepath.Join(absDir, cleanRel)
	} else {
		dst = filepath.Join(absDir, filepath.Base(hdr.Filename))
	}
	auth.SetAuditDetail(r, map[string]any{"path": dst, "filename": hdr.Filename, "bytes": hdr.Size})
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if realBase, e1 := filepath.EvalSymlinks(absDir); e1 == nil {
		if realParent, e2 := filepath.EvalSymlinks(filepath.Dir(dst)); e2 == nil {
			rCheck, rerr := filepath.Rel(realBase, realParent)
			if rerr != nil || strings.HasPrefix(rCheck, "..") {
				auth.WriteJSON(w, 400, 40001, nil, "upload target escapes base directory via symlink")
				return
			}
		}
	}
	if linfo, lerr := os.Lstat(dst); lerr == nil && linfo.Mode()&os.ModeSymlink != 0 {
		auth.WriteJSON(w, 400, 40001, nil, "refusing to overwrite symlink")
		return
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	defer out.Close()
	if _, err := io.Copy(out, f); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, map[string]string{"path": dst}, "ok")
}

func (s *Server) handleFilesDownload(w http.ResponseWriter, r *http.Request) {
	serveSafeAttachment(w, r, r.URL.Query().Get("path"), "")
}

func (s *Server) handleFilesDelete(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Paths     []string `json:"paths"`
		Permanent bool     `json:"permanent"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if req.Permanent && !auth.RequireConfirm(w, r) {
		return
	}
	p, _ := auth.GetPrincipal(r)
	usr := "admin"
	if p != nil {
		usr = p.Username
	}
	if err := s.fm.Delete(req.Paths, req.Permanent, usr); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleFilesSearch(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	res, err := s.fm.SearchWithMode(q.Get("path"), q.Get("q"), q.Get("mode"))
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, res, "ok")
}

func (s *Server) handleFilesChecksum(w http.ResponseWriter, r *http.Request) {
	sum, err := s.fm.Checksum(r.URL.Query().Get("path"))
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, map[string]string{"sha256": sum}, "ok")
}

func validateDownloadURL(rawURL string, allowGitSSH bool) error {
	raw := strings.TrimSpace(rawURL)
	if raw == "" || strings.HasPrefix(raw, "-") || strings.ContainsAny(raw, " \t\r\n") {
		return errors.New("invalid URL")
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return errors.New("invalid URL")
		}
	}
	if allowGitSSH && strings.HasPrefix(raw, "git@") && strings.Contains(raw, ":") {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return errors.New("only http:// and https:// URLs are allowed")
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || host == "localhost" || host == "metadata.google.internal" || strings.HasSuffix(host, ".localhost") {
		return errors.New("disallowed target host")
	}
	checkIP := func(ip net.IP) bool {
		return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified()
	}
	if ip := net.ParseIP(host); ip != nil {
		if checkIP(ip) {
			return errors.New("disallowed loopback or link-local IP")
		}
		return nil
	}
	if ips, err := net.LookupIP(host); err == nil {
		for _, ip := range ips {
			if checkIP(ip) {
				return errors.New("target resolves to disallowed local/link-local IP")
			}
		}
	}
	return nil
}

func (s *Server) handleFilesRemoteDownload(w http.ResponseWriter, r *http.Request) {
	var req struct {
		URL     string `json:"url"`
		DestDir string `json:"dest_dir"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	isGit := strings.HasSuffix(strings.ToLower(strings.TrimSpace(req.URL)), ".git")
	if err := validateDownloadURL(req.URL, isGit); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	tsk := s.taskMgr.StartAsyncStreamContext("local", "remote_download", "远程拉取 "+req.URL, func(ctx context.Context, appendLog func(string)) error {
		if isGit {
			return tasks.RunCmdStreamContext(ctx, "git", []string{"-C", req.DestDir, "clone", "--progress", "--", req.URL}, appendLog)
		}
		return tasks.RunCmdStreamContext(ctx, "curl", []string{"-fL", "-O", "--output-dir", req.DestDir, "--", req.URL}, appendLog)
	})
	auth.WriteJSON(w, 200, 0, tsk, "ok")
}

func (s *Server) handleFilesTrash(w http.ResponseWriter, r *http.Request) {
	items, _ := s.fm.ListTrash()
	auth.WriteJSON(w, 200, 0, items, "ok")
}

func (s *Server) handleFilesRestoreTrash(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Overwrite bool `json:"overwrite"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req)
	}
	if !req.Overwrite && r.URL.Query().Get("overwrite") == "true" {
		req.Overwrite = true
	}
	if err := s.fm.RestoreTrashWithOpt(r.PathValue("id"), req.Overwrite); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleFilesDeleteTrash(w http.ResponseWriter, r *http.Request) {
	if !auth.RequireConfirm(w, r) {
		return
	}
	if err := s.fm.DeleteTrashItem(r.PathValue("id")); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleFilesChown(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path      string `json:"path"`
		Owner     string `json:"owner"`
		Group     string `json:"group"`
		Recursive bool   `json:"recursive"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if err := s.fm.Chown(req.Path, req.Owner, req.Group, req.Recursive); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleFilesEmptyTrash(w http.ResponseWriter, r *http.Request) {
	if !auth.RequireConfirm(w, r) {
		return
	}
	_ = s.fm.EmptyTrash()
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleTransferNodeFile(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SourceNodeID string `json:"source_node_id"`
		SourcePath   string `json:"source_path"`
		TargetNodeID string `json:"target_node_id"`
		DestPath     string `json:"dest_path"`
	}
	if err := decodeBody(r, &req); err != nil || strings.TrimSpace(req.SourcePath) == "" || strings.TrimSpace(req.TargetNodeID) == "" {
		auth.WriteJSON(w, 400, 40001, nil, "source_path and target_node_id required")
		return
	}
	srcNode := strings.TrimSpace(req.SourceNodeID)
	if srcNode == "" {
		srcNode = strings.TrimSpace(r.Header.Get("X-Node-ID"))
	}
	if srcNode == "" {
		srcNode = "local"
	}
	destPath := strings.TrimSpace(req.DestPath)
	if destPath == "" {
		destPath = req.SourcePath
	}

	if err := s.streamCopyBetweenNodes(r.Context(), srcNode, req.SourcePath, req.TargetNodeID, destPath); err != nil {
		auth.WriteJSON(w, 502, 50201, nil, "transfer failed: "+err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, map[string]string{"dest": destPath}, "ok")
}

func (s *Server) streamCopyBetweenNodes(ctx context.Context, srcNode, srcPath, dstNode, dstPath string) error {
	var srcReader io.ReadCloser
	if srcNode == "local" {
		f, err := os.Open(srcPath)
		if err != nil {
			return err
		}
		srcReader = f
	} else {
		st, err := s.hub.OpenHTTPStream(srcNode, http.MethodGet, "/api/v1/files/download?path="+url.QueryEscape(srcPath), map[string]string{"X-Panel-Role": "admin"})
		if err != nil {
			return err
		}
		_ = st.SendEOF()
		select {
		case head, ok := <-st.Head():
			if !ok {
				_ = st.Close()
				return errors.New("source stream closed")
			}
			if head.Status >= 400 {
				_ = st.Close()
				return fmt.Errorf("source download HTTP %d", head.Status)
			}
		case <-ctx.Done():
			_ = st.Close()
			return ctx.Err()
		case <-time.After(60 * time.Second):
			_ = st.Close()
			return errors.New("source stream timeout")
		}
		pr, pw := io.Pipe()
		go func() {
			defer st.Close()
			for {
				select {
				case chunk, ok := <-st.Recv():
					if !ok {
						_ = pw.Close()
						return
					}
					if _, werr := pw.Write(chunk); werr != nil {
						_ = pw.CloseWithError(werr)
						return
					}
				case <-ctx.Done():
					_ = pw.CloseWithError(ctx.Err())
					return
				}
			}
		}()
		srcReader = pr
	}
	defer srcReader.Close()

	if dstNode == "local" {
		if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
			return err
		}
		out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		_, cerr := io.Copy(out, srcReader)
		if err := out.Close(); err != nil && cerr == nil {
			cerr = err
		}
		return cerr
	}

	return s.uploadStreamToRemote(ctx, dstNode, dstPath, srcReader)
}

func (s *Server) uploadStreamToRemote(ctx context.Context, dstNode, dstPath string, src io.Reader) error {
	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	go func() {
		defer pw.Close()
		_ = mw.WriteField("dir", filepath.Dir(dstPath))
		_ = mw.WriteField("rel_path", filepath.Base(dstPath))
		part, err := mw.CreateFormFile("file", filepath.Base(dstPath))
		if err != nil {
			_ = pw.CloseWithError(err)
			return
		}
		if _, err := io.Copy(part, src); err != nil {
			_ = pw.CloseWithError(err)
			return
		}
		if err := mw.Close(); err != nil {
			_ = pw.CloseWithError(err)
		}
	}()

	st, err := s.hub.OpenHTTPStream(dstNode, http.MethodPost, "/api/v1/files/upload", map[string]string{
		"Content-Type": mw.FormDataContentType(),
		"X-Panel-Role": "admin",
	})
	if err != nil {
		_ = pr.Close()
		return err
	}
	defer st.Close()

	sendErrCh := make(chan error, 1)
	go func() {
		buf := make([]byte, 256*1024)
		for {
			n, rerr := pr.Read(buf)
			if n > 0 {
				if serr := st.Send(buf[:n]); serr != nil {
					sendErrCh <- serr
					return
				}
			}
			if rerr == io.EOF {
				sendErrCh <- st.SendEOF()
				return
			}
			if rerr != nil {
				sendErrCh <- rerr
				return
			}
		}
	}()

	select {
	case head, ok := <-st.Head():
		if !ok {
			return errors.New("destination stream closed")
		}
		if head.Status >= 400 {
			var bodyBytes []byte
			for c := range st.Recv() {
				bodyBytes = append(bodyBytes, c...)
			}
			return fmt.Errorf("destination upload HTTP %d: %s", head.Status, string(bodyBytes))
		}
		return <-sendErrCh
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(10 * time.Minute):
		return errors.New("destination upload timeout")
	}
}

func (s *Server) handleReceiveNodeFile(w http.ResponseWriter, r *http.Request) {
	var req struct {
		DestPath string `json:"dest_path"`
		Content  string `json:"content_b64"`
	}
	if err := decodeBody(r, &req); err != nil || strings.TrimSpace(req.DestPath) == "" {
		auth.WriteJSON(w, 400, 40001, nil, "dest_path is required")
		return
	}
	raw, err := base64.StdEncoding.DecodeString(req.Content)
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	_ = os.MkdirAll(filepath.Dir(req.DestPath), 0o755)
	if err := os.WriteFile(req.DestPath, raw, 0o644); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

var _ = tasks.RunShellStream

func (s *Server) handleListSnapshots(w http.ResponseWriter, r *http.Request) {
	tp := r.URL.Query().Get("path")
	rows, err := s.st.DB.Query(`SELECT id, target_path, content, created_by, created_at FROM config_snapshots WHERE node_id='local' AND target_path=? ORDER BY created_at DESC LIMIT 5`, tp)
	if err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	defer rows.Close()
	var list []map[string]any
	for rows.Next() {
		var id, p, c, cb string
		var ca int64
		if rows.Scan(&id, &p, &c, &cb, &ca) == nil {
			list = append(list, map[string]any{"id": id, "target_path": p, "content": c, "created_by": cb, "created_at": ca})
		}
	}
	auth.WriteJSON(w, 200, 0, list, "ok")
}

func (s *Server) handleRollbackSnapshot(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	var tp, content string
	if err := s.st.DB.QueryRow(`SELECT target_path, content FROM config_snapshots WHERE id=?`, req.ID).Scan(&tp, &content); err != nil {
		auth.WriteJSON(w, 404, 40404, nil, "snapshot not found")
		return
	}
	if err := s.fm.WriteText(tp, content, "rollback"); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, map[string]string{"path": tp}, "ok")
}

func parseIntDefault(s string, def int) int {
	v, err := strconv.Atoi(s)
	if err != nil {
		return def
	}
	return v
}
