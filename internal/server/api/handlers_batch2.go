package api

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"panel/internal/auth"
	"panel/internal/provider"
	"panel/internal/server/ddns"
	"panel/internal/vault"
)

// ==================== SECURITY BASELINE ====================

type BaselineItem struct {
	ID       string `json:"id"`
	Category string `json:"category"` // host | panel
	Title    string `json:"title"`
	Status   string `json:"status"` // pass | warn | fail
	Detail   string `json:"detail"`
	NavKey   string `json:"nav_key"`
	NavTab   string `json:"nav_tab"`
}

type BaselineReport struct {
	NodeID    string         `json:"node_id"`
	Score     int            `json:"score"`
	Passed    int            `json:"passed"`
	Warn      int            `json:"warn"`
	Fail      int            `json:"fail"`
	CheckedAt int64          `json:"checked_at"`
	Items     []BaselineItem `json:"items"`
}

type nodeBaselinePayload struct {
	SSHD            provider.SSHDConfig `json:"sshd"`
	FirewallEnabled bool                `json:"firewall_enabled"`
	FirewallDriver  string              `json:"firewall_driver"`
	SSHGuardEnabled bool                `json:"ssh_guard_enabled"`
	SSHGuardBans    int                 `json:"ssh_guard_bans"`
	CVEScannedAt    int64               `json:"cve_scanned_at"`
	CVEHighCount    int                 `json:"cve_high_count"`
	SecurityUpdates int                 `json:"security_updates"`
}

func (s *Server) collectLocalBaseline() nodeBaselinePayload {
	sshdCfg, _ := s.prov.ReadSSHDConfig()
	drv, fwOn, _, _ := s.prov.FirewallStatus()
	sg := s.sshg.Status()
	rep := s.cveSvc.Latest()

	highCnt := 0
	for _, f := range rep.PanelFindings {
		sev := strings.ToUpper(strings.TrimSpace(f.Severity))
		if sev == "HIGH" || sev == "CRITICAL" {
			highCnt++
		}
	}
	for _, f := range rep.OSFindings {
		sev := strings.ToUpper(strings.TrimSpace(f.Severity))
		if sev == "HIGH" || sev == "CRITICAL" {
			highCnt++
		}
	}
	return nodeBaselinePayload{
		SSHD:            sshdCfg,
		FirewallEnabled: fwOn,
		FirewallDriver:  drv,
		SSHGuardEnabled: sg.Config.Enabled,
		SSHGuardBans:    len(sg.Bans),
		CVEScannedAt:    rep.ScannedAt,
		CVEHighCount:    highCnt,
		SecurityUpdates: len(rep.SecurityUpdates),
	}
}

func (s *Server) handleSecurityBaselineNode(w http.ResponseWriter, r *http.Request) {
	auth.WriteJSON(w, 200, 0, s.collectLocalBaseline(), "ok")
}

func (s *Server) handleSecurityBaseline(w http.ResponseWriter, r *http.Request) {
	targetNode := strings.TrimSpace(r.URL.Query().Get("node_id"))
	if targetNode == "" {
		targetNode = "local"
	}

	var items []BaselineItem
	if targetNode == "local" {
		items = append(items, evaluateHostBaseline(s.collectLocalBaseline())...)
	} else {
		rpcResp, err := s.hub.Forward(targetNode, http.MethodGet, "/api/v1/security/baseline/node", nil)
		var env struct {
			Code    int                 `json:"code"`
			Data    nodeBaselinePayload `json:"data"`
			Message string              `json:"message"`
		}
		if err != nil || rpcResp.Error != "" || rpcResp.Status >= 400 || json.Unmarshal(rpcResp.Body, &env) != nil || env.Code != 0 {
			errText := "node offline or unreachable"
			if err != nil {
				errText = err.Error()
			} else if rpcResp.Error != "" {
				errText = rpcResp.Error
			} else if env.Message != "" {
				errText = env.Message
			}
			items = append(items, BaselineItem{
				ID:       "node_reachable",
				Category: "host",
				Title:    "目标节点在线状态",
				Status:   "fail",
				Detail:   errText,
				NavKey:   "nodes",
				NavTab:   "wall",
			})
		} else {
			items = append(items, evaluateHostBaseline(env.Data)...)
		}
	}

	items = append(items, s.evaluatePanelBaseline()...)

	var passed, warn, fail int
	for _, it := range items {
		switch it.Status {
		case "pass":
			passed++
		case "warn":
			warn++
		default:
			fail++
		}
	}
	score := 0
	if len(items) > 0 {
		score = (passed*100 + warn*50) / len(items)
	}
	auth.WriteJSON(w, 200, 0, BaselineReport{
		NodeID:    targetNode,
		Score:     score,
		Passed:    passed,
		Warn:      warn,
		Fail:      fail,
		CheckedAt: time.Now().Unix(),
		Items:     items,
	}, "ok")
}

func evaluateHostBaseline(np nodeBaselinePayload) []BaselineItem {
	items := make([]BaselineItem, 0, 5)

	authStatus := "warn"
	authDetail := "当前为密码 + 密钥混合认证，建议切换为仅密钥 (key_only)"
	switch strings.ToLower(strings.TrimSpace(np.SSHD.AuthMode)) {
	case "key_only", "key":
		authStatus = "pass"
		authDetail = "已启用仅密钥认证 (key_only)"
	case "password_only", "password":
		authStatus = "fail"
		authDetail = "当前为仅密码认证，存在暴力破解风险"
	default:
		if !np.SSHD.PasswordAuth && np.SSHD.PubkeyAuth {
			authStatus = "pass"
			authDetail = "已禁用密码认证，仅允许公钥登录"
		}
	}
	items = append(items, BaselineItem{
		ID:       "ssh_auth_mode",
		Category: "host",
		Title:    "SSH 认证模式",
		Status:   authStatus,
		Detail:   authDetail,
		NavKey:   "ssh",
		NavTab:   "sshd",
	})

	rootStatus := "fail"
	rootVal := strings.ToLower(strings.TrimSpace(np.SSHD.PermitRoot))
	rootDetail := fmt.Sprintf("PermitRootLogin=%s，建议禁止 Root 直接登录", np.SSHD.PermitRoot)
	switch rootVal {
	case "no":
		rootStatus = "pass"
		rootDetail = "PermitRootLogin=no，已禁止 Root 直接登录"
	case "prohibit-password", "without-password":
		rootStatus = "warn"
		rootDetail = fmt.Sprintf("PermitRootLogin=%s，仅允许密钥登录 Root", rootVal)
	}
	items = append(items, BaselineItem{
		ID:       "ssh_root_login",
		Category: "host",
		Title:    "SSH Root 登录策略",
		Status:   rootStatus,
		Detail:   rootDetail,
		NavKey:   "ssh",
		NavTab:   "sshd",
	})

	fwStatus := "fail"
	fwDetail := "主机防火墙未启用，所有监听端口直接暴露"
	if np.FirewallEnabled {
		fwStatus = "pass"
		fwDetail = fmt.Sprintf("已启用 (%s)", np.FirewallDriver)
	}
	items = append(items, BaselineItem{
		ID:       "firewall",
		Category: "host",
		Title:    "主机防火墙",
		Status:   fwStatus,
		Detail:   fwDetail,
		NavKey:   "network",
		NavTab:   "firewall",
	})

	sgStatus := "warn"
	sgDetail := "宿主机 SSH 防爆破未启用"
	if np.SSHGuardEnabled {
		sgStatus = "pass"
		sgDetail = fmt.Sprintf("已启用（当前封禁 %d 个 IP）", np.SSHGuardBans)
	}
	items = append(items, BaselineItem{
		ID:       "ssh_guard",
		Category: "host",
		Title:    "SSH 防爆破联动",
		Status:   sgStatus,
		Detail:   sgDetail,
		NavKey:   "audits",
		NavTab:   "sshguard",
	})

	cveStatus := "pass"
	cveDetail := "未发现高危/严重 CVE 或待更新安全包"
	if np.CVEScannedAt == 0 {
		cveStatus = "warn"
		cveDetail = "尚未执行 CVE 漏洞扫描"
	} else if np.CVEHighCount > 0 || np.SecurityUpdates > 0 {
		cveStatus = "fail"
		cveDetail = fmt.Sprintf("发现 %d 个高危/严重漏洞，%d 个待更新安全包", np.CVEHighCount, np.SecurityUpdates)
	}
	items = append(items, BaselineItem{
		ID:       "cve_findings",
		Category: "host",
		Title:    "CVE 与系统安全更新",
		Status:   cveStatus,
		Detail:   cveDetail,
		NavKey:   "audits",
		NavTab:   "cve",
	})

	return items
}

func (s *Server) evaluatePanelBaseline() []BaselineItem {
	items := make([]BaselineItem, 0, 5)

	var no2FA int
	_ = s.st.DB.QueryRow(`SELECT COUNT(1) FROM users WHERE role='admin' AND totp_enabled=0`).Scan(&no2FA)
	if no2FA == 0 {
		items = append(items, BaselineItem{
			ID:       "panel_2fa",
			Category: "panel",
			Title:    "管理员 2FA 双因素认证",
			Status:   "pass",
			Detail:   "所有管理员均已启用 TOTP 2FA",
			NavKey:   "settings",
			NavTab:   "mfa",
		})
	} else {
		items = append(items, BaselineItem{
			ID:       "panel_2fa",
			Category: "panel",
			Title:    "管理员 2FA 双因素认证",
			Status:   "warn",
			Detail:   fmt.Sprintf("仍有 %d 个管理员未启用 TOTP 2FA", no2FA),
			NavKey:   "settings",
			NavTab:   "mfa",
		})
	}

	entCode := strings.Trim(strings.TrimSpace(s.st.GetSetting("entrance_code")), "/")
	if entCode != "" {
		items = append(items, BaselineItem{
			ID:       "panel_entrance",
			Category: "panel",
			Title:    "隐藏安全入口",
			Status:   "pass",
			Detail:   "已启用安全入口路径拦截",
			NavKey:   "settings",
			NavTab:   "sec",
		})
	} else {
		items = append(items, BaselineItem{
			ID:       "panel_entrance",
			Category: "panel",
			Title:    "隐藏安全入口",
			Status:   "warn",
			Detail:   "未配置隐藏安全入口后缀",
			NavKey:   "settings",
			NavTab:   "sec",
		})
	}

	var wl []string
	_ = json.Unmarshal([]byte(strings.TrimSpace(s.st.GetSetting("ip_whitelist"))), &wl)
	if len(wl) > 0 {
		items = append(items, BaselineItem{
			ID:       "panel_ip_whitelist",
			Category: "panel",
			Title:    "面板 IP 白名单",
			Status:   "pass",
			Detail:   fmt.Sprintf("已配置 %d 条白名单规则", len(wl)),
			NavKey:   "settings",
			NavTab:   "sec",
		})
	} else {
		items = append(items, BaselineItem{
			ID:       "panel_ip_whitelist",
			Category: "panel",
			Title:    "面板 IP 白名单",
			Status:   "warn",
			Detail:   "当前未限制访问来源 IP",
			NavKey:   "settings",
			NavTab:   "sec",
		})
	}

	tlsEn, tlsSelf, _ := s.tlsInfo()
	tlsStatus := "fail"
	tlsDetail := "面板当前未启用 HTTPS"
	if tlsEn && !tlsSelf {
		tlsStatus = "pass"
		tlsDetail = "已启用受信 CA/自定义 HTTPS 证书"
	} else if tlsEn && tlsSelf {
		tlsStatus = "warn"
		tlsDetail = "当前使用自签名 TLS 证书，建议签发 ACME 证书"
	}
	items = append(items, BaselineItem{
		ID:       "panel_https",
		Category: "panel",
		Title:    "面板 HTTPS 证书",
		Status:   tlsStatus,
		Detail:   tlsDetail,
		NavKey:   "settings",
		NavTab:   "sec",
	})

	now := time.Now().Unix()
	expiredCount := 0
	expiringCount := 0
	totalCerts := 0
	if rows, err := s.st.DB.Query(`SELECT not_after FROM certificates WHERE not_after > 0`); err == nil {
		defer rows.Close()
		for rows.Next() {
			var na int64
			if rows.Scan(&na) == nil {
				totalCerts++
				if na <= now {
					expiredCount++
				} else if na-now <= 14*86400 {
					expiringCount++
				}
			}
		}
	}
	certStatus := "pass"
	certDetail := fmt.Sprintf("已托管 %d 张有效证书", totalCerts)
	if totalCerts == 0 {
		certDetail = "暂无托管证书"
	} else if expiredCount > 0 {
		certStatus = "fail"
		certDetail = fmt.Sprintf("有 %d 张证书已过期", expiredCount)
	} else if expiringCount > 0 {
		certStatus = "warn"
		certDetail = fmt.Sprintf("有 %d 张证书将在 14 天内到期", expiringCount)
	}
	items = append(items, BaselineItem{
		ID:       "certs_expiry",
		Category: "panel",
		Title:    "SSL 证书有效期",
		Status:   certStatus,
		Detail:   certDetail,
		NavKey:   "websites",
		NavTab:   "certs",
	})

	return items
}

// ==================== DDNS TASKS ====================

func (s *Server) handleListDDNS(w http.ResponseWriter, r *http.Request) {
	list, err := s.ddnsSvc.List()
	if err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, list, "ok")
}

func (s *Server) handleSaveDDNS(w http.ResponseWriter, r *http.Request) {
	var req ddns.Task
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	saved, err := s.ddnsSvc.Save(req)
	if err != nil {
		status := 400
		if err == sql.ErrNoRows {
			status = 404
		}
		auth.WriteJSON(w, status, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, saved, "ok")
}

func (s *Server) handleRunDDNS(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	task, err := s.ddnsSvc.RunByID(id, true)
	if err != nil {
		status := 500
		if err == sql.ErrNoRows {
			status = 404
		}
		auth.WriteJSON(w, status, 50001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, task, "ok")
}

func (s *Server) handleToggleDDNS(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	task, err := s.ddnsSvc.Toggle(id)
	if err != nil {
		status := 500
		if err == sql.ErrNoRows {
			status = 404
		}
		auth.WriteJSON(w, status, 50001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, task, "ok")
}

func (s *Server) handleDeleteDDNS(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.ddnsSvc.Delete(id); err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleDetectDDNSIP(w http.ResponseWriter, r *http.Request) {
	v4, _ := s.ddnsSvc.DetectPublicIP(false)
	v6, _ := s.ddnsSvc.DetectPublicIP(true)
	auth.WriteJSON(w, 200, 0, map[string]string{
		"ipv4": v4,
		"ipv6": v6,
	}, "ok")
}

// ==================== SCRIPT SNIPPETS ====================

type ScriptSnippet struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Category    string   `json:"category"`
	Description string   `json:"description"`
	Content     string   `json:"content"`
	Tags        []string `json:"tags"`
	CreatedAt   int64    `json:"created_at"`
	UpdatedAt   int64    `json:"updated_at"`
}

func (s *Server) handleListSnippets(w http.ResponseWriter, r *http.Request) {
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	cat := strings.TrimSpace(r.URL.Query().Get("category"))
	rows, err := s.st.DB.Query(`SELECT id, name, category, description, content, tags_json, created_at, updated_at FROM script_snippets ORDER BY updated_at DESC, created_at DESC`)
	if err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	defer rows.Close()
	out := make([]ScriptSnippet, 0)
	for rows.Next() {
		var sn ScriptSnippet
		var tagsJSON string
		if rows.Scan(&sn.ID, &sn.Name, &sn.Category, &sn.Description, &sn.Content, &tagsJSON, &sn.CreatedAt, &sn.UpdatedAt) != nil {
			continue
		}
		_ = json.Unmarshal([]byte(tagsJSON), &sn.Tags)
		if sn.Tags == nil {
			sn.Tags = []string{}
		}
		if cat != "" && cat != "all" && sn.Category != cat {
			continue
		}
		if q != "" &&
			!strings.Contains(strings.ToLower(sn.Name), q) &&
			!strings.Contains(strings.ToLower(sn.Description), q) &&
			!strings.Contains(strings.ToLower(sn.Content), q) {
			continue
		}
		out = append(out, sn)
	}
	auth.WriteJSON(w, 200, 0, out, "ok")
}

func (s *Server) handleSaveSnippet(w http.ResponseWriter, r *http.Request) {
	var req ScriptSnippet
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	req.ID = strings.TrimSpace(req.ID)
	req.Name = strings.TrimSpace(req.Name)
	req.Category = strings.TrimSpace(req.Category)
	if req.Category == "" {
		req.Category = "general"
	}
	if req.Name == "" || strings.TrimSpace(req.Content) == "" {
		auth.WriteJSON(w, 400, 40001, nil, "name and content are required")
		return
	}
	if req.Tags == nil {
		req.Tags = []string{}
	}
	tagsB, _ := json.Marshal(req.Tags)
	now := time.Now().Unix()

	if req.ID == "" {
		req.ID = "snp_" + vault.RandomHex(6)
		req.CreatedAt = now
		req.UpdatedAt = now
		_, err := s.st.DB.Exec(
			`INSERT INTO script_snippets(id, name, category, description, content, tags_json, created_at, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
			req.ID, req.Name, req.Category, req.Description, req.Content, string(tagsB), now, now,
		)
		if err != nil {
			auth.WriteJSON(w, 500, 50001, nil, err.Error())
			return
		}
		auth.WriteJSON(w, 200, 0, req, "ok")
		return
	}

	res, err := s.st.DB.Exec(
		`UPDATE script_snippets SET name=?, category=?, description=?, content=?, tags_json=?, updated_at=? WHERE id=?`,
		req.Name, req.Category, req.Description, req.Content, string(tagsB), now, req.ID,
	)
	if err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		auth.WriteJSON(w, 404, 40404, nil, "snippet not found")
		return
	}
	req.UpdatedAt = now
	auth.WriteJSON(w, 200, 0, req, "ok")
}

func (s *Server) handleDeleteSnippet(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := s.st.DB.Exec(`DELETE FROM script_snippets WHERE id=?`, id); err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}
