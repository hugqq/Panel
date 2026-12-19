package api

import (
	"database/sql"
	"encoding/json"
	"html/template"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"panel/internal/agentcore/dbclient"
	"panel/internal/agentcore/disk"
	"panel/internal/agentcore/hostsys"
	"panel/internal/auth"
	"panel/internal/vault"
)

// ==================== PUBLIC STATUS PAGES ====================

var reStatusSlug = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,48}$`)

type StatusPageItem struct {
	ID          string   `json:"id"`
	Slug        string   `json:"slug"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	MonitorIDs  []string `json:"monitor_ids"`
	Enabled     bool     `json:"enabled"`
	ShowTargets bool     `json:"show_targets"`
	CreatedAt   int64    `json:"created_at"`
	UpdatedAt   int64    `json:"updated_at"`
}

type PublicMonitorView struct {
	ID            string  `json:"id"`
	Name          string  `json:"name"`
	MonitorType   string  `json:"monitor_type"`
	Target        string  `json:"target,omitempty"`
	LastStatus    string  `json:"last_status"`
	LastLatencyMs int     `json:"last_latency_ms"`
	UptimePct     float64 `json:"uptime_pct"`
	LastCheckedAt int64   `json:"last_checked_at"`
}

type PublicStatusPayload struct {
	Slug          string              `json:"slug"`
	Title         string              `json:"title"`
	Description   string              `json:"description"`
	OverallStatus string              `json:"overall_status"` // operational | degraded | outage
	UpdatedAt     int64               `json:"updated_at"`
	Monitors      []PublicMonitorView `json:"monitors"`
	Dark          bool                `json:"-"`
	GeneratedText string              `json:"-"`
}

func (s *Server) handleListStatusPages(w http.ResponseWriter, r *http.Request) {
	rows, err := s.st.DB.Query(`SELECT id, slug, title, description, monitor_ids_json, enabled, show_targets, created_at, updated_at FROM status_pages ORDER BY created_at DESC`)
	if err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	defer rows.Close()
	out := make([]StatusPageItem, 0)
	for rows.Next() {
		var sp StatusPageItem
		var idsJSON string
		var en, st int
		if rows.Scan(&sp.ID, &sp.Slug, &sp.Title, &sp.Description, &idsJSON, &en, &st, &sp.CreatedAt, &sp.UpdatedAt) != nil {
			continue
		}
		_ = json.Unmarshal([]byte(idsJSON), &sp.MonitorIDs)
		if sp.MonitorIDs == nil {
			sp.MonitorIDs = []string{}
		}
		sp.Enabled = en != 0
		sp.ShowTargets = st != 0
		out = append(out, sp)
	}
	auth.WriteJSON(w, 200, 0, out, "ok")
}

func (s *Server) handleSaveStatusPage(w http.ResponseWriter, r *http.Request) {
	var req StatusPageItem
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	req.ID = strings.TrimSpace(req.ID)
	req.Slug = strings.ToLower(strings.TrimSpace(req.Slug))
	req.Title = strings.TrimSpace(req.Title)
	if !reStatusSlug.MatchString(req.Slug) {
		auth.WriteJSON(w, 400, 40001, nil, "invalid slug (lowercase alphanumeric and hyphens, 2-49 chars)")
		return
	}
	if req.Title == "" {
		auth.WriteJSON(w, 400, 40001, nil, "title is required")
		return
	}
	if req.MonitorIDs == nil {
		req.MonitorIDs = []string{}
	}
	idsB, _ := json.Marshal(req.MonitorIDs)
	en, st := 0, 0
	if req.Enabled {
		en = 1
	}
	if req.ShowTargets {
		st = 1
	}
	now := time.Now().Unix()

	if req.ID == "" {
		req.ID = "sp_" + vault.RandomHex(6)
		req.CreatedAt = now
		req.UpdatedAt = now
		_, err := s.st.DB.Exec(
			`INSERT INTO status_pages(id, slug, title, description, monitor_ids_json, enabled, show_targets, created_at, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			req.ID, req.Slug, req.Title, req.Description, string(idsB), en, st, now, now,
		)
		if err != nil {
			auth.WriteJSON(w, 400, 40001, nil, err.Error())
			return
		}
		auth.WriteJSON(w, 200, 0, req, "ok")
		return
	}

	res, err := s.st.DB.Exec(
		`UPDATE status_pages SET slug=?, title=?, description=?, monitor_ids_json=?, enabled=?, show_targets=?, updated_at=? WHERE id=?`,
		req.Slug, req.Title, req.Description, string(idsB), en, st, now, req.ID,
	)
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		auth.WriteJSON(w, 404, 40404, nil, "status page not found")
		return
	}
	req.UpdatedAt = now
	auth.WriteJSON(w, 200, 0, req, "ok")
}

func (s *Server) handleDeleteStatusPage(w http.ResponseWriter, r *http.Request) {
	if _, err := s.st.DB.Exec(`DELETE FROM status_pages WHERE id=?`, r.PathValue("id")); err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) buildPublicStatusPayload(slug string) (PublicStatusPayload, bool) {
	slug = strings.ToLower(strings.TrimSpace(slug))
	var sp StatusPageItem
	var idsJSON string
	var en, st int
	err := s.st.DB.QueryRow(
		`SELECT id, slug, title, description, monitor_ids_json, enabled, show_targets, created_at, updated_at FROM status_pages WHERE slug=? AND enabled=1`,
		slug,
	).Scan(&sp.ID, &sp.Slug, &sp.Title, &sp.Description, &idsJSON, &en, &st, &sp.CreatedAt, &sp.UpdatedAt)
	if err != nil {
		return PublicStatusPayload{}, false
	}
	_ = json.Unmarshal([]byte(idsJSON), &sp.MonitorIDs)
	showTargets := st != 0

	allMons, _ := s.monSvc.ListMonitors()
	monMap := make(map[string]int, len(allMons))
	for i, m := range allMons {
		monMap[m.ID] = i
	}

	selected := make([]PublicMonitorView, 0)
	upCount, downCount := 0, 0
	var maxChecked int64
	for _, mid := range sp.MonitorIDs {
		idx, ok := monMap[mid]
		if !ok {
			continue
		}
		m := allMons[idx]
		pct := 100.0
		if m.TotalChecks > 0 {
			pct = float64(m.SuccessChecks) * 100 / float64(m.TotalChecks)
		}
		v := PublicMonitorView{
			ID:            m.ID,
			Name:          m.Name,
			MonitorType:   m.MonitorType,
			LastStatus:    m.LastStatus,
			LastLatencyMs: m.LastLatencyMs,
			UptimePct:     float64(int(pct*10+0.5)) / 10,
			LastCheckedAt: m.LastCheckedAt,
		}
		if showTargets {
			v.Target = m.Target
		}
		if m.LastStatus == "down" {
			downCount++
		} else if m.LastStatus == "up" {
			upCount++
		}
		if m.LastCheckedAt > maxChecked {
			maxChecked = m.LastCheckedAt
		}
		selected = append(selected, v)
	}

	overall := "operational"
	if downCount > 0 && upCount == 0 && len(selected) > 0 {
		overall = "outage"
	} else if downCount > 0 {
		overall = "degraded"
	}
	if maxChecked == 0 {
		maxChecked = time.Now().Unix()
	}
	return PublicStatusPayload{
		Slug:          sp.Slug,
		Title:         sp.Title,
		Description:   sp.Description,
		OverallStatus: overall,
		UpdatedAt:     maxChecked,
		Monitors:      selected,
		GeneratedText: time.Unix(maxChecked, 0).UTC().Format("2006-01-02 15:04:05 UTC"),
	}, true
}

func (s *Server) handlePublicStatusJSON(w http.ResponseWriter, r *http.Request) {
	payload, ok := s.buildPublicStatusPayload(r.PathValue("slug"))
	if !ok {
		auth.WriteJSON(w, 404, 40404, nil, "status page not found")
		return
	}
	auth.WriteJSON(w, 200, 0, payload, "ok")
}

var publicStatusHTMLTmpl = template.Must(template.New("status").Parse(`<!doctype html>
<html lang="zh-CN" data-theme="{{if .Dark}}dark{{else}}light{{end}}">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <meta http-equiv="refresh" content="30" />
  <title>{{.Title}} - Status</title>
  <style>
    :root { --bg: #ffffff; --card: #fafafa; --border: #e4e4e7; --text: #09090b; --muted: #71717a; }
    @media (prefers-color-scheme: dark) {
      :root { --bg: #09090b; --card: #111113; --border: #27272a; --text: #fafafa; --muted: #a1a1aa; }
    }
    html[data-theme="dark"] { --bg: #09090b; --card: #111113; --border: #27272a; --text: #fafafa; --muted: #a1a1aa; }
    html[data-theme="light"] { --bg: #ffffff; --card: #fafafa; --border: #e4e4e7; --text: #09090b; --muted: #71717a; }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); padding: 32px 16px; }
    .wrap { max-width: 780px; margin: 0 auto; }
    .head { border: 1px solid var(--border); background: var(--card); border-radius: 14px; padding: 20px; margin-bottom: 16px; display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; }
    h1 { margin: 0; font-size: 18px; font-weight: 600; }
    .desc { margin: 6px 0 0; font-size: 13px; color: var(--muted); }
    .badge { font-family: ui-monospace, monospace; font-size: 12px; padding: 5px 10px; border-radius: 999px; border: 1px solid var(--border); text-transform: uppercase; }
    .list { border: 1px solid var(--border); background: var(--card); border-radius: 14px; overflow: hidden; }
    .row { padding: 14px 18px; border-bottom: 1px solid var(--border); display: flex; justify-content: space-between; align-items: center; gap: 12px; font-size: 13px; }
    .row:last-child { border-bottom: none; }
    .mono { font-family: ui-monospace, monospace; }
    .muted { color: var(--muted); font-size: 12px; }
    .foot { margin-top: 14px; font-size: 11px; color: var(--muted); display: flex; justify-content: space-between; }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="head">
      <div>
        <h1>{{.Title}}</h1>
        {{if .Description}}<p class="desc">{{.Description}}</p>{{end}}
      </div>
      <div class="badge">{{.OverallStatus}}</div>
    </div>
    <div class="list">
      {{range .Monitors}}
      <div class="row">
        <div>
          <div style="font-weight:600">{{.Name}}</div>
          <div class="muted mono">{{.MonitorType}}{{if .Target}} · {{.Target}}{{end}}</div>
        </div>
        <div class="mono" style="text-align:right">
          <div>{{.LastStatus}} · {{.LastLatencyMs}}ms</div>
          <div class="muted">{{.UptimePct}}% uptime</div>
        </div>
      </div>
      {{else}}
      <div class="row muted">No monitors configured</div>
      {{end}}
    </div>
    <div class="foot mono">
      <span>Auto-refresh 30s</span>
      <span>Updated {{.GeneratedText}}</span>
    </div>
  </div>
</body>
</html>`))

func (s *Server) handlePublicStatusHTML(w http.ResponseWriter, r *http.Request) {
	payload, ok := s.buildPublicStatusPayload(r.PathValue("slug"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	payload.Dark = strings.EqualFold(r.URL.Query().Get("theme"), "dark")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = publicStatusHTMLTmpl.Execute(w, payload)
}

// ==================== NETWORK TABLES (ROUTES / NEIGHBORS / CONNS) ====================

func (s *Server) handleNetworkTables(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	res := hostsys.NetworkTables(q.Get("proto"), q.Get("state"), q.Get("q"))
	auth.WriteJSON(w, 200, 0, res, "ok")
}

// ==================== DISK FSTAB ====================

func (s *Server) handleDiskListFstab(w http.ResponseWriter, r *http.Request) {
	ov, err := disk.ListFstab(s.st)
	if err != nil {
		auth.WriteJSON(w, 500, 50001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, ov, "ok")
}

func (s *Server) handleDiskAddFstab(w http.ResponseWriter, r *http.Request) {
	var entry disk.FstabEntry
	if err := decodeBody(r, &entry); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	_, actorName := s.actor(r)
	if err := disk.AddFstabEntry(s.st, entry, actorName); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleDiskDeleteFstab(w http.ResponseWriter, r *http.Request) {
	if !auth.RequireConfirm(w, r) {
		return
	}
	lineNo, err := strconv.Atoi(r.PathValue("lineNo"))
	if err != nil || lineNo <= 0 {
		auth.WriteJSON(w, 400, 40001, nil, "invalid line number")
		return
	}
	_, actorName := s.actor(r)
	if err := disk.DeleteFstabEntry(s.st, lineNo, actorName); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, nil, "ok")
}

func (s *Server) handleDiskVerifyFstab(w http.ResponseWriter, r *http.Request) {
	out, err := disk.VerifyFstab(s.st)
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, map[string]string{"output": out}, "ok")
}

func (s *Server) handleDiskMountAllFstab(w http.ResponseWriter, r *http.Request) {
	if !auth.RequireConfirm(w, r) {
		return
	}
	out, err := disk.MountAll(s.st)
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, map[string]string{"output": out}, "ok")
}

// ==================== DATABASE SQL CONSOLE & SQLITE ====================

func stripSQLCommentsAndStrings(q string) (string, bool) {
	var b strings.Builder
	b.Grow(len(q))
	n := len(q)
	for i := 0; i < n; {
		c := q[i]
		if c == '-' && i+1 < n && q[i+1] == '-' {
			i += 2
			for i < n && q[i] != '\n' {
				i++
			}
			b.WriteByte(' ')
			continue
		}
		if c == '#' {
			i++
			for i < n && q[i] != '\n' {
				i++
			}
			b.WriteByte(' ')
			continue
		}
		if c == '/' && i+1 < n && q[i+1] == '*' {
			i += 2
			closed := false
			for i+1 < n {
				if q[i] == '*' && q[i+1] == '/' {
					i += 2
					closed = true
					break
				}
				i++
			}
			if !closed {
				return "", false
			}
			b.WriteByte(' ')
			continue
		}
		if c == '\'' || c == '"' || c == '`' {
			quote := c
			i++
			closed := false
			for i < n {
				if q[i] == '\\' && i+1 < n {
					i += 2
					continue
				}
				if q[i] == quote {
					if i+1 < n && q[i+1] == quote {
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				return "", false
			}
			b.WriteByte(' ')
			continue
		}
		b.WriteByte(c)
		i++
	}
	return strings.TrimSpace(b.String()), true
}

func isReadOnlySQL(q string) bool {
	clean, ok := stripSQLCommentsAndStrings(q)
	if !ok {
		return false
	}
	clean = strings.TrimSpace(strings.TrimSuffix(clean, ";"))
	if clean == "" {
		return true
	}
	// Reject stacked/multi-statement queries such as `SELECT 1; DROP TABLE users`
	if strings.ContainsRune(clean, ';') {
		return false
	}
	fields := strings.Fields(strings.ToUpper(clean))
	if len(fields) == 0 {
		return true
	}
	switch fields[0] {
	case "SELECT", "SHOW", "DESCRIBE", "DESC", "EXPLAIN", "PRAGMA":
		return true
	case "WITH":
		for _, tok := range fields[1:] {
			switch strings.Trim(tok, "(),") {
			case "INSERT", "UPDATE", "DELETE", "DROP", "ALTER", "CREATE", "TRUNCATE", "GRANT", "REVOKE", "COPY", "CALL", "DO", "REPLACE", "MERGE":
				return false
			}
		}
		return true
	default:
		return false
	}
}

func (s *Server) handleDBExecSQL(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Database string `json:"database"`
		Query    string `json:"query"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if !isReadOnlySQL(req.Query) {
		if !auth.RequireConfirm(w, r) {
			return
		}
	}
	out, dur, err := s.dbm.ExecSQL(r.PathValue("id"), req.Database, req.Query)
	if err != nil && out == "" {
		status := 400
		if err == sql.ErrNoRows {
			status = 404
		}
		auth.WriteJSON(w, status, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, map[string]any{
		"output":      out,
		"duration_ms": dur,
		"error":       errorString(err),
	}, "ok")
}

func errorString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func (s *Server) handleSQLiteInspect(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(strings.TrimSpace(q.Get("limit")))
	res, err := s.dbm.SQLiteInspect(q.Get("path"), q.Get("table"), limit)
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, res, "ok")
}

func (s *Server) handleSQLiteQuery(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path     string `json:"path"`
		Query    string `json:"query"`
		ReadOnly bool   `json:"read_only"`
	}
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	if !req.ReadOnly {
		if !auth.RequireConfirm(w, r) {
			return
		}
	}
	res, err := s.dbm.SQLiteQuery(req.Path, req.Query, req.ReadOnly)
	if err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, res, "ok")
}

func (s *Server) handleDBGetConfig(w http.ResponseWriter, r *http.Request) {
	res, err := s.dbm.GetServerConfig(r.PathValue("id"))
	if err != nil {
		status := 400
		if err == sql.ErrNoRows {
			status = 404
		}
		auth.WriteJSON(w, status, 40001, nil, err.Error())
		return
	}
	auth.WriteJSON(w, 200, 0, res, "ok")
}

func (s *Server) handleDBUpdateConfig(w http.ResponseWriter, r *http.Request) {
	if !auth.RequireConfirm(w, r) {
		return
	}
	var req dbclient.DBConfigUpdateReq
	if err := decodeBody(r, &req); err != nil {
		auth.WriteJSON(w, 400, 40001, nil, err.Error())
		return
	}
	res, err := s.dbm.UpdateServerConfig(r.PathValue("id"), req)
	if err != nil {
		status := 400
		if err == sql.ErrNoRows {
			status = 404
		}
		auth.WriteJSON(w, status, 40001, nil, err.Error())
		return
	}
	if req.AutoFirewall && res.Server.Port > 0 {
		if _, fwOn, rules, ferr := s.prov.FirewallStatus(); ferr == nil && fwOn {
			note := "panel-db-" + res.Server.Engine
			portStr := strconv.Itoa(res.Server.Port)
			if res.Config.BindAddr == "0.0.0.0" {
				_ = s.prov.FirewallAddRule("ACCEPT", "TCP", portStr, "0.0.0.0/0", note)
			} else if res.Config.BindAddr == "127.0.0.1" {
				for _, rl := range rules {
					if rl.Port == portStr && rl.Note == note {
						_ = s.prov.FirewallDeleteRule(rl.ID)
					}
				}
			}
		}
	}
	auth.WriteJSON(w, 200, 0, res, "ok")
}

func (s *Server) handleDBEnv(w http.ResponseWriter, r *http.Request) {
	auth.WriteJSON(w, 200, 0, dbclient.DetectHostOS(), "ok")
}
