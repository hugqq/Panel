package monitors

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	toolsmgr "panel/internal/agentcore/tools"
	"panel/internal/server/notify"
	"panel/internal/server/proxyhttp"
	"panel/internal/store"
	"panel/internal/vault"
)

type UptimeMonitor struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	MonitorType   string `json:"monitor_type"` // http | tcp | ping
	Target        string `json:"target"`
	IntervalSec   int    `json:"interval_sec"`
	TimeoutSec    int    `json:"timeout_sec"`
	Method        string `json:"method"`
	HeadersJSON   string `json:"headers_json"`
	Body          string `json:"body"`
	ExpectCode    int    `json:"expect_code"`
	ExpectCodes   string `json:"expect_codes"`
	ExpectKeyword string `json:"expect_keyword"`
	Enabled       bool   `json:"enabled"`
	LastStatus    string `json:"last_status"`
	LastLatencyMs int    `json:"last_latency_ms"`
	LastError     string `json:"last_error"`
	LastCheckedAt int64  `json:"last_checked_at"`
	TotalChecks   int    `json:"total_checks"`
	SuccessChecks int    `json:"success_checks"`
	ConsecFails   int    `json:"consec_fails"`
	AlertFiring   bool   `json:"alert_firing"`
	CertDaysLeft  *int   `json:"cert_days_left,omitempty"`
}

type MonitorCheck struct {
	ID         int64  `json:"id"`
	MonitorID  string `json:"monitor_id"`
	Status     string `json:"status"`
	LatencyMs  int    `json:"latency_ms"`
	StatusCode int    `json:"status_code"`
	ErrorMsg   string `json:"error_msg"`
	CheckedAt  int64  `json:"checked_at"`
}

type AlertRule struct {
	ID              string  `json:"id"`
	NodeID          string  `json:"node_id"`
	MetricType      string  `json:"metric_type"` // cpu | mem | disk | load
	Threshold       float64 `json:"threshold"`
	DurationSec     int     `json:"duration_sec"`
	CooldownSec     int     `json:"cooldown_sec"`
	Enabled         bool    `json:"enabled"`
	LastTriggeredAt int64   `json:"last_triggered_at"`
	CreatedAt       int64   `json:"created_at"`
}

type AlertEvent struct {
	ID        int64  `json:"id"`
	NodeID    string `json:"node_id"`
	Category  string `json:"category"`
	Level     string `json:"level"`
	Title     string `json:"title"`
	Message   string `json:"message"`
	CreatedAt int64  `json:"created_at"`
}

type Service struct {
	st         *store.Store
	notifySvc  *notify.Service
	mu         sync.Mutex
	certDays   map[string]int
	certAlerts map[string]int64
	stopCh     chan struct{}
	stopOnce   sync.Once
}

func NewService(st *store.Store, notifySvc *notify.Service) *Service {
	return &Service{
		st:         st,
		notifySvc:  notifySvc,
		certDays:   make(map[string]int),
		certAlerts: make(map[string]int64),
		stopCh:     make(chan struct{}),
	}
}

func (s *Service) Start() {
	go func() {
		t := time.NewTicker(15 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-s.stopCh:
				return
			case <-t.C:
				s.tick()
			}
		}
	}()
}

func (s *Service) Stop() {
	s.stopOnce.Do(func() {
		if s.stopCh != nil {
			close(s.stopCh)
		}
	})
}

func (s *Service) tick() {
	list, err := s.ListMonitors()
	if err != nil {
		return
	}
	now := time.Now().Unix()
	var due []string
	for _, m := range list {
		if !m.Enabled {
			continue
		}
		if m.LastCheckedAt > 0 && now-m.LastCheckedAt < int64(m.IntervalSec) {
			continue
		}
		due = append(due, m.ID)
	}
	if len(due) == 0 {
		return
	}
	workers := 16
	if len(due) < workers {
		workers = len(due)
	}
	jobs := make(chan string, len(due))
	for _, id := range due {
		jobs <- id
	}
	close(jobs)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for id := range jobs {
				_, _ = s.ProbeByID(id)
			}
		}()
	}
	wg.Wait()
}

func (s *Service) ListMonitors() ([]UptimeMonitor, error) {
	rows, err := s.st.DB.Query(`SELECT id, name, monitor_type, target, interval_sec, timeout_sec, expect_code, COALESCE(expect_codes,''), expect_keyword, COALESCE(method,'GET'), COALESCE(headers_json,'{}'), COALESCE(body,''), COALESCE(cert_days,-1), enabled, last_status, last_latency_ms, last_error, last_checked_at, total_checks, success_checks, consec_fails, alert_firing FROM uptime_monitors ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]UptimeMonitor, 0)
	s.mu.Lock()
	defer s.mu.Unlock()
	for rows.Next() {
		var m UptimeMonitor
		var en, af, dbCert int
		if rows.Scan(&m.ID, &m.Name, &m.MonitorType, &m.Target, &m.IntervalSec, &m.TimeoutSec, &m.ExpectCode, &m.ExpectCodes, &m.ExpectKeyword, &m.Method, &m.HeadersJSON, &m.Body, &dbCert, &en, &m.LastStatus, &m.LastLatencyMs, &m.LastError, &m.LastCheckedAt, &m.TotalChecks, &m.SuccessChecks, &m.ConsecFails, &af) == nil {
			m.Enabled = en == 1
			m.AlertFiring = af == 1
			if d, ok := s.certDays[m.ID]; ok {
				v := d
				m.CertDaysLeft = &v
			} else if dbCert >= 0 {
				v := dbCert
				m.CertDaysLeft = &v
			}
			out = append(out, m)
		}
	}
	return out, nil
}

func (s *Service) SaveMonitor(m UptimeMonitor) (UptimeMonitor, error) {
	m.Name = strings.TrimSpace(m.Name)
	m.MonitorType = strings.ToLower(strings.TrimSpace(m.MonitorType))
	m.Target = strings.TrimSpace(m.Target)
	if m.Name == "" || m.Target == "" {
		return m, errors.New("name and target are required")
	}
	switch m.MonitorType {
	case "http":
		rawURL := m.Target
		if !strings.Contains(rawURL, "://") {
			rawURL = "https://" + rawURL
		}
		u, uerr := url.Parse(rawURL)
		if uerr != nil {
			return m, errors.New("invalid http monitor target URL")
		}
		sch := strings.ToLower(u.Scheme)
		if sch != "http" && sch != "https" {
			return m, errors.New("http monitor only supports http:// or https://")
		}
		host := strings.ToLower(u.Hostname())
		if host == "" || host == "169.254.169.254" || host == "metadata.google.internal" || strings.HasPrefix(host, "169.254.") {
			return m, errors.New("disallowed metadata host")
		}
	case "tcp", "ping":
	default:
		return m, errors.New("invalid monitor_type (expected http|tcp|ping)")
	}
	if m.IntervalSec < 15 {
		m.IntervalSec = 60
	}
	if m.TimeoutSec < 1 || m.TimeoutSec > 60 {
		m.TimeoutSec = 10
	}
	m.Method = strings.ToUpper(strings.TrimSpace(m.Method))
	if m.Method == "" {
		m.Method = "GET"
	}
	if strings.TrimSpace(m.HeadersJSON) == "" {
		m.HeadersJSON = "{}"
	}
	m.ExpectCodes = strings.TrimSpace(m.ExpectCodes)
	if m.ExpectCode <= 0 {
		m.ExpectCode = 200
	}
	if m.ID == "" {
		m.ID = "mon_" + vault.RandomHex(6)
		m.LastStatus = "unknown"
	}
	en := 0
	if m.Enabled {
		en = 1
	}
	now := time.Now().Unix()
	_, err := s.st.DB.Exec(`INSERT INTO uptime_monitors(id, name, monitor_type, target, interval_sec, timeout_sec, expect_code, expect_codes, expect_keyword, method, headers_json, body, enabled, last_status, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'unknown', ?, ?)
		ON CONFLICT(id) DO UPDATE SET name=excluded.name, monitor_type=excluded.monitor_type, target=excluded.target, interval_sec=excluded.interval_sec, timeout_sec=excluded.timeout_sec, expect_code=excluded.expect_code, expect_codes=excluded.expect_codes, expect_keyword=excluded.expect_keyword, method=excluded.method, headers_json=excluded.headers_json, body=excluded.body, enabled=excluded.enabled, updated_at=excluded.updated_at`,
		m.ID, m.Name, m.MonitorType, m.Target, m.IntervalSec, m.TimeoutSec, m.ExpectCode, m.ExpectCodes, m.ExpectKeyword, m.Method, m.HeadersJSON, m.Body, en, now, now)
	if err != nil {
		return m, err
	}
	return m, nil
}

func (s *Service) DeleteMonitor(id string) error {
	_, err := s.st.DB.Exec(`DELETE FROM uptime_monitors WHERE id=?`, id)
	return err
}

func (s *Service) ProbeByID(id string) (UptimeMonitor, error) {
	var m UptimeMonitor
	var en, af, dbCert int
	err := s.st.DB.QueryRow(`SELECT id, name, monitor_type, target, interval_sec, timeout_sec, expect_code, COALESCE(expect_codes,''), expect_keyword, COALESCE(method,'GET'), COALESCE(headers_json,'{}'), COALESCE(body,''), COALESCE(cert_days,-1), enabled, last_status, last_latency_ms, last_error, last_checked_at, total_checks, success_checks, consec_fails, alert_firing FROM uptime_monitors WHERE id=?`, id).
		Scan(&m.ID, &m.Name, &m.MonitorType, &m.Target, &m.IntervalSec, &m.TimeoutSec, &m.ExpectCode, &m.ExpectCodes, &m.ExpectKeyword, &m.Method, &m.HeadersJSON, &m.Body, &dbCert, &en, &m.LastStatus, &m.LastLatencyMs, &m.LastError, &m.LastCheckedAt, &m.TotalChecks, &m.SuccessChecks, &m.ConsecFails, &af)
	if err != nil {
		return m, err
	}
	m.Enabled = en == 1
	m.AlertFiring = af == 1

	latMs, statusCode, certDays, perr := probeTarget(s.st, m)
	now := time.Now().Unix()
	m.LastCheckedAt = now
	m.LastLatencyMs = latMs
	m.TotalChecks++
	certDaysVal := -1
	if certDays != nil {
		certDaysVal = *certDays
		s.mu.Lock()
		s.certDays[m.ID] = *certDays
		lastAlert := s.certAlerts[m.ID]
		s.mu.Unlock()
		m.CertDaysLeft = certDays

		alertCertDays := 14
		if raw := strings.TrimSpace(s.st.GetSetting("alert_cert_days")); raw != "" {
			if v, cerr := strconv.Atoi(raw); cerr == nil && v > 0 {
				alertCertDays = v
			}
		}
		if *certDays <= alertCertDays && now-lastAlert >= 86400 && s.notifySvc != nil {
			s.mu.Lock()
			s.certAlerts[m.ID] = now
			s.mu.Unlock()
			title := fmt.Sprintf("[Panel Alert] 监控目标证书即将过期: %s", m.Name)
			msg := fmt.Sprintf("%s (%s) TLS 证书剩余 %d 天到期（阈值 %d 天）", m.Name, m.Target, *certDays, alertCertDays)
			s.notifySvc.Broadcast("cert", title, msg)
			s.st.RecordAlertEvent("local", "cert", "warn", title, msg)
		}
	}

	if perr == nil {
		m.LastStatus = "up"
		m.LastError = ""
		m.SuccessChecks++
		wasFiring := m.AlertFiring
		m.ConsecFails = 0
		m.AlertFiring = false
		if wasFiring && s.notifySvc != nil {
			title := fmt.Sprintf("[Panel 恢复] 拨测恢复: %s", m.Name)
			msg := fmt.Sprintf("%s (%s) 已恢复正常，延迟 %dms", m.Name, m.Target, latMs)
			s.notifySvc.Broadcast("uptime", title, msg)
			s.st.RecordAlertEvent("local", "uptime", "recovery", title, msg)
		}
	} else {
		m.LastStatus = "down"
		m.LastError = perr.Error()
		m.ConsecFails++
		if m.ConsecFails >= 2 && !m.AlertFiring {
			m.AlertFiring = true
			if s.notifySvc != nil {
				title := fmt.Sprintf("[Panel Alert] 拨测异常: %s", m.Name)
				msg := fmt.Sprintf("%s (%s) 连续 %d 次探测失败: %s", m.Name, m.Target, m.ConsecFails, m.LastError)
				s.notifySvc.Broadcast("uptime", title, msg)
				s.st.RecordAlertEvent("local", "uptime", "critical", title, msg)
			}
		}
	}

	afInt := 0
	if m.AlertFiring {
		afInt = 1
	}
	_, _ = s.st.DB.Exec(`UPDATE uptime_monitors SET last_status=?, last_latency_ms=?, last_error=?, last_checked_at=?, total_checks=?, success_checks=?, consec_fails=?, alert_firing=?, cert_days=?, updated_at=? WHERE id=?`,
		m.LastStatus, m.LastLatencyMs, m.LastError, m.LastCheckedAt, m.TotalChecks, m.SuccessChecks, m.ConsecFails, afInt, certDaysVal, now, m.ID)
	_, _ = s.st.DB.Exec(`INSERT INTO monitor_checks(monitor_id, status, latency_ms, status_code, error_msg, checked_at) VALUES (?, ?, ?, ?, ?, ?)`,
		m.ID, m.LastStatus, latMs, statusCode, m.LastError, now)
	return m, nil
}

func (s *Service) ListHistory(monitorID string, limit int) ([]MonitorCheck, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.st.DB.Query(`SELECT id, monitor_id, status, latency_ms, status_code, COALESCE(error_msg,''), checked_at FROM monitor_checks WHERE monitor_id=? ORDER BY checked_at DESC LIMIT ?`, monitorID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]MonitorCheck, 0)
	for rows.Next() {
		var c MonitorCheck
		if rows.Scan(&c.ID, &c.MonitorID, &c.Status, &c.LatencyMs, &c.StatusCode, &c.ErrorMsg, &c.CheckedAt) == nil {
			out = append(out, c)
		}
	}
	return out, nil
}

func matchExpectCode(code int, expectCode int, expectCodes string) bool {
	spec := strings.TrimSpace(expectCodes)
	if spec == "" {
		if expectCode <= 0 {
			return code < 400
		}
		return code == expectCode
	}
	for _, tok := range strings.Split(spec, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if strings.Contains(tok, "-") {
			parts := strings.SplitN(tok, "-", 2)
			lo, e1 := strconv.Atoi(strings.TrimSpace(parts[0]))
			hi, e2 := strconv.Atoi(strings.TrimSpace(parts[1]))
			if e1 == nil && e2 == nil && code >= lo && code <= hi {
				return true
			}
			continue
		}
		if v, err := strconv.Atoi(tok); err == nil && code == v {
			return true
		}
	}
	return false
}

var (
	reLinuxPingAvg = regexp.MustCompile(`(?:rtt|round-trip)[^=]*=\s*[0-9.]+/([0-9.]+)/`)
	reWinPingAvg   = regexp.MustCompile(`Average\s*=\s*([0-9.]+)ms`)
	reAnyPingTime  = regexp.MustCompile(`time[=<]\s*([0-9.]+)\s*ms`)
)

func parsePingRTTMs(summary, output string, fallback int) int {
	for _, txt := range []string{summary, output} {
		for _, re := range []*regexp.Regexp{reLinuxPingAvg, reWinPingAvg, reAnyPingTime} {
			if m := re.FindStringSubmatch(txt); len(m) >= 2 {
				if f, err := strconv.ParseFloat(m[1], 64); err == nil && f >= 0 {
					return int(math.Round(f))
				}
			}
		}
	}
	return fallback
}

func probeTarget(st *store.Store, m UptimeMonitor) (int, int, *int, error) {
	timeout := time.Duration(m.TimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	start := time.Now()
	switch m.MonitorType {
	case "http":
		target := m.Target
		if !strings.HasPrefix(target, "http://") && !strings.HasPrefix(target, "https://") {
			target = "https://" + target
		}
		method := strings.ToUpper(strings.TrimSpace(m.Method))
		if method == "" {
			method = http.MethodGet
		}
		var bodyReader io.Reader
		if m.Body != "" && method != http.MethodGet && method != http.MethodHead {
			bodyReader = strings.NewReader(m.Body)
		}
		req, err := http.NewRequest(method, target, bodyReader)
		if err != nil {
			return 0, 0, nil, err
		}
		if strings.TrimSpace(m.HeadersJSON) != "" && strings.TrimSpace(m.HeadersJSON) != "{}" {
			var hdrs map[string]string
			if json.Unmarshal([]byte(m.HeadersJSON), &hdrs) == nil {
				for k, v := range hdrs {
					if strings.TrimSpace(k) != "" && !strings.ContainsAny(k+v, "\r\n") {
						req.Header.Set(k, v)
					}
				}
			}
		}
		client := proxyhttp.Client(st, timeout)
		if tr, ok := client.Transport.(*http.Transport); ok {
			tr = tr.Clone()
			tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: false}
			client.Transport = tr
		}
		resp, err := client.Do(req)
		lat := int(time.Since(start).Milliseconds())
		if err != nil {
			return lat, 0, nil, err
		}
		defer resp.Body.Close()
		var certDays *int
		if resp.TLS != nil && len(resp.TLS.PeerCertificates) > 0 {
			d := int(time.Until(resp.TLS.PeerCertificates[0].NotAfter).Hours() / 24)
			certDays = &d
		}
		if !matchExpectCode(resp.StatusCode, m.ExpectCode, m.ExpectCodes) {
			return lat, resp.StatusCode, certDays, fmt.Errorf("unexpected status %d", resp.StatusCode)
		}
		if m.ExpectKeyword != "" {
			b, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
			if !strings.Contains(string(b), m.ExpectKeyword) {
				return lat, resp.StatusCode, certDays, fmt.Errorf("keyword %q not found", m.ExpectKeyword)
			}
		}
		return lat, resp.StatusCode, certDays, nil

	case "tcp":
		conn, err := net.DialTimeout("tcp", m.Target, timeout)
		lat := int(time.Since(start).Milliseconds())
		if err != nil {
			return lat, 0, nil, err
		}
		_ = conn.Close()
		return lat, 0, nil, nil

	case "ping":
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		res := toolsmgr.RunDiag(ctx, toolsmgr.DiagRequest{Type: "ping", Target: m.Target, Count: 2})
		wall := int(time.Since(start).Milliseconds())
		lat := parsePingRTTMs(res.Summary, res.Output, wall)
		if !res.OK {
			msg := res.Summary
			if msg == "" {
				msg = "ping failed"
			}
			return lat, 0, nil, errors.New(msg)
		}
		return lat, 0, nil, nil

	default:
		return 0, 0, nil, errors.New("unsupported monitor type")
	}
}

func (s *Service) ListAlertRules() ([]AlertRule, error) {
	rows, err := s.st.DB.Query(`SELECT id, node_id, metric_type, threshold, duration_sec, cooldown_sec, enabled, last_triggered_at, created_at FROM alert_rules ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]AlertRule, 0)
	for rows.Next() {
		var r AlertRule
		var en int
		if rows.Scan(&r.ID, &r.NodeID, &r.MetricType, &r.Threshold, &r.DurationSec, &r.CooldownSec, &en, &r.LastTriggeredAt, &r.CreatedAt) == nil {
			r.Enabled = en == 1
			out = append(out, r)
		}
	}
	return out, nil
}

func (s *Service) SaveAlertRule(r AlertRule) (AlertRule, error) {
	r.NodeID = strings.TrimSpace(r.NodeID)
	if r.NodeID == "" {
		r.NodeID = "*"
	}
	r.MetricType = strings.ToLower(strings.TrimSpace(r.MetricType))
	switch r.MetricType {
	case "cpu", "mem", "disk", "load":
	default:
		return r, errors.New("invalid metric_type (expected cpu|mem|disk|load)")
	}
	if r.Threshold <= 0 {
		return r, errors.New("threshold must be positive")
	}
	if r.CooldownSec <= 0 {
		r.CooldownSec = 900
	}
	if r.DurationSec <= 0 {
		r.DurationSec = 60
	}
	if r.ID == "" {
		r.ID = "alr_" + vault.RandomHex(6)
	}
	en := 0
	if r.Enabled {
		en = 1
	}
	now := time.Now().Unix()
	_, err := s.st.DB.Exec(`INSERT INTO alert_rules(id, node_id, metric_type, threshold, duration_sec, cooldown_sec, enabled, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET node_id=excluded.node_id, metric_type=excluded.metric_type, threshold=excluded.threshold, duration_sec=excluded.duration_sec, cooldown_sec=excluded.cooldown_sec, enabled=excluded.enabled`,
		r.ID, r.NodeID, r.MetricType, r.Threshold, r.DurationSec, r.CooldownSec, en, now)
	r.CreatedAt = now
	return r, err
}

func (s *Service) DeleteAlertRule(id string) error {
	_, err := s.st.DB.Exec(`DELETE FROM alert_rules WHERE id=?`, id)
	return err
}

func (s *Service) ListAlertEvents(limit int) ([]AlertEvent, error) {
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	rows, err := s.st.DB.Query(`SELECT id, node_id, category, level, title, message, created_at FROM alert_events ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]AlertEvent, 0)
	for rows.Next() {
		var ev AlertEvent
		if rows.Scan(&ev.ID, &ev.NodeID, &ev.Category, &ev.Level, &ev.Title, &ev.Message, &ev.CreatedAt) == nil {
			out = append(out, ev)
		}
	}
	return out, nil
}

func (s *Service) ClearAlertEvents() error {
	_, err := s.st.DB.Exec(`DELETE FROM alert_events`)
	return err
}
