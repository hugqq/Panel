package sshguard

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"panel/internal/provider"
	"panel/internal/store"
)

const settingKey = "ssh_guard_json"

type Config struct {
	Enabled   bool     `json:"enabled"`
	WindowSec int      `json:"window_sec"`
	MaxFails  int      `json:"max_fails"`
	BanHours  int      `json:"ban_hours"`
	Whitelist []string `json:"whitelist"`
}

type BanItem struct {
	IP           string `json:"ip"`
	FailCount    int    `json:"fail_count"`
	TargetUser   string `json:"target_user"`
	Reason       string `json:"reason"`
	BannedAt     int64  `json:"banned_at"`
	BannedUntil  int64  `json:"banned_until"`
	RemainingSec int64  `json:"remaining_sec"`
	FWRuleNote   string `json:"fw_rule_note"`
}

type Status struct {
	Config Config    `json:"config"`
	Bans   []BanItem `json:"bans"`
	SSHPort int      `json:"ssh_port"`
}

type Manager struct {
	st         *store.Store
	prov       provider.OSProvider
	OnBan      func(ip, user string, count, banHours int)
	mu         sync.Mutex
	stopCh     chan struct{}
	stopOnce   sync.Once
	lastScanAt time.Time
}

func NewManager(st *store.Store, prov provider.OSProvider) *Manager {
	return &Manager{
		st:     st,
		prov:   prov,
		stopCh: make(chan struct{}),
	}
}

func defaultConfig() Config {
	return Config{
		Enabled:   false,
		WindowSec: 600,
		MaxFails:  5,
		BanHours:  24,
		Whitelist: []string{"127.0.0.1", "::1"},
	}
}

func normalizeConfig(c Config) Config {
	if c.WindowSec < 60 {
		c.WindowSec = 600
	}
	if c.MaxFails < 1 {
		c.MaxFails = 5
	}
	if c.BanHours < 0 {
		c.BanHours = 24
	}
	if len(c.Whitelist) == 0 {
		c.Whitelist = []string{"127.0.0.1", "::1"}
	}
	return c
}

func (m *Manager) GetConfig() Config {
	cfg := defaultConfig()
	if m.st != nil {
		if raw := m.st.GetSetting(settingKey); raw != "" {
			_ = json.Unmarshal([]byte(raw), &cfg)
		}
	}
	return normalizeConfig(cfg)
}

func (m *Manager) SaveConfig(c Config) (Config, error) {
	c = normalizeConfig(c)
	b, _ := json.Marshal(c)
	if err := m.st.SetSetting(settingKey, string(b), false); err != nil {
		return c, err
	}
	return c, nil
}

func (m *Manager) Start() {
	m.restoreActiveBans()
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-m.stopCh:
				return
			case <-t.C:
				_, _ = m.ScanOnce(false)
			}
		}
	}()
}

func (m *Manager) restoreActiveBans() {
	if m.st == nil || m.prov == nil {
		return
	}
	_, fwOn, _, err := m.prov.FirewallStatus()
	if err != nil || !fwOn {
		return
	}
	_ = m.purgeExpired()
	port := strconv.Itoa(m.sshPort())
	for _, b := range m.ListBans() {
		note := b.FWRuleNote
		if note == "" {
			note = "sshguard:" + b.IP
		}
		_ = m.removeFirewallRule(b.IP, note)
		_ = m.prov.FirewallAddRule("DROP", "TCP", port, b.IP, note)
	}
}

func (m *Manager) Stop() {
	m.stopOnce.Do(func() {
		if m.stopCh != nil {
			close(m.stopCh)
		}
	})
}

func (m *Manager) sshPort() int {
	if m.prov != nil {
		if cfg, err := m.prov.ReadSSHDConfig(); err == nil && cfg.Port > 0 {
			return cfg.Port
		}
	}
	return 22
}

func (m *Manager) Status() Status {
	_ = m.purgeExpired()
	return Status{
		Config:  m.GetConfig(),
		Bans:    m.ListBans(),
		SSHPort: m.sshPort(),
	}
}

func (m *Manager) ListBans() []BanItem {
	out := make([]BanItem, 0)
	if m.st == nil {
		return out
	}
	now := time.Now().Unix()
	rows, err := m.st.DB.Query(`SELECT ip, fail_count, target_user, reason, banned_at, banned_until, fw_rule_note FROM ssh_bans ORDER BY banned_at DESC`)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var b BanItem
		if rows.Scan(&b.IP, &b.FailCount, &b.TargetUser, &b.Reason, &b.BannedAt, &b.BannedUntil, &b.FWRuleNote) == nil {
			if b.BannedUntil > 0 && b.BannedUntil > now {
				b.RemainingSec = b.BannedUntil - now
			}
			out = append(out, b)
		}
	}
	return out
}

func (m *Manager) purgeExpired() error {
	if m.st == nil {
		return nil
	}
	now := time.Now().Unix()
	rows, err := m.st.DB.Query(`SELECT ip, fw_rule_note FROM ssh_bans WHERE banned_until > 0 AND banned_until <= ?`, now)
	if err != nil {
		return err
	}
	type expired struct{ ip, note string }
	var list []expired
	for rows.Next() {
		var it expired
		if rows.Scan(&it.ip, &it.note) == nil {
			list = append(list, it)
		}
	}
	_ = rows.Close()
	for _, it := range list {
		_ = m.removeFirewallRule(it.ip, it.note)
		_, _ = m.st.DB.Exec(`DELETE FROM ssh_bans WHERE ip=?`, it.ip)
	}
	return nil
}

func (m *Manager) removeFirewallRule(ip, note string) error {
	if m.prov == nil {
		return nil
	}
	if note == "" {
		note = "sshguard:" + ip
	}
	_, _, rules, err := m.prov.FirewallStatus()
	if err != nil {
		return err
	}
	for _, r := range rules {
		if r.Note == note || (r.Source == ip && strings.HasPrefix(r.Note, "sshguard:")) {
			_ = m.prov.FirewallDeleteRule(r.ID)
		}
	}
	return nil
}

func (m *Manager) BanIP(ip, targetUser string, failCount, banHours int, reason string) error {
	ip = strings.TrimSpace(ip)
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return errors.New("invalid IP address")
	}
	if parsed.IsLoopback() {
		return errors.New("cannot ban loopback IP")
	}
	if reason == "" {
		reason = "manual"
	}
	if failCount <= 0 {
		failCount = 1
	}
	now := time.Now()
	var until int64
	if banHours > 0 {
		until = now.Add(time.Duration(banHours) * time.Hour).Unix()
	}
	note := "sshguard:" + ip
	if m.prov != nil {
		_, fwOn, _, ferr := m.prov.FirewallStatus()
		if ferr == nil && fwOn {
			port := strconv.Itoa(m.sshPort())
			_ = m.removeFirewallRule(ip, note)
			if err := m.prov.FirewallAddRule("DROP", "TCP", port, ip, note); err != nil {
				return err
			}
		}
	}
	_, err := m.st.DB.Exec(`INSERT INTO ssh_bans(ip, fail_count, target_user, reason, banned_at, banned_until, fw_rule_note)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(ip) DO UPDATE SET fail_count=excluded.fail_count, target_user=excluded.target_user, reason=excluded.reason, banned_at=excluded.banned_at, banned_until=excluded.banned_until, fw_rule_note=excluded.fw_rule_note`,
		ip, failCount, targetUser, reason, now.Unix(), until, note)
	return err
}

func (m *Manager) UnbanIP(ip string) error {
	ip = strings.TrimSpace(ip)
	var note string
	if m.st != nil {
		_ = m.st.DB.QueryRow(`SELECT fw_rule_note FROM ssh_bans WHERE ip=?`, ip).Scan(&note)
		_, _ = m.st.DB.Exec(`DELETE FROM ssh_bans WHERE ip=?`, ip)
	}
	return m.removeFirewallRule(ip, note)
}

func (m *Manager) ClearAll() error {
	bans := m.ListBans()
	for _, b := range bans {
		_ = m.UnbanIP(b.IP)
	}
	return nil
}

var (
	reFailedPass = regexp.MustCompile(`Failed password for (?:invalid user )?(\S+) from ([0-9a-fA-F:.]+)`)
	reInvalidUsr = regexp.MustCompile(`Invalid user (\S+) from ([0-9a-fA-F:.]+)`)
)

func isMockDriver(drv string) bool {
	return strings.Contains(strings.ToLower(drv), "mock")
}

func (m *Manager) isMockMode() bool {
	if runtime.GOOS != "linux" {
		return true
	}
	if m.prov != nil {
		drv, _, _, _ := m.prov.FirewallStatus()
		if isMockDriver(drv) {
			return true
		}
	}
	return false
}

func parseSyslogTime(ln string, now time.Time) (time.Time, bool) {
	if len(ln) >= 19 && ln[4] == '-' && ln[7] == '-' && (ln[10] == 'T' || ln[10] == ' ') {
		if t, err := time.Parse(time.RFC3339, strings.Fields(ln)[0]); err == nil {
			return t, true
		}
		if t, err := time.ParseInLocation("2006-01-02 15:04:05", ln[:19], now.Location()); err == nil {
			return t, true
		}
	}
	if len(ln) >= 15 {
		if t, err := time.ParseInLocation("Jan _2 15:04:05", ln[:15], now.Location()); err == nil {
			ts := time.Date(now.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), 0, now.Location())
			if ts.After(now.Add(24 * time.Hour)) {
				ts = ts.AddDate(-1, 0, 0)
			}
			return ts, true
		}
	}
	return time.Time{}, false
}

func (m *Manager) readAuthLog(windowSec int) (string, bool) {
	isMock := m.isMockMode()
	if isMock && m.st != nil && m.st.DataDir != "" {
		if b, err := os.ReadFile(filepath.Join(m.st.DataDir, "mock_sshd_auth.log")); err == nil {
			return string(b), true
		}
	}
	if isMock || runtime.GOOS != "linux" {
		return "", isMock
	}
	since := fmt.Sprintf("-%ds", windowSec)
	if out, err := exec.Command("journalctl", "-u", "ssh", "-u", "sshd", "--since", since, "--no-pager", "-o", "short-iso").Output(); err == nil && len(out) > 0 {
		return string(out), false
	}
	for _, p := range []string{"/var/log/auth.log", "/var/log/secure"} {
		if f, err := os.Open(p); err == nil {
			fi, _ := f.Stat()
			if fi != nil && fi.Size() > 128*1024 {
				_, _ = f.Seek(-128*1024, 2)
			}
			buf := make([]byte, 128*1024)
			n, _ := f.Read(buf)
			_ = f.Close()
			if n > 0 {
				return string(buf[:n]), false
			}
		}
	}
	return "", false
}

func isWhitelisted(ipStr string, list []string, extraJSON string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil || ip.IsLoopback() {
		return true
	}
	var merged []string
	merged = append(merged, list...)
	if extraJSON != "" {
		var extra []string
		if json.Unmarshal([]byte(extraJSON), &extra) == nil {
			merged = append(merged, extra...)
		}
	}
	for _, entry := range merged {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "/") {
			if _, cidr, err := net.ParseCIDR(entry); err == nil && cidr.Contains(ip) {
				return true
			}
		} else if p := net.ParseIP(entry); p != nil && p.Equal(ip) {
			return true
		}
	}
	return false
}

// ScanOnce parses SSH auth logs and bans offending IPs when enabled or forced.
func (m *Manager) ScanOnce(force bool) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	_ = m.purgeExpired()
	cfg := m.GetConfig()
	if !cfg.Enabled && !force {
		return nil, nil
	}

	raw, usedMock := m.readAuthLog(cfg.WindowSec)
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}

	now := time.Now()
	cutoff := now.Add(-time.Duration(cfg.WindowSec) * time.Second)
	if !usedMock && m.lastScanAt.After(cutoff) && !force {
		cutoff = m.lastScanAt
	}

	type hit struct {
		count int
		user  string
	}
	hits := make(map[string]*hit)
	seenInvalidKey := make(map[string]bool)
	for _, ln := range strings.Split(raw, "\n") {
		if !usedMock {
			if ts, ok := parseSyslogTime(ln, now); ok && ts.Before(cutoff) {
				continue
			}
		}
		var usr, ip, secStamp string
		if len(ln) >= 15 {
			secStamp = ln[:15]
		}
		isInvalidLine := false
		if sm := reFailedPass.FindStringSubmatch(ln); len(sm) == 3 {
			usr, ip = sm[1], sm[2]
		} else if sm := reInvalidUsr.FindStringSubmatch(ln); len(sm) == 3 {
			usr, ip = sm[1], sm[2]
			isInvalidLine = true
		}
		if ip == "" {
			continue
		}
		// Avoid double counting "Invalid user foo" + "Failed password for invalid user foo" at the same timestamp
		evKey := ip + "|" + usr + "|" + secStamp
		if isInvalidLine {
			seenInvalidKey[evKey] = true
		} else if strings.Contains(ln, "Failed password for invalid user ") && seenInvalidKey[evKey] {
			continue
		}
		if hits[ip] == nil {
			hits[ip] = &hit{user: usr}
		}
		hits[ip].count++
		if usr != "" {
			hits[ip].user = usr
		}
	}
	if !usedMock {
		m.lastScanAt = now
	}

	existing := make(map[string]bool)
	for _, b := range m.ListBans() {
		existing[b.IP] = true
	}
	wlExtra := ""
	if m.st != nil {
		wlExtra = m.st.GetSetting("ip_whitelist")
	}

	var newlyBanned []string
	for ip, h := range hits {
		if h.count < cfg.MaxFails || existing[ip] || isWhitelisted(ip, cfg.Whitelist, wlExtra) {
			continue
		}
		if err := m.BanIP(ip, h.user, h.count, cfg.BanHours, fmt.Sprintf("sshd_bruteforce (%d fails)", h.count)); err == nil {
			newlyBanned = append(newlyBanned, ip)
			if m.OnBan != nil {
				m.OnBan(ip, h.user, h.count, cfg.BanHours)
			}
		}
	}
	return newlyBanned, nil
}
