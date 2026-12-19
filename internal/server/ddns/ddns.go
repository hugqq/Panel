package ddns

import (
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"panel/internal/server/acme"
	"panel/internal/server/proxyhttp"
	"panel/internal/store"
	"panel/internal/vault"
)

type Task struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	DNSAccountID string `json:"dns_account_id"`
	Domain       string `json:"domain"`
	RecordName   string `json:"record_name"`
	RecordType   string `json:"record_type"`
	IPSource     string `json:"ip_source"`
	IntervalSec  int    `json:"interval_sec"`
	TTL          int    `json:"ttl"`
	Proxied      bool   `json:"proxied"`
	Enabled      bool   `json:"enabled"`
	LastIP       string `json:"last_ip"`
	LastStatus   string `json:"last_status"`
	LastError    string `json:"last_error"`
	LastRunAt    int64  `json:"last_run_at"`
	CreatedAt    int64  `json:"created_at"`
	UpdatedAt    int64  `json:"updated_at"`
}

type Service struct {
	st           *store.Store
	stopCh       chan struct{}
	stopOnce     sync.Once
	DetectIPFn   func(ipv6 bool) (string, error)
	SyncRecordFn func(accountID, domain, recordName, recordType, ip string, ttl int, proxied bool) error
	OnFail       func(task Task, errMsg string)
}

func NewService(st *store.Store) *Service {
	return &Service{
		st:     st,
		stopCh: make(chan struct{}),
	}
}

func (s *Service) Start() {
	go func() {
		t := time.NewTicker(60 * time.Second)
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
	list, err := s.List()
	if err != nil {
		return
	}
	now := time.Now().Unix()
	for _, t := range list {
		if !t.Enabled {
			continue
		}
		interval := int64(t.IntervalSec)
		if interval < 60 {
			interval = 60
		}
		if t.LastRunAt > 0 && now-t.LastRunAt < interval {
			continue
		}
		_, _ = s.RunByID(t.ID, false)
	}
}

func (s *Service) DetectPublicIP(ipv6 bool) (string, error) {
	if s.DetectIPFn != nil {
		return s.DetectIPFn(ipv6)
	}
	endpoints := []string{"https://api.ipify.org", "https://ipv4.icanhazip.com"}
	if ipv6 {
		endpoints = []string{"https://api6.ipify.org", "https://ipv6.icanhazip.com"}
	}
	client := proxyhttp.ClientDirect(8 * time.Second)
	var lastErr error
	for _, ep := range endpoints {
		req, _ := http.NewRequest(http.MethodGet, ep, nil)
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 128))
		_ = resp.Body.Close()
		if readErr != nil || resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("ip probe %s status %d", ep, resp.StatusCode)
			continue
		}
		raw := strings.TrimSpace(string(body))
		parsed := net.ParseIP(raw)
		if parsed == nil || (parsed.To4() == nil) != ipv6 {
			lastErr = fmt.Errorf("invalid ip from %s: %q", ep, raw)
			continue
		}
		return parsed.String(), nil
	}
	if lastErr == nil {
		lastErr = errors.New("failed to detect public IP")
	}
	return "", lastErr
}

func (s *Service) resolveIP(ipSource string, ipv6 bool) (string, error) {
	src := strings.TrimSpace(ipSource)
	if strings.HasPrefix(src, "node:") {
		nid := strings.TrimSpace(strings.TrimPrefix(src, "node:"))
		var pubIP string
		if err := s.st.DB.QueryRow(`SELECT public_ip FROM nodes WHERE id=?`, nid).Scan(&pubIP); err != nil {
			return "", fmt.Errorf("node %s not found: %w", nid, err)
		}
		pubIP = strings.TrimSpace(pubIP)
		parsed := net.ParseIP(pubIP)
		if parsed == nil || (parsed.To4() == nil) != ipv6 {
			return "", fmt.Errorf("node %s public_ip %q does not match %s", nid, pubIP, map[bool]string{true: "IPv6", false: "IPv4"}[ipv6])
		}
		return parsed.String(), nil
	}
	return s.DetectPublicIP(ipv6)
}

func (s *Service) syncRecord(t Task, ip string) error {
	if s.SyncRecordFn != nil {
		return s.SyncRecordFn(t.DNSAccountID, t.Domain, t.RecordName, t.RecordType, ip, t.TTL, t.Proxied)
	}
	domain := strings.TrimSpace(t.Domain)
	sub := strings.TrimSpace(t.RecordName)
	if sub == "" {
		sub = "@"
	}
	fqdn := domain
	if sub != "@" {
		trimmed := strings.TrimSuffix(sub, "."+domain)
		fqdn = trimmed + "." + domain
	}
	records, err := acme.ListRecords(s.st, t.DNSAccountID, domain, t.RecordType)
	if err != nil {
		return err
	}
	var matched *acme.DNSRecord
	for i := range records {
		r := records[i]
		if strings.EqualFold(r.Name, fqdn) || strings.EqualFold(r.Name, sub) || (sub == "@" && (r.Name == "@" || strings.EqualFold(r.Name, domain))) {
			matched = &r
			break
		}
	}
	if matched != nil {
		if strings.TrimSpace(matched.Value) == ip && (t.TTL <= 0 || matched.TTL == t.TTL) && matched.Proxied == t.Proxied {
			return nil
		}
		return acme.UpdateRecord(s.st, t.DNSAccountID, domain, matched.ID, acme.DNSRecord{
			Type:    t.RecordType,
			Name:    fqdn,
			Value:   ip,
			TTL:     t.TTL,
			Proxied: t.Proxied,
		})
	}
	_, err = acme.CreateRecord(s.st, t.DNSAccountID, domain, acme.DNSRecord{
		Type:    t.RecordType,
		Name:    fqdn,
		Value:   ip,
		TTL:     t.TTL,
		Proxied: t.Proxied,
	})
	return err
}

func scanTaskRow(scan func(dest ...any) error) (Task, error) {
	var t Task
	var proxiedInt, enabledInt int
	err := scan(
		&t.ID, &t.Name, &t.DNSAccountID, &t.Domain, &t.RecordName, &t.RecordType,
		&t.IPSource, &t.IntervalSec, &t.TTL, &proxiedInt, &enabledInt,
		&t.LastIP, &t.LastStatus, &t.LastError, &t.LastRunAt, &t.CreatedAt, &t.UpdatedAt,
	)
	t.Proxied = proxiedInt != 0
	t.Enabled = enabledInt != 0
	return t, err
}

func (s *Service) List() ([]Task, error) {
	rows, err := s.st.DB.Query(`SELECT id, name, dns_account_id, domain, record_name, record_type, ip_source, interval_sec, ttl, proxied, enabled, last_ip, last_status, last_error, last_run_at, created_at, updated_at FROM ddns_tasks ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Task, 0)
	for rows.Next() {
		if t, err := scanTaskRow(rows.Scan); err == nil {
			out = append(out, t)
		}
	}
	return out, nil
}

func (s *Service) Get(id string) (Task, error) {
	row := s.st.DB.QueryRow(`SELECT id, name, dns_account_id, domain, record_name, record_type, ip_source, interval_sec, ttl, proxied, enabled, last_ip, last_status, last_error, last_run_at, created_at, updated_at FROM ddns_tasks WHERE id=?`, id)
	return scanTaskRow(row.Scan)
}

func (s *Service) Save(t Task) (Task, error) {
	t.Name = strings.TrimSpace(t.Name)
	t.DNSAccountID = strings.TrimSpace(t.DNSAccountID)
	t.Domain = strings.TrimSpace(t.Domain)
	t.RecordName = strings.TrimSpace(t.RecordName)
	if t.RecordName == "" {
		t.RecordName = "@"
	}
	t.RecordType = strings.ToUpper(strings.TrimSpace(t.RecordType))
	if t.RecordType == "" {
		t.RecordType = "A"
	}
	if t.RecordType != "A" && t.RecordType != "AAAA" {
		return t, errors.New("record_type must be A or AAAA")
	}
	t.IPSource = strings.TrimSpace(t.IPSource)
	if t.IPSource == "" {
		if t.RecordType == "AAAA" {
			t.IPSource = "public_v6"
		} else {
			t.IPSource = "public_v4"
		}
	}
	if t.Name == "" || t.DNSAccountID == "" || t.Domain == "" {
		return t, errors.New("name, dns_account_id and domain are required")
	}
	var cnt int
	if err := s.st.DB.QueryRow(`SELECT COUNT(1) FROM dns_accounts WHERE id=?`, t.DNSAccountID).Scan(&cnt); err != nil || cnt == 0 {
		return t, errors.New("dns account not found")
	}
	if t.IntervalSec < 60 {
		t.IntervalSec = 300
	}
	if t.TTL <= 0 {
		t.TTL = 600
	}

	now := time.Now().Unix()
	proxiedInt := 0
	if t.Proxied {
		proxiedInt = 1
	}
	enabledInt := 0
	if t.Enabled {
		enabledInt = 1
	}

	if strings.TrimSpace(t.ID) == "" {
		t.ID = "ddns_" + vault.RandomHex(6)
		if t.LastStatus == "" {
			t.LastStatus = "pending"
		}
		_, err := s.st.DB.Exec(
			`INSERT INTO ddns_tasks(id, name, dns_account_id, domain, record_name, record_type, ip_source, interval_sec, ttl, proxied, enabled, last_ip, last_status, last_error, last_run_at, created_at, updated_at)
			 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, '', 0, ?, ?)`,
			t.ID, t.Name, t.DNSAccountID, t.Domain, t.RecordName, t.RecordType, t.IPSource, t.IntervalSec, t.TTL, proxiedInt, enabledInt, t.LastStatus, now, now,
		)
		if err != nil {
			return t, err
		}
		return s.Get(t.ID)
	}

	old, oldErr := s.Get(t.ID)
	res, err := s.st.DB.Exec(
		`UPDATE ddns_tasks SET name=?, dns_account_id=?, domain=?, record_name=?, record_type=?, ip_source=?, interval_sec=?, ttl=?, proxied=?, enabled=?, updated_at=? WHERE id=?`,
		t.Name, t.DNSAccountID, t.Domain, t.RecordName, t.RecordType, t.IPSource, t.IntervalSec, t.TTL, proxiedInt, enabledInt, now, t.ID,
	)
	if err != nil {
		return t, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return t, sql.ErrNoRows
	}
	if oldErr == nil && (old.Domain != t.Domain || old.RecordName != t.RecordName || old.RecordType != t.RecordType || old.TTL != t.TTL || old.Proxied != t.Proxied) {
		_, _ = s.st.DB.Exec(`UPDATE ddns_tasks SET last_status='pending' WHERE id=?`, t.ID)
	}
	return s.Get(t.ID)
}

func (s *Service) Toggle(id string) (Task, error) {
	cur, err := s.Get(id)
	if err != nil {
		return cur, err
	}
	next := 1
	if cur.Enabled {
		next = 0
	}
	_, err = s.st.DB.Exec(`UPDATE ddns_tasks SET enabled=?, updated_at=? WHERE id=?`, next, time.Now().Unix(), id)
	if err != nil {
		return cur, err
	}
	return s.Get(id)
}

func (s *Service) Delete(id string) error {
	_, err := s.st.DB.Exec(`DELETE FROM ddns_tasks WHERE id=?`, id)
	return err
}

func (s *Service) RunByID(id string, force bool) (Task, error) {
	t, err := s.Get(id)
	if err != nil {
		return t, err
	}
	ipv6 := t.RecordType == "AAAA"
	now := time.Now().Unix()

	ip, err := s.resolveIP(t.IPSource, ipv6)
	if err != nil {
		_, _ = s.st.DB.Exec(`UPDATE ddns_tasks SET last_status='error', last_error=?, last_run_at=?, updated_at=? WHERE id=?`, err.Error(), now, now, t.ID)
		updated, _ := s.Get(t.ID)
		if s.OnFail != nil {
			s.OnFail(updated, err.Error())
		}
		return updated, nil
	}
	if !force && ip == t.LastIP && t.LastStatus == "ok" {
		_, _ = s.st.DB.Exec(`UPDATE ddns_tasks SET last_run_at=?, updated_at=? WHERE id=?`, now, now, t.ID)
		return s.Get(t.ID)
	}
	if err := s.syncRecord(t, ip); err != nil {
		_, _ = s.st.DB.Exec(`UPDATE ddns_tasks SET last_status='error', last_error=?, last_run_at=?, updated_at=? WHERE id=?`, err.Error(), now, now, t.ID)
		updated, _ := s.Get(t.ID)
		if s.OnFail != nil {
			s.OnFail(updated, err.Error())
		}
		return updated, nil
	}
	_, _ = s.st.DB.Exec(`UPDATE ddns_tasks SET last_ip=?, last_status='ok', last_error='', last_run_at=?, updated_at=? WHERE id=?`, ip, now, now, t.ID)
	return s.Get(t.ID)
}
