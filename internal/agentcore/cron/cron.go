package cronmgr

import (
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	"unicode/utf8"

	"github.com/robfig/cron/v3"

	"panel/internal/agentcore/disk"
	"panel/internal/server/proxyhttp"
	"panel/internal/store"
	"panel/internal/vault"
)

type Job struct {
	ID             string `json:"id"`
	NodeID         string `json:"node_id"`
	Name           string `json:"name"`
	JobType        string `json:"job_type"`
	CronExpr       string `json:"cron_expr"`
	PayloadJSON    string `json:"payload_json"`
	StorageID      string `json:"storage_id"`
	RetentionCount int    `json:"retention_count"`
	TimeoutSec     int    `json:"timeout_sec"`
	AlertOnFail    bool   `json:"alert_on_fail"`
	Enabled        bool   `json:"enabled"`
	LastRunAt      int64  `json:"last_run_at"`
	LastStatus     string `json:"last_status"`
	NextRunAt      int64  `json:"next_run_at"`
}

type RunRecord struct {
	ID          string `json:"id"`
	JobID       string `json:"job_id"`
	TriggerType string `json:"trigger_type"`
	StartedAt   int64  `json:"started_at"`
	FinishedAt  int64  `json:"finished_at"`
	DurationMs  int64  `json:"duration_ms"`
	ExitCode    int    `json:"exit_code"`
	Status      string `json:"status"`
	OutputLog   string `json:"output_log"`
}

type Manager struct {
	st          *store.Store
	mu          sync.Mutex
	cron        *cron.Cron
	entryIDs    map[string]cron.EntryID
	runMu       sync.Mutex
	running     map[string]bool
	OnJobFail   func(Job, RunRecord)
	OnBackupJob func(jobType, storageID string, payload map[string]any) (string, error)
}

func NewManager(st *store.Store) *Manager {
	return &Manager{
		st:       st,
		cron:     cron.New(cron.WithChain(cron.Recover(cron.DefaultLogger), cron.SkipIfStillRunning(cron.DefaultLogger))),
		entryIDs: make(map[string]cron.EntryID),
		running:  make(map[string]bool),
	}
}

func (m *Manager) Start() {
	m.Reload()
	m.cron.Start()
}

func (m *Manager) Stop() {
	ctx := m.cron.Stop()
	<-ctx.Done()
}

func (m *Manager) Reload() {
	jobs, err := m.listJobs(false)
	if err != nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range m.cron.Entries() {
		m.cron.Remove(e.ID)
	}
	clear(m.entryIDs)
	now := time.Now()
	for _, j := range jobs {
		if !j.Enabled {
			_, _ = m.st.DB.Exec(`UPDATE cron_jobs SET next_run_at=0 WHERE id=?`, j.ID)
			continue
		}
		job := j
		eid, aerr := m.cron.AddFunc(job.CronExpr, func() {
			_, _ = m.RunNow(job.ID, "schedule")
		})
		if aerr == nil {
			m.entryIDs[job.ID] = eid
			nextAt := int64(0)
			if e := m.cron.Entry(eid); !e.Next.IsZero() {
				nextAt = e.Next.Unix()
			} else if sched, serr := cron.ParseStandard(job.CronExpr); serr == nil {
				nextAt = sched.Next(now).Unix()
			}
			_, _ = m.st.DB.Exec(`UPDATE cron_jobs SET next_run_at=? WHERE id=?`, nextAt, job.ID)
		}
	}
}

func (m *Manager) List() ([]Job, error) {
	return m.listJobs(true)
}

func (m *Manager) listJobs(withNext bool) ([]Job, error) {
	rows, err := m.st.DB.Query(`SELECT id, node_id, name, job_type, cron_expr, payload_json, COALESCE(storage_id,''), retention_count, timeout_sec, alert_on_fail, enabled, last_run_at, last_status, next_run_at FROM cron_jobs ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var eids map[string]cron.EntryID
	if withNext {
		m.mu.Lock()
		eids = make(map[string]cron.EntryID, len(m.entryIDs))
		for k, v := range m.entryIDs {
			eids[k] = v
		}
		m.mu.Unlock()
	}
	var out []Job
	for rows.Next() {
		var j Job
		var en, aof int
		if rows.Scan(&j.ID, &j.NodeID, &j.Name, &j.JobType, &j.CronExpr, &j.PayloadJSON, &j.StorageID, &j.RetentionCount, &j.TimeoutSec, &aof, &en, &j.LastRunAt, &j.LastStatus, &j.NextRunAt) == nil {
			j.Enabled = en == 1
			j.AlertOnFail = aof == 1
			if eid, ok := eids[j.ID]; ok {
				if e := m.cron.Entry(eid); !e.Next.IsZero() {
					j.NextRunAt = e.Next.Unix()
				}
			}
			out = append(out, j)
		}
	}
	return out, nil
}

func normalizeAndValidateJobType(raw string) (string, error) {
	jt := strings.ToLower(strings.TrimSpace(raw))
	switch jt {
	case "clean":
		jt = "disk_clean"
	case "backup":
		jt = "panel_backup"
	}
	switch jt {
	case "shell", "disk_clean", "url_check", "log_rotate", "db_backup", "site_backup", "dir_backup", "panel_backup":
		return jt, nil
	default:
		return "", fmt.Errorf("unsupported cron job_type: %q", raw)
	}
}

func (m *Manager) Create(j Job) (Job, error) {
	normType, terr := normalizeAndValidateJobType(j.JobType)
	if terr != nil {
		return j, terr
	}
	j.JobType = normType
	sched, err := cron.ParseStandard(j.CronExpr)
	if err != nil {
		return j, err
	}
	j.ID = "cron_" + vault.RandomHex(6)
	now := time.Now().Unix()
	if j.PayloadJSON == "" {
		j.PayloadJSON = "{}"
	}
	if j.RetentionCount <= 0 {
		j.RetentionCount = 7
	}
	if j.TimeoutSec <= 0 {
		j.TimeoutSec = 1800
	}
	aof := 0
	if j.AlertOnFail {
		aof = 1
	}
	var storageArg any
	if strings.TrimSpace(j.StorageID) != "" {
		storageArg = strings.TrimSpace(j.StorageID)
	}
	nextAt := sched.Next(time.Now()).Unix()
	_, err = m.st.DB.Exec(`INSERT INTO cron_jobs(id, node_id, name, job_type, cron_expr, payload_json, storage_id, retention_count, timeout_sec, alert_on_fail, enabled, next_run_at, created_at, updated_at)
		VALUES (?, 'local', ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)`,
		j.ID, j.Name, j.JobType, j.CronExpr, j.PayloadJSON, storageArg, j.RetentionCount, j.TimeoutSec, aof, nextAt, now, now)
	if err == nil {
		j.Enabled = true
		j.NextRunAt = nextAt
		m.Reload()
	}
	return j, err
}

func (m *Manager) Update(id string, j Job) (Job, error) {
	normType, terr := normalizeAndValidateJobType(j.JobType)
	if terr != nil {
		return j, terr
	}
	j.JobType = normType
	if _, err := cron.ParseStandard(j.CronExpr); err != nil {
		return j, err
	}
	if j.PayloadJSON == "" {
		j.PayloadJSON = "{}"
	}
	if j.RetentionCount <= 0 {
		j.RetentionCount = 7
	}
	if j.TimeoutSec <= 0 {
		j.TimeoutSec = 1800
	}
	aof := 0
	if j.AlertOnFail {
		aof = 1
	}
	var storageArg any
	if strings.TrimSpace(j.StorageID) != "" {
		storageArg = strings.TrimSpace(j.StorageID)
	}
	res, err := m.st.DB.Exec(`UPDATE cron_jobs SET name=?, job_type=?, cron_expr=?, payload_json=?, storage_id=?, retention_count=?, timeout_sec=?, alert_on_fail=?, updated_at=? WHERE id=?`,
		j.Name, j.JobType, j.CronExpr, j.PayloadJSON, storageArg, j.RetentionCount, j.TimeoutSec, aof, time.Now().Unix(), id)
	if err != nil {
		return j, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return j, sql.ErrNoRows
	}
	m.Reload()
	j.ID = id
	return j, nil
}

func (m *Manager) Toggle(id string) error {
	_, err := m.st.DB.Exec(`UPDATE cron_jobs SET enabled = 1 - enabled, updated_at = ? WHERE id = ?`, time.Now().Unix(), id)
	if err == nil {
		m.Reload()
	}
	return err
}

func (m *Manager) Delete(id string) error {
	_, err := m.st.DB.Exec(`DELETE FROM cron_jobs WHERE id = ?`, id)
	if err == nil {
		m.Reload()
	}
	return err
}

func payloadStr(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case float64:
		return strconv.FormatInt(int64(t), 10)
	case int:
		return strconv.Itoa(t)
	case bool:
		if t {
			return "true"
		}
		return "false"
	default:
		return strings.TrimSpace(fmt.Sprintf("%v", t))
	}
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "\n...[truncated]"
}

func (m *Manager) RunNow(id, trigger string) (RunRecord, error) {
	return m.RunNowContext(context.Background(), id, trigger)
}

func (m *Manager) RunNowContext(parentCtx context.Context, id, trigger string) (RunRecord, error) {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	m.runMu.Lock()
	if m.running[id] {
		m.runMu.Unlock()
		return RunRecord{}, errors.New("job is already running")
	}
	m.running[id] = true
	m.runMu.Unlock()
	defer func() {
		m.runMu.Lock()
		delete(m.running, id)
		m.runMu.Unlock()
	}()

	var j Job
	var en, aof int
	err := m.st.DB.QueryRow(`SELECT id, node_id, name, job_type, cron_expr, payload_json, COALESCE(storage_id,''), retention_count, timeout_sec, alert_on_fail, enabled FROM cron_jobs WHERE id=?`, id).
		Scan(&j.ID, &j.NodeID, &j.Name, &j.JobType, &j.CronExpr, &j.PayloadJSON, &j.StorageID, &j.RetentionCount, &j.TimeoutSec, &aof, &en)
	if err != nil {
		return RunRecord{}, err
	}
	j.Enabled = en == 1
	j.AlertOnFail = aof == 1

	start := time.Now()
	var payload map[string]any
	_ = json.Unmarshal([]byte(j.PayloadJSON), &payload)

	timeoutSec := j.TimeoutSec
	if timeoutSec <= 0 {
		timeoutSec = 1800
	} else if timeoutSec < 5 {
		timeoutSec = 5
	} else if timeoutSec > 86400 {
		timeoutSec = 86400
	}
	timeout := time.Duration(timeoutSec) * time.Second

	status := "success"
	exitCode := 0
	outText := ""

	switch j.JobType {
	case "disk_clean":
		if parentCtx.Err() != nil {
			status = "failed"
			exitCode = 1
			outText = parentCtx.Err().Error()
		} else {
			freed := disk.ExecuteCleanWithStore(m.st, m.st.DataDir, []string{"apt", "tmp"})
			outText = fmt.Sprintf("disk cleanup finished, freed %d bytes", freed)
		}
	case "url_check":
		target := payloadStr(payload, "url")
		u, uerr := url.Parse(target)
		if uerr != nil || (u.Scheme != "http" && u.Scheme != "https") {
			status = "failed"
			exitCode = 1
			outText = "invalid url_check target (http/https required)"
		} else {
			client := proxyhttp.Client(m.st, timeout)
			ctx, cancel := context.WithTimeout(parentCtx, timeout)
			req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
			if rerr != nil {
				cancel()
				status = "failed"
				exitCode = 1
				outText = rerr.Error()
			} else {
				resp, derr := client.Do(req)
				cancel()
				if derr != nil {
					status = "failed"
					exitCode = 1
					outText = derr.Error()
				} else {
					_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
					_ = resp.Body.Close()
					expCode, _ := strconv.Atoi(payloadStr(payload, "expect_code"))
					latMs := time.Since(start).Milliseconds()
					outText = fmt.Sprintf("HTTP %d (%d ms)", resp.StatusCode, latMs)
					if (expCode > 0 && resp.StatusCode != expCode) || (expCode <= 0 && resp.StatusCode >= 400) {
						status = "failed"
						exitCode = 1
					}
				}
			}
		}
	case "log_rotate":
		if parentCtx.Err() != nil {
			status = "failed"
			exitCode = 1
			outText = parentCtx.Err().Error()
		} else {
			out, rerr := m.runLogRotate(payload)
			outText = out
			if rerr != nil {
				status = "failed"
				exitCode = 1
				if outText != "" {
					outText += "\n"
				}
				outText += rerr.Error()
			}
		}
	case "db_backup", "site_backup", "dir_backup", "panel_backup":
		if parentCtx.Err() != nil {
			status = "failed"
			exitCode = 1
			outText = parentCtx.Err().Error()
		} else if m.OnBackupJob == nil {
			status = "failed"
			exitCode = 1
			outText = "backup handler not configured on this node"
		} else {
			out, berr := m.OnBackupJob(j.JobType, j.StorageID, payload)
			outText = out
			if berr != nil {
				status = "failed"
				exitCode = 1
				if outText != "" {
					outText += "\n"
				}
				outText += berr.Error()
			}
		}
	case "shell":
		script := strings.TrimSpace(payloadStr(payload, "command"))
		if script == "" {
			status = "failed"
			exitCode = 1
			outText = "shell job requires non-empty command"
		} else {
			ctx, cancel := context.WithTimeout(parentCtx, timeout)
			defer cancel()
			var cmd *exec.Cmd
			if runtime.GOOS == "windows" {
				cmd = exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-Command", script)
			} else {
				cmd = exec.CommandContext(ctx, "sh", "-c", script)
			}
			configureCmdGroup(cmd)
			out, cerr := cmd.CombinedOutput()
			outText = string(out)
			if cerr != nil {
				status = "failed"
				exitCode = 1
				var ee *exec.ExitError
				if errors.As(cerr, &ee) {
					exitCode = ee.ExitCode()
				}
				if outText == "" {
					outText = cerr.Error()
				}
			}
		}
	default:
		status = "failed"
		exitCode = 1
		outText = fmt.Sprintf("unsupported cron job_type: %q", j.JobType)
	}

	outText = truncateUTF8(outText, 64*1024)
	end := time.Now()
	dur := end.Sub(start).Milliseconds()
	rec := RunRecord{
		ID:          "run_" + vault.RandomHex(6),
		JobID:       id,
		TriggerType: trigger,
		StartedAt:   start.Unix(),
		FinishedAt:  end.Unix(),
		DurationMs:  dur,
		ExitCode:    exitCode,
		Status:      status,
		OutputLog:   outText,
	}
	_, _ = m.st.DB.Exec(`INSERT INTO cron_job_runs(id, job_id, trigger_type, started_at, finished_at, duration_ms, exit_code, status, output_log)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.ID, rec.JobID, rec.TriggerType, rec.StartedAt, rec.FinishedAt, rec.DurationMs, rec.ExitCode, rec.Status, rec.OutputLog)

	nextAt := int64(0)
	if j.Enabled {
		m.mu.Lock()
		eid, ok := m.entryIDs[id]
		m.mu.Unlock()
		if ok {
			if e := m.cron.Entry(eid); !e.Next.IsZero() {
				nextAt = e.Next.Unix()
			}
		}
		if nextAt == 0 {
			if sched, serr := cron.ParseStandard(j.CronExpr); serr == nil {
				nextAt = sched.Next(end).Unix()
			}
		}
	}
	_, _ = m.st.DB.Exec(`UPDATE cron_jobs SET last_run_at=?, last_status=?, next_run_at=? WHERE id=?`, end.Unix(), status, nextAt, id)

	keep := j.RetentionCount
	if keep < 1 {
		keep = 7
	}
	_, _ = m.st.DB.Exec(`DELETE FROM cron_job_runs WHERE job_id=? AND id NOT IN (SELECT id FROM cron_job_runs WHERE job_id=? ORDER BY started_at DESC LIMIT ?)`, id, id, keep)

	if status == "failed" && j.AlertOnFail && m.OnJobFail != nil {
		go m.OnJobFail(j, rec)
	}
	return rec, nil
}

func (m *Manager) ListRuns(jobID string) ([]RunRecord, error) {
	rows, err := m.st.DB.Query(`SELECT id, job_id, trigger_type, started_at, finished_at, duration_ms, exit_code, status, output_log FROM cron_job_runs WHERE job_id=? ORDER BY started_at DESC LIMIT 30`, jobID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RunRecord
	for rows.Next() {
		var r RunRecord
		if rows.Scan(&r.ID, &r.JobID, &r.TriggerType, &r.StartedAt, &r.FinishedAt, &r.DurationMs, &r.ExitCode, &r.Status, &r.OutputLog) == nil {
			out = append(out, r)
		}
	}
	return out, nil
}

func isPathWithin(path, root string) bool {
	if root == "" {
		return false
	}
	absPath, err1 := filepath.Abs(filepath.Clean(path))
	absRoot, err2 := filepath.Abs(filepath.Clean(root))
	if err1 != nil || err2 != nil {
		return false
	}
	rel, err := filepath.Rel(absRoot, absPath)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func (m *Manager) runLogRotate(payload map[string]any) (string, error) {
	pat := strings.TrimSpace(payloadStr(payload, "path"))
	if pat == "" {
		return "", errors.New("log_rotate requires payload.path")
	}
	if strings.Contains(pat, "..") {
		return "", errors.New("log_rotate path cannot contain '..'")
	}
	maxMB, _ := strconv.Atoi(payloadStr(payload, "max_size_mb"))
	if maxMB <= 0 {
		maxMB = 50
	}
	if maxMB > 10240 {
		maxMB = 10240
	}
	keep, _ := strconv.Atoi(payloadStr(payload, "keep"))
	if keep <= 0 {
		keep = 5
	}
	if keep > 50 {
		keep = 50
	}

	var allowedRoots []string
	if runtime.GOOS != "windows" {
		allowedRoots = append(allowedRoots, "/var/log")
	}
	if m.st != nil && m.st.DataDir != "" {
		allowedRoots = append(allowedRoots, filepath.Join(m.st.DataDir, "logs"))
	}
	cleanPat := filepath.Clean(pat)
	inAllowedRoot := false
	for _, r := range allowedRoots {
		if isPathWithin(cleanPat, r) {
			inAllowedRoot = true
			break
		}
	}
	if !inAllowedRoot {
		return "", fmt.Errorf("log_rotate path %q must be inside /var/log or panel data logs directory", pat)
	}

	matches, err := filepath.Glob(cleanPat)
	if err != nil {
		return "", fmt.Errorf("invalid log_rotate glob: %w", err)
	}
	if len(matches) == 0 {
		return fmt.Sprintf("no files matched %s", cleanPat), nil
	}

	maxBytes := int64(maxMB) * 1024 * 1024
	rotated := 0
	var freedBytes int64
	for _, fp := range matches {
		inRoot := false
		for _, r := range allowedRoots {
			if isPathWithin(fp, r) {
				inRoot = true
				break
			}
		}
		if !inRoot {
			continue
		}
		info, serr := os.Lstat(fp)
		if serr != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			continue
		}
		if info.Size() < maxBytes {
			continue
		}

		// Shift older rotated .gz archives (.k-1.gz -> .k.gz)
		_ = os.Remove(fmt.Sprintf("%s.%d.gz", fp, keep))
		for i := keep - 1; i >= 1; i-- {
			oldArc := fmt.Sprintf("%s.%d.gz", fp, i)
			newArc := fmt.Sprintf("%s.%d.gz", fp, i+1)
			if _, stErr := os.Stat(oldArc); stErr == nil {
				_ = os.Rename(oldArc, newArc)
			}
		}

		dstGZ := fmt.Sprintf("%s.1.gz", fp)
		if rerr := compressLogFileGzip(fp, dstGZ); rerr != nil {
			return "", fmt.Errorf("rotate %s: %w", fp, rerr)
		}
		if terr := os.Truncate(fp, 0); terr != nil {
			return "", fmt.Errorf("truncate %s: %w", fp, terr)
		}
		rotated++
		freedBytes += info.Size()
	}
	return fmt.Sprintf("rotated %d file(s), reclaimed %d bytes (pattern=%s, threshold=%dMB, keep=%d)", rotated, freedBytes, cleanPat, maxMB, keep), nil
}

func compressLogFileGzip(src, dstGZ string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dstGZ, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	gz := gzip.NewWriter(out)
	if _, err := io.Copy(gz, in); err != nil {
		_ = gz.Close()
		_ = out.Close()
		_ = os.Remove(dstGZ)
		return err
	}
	if err := gz.Close(); err != nil {
		_ = out.Close()
		_ = os.Remove(dstGZ)
		return err
	}
	return out.Close()
}
