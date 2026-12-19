package tasks

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"panel/internal/store"
	"panel/internal/vault"
)

type Task struct {
	ID         string `json:"id"`
	NodeID     string `json:"node_id"`
	TaskType   string `json:"task_type"`
	Title      string `json:"title"`
	Status     string `json:"status"`
	LogText    string `json:"log_text"`
	StartedAt  int64  `json:"started_at"`
	FinishedAt int64  `json:"finished_at"`
}

type Manager struct {
	st      *store.Store
	mu      sync.Mutex
	pkgMu   sync.Mutex
	cancels map[string]context.CancelFunc
}

func NewManager(st *store.Store) *Manager {
	_, _ = st.DB.Exec(`UPDATE async_tasks SET status='failed', log_text=CASE WHEN log_text='' THEN 'interrupted by restart' ELSE log_text || char(10) || 'interrupted by restart' END, finished_at=? WHERE status='running'`,
		time.Now().Unix())
	return &Manager{st: st, cancels: make(map[string]context.CancelFunc)}
}

func trimTailUTF8(b []byte, maxBytes int) []byte {
	if len(b) <= maxBytes {
		return b
	}
	cut := len(b) - maxBytes
	for cut < len(b) && !utf8.RuneStart(b[cut]) {
		cut++
	}
	return b[cut:]
}

func trimTailStringUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := len(s) - maxBytes
	for cut < len(s) && !utf8.RuneStart(s[cut]) {
		cut++
	}
	return s[cut:]
}

func (m *Manager) StartAsync(nodeID, taskType, title string, fn func() (string, error)) Task {
	return m.StartAsyncStream(nodeID, taskType, title, func(appendLog func(string)) error {
		out, err := fn()
		if out != "" {
			appendLog(out)
		}
		return err
	})
}

func (m *Manager) StartAsyncStream(nodeID, taskType, title string, fn func(appendLog func(string)) error) Task {
	return m.StartAsyncStreamContext(nodeID, taskType, title, func(_ context.Context, appendLog func(string)) error {
		return fn(appendLog)
	})
}

func (m *Manager) StartAsyncStreamContext(nodeID, taskType, title string, fn func(ctx context.Context, appendLog func(string)) error) Task {
	if nodeID == "" {
		nodeID = "local"
	}

	m.mu.Lock()
	var existing Task
	err := m.st.DB.QueryRow(
		`SELECT id, node_id, task_type, title, status, log_text, started_at, finished_at
		 FROM async_tasks WHERE status='running' AND node_id=? AND task_type=? AND title=? LIMIT 1`,
		nodeID, taskType, title,
	).Scan(&existing.ID, &existing.NodeID, &existing.TaskType, &existing.Title, &existing.Status, &existing.LogText, &existing.StartedAt, &existing.FinishedAt)
	if err == nil && existing.ID != "" {
		m.mu.Unlock()
		return existing
	}

	id := "tsk_" + vault.RandomHex(6)
	now := time.Now().Unix()
	ctx, cancel := context.WithCancel(context.Background())
	m.cancels[id] = cancel
	_, _ = m.st.DB.Exec(`INSERT INTO async_tasks(id, node_id, task_type, title, status, log_text, started_at) VALUES (?, ?, ?, ?, 'running', 'started...\n', ?)`,
		id, nodeID, taskType, title, now)
	m.mu.Unlock()

	go func() {
		defer func() {
			cancel()
			m.mu.Lock()
			delete(m.cancels, id)
			m.mu.Unlock()
		}()

		var bufMu sync.Mutex
		var buf bytes.Buffer
		var dirty bool
		doneCh := make(chan struct{})
		var closeOnce sync.Once
		stopFlusher := func() { closeOnce.Do(func() { close(doneCh) }) }

		defer func() {
			if rec := recover(); rec != nil {
				stopFlusher()
				bufMu.Lock()
				finalOut := buf.String()
				bufMu.Unlock()
				finalOut = trimTailStringUTF8(finalOut+fmt.Sprintf("\npanic: %v", rec), 16384)
				_, _ = m.st.DB.Exec(`UPDATE async_tasks SET status='failed', log_text=?, finished_at=? WHERE id=?`, finalOut, time.Now().Unix(), id)
			}
		}()

		if taskType == "install_engine" || taskType == "cve_fix" || taskType == "install_db_native" || taskType == "pkg_action" {
			_, _ = m.st.DB.Exec(`UPDATE async_tasks SET log_text='waiting for package manager lock...\n' WHERE id=?`, id)
			m.pkgMu.Lock()
			_, _ = m.st.DB.Exec(`UPDATE async_tasks SET log_text='running...\n' WHERE id=?`, id)
			defer m.pkgMu.Unlock()
		}

		appendLog := func(chunk string) {
			if chunk == "" {
				return
			}
			chunk = strings.ReplaceAll(chunk, "\r\n", "\n")
			chunk = strings.ReplaceAll(chunk, "\r", "\n")
			bufMu.Lock()
			buf.WriteString(chunk)
			if buf.Len() > 16384 {
				tail := append([]byte(nil), trimTailUTF8(buf.Bytes(), 16384)...)
				buf.Reset()
				buf.Write(tail)
			}
			dirty = true
			bufMu.Unlock()
		}

		flush := func() {
			bufMu.Lock()
			if !dirty {
				bufMu.Unlock()
				return
			}
			txt := buf.String()
			dirty = false
			bufMu.Unlock()
			_, _ = m.st.DB.Exec(`UPDATE async_tasks SET log_text=? WHERE id=?`, txt, id)
		}

		go func() {
			t := time.NewTicker(300 * time.Millisecond)
			defer t.Stop()
			for {
				select {
				case <-doneCh:
					return
				case <-t.C:
					flush()
				}
			}
		}()

		runErr := fn(ctx, appendLog)
		stopFlusher()

		bufMu.Lock()
		finalOut := buf.String()
		bufMu.Unlock()

		st := "done"
		if runErr != nil {
			if errors.Is(runErr, context.Canceled) || ctx.Err() != nil {
				st = "cancelled"
			} else {
				st = "failed"
			}
			if strings.TrimSpace(finalOut) == "" {
				finalOut = runErr.Error()
			} else {
				finalOut += "\nerror: " + runErr.Error()
			}
		}
		finalOut = trimTailStringUTF8(finalOut, 16384)
		_, _ = m.st.DB.Exec(`UPDATE async_tasks SET status=?, log_text=?, finished_at=? WHERE id=?`, st, finalOut, time.Now().Unix(), id)
	}()

	return Task{ID: id, NodeID: nodeID, TaskType: taskType, Title: title, Status: "running", LogText: "started...\n", StartedAt: now}
}

func (m *Manager) Cancel(id string) error {
	m.mu.Lock()
	cancel, ok := m.cancels[id]
	m.mu.Unlock()
	if !ok {
		return errors.New("task is not running")
	}
	cancel()
	_, _ = m.st.DB.Exec(`UPDATE async_tasks SET status='cancelled', finished_at=? WHERE id=? AND status='running'`, time.Now().Unix(), id)
	return nil
}

func (m *Manager) Stop() {
	m.mu.Lock()
	cancels := make([]context.CancelFunc, 0, len(m.cancels))
	for _, fn := range m.cancels {
		cancels = append(cancels, fn)
	}
	m.mu.Unlock()
	for _, fn := range cancels {
		fn()
	}
}

type logWriter struct {
	mu sync.Mutex
	fn func(string)
}

func (w *logWriter) Write(p []byte) (int, error) {
	if len(p) > 0 && w.fn != nil {
		w.mu.Lock()
		w.fn(string(p))
		w.mu.Unlock()
	}
	return len(p), nil
}

// RunShellStream executes a shell script and streams stdout/stderr live into appendLog.
func RunShellStream(script string, appendLog func(string)) error {
	return RunShellStreamContext(context.Background(), script, appendLog)
}

// RunShellStreamContext executes a shell script bound to ctx and streams output into appendLog.
func RunShellStreamContext(ctx context.Context, script string, appendLog func(string)) error {
	return RunCmdStreamContext(ctx, "sh", []string{"-c", script}, appendLog)
}

// RunCmdStream executes a command and streams stdout/stderr live into appendLog.
func RunCmdStream(name string, args []string, appendLog func(string)) error {
	return RunCmdStreamContext(context.Background(), name, args, appendLog)
}

// RunCmdStreamContext executes a command bound to ctx and streams stdout/stderr live into appendLog.
func RunCmdStreamContext(ctx context.Context, name string, args []string, appendLog func(string)) error {
	cmd := exec.CommandContext(ctx, name, args...)
	configureCmdGroup(cmd)
	w := &logWriter{fn: appendLog}
	cmd.Stdout = w
	cmd.Stderr = w
	return cmd.Run()
}

func (m *Manager) List() ([]Task, error) {
	return m.ListFiltered("", "", "", "", 40)
}

func (m *Manager) ListFiltered(nodeID, status, taskType, q string, limit int) ([]Task, error) {
	if limit <= 0 {
		limit = 40
	}
	if limit > 200 {
		limit = 200
	}
	var conds []string
	var args []any
	if v := strings.TrimSpace(nodeID); v != "" && v != "all" {
		conds = append(conds, "node_id=?")
		args = append(args, v)
	}
	if v := strings.TrimSpace(status); v != "" && v != "all" {
		conds = append(conds, "status=?")
		args = append(args, v)
	}
	if v := strings.TrimSpace(taskType); v != "" && v != "all" {
		conds = append(conds, "task_type=?")
		args = append(args, v)
	}
	if v := strings.TrimSpace(q); v != "" {
		pat := "%" + strings.ToLower(v) + "%"
		conds = append(conds, "(LOWER(title) LIKE ? OR LOWER(log_text) LIKE ?)")
		args = append(args, pat, pat)
	}
	query := `SELECT id, node_id, task_type, title, status, log_text, started_at, finished_at FROM async_tasks`
	if len(conds) > 0 {
		query += ` WHERE ` + strings.Join(conds, " AND ")
	}
	query += ` ORDER BY started_at DESC LIMIT ?`
	args = append(args, limit)

	rows, err := m.st.DB.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Task, 0)
	for rows.Next() {
		var t Task
		if rows.Scan(&t.ID, &t.NodeID, &t.TaskType, &t.Title, &t.Status, &t.LogText, &t.StartedAt, &t.FinishedAt) == nil {
			out = append(out, t)
		}
	}
	return out, nil
}

func (m *Manager) ClearFinished() error {
	_, err := m.st.DB.Exec(`DELETE FROM async_tasks WHERE status != 'running'`)
	return err
}
