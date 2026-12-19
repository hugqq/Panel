package tasks

import (
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"panel/internal/store"
	"panel/internal/vault"
)

func TestRunCmdStreamAndAsyncFlush(t *testing.T) {
	dir := t.TempDir()
	v, err := vault.LoadOrInit(dir)
	if err != nil {
		t.Fatalf("vault: %v", err)
	}
	st, err := store.Open(dir, v)
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	defer st.Close()

	mgr := NewManager(st)
	var mu sync.Mutex
	var liveCaptured strings.Builder

	tsk := mgr.StartAsyncStream("local", "test_stream", "stream check", func(appendLog func(string)) error {
		wrap := func(s string) {
			mu.Lock()
			liveCaptured.WriteString(s)
			mu.Unlock()
			appendLog(s)
		}
		if runtime.GOOS == "windows" {
			return RunCmdStream("cmd", []string{"/C", "echo line1 & ping -n 2 127.0.0.1 >nul & echo line2 1>&2"}, wrap)
		}
		return RunShellStream("echo line1; sleep 0.4; echo line2 >&2", wrap)
	})

	if tsk.ID == "" {
		t.Fatal("expected non-empty task id")
	}

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		list, _ := mgr.List()
		if len(list) > 0 && list[0].Status == "done" {
			if !strings.Contains(list[0].LogText, "line1") || !strings.Contains(list[0].LogText, "line2") {
				t.Fatalf("missing streamed output in DB: %q", list[0].LogText)
			}
			return
		}
		time.Sleep(150 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for streaming task to finish; captured=%q", liveCaptured.String())
}
