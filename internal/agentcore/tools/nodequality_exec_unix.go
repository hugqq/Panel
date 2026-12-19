//go:build linux || darwin || freebsd

package tools

import (
	"context"
	"errors"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
)

// NodeQualityBootstrapCmd runs a stdin-delivered bash script inside a temp file via POSIX sh.
const NodeQualityBootstrapCmd = `sh -c 'command -v bash >/dev/null 2>&1 || { echo "[panel-nq] ERROR: bash is required"; exit 127; }; f=$(mktemp /tmp/pnq.XXXXXX); trap "rm -f \"$f\"" EXIT; cat > "$f"; bash "$f" < /dev/null'`

type chunkWriter struct {
	mu sync.Mutex
	fn func([]byte)
}

func (w *chunkWriter) Write(p []byte) (int, error) {
	if len(p) > 0 && w.fn != nil {
		cp := make([]byte, len(p))
		copy(cp, p)
		w.mu.Lock()
		w.fn(cp)
		w.mu.Unlock()
	}
	return len(p), nil
}

// RunLocalScript executes a bash script locally with process-group cancellation and live output streaming.
func RunLocalScript(ctx context.Context, script string, onChunk func([]byte)) (int, error) {
	cmd := exec.Command("sh", "-c", `command -v bash >/dev/null 2>&1 || { echo "[panel-nq] ERROR: bash is required"; exit 127; }; f=$(mktemp /tmp/pnq.XXXXXX); trap "rm -f \"$f\"" EXIT; cat > "$f"; bash "$f" < /dev/null`)
	cmd.Stdin = strings.NewReader(script)
	w := &chunkWriter{fn: onChunk}
	cmd.Stdout = w
	cmd.Stderr = w
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	if err := cmd.Start(); err != nil {
		return -1, err
	}

	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()

	var err error
	select {
	case err = <-waitCh:
	case <-ctx.Done():
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
		}
		select {
		case err = <-waitCh:
		case <-time.After(1 * time.Second):
			if cmd.Process != nil {
				_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			}
			err = <-waitCh
		}
		if err == nil {
			err = ctx.Err()
		}
	}

	if err == nil {
		return 0, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode(), err
	}
	return -1, err
}
