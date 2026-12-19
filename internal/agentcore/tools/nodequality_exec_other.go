//go:build !linux && !darwin && !freebsd

package tools

import (
	"context"
	"errors"
)

// NodeQualityBootstrapCmd runs a stdin-delivered bash script inside a temp file via POSIX sh.
const NodeQualityBootstrapCmd = `sh -c 'command -v bash >/dev/null 2>&1 || { echo "[panel-nq] ERROR: bash is required"; exit 127; }; f=$(mktemp /tmp/pnq.XXXXXX); trap "rm -f \"$f\"" EXIT; cat > "$f"; bash "$f" < /dev/null'`

// RunLocalScript is only supported on Unix-like hosts.
func RunLocalScript(ctx context.Context, script string, onChunk func([]byte)) (int, error) {
	return -1, errors.New("local script execution requires Linux")
}
