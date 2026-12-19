//go:build !unix

package cronmgr

import (
	"os/exec"
	"time"
)

func configureCmdGroup(cmd *exec.Cmd) {
	cmd.WaitDelay = 3 * time.Second
}
