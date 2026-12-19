//go:build !unix

package tasks

import (
	"os/exec"
	"time"
)

func configureCmdGroup(cmd *exec.Cmd) {
	cmd.WaitDelay = 3 * time.Second
}
