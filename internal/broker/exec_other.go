//go:build !unix

package broker

import (
	"os/exec"
	"time"
)

const cmdCancelWaitDelay = 200 * time.Millisecond

func configureIsolatedCmd(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	if cmd.WaitDelay == 0 {
		cmd.WaitDelay = cmdCancelWaitDelay
	}
}
