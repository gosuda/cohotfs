//go:build unix

package broker

import (
	"os/exec"
	"syscall"
	"time"
)

const cmdCancelWaitDelay = 200 * time.Millisecond

func configureIsolatedCmd(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil || cmd.Process.Pid <= 0 {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	if cmd.WaitDelay == 0 {
		cmd.WaitDelay = cmdCancelWaitDelay
	}
}
