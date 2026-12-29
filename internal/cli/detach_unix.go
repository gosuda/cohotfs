//go:build unix

package cli

import (
	"os/exec"
	"syscall"
)

// configureDetachedCmd places a spawned background process (local broker or
// local worker) into its own process group so it outlives the invoking CLI.
func configureDetachedCmd(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid: true,
	}
}
