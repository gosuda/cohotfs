//go:build unix

package shim

import (
	"context"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"
)

func shutdownSignals() []os.Signal {
	return []os.Signal{syscall.SIGTERM, syscall.SIGINT}
}

// startReaper starts asynchronous SIGCHLD zombie reaping when running as
// PID 1. When not PID 1 (such as in unit tests), reaping -1 is skipped so
// unrelated child processes in the test process are never disturbed.
func startReaper(ctx context.Context) func() {
	if os.Getpid() != 1 {
		return func() {}
	}

	sigCh := make(chan os.Signal, 16)
	signal.Notify(sigCh, syscall.SIGCHLD)

	stopCh := make(chan struct{})
	doneCh := make(chan struct{})

	go func() {
		defer close(doneCh)
		defer signal.Stop(sigCh)
		reapZombies()
		for {
			select {
			case <-sigCh:
				reapZombies()
			case <-ctx.Done():
				return
			case <-stopCh:
				return
			}
		}
	}()

	var once sync.Once
	return func() {
		once.Do(func() {
			close(stopCh)
			<-doneCh
		})
	}
}

// reapZombies drains all currently exited child processes using WNOHANG.
// It returns true when no child processes remain (ECHILD).
func reapZombies() bool {
	for {
		var status syscall.WaitStatus
		wpid, err := syscall.Wait4(-1, &status, syscall.WNOHANG, nil)
		if wpid > 0 {
			continue
		}
		if err == syscall.EINTR {
			continue
		}
		return err == syscall.ECHILD
	}
}

// forwardShutdownAndReap sends SIGTERM to all remaining processes and reaps
// exiting children before escalating to SIGKILL after a short grace window.
// It only acts when running as PID 1.
func forwardShutdownAndReap() {
	if os.Getpid() != 1 {
		return
	}

	_ = syscall.Kill(-1, syscall.SIGTERM)
	if waitReapUntilEmpty(2 * time.Second) {
		return
	}

	_ = syscall.Kill(-1, syscall.SIGKILL)
	_ = waitReapUntilEmpty(500 * time.Millisecond)
}

func waitReapUntilEmpty(timeout time.Duration) bool {
	if reapZombies() {
		return true
	}
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(25 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			if reapZombies() {
				return true
			}
		case <-deadline.C:
			return reapZombies()
		}
	}
}
