//go:build unix

package worker

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/gosuda/cohotfs/internal/store"
)

func maxSocketPathLen() int {
	return store.MaxUnixSocketPath
}

func isNamedPipeAddr(_ string) bool {
	return false
}

// removeStaleSocket verifies the parent directory is private, ensures path is
// a Unix domain socket owned by the current user, probes whether a live
// listener is serving it (failing if active), and unlinks it only when stale.
func removeStaleSocket(path string) error {
	if path == "" {
		return nil
	}
	path = filepath.Clean(path)
	if err := store.EnsurePrivateDir(filepath.Dir(path)); err != nil {
		return fmt.Errorf("ensure socket dir %q: %w", filepath.Dir(path), err)
	}
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("lstat socket %q: %w", path, err)
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("refusing to remove non-socket path %q", path)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Getuid()) {
		return fmt.Errorf("refusing to remove socket %q owned by another user", path)
	}
	if conn, dialErr := net.DialTimeout("unix", path, 100*time.Millisecond); dialErr == nil {
		_ = conn.Close()
		return fmt.Errorf("unix socket %q: socket already in use", path)
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove stale socket %q: %w", path, err)
	}
	return nil
}

// listenL3SocketPlatform binds the workspace L3 AF_UNIX SOCK_STREAM listener
// with owner-only 0600 permissions inside the private 0700 runtime directory.
func listenL3SocketPlatform(path string) (net.Listener, error) {
	if path == "" {
		return nil, fmt.Errorf("l3 socket path must not be empty")
	}
	path = filepath.Clean(path)
	if len(path) > store.MaxUnixSocketPath {
		return nil, fmt.Errorf("l3 socket path exceeds unix limit (%d > %d): %q", len(path), store.MaxUnixSocketPath, path)
	}
	if err := store.EnsurePrivateDir(filepath.Dir(path)); err != nil {
		return nil, fmt.Errorf("ensure l3 socket dir: %w", err)
	}
	if err := removeStaleSocket(path); err != nil {
		return nil, err
	}

	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("listen l3 unix socket %q: %w", path, err)
	}

	// Verify bound path is a non-symlink socket owned by current UID before chmod.
	fi, err := os.Lstat(path)
	if err != nil || fi.Mode()&os.ModeSocket == 0 {
		_ = ln.Close()
		return nil, fmt.Errorf("l3 socket %q missing or replaced by non-socket", path)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || st.Uid != uint32(os.Getuid()) {
		_ = ln.Close()
		return nil, fmt.Errorf("l3 socket %q owned by unexpected user", path)
	}

	if err := os.Chmod(path, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(path)
		return nil, fmt.Errorf("chmod 0600 l3 socket %q: %w", path, err)
	}
	return ln, nil
}

// configureSandboxCmd isolates rungvx into its own process group so signals
// reach the entire process group cleanly.
func configureSandboxCmd(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
}

type platformSandboxHandle struct {
	mu     sync.Mutex
	pid    int
	closed bool
}

func newPlatformSandboxHandle(cmd *exec.Cmd) (*platformSandboxHandle, error) {
	pid := 0
	if cmd != nil && cmd.Process != nil {
		pid = cmd.Process.Pid
	}
	return &platformSandboxHandle{pid: pid}, nil
}

func (h *platformSandboxHandle) Terminate(p *os.Process) error {
	h.mu.Lock()
	closed := h.closed
	pid := h.pid
	h.mu.Unlock()
	if closed {
		return nil
	}
	if pid > 0 {
		err := syscall.Kill(-pid, syscall.SIGTERM)
		if err == nil || errors.Is(err, syscall.ESRCH) {
			return nil
		}
		return err
	}
	if p == nil {
		return nil
	}
	return p.Signal(syscall.SIGTERM)
}

func (h *platformSandboxHandle) Kill(p *os.Process) error {
	h.mu.Lock()
	closed := h.closed
	pid := h.pid
	h.mu.Unlock()
	if closed {
		return nil
	}
	if pid > 0 {
		err := syscall.Kill(-pid, syscall.SIGKILL)
		if err == nil || errors.Is(err, syscall.ESRCH) {
			return nil
		}
		return err
	}
	if p == nil {
		return nil
	}
	return p.Kill()
}

func (h *platformSandboxHandle) Close() {
	h.mu.Lock()
	h.closed = true
	h.mu.Unlock()
}
