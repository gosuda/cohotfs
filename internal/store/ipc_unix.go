//go:build unix

package store

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

type peerUIDListener struct {
	net.Listener
	verify func(net.Conn) error
}

// Accept waits for the next Unix domain socket connection and verifies that
// the connecting peer's UID matches os.Getuid(). Unauthorized connections are
// closed without closing the underlying listener.
func (l *peerUIDListener) Accept() (net.Conn, error) {
	verifyFn := l.verify
	if verifyFn == nil {
		verifyFn = VerifyUnixPeerUID
	}
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if err := verifyFn(conn); err != nil {
			_ = conn.Close()
			continue
		}
		return conn, nil
	}
}

// ListenLocalIPC creates a private 0600 Unix domain socket listener at addr
// whose Accept method verifies peer UID == os.Getuid(). If a stale socket file
// owned by the current user already exists at addr, it probes whether a live
// listener is serving it (returning an error if in use) before unlinking.
// Non-socket files and sockets owned by other users are refused.
func ListenLocalIPC(addr string) (net.Listener, error) {
	if addr == "" {
		return nil, errors.New("IPC socket address must not be empty")
	}
	addr = filepath.Clean(addr)
	if len(addr) > MaxUnixSocketPath {
		return nil, fmt.Errorf("IPC socket path exceeds limit (%d > %d): %q", len(addr), MaxUnixSocketPath, addr)
	}

	if err := EnsurePrivateDir(filepath.Dir(addr)); err != nil {
		return nil, fmt.Errorf("ensure IPC socket dir: %w", err)
	}

	if fi, err := os.Lstat(addr); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("refusing to remove non-socket path %q", addr)
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != uint32(os.Getuid()) {
			return nil, fmt.Errorf("refusing to remove socket %q owned by another user", addr)
		}
		if conn, dialErr := net.DialTimeout("unix", addr, 100*time.Millisecond); dialErr == nil {
			_ = conn.Close()
			return nil, fmt.Errorf("unix socket %q: socket already in use", addr)
		}
		if err := os.Remove(addr); err != nil {
			return nil, fmt.Errorf("remove stale socket %q: %w", addr, err)
		}
	} else if !os.IsNotExist(err) {
		return nil, fmt.Errorf("lstat socket %q: %w", addr, err)
	}

	ln, err := net.Listen("unix", addr)
	if err != nil {
		return nil, fmt.Errorf("listen unix socket %q: %w", addr, err)
	}

	if err := os.Chmod(addr, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(addr)
		return nil, fmt.Errorf("chmod 0600 unix socket %q: %w", addr, err)
	}

	return &peerUIDListener{Listener: ln, verify: VerifyUnixPeerUID}, nil
}

// DialLocalIPC connects to a local Unix domain socket at addr and verifies
// that the peer process is owned by the current user.
func DialLocalIPC(ctx context.Context, addr string) (net.Conn, error) {
	if addr == "" {
		return nil, errors.New("IPC socket address must not be empty")
	}
	addr = filepath.Clean(addr)
	if len(addr) > MaxUnixSocketPath {
		return nil, fmt.Errorf("IPC socket path exceeds limit (%d > %d): %q", len(addr), MaxUnixSocketPath, addr)
	}

	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "unix", addr)
	if err != nil {
		return nil, fmt.Errorf("dial unix socket %q: %w", addr, err)
	}
	if err := VerifyUnixPeerUID(conn); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("verify peer on %q: %w", addr, err)
	}
	return conn, nil
}

// VerifyUnixPeerUID checks that conn is a Unix domain socket whose remote peer
// UID matches os.Getuid().
func VerifyUnixPeerUID(conn net.Conn) error {
	if conn == nil {
		return errors.New("nil connection")
	}
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return fmt.Errorf("connection %T does not support syscall.Conn", conn)
	}
	rawConn, err := sc.SyscallConn()
	if err != nil {
		return fmt.Errorf("get raw unix conn: %w", err)
	}
	peerUID, err := peerUIDFromRawConn(rawConn)
	if err != nil {
		return err
	}
	expected := uint32(os.Getuid())
	if peerUID != expected {
		return fmt.Errorf("unix peer uid mismatch: got %d, expected %d", peerUID, expected)
	}
	return nil
}
