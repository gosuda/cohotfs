//go:build unix

package store

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestSelectUnixRuntimeParent(t *testing.T) {
	base := shortRuntimeBase(t)
	uid := os.Getuid()

	xdgValid := filepath.Join(base, "xv")
	if err := os.Mkdir(xdgValid, 0o700); err != nil {
		t.Fatalf("mkdir xdgValid: %v", err)
	}
	xdgLoose := filepath.Join(base, "xl")
	if err := os.Mkdir(xdgLoose, 0o755); err != nil {
		t.Fatalf("mkdir xdgLoose: %v", err)
	}
	if err := os.Chmod(xdgLoose, 0o755); err != nil {
		t.Fatalf("chmod xdgLoose: %v", err)
	}
	xdgLink := filepath.Join(base, "xs")
	if err := os.Symlink(xdgValid, xdgLink); err != nil {
		t.Fatalf("symlink xdgLink: %v", err)
	}
	xdgTooLong := filepath.Join(base, strings.Repeat("d", 75))
	if err := os.Mkdir(xdgTooLong, 0o700); err != nil {
		t.Fatalf("mkdir xdgTooLong: %v", err)
	}
	runUserValid := filepath.Join(base, "ru")
	if err := os.Mkdir(runUserValid, 0o700); err != nil {
		t.Fatalf("mkdir runUserValid: %v", err)
	}
	nonStickyTmp := filepath.Join(base, "badtmp")
	if err := os.Mkdir(nonStickyTmp, 0o755); err != nil {
		t.Fatalf("mkdir nonStickyTmp: %v", err)
	}
	tmpLink := filepath.Join(base, "tmplink")
	if err := os.Symlink("/tmp", tmpLink); err != nil {
		t.Fatalf("symlink tmpLink: %v", err)
	}

	// Linux prefers valid 0700 XDG_RUNTIME_DIR when socket path fits <= 100 bytes.
	got, err := selectUnixRuntimeParent("linux", uid, xdgValid, runUserValid, "/tmp")
	if err != nil || got != xdgValid {
		t.Fatalf("linux valid XDG = (%q, %v), want %q", got, err, xdgValid)
	}

	// Linux skips overly long 0700 XDG_RUNTIME_DIR and falls back to runUserValid.
	got, err = selectUnixRuntimeParent("linux", uid, xdgTooLong, runUserValid, "/tmp")
	if err != nil || got != runUserValid {
		t.Fatalf("linux too-long XDG = (%q, %v), want %q", got, err, runUserValid)
	}

	// Linux skips non-0700 XDG_RUNTIME_DIR and picks /run/user/<uid>.
	got, err = selectUnixRuntimeParent("linux", uid, xdgLoose, runUserValid, "/tmp")
	if err != nil || got != runUserValid {
		t.Fatalf("linux loose XDG = (%q, %v), want %q", got, err, runUserValid)
	}

	// Linux skips symlink XDG_RUNTIME_DIR and missing /run/user/<uid>, falling back to /tmp.
	got, err = selectUnixRuntimeParent("linux", uid, xdgLink, filepath.Join(base, "missing"), "/tmp")
	if err != nil || got != "/tmp" {
		t.Fatalf("linux fallback /tmp = (%q, %v), want /tmp", got, err)
	}

	// Linux rejects symlink fallback temp base.
	if _, err := selectUnixRuntimeParent("linux", uid, "", "", tmpLink); err == nil {
		t.Fatalf("expected error when fallback temp base is a symlink")
	}

	// Non-root/non-sticky temp base is rejected.
	if err := verifyTempBaseDir(nonStickyTmp); err == nil {
		t.Fatalf("verifyTempBaseDir must reject non-sticky / non-root directory")
	}

	// Darwin always selects /tmp rather than XDG_RUNTIME_DIR.
	got, err = selectUnixRuntimeParent("darwin", uid, xdgValid, runUserValid, "/tmp")
	if err != nil || got != "/tmp" {
		t.Fatalf("darwin selection = (%q, %v), want /tmp", got, err)
	}

	// On actual host OS, verifyTempBaseDir("/tmp") must succeed.
	if err := verifyTempBaseDir("/tmp"); err != nil {
		t.Fatalf("verifyTempBaseDir(/tmp) on %s failed: %v", runtime.GOOS, err)
	}
}

func TestPeerUIDListenerRejectsUnauthorizedWithoutClosing(t *testing.T) {
	rtDir := shortRuntimeBase(t)
	sockPath := filepath.Join(rtDir, "peer.sock")

	rawLn, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer rawLn.Close()

	var attempts atomic.Int32
	ln := &peerUIDListener{
		Listener: rawLn,
		verify: func(conn net.Conn) error {
			if attempts.Add(1) == 1 {
				return errors.New("simulated uid mismatch")
			}
			return VerifyUnixPeerUID(conn)
		},
	}

	accepted := make(chan net.Conn, 1)
	acceptErr := make(chan error, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			acceptErr <- err
			return
		}
		accepted <- conn
	}()

	// Connection #1 is rejected by verify; listener must stay open.
	c1, err := net.DialTimeout("unix", sockPath, 2*time.Second)
	if err != nil {
		t.Fatalf("dial #1: %v", err)
	}
	_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 8)
	_, readErr := c1.Read(buf)
	_ = c1.Close()
	if readErr == nil {
		t.Fatalf("expected connection #1 to be closed by listener")
	}

	// Connection #2 passes real VerifyUnixPeerUID and completes echo.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	c2, err := DialLocalIPC(ctx, sockPath)
	if err != nil {
		t.Fatalf("DialLocalIPC #2: %v", err)
	}
	defer c2.Close()

	var serverConn net.Conn
	select {
	case serverConn = <-accepted:
		defer serverConn.Close()
	case err := <-acceptErr:
		t.Fatalf("Accept failed after rejecting unauthorized peer: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for authorized connection #2")
	}

	if _, err := c2.Write([]byte("hello")); err != nil {
		t.Fatalf("write #2: %v", err)
	}
	got := make([]byte, 5)
	if _, err := io.ReadFull(serverConn, got); err != nil {
		t.Fatalf("read on serverConn: %v", err)
	}
	if string(got) != "hello" {
		t.Fatalf("got %q, want %q", string(got), "hello")
	}
}

func TestUnixListenStaleAndLiveRefusal(t *testing.T) {
	rtDir := shortRuntimeBase(t)

	// Refuse regular file at socket path.
	regPath := filepath.Join(rtDir, "not-a-sock.sock")
	if err := os.WriteFile(regPath, []byte("file"), 0o600); err != nil {
		t.Fatalf("write non-socket: %v", err)
	}
	if _, err := ListenLocalIPC(regPath); err == nil {
		t.Fatalf("ListenLocalIPC must refuse non-socket file at addr")
	}

	// Refuse unlinking a LIVE listener socket and keep the live listener intact.
	liveAddr := filepath.Join(rtDir, "live.sock")
	liveLn, err := ListenLocalIPC(liveAddr)
	if err != nil {
		t.Fatalf("ListenLocalIPC live: %v", err)
	}
	defer liveLn.Close()

	liveAcceptDone := make(chan struct{})
	go func() {
		defer close(liveAcceptDone)
		for {
			conn, aerr := liveLn.Accept()
			if aerr != nil {
				return
			}
			_, _ = conn.Write([]byte("ok"))
			_ = conn.Close()
		}
	}()

	if _, err := ListenLocalIPC(liveAddr); err == nil || !strings.Contains(err.Error(), "socket already in use") {
		t.Fatalf("ListenLocalIPC on live socket = %v, want 'socket already in use'", err)
	}

	// Confirm the original live listener still serves connections.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, err := DialLocalIPC(ctx, liveAddr)
	if err != nil {
		t.Fatalf("live listener broken after refused duplicate listen: %v", err)
	}
	got := make([]byte, 2)
	_, rerr := io.ReadFull(conn, got)
	_ = conn.Close()
	if rerr != nil || string(got) != "ok" {
		t.Fatalf("live listener echo = (%q, %v), want ('ok', nil)", string(got), rerr)
	}
	_ = liveLn.Close()
	<-liveAcceptDone

	// Replace a stale Unix socket owned by current user.
	staleAddr := filepath.Join(rtDir, "stale.sock")
	rawLn, err := net.Listen("unix", staleAddr)
	if err != nil {
		t.Fatalf("raw listen: %v", err)
	}
	rawLn.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = rawLn.Close()

	reboundLn, err := ListenLocalIPC(staleAddr)
	if err != nil {
		t.Fatalf("ListenLocalIPC failed to replace stale socket: %v", err)
	}
	_ = reboundLn.Close()

	// Reject oversized socket path > MaxUnixSocketPath.
	overAddr := filepath.Join(rtDir, strings.Repeat("s", MaxUnixSocketPath)+".sock")
	if _, err := ListenLocalIPC(overAddr); err == nil {
		t.Fatalf("ListenLocalIPC must reject socket path > MaxUnixSocketPath")
	}
}

func TestReadFileNoFollowRejectsFIFOWithoutHanging(t *testing.T) {
	dir := t.TempDir()
	fifoPath := filepath.Join(dir, "trap.fifo")
	if err := unix.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}

	done := make(chan error, 1)
	go func() {
		_, err := ReadFileNoFollow(fifoPath, 1024)
		done <- err
	}()

	select {
	case err := <-done:
		if err == nil {
			t.Fatalf("ReadFileNoFollow(fifo) succeeded, expected error")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("ReadFileNoFollow(fifo) hung instead of failing non-blocking")
	}
}
