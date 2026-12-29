//go:build windows

package store

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

const (
	// Win32 CreateFile SQOS flags to prevent named pipe server impersonation.
	securitySQOSPresent    uint32 = 0x00100000 // SECURITY_SQOS_PRESENT
	securityIdentification uint32 = 0x00010000 // SECURITY_IDENTIFICATION
)

var (
	modKernel32                     = windows.NewLazySystemDLL("kernel32.dll")
	procWaitNamedPipeW              = modKernel32.NewProc("WaitNamedPipeW")
	procGetNamedPipeServerProcessId = modKernel32.NewProc("GetNamedPipeServerProcessId")
)

// ListenLocalIPC opens a Windows Named Pipe at addr restricted to the current
// user/owner (and LocalSystem when not already S-1-5-18) via a protected SDDL DACL.
func ListenLocalIPC(addr string) (net.Listener, error) {
	if addr == "" {
		return nil, errors.New("IPC pipe address must not be empty")
	}
	userInfo, err := currentWindowsUserInfo()
	if err != nil {
		return nil, err
	}
	cfg := &winio.PipeConfig{
		SecurityDescriptor: formatOwnerPipeSDDL(userInfo.userSIDStr, userInfo.ownerSIDStr),
	}
	var ln net.Listener
	for attempt := 0; attempt < 10; attempt++ {
		ln, err = winio.ListenPipe(addr, cfg)
		if err == nil {
			return ln, nil
		}
		if !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	return nil, fmt.Errorf("listen named pipe %q: %w", addr, err)
}

func waitNamedPipe(pathUTF16 *uint16, timeoutMs uint32) error {
	r1, _, callErr := procWaitNamedPipeW.Call(
		uintptr(unsafe.Pointer(pathUTF16)),
		uintptr(timeoutMs),
	)
	if r1 == 0 {
		return callErr
	}
	return nil
}

func getNamedPipeServerPID(h windows.Handle) (uint32, error) {
	var pid uint32
	r1, _, callErr := procGetNamedPipeServerProcessId.Call(
		uintptr(h),
		uintptr(unsafe.Pointer(&pid)),
	)
	if r1 == 0 {
		return 0, fmt.Errorf("GetNamedPipeServerProcessId: %w", callErr)
	}
	return pid, nil
}

func verifyPipeServerIdentity(h windows.Handle, userInfo *windowsUserInfo) error {
	// (a) Verify pipe kernel object owner matches current token user or owner SID.
	sd, err := windows.GetSecurityInfo(h, windows.SE_KERNEL_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("query pipe owner SID: %w", err)
	}
	pipeOwner, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("extract pipe owner SID: %w", err)
	}
	if !isCurrentTokenOwner(pipeOwner, userInfo) {
		return errors.New("named pipe object owner SID does not match current user")
	}

	// (b) Verify server process TokenUser SID strictly matches current TokenUser SID.
	serverPID, err := getNamedPipeServerPID(h)
	if err != nil {
		return err
	}
	procHandle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, serverPID)
	if err != nil {
		return fmt.Errorf("open pipe server process %d: %w", serverPID, err)
	}
	defer windows.CloseHandle(procHandle)

	var procToken windows.Token
	if err := windows.OpenProcessToken(procHandle, windows.TOKEN_QUERY, &procToken); err != nil {
		return fmt.Errorf("open pipe server process token: %w", err)
	}
	defer procToken.Close()

	tu, err := procToken.GetTokenUser()
	if err != nil {
		return fmt.Errorf("query pipe server TokenUser: %w", err)
	}
	if tu == nil || tu.User.Sid == nil || !tu.User.Sid.Equals(userInfo.userSID) {
		return errors.New("named pipe server process user SID does not match current user")
	}
	return nil
}

// DialLocalIPC connects to a local Windows Named Pipe at addr using
// SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION (blocking server
// impersonation), retries ERROR_PIPE_BUSY via WaitNamedPipe respecting ctx,
// and verifies both the pipe object owner SID and server process user SID
// before returning the connection.
func DialLocalIPC(ctx context.Context, addr string) (net.Conn, error) {
	if addr == "" {
		return nil, errors.New("IPC pipe address must not be empty")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	userInfo, err := currentWindowsUserInfo()
	if err != nil {
		return nil, err
	}

	p16, err := windows.UTF16PtrFromString(addr)
	if err != nil {
		return nil, fmt.Errorf("encode named pipe path %q: %w", addr, err)
	}

	const access = windows.GENERIC_READ | windows.GENERIC_WRITE | windows.READ_CONTROL
	const flags = windows.FILE_FLAG_OVERLAPPED | securitySQOSPresent | securityIdentification

	var h windows.Handle
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		h, err = windows.CreateFile(p16, access, 0, nil, windows.OPEN_EXISTING, flags, 0)
		if err == nil {
			break
		}
		if !errors.Is(err, windows.ERROR_PIPE_BUSY) {
			return nil, fmt.Errorf("dial named pipe %q: %w", addr, err)
		}

		waitMs := uint32(50)
		if dl, ok := ctx.Deadline(); ok {
			rem := time.Until(dl)
			if rem <= 0 {
				return nil, context.DeadlineExceeded
			}
			ms := rem.Milliseconds()
			if ms < 1 {
				ms = 1
			}
			if ms < int64(waitMs) {
				waitMs = uint32(ms)
			}
		}
		if werr := waitNamedPipe(p16, waitMs); werr != nil && !errors.Is(werr, windows.ERROR_SEM_TIMEOUT) {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(5 * time.Millisecond):
			}
		}
	}

	if err := verifyPipeServerIdentity(h, userInfo); err != nil {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("verify named pipe server %q: %w", addr, err)
	}

	conn, err := newWinPipeConn(h, addr)
	if err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	return conn, nil
}

// VerifyUnixPeerUID validates that conn is non-nil on Windows. Peer isolation
// on Windows is enforced by the protected owner-only SDDL on the runtime
// directory (for AF_UNIX sockets) and Named Pipe DACL + server SID verification.
func VerifyUnixPeerUID(conn net.Conn) error {
	if conn == nil {
		return errors.New("nil connection")
	}
	return nil
}

type pipeAddr string

func (a pipeAddr) Network() string { return "pipe" }
func (a pipeAddr) String() string  { return string(a) }

type winPipeConn struct {
	path       string
	handle     windows.Handle
	closeEvent windows.Handle
	readWake   windows.Handle
	writeWake  windows.Handle

	ioMu      sync.RWMutex
	closing   atomic.Bool
	closeOnce sync.Once
	closeErr  error

	deadlineMu    sync.Mutex
	readDeadline  time.Time
	writeDeadline time.Time
}

func newWinPipeConn(h windows.Handle, path string) (*winPipeConn, error) {
	closeEv, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, fmt.Errorf("create pipe close event: %w", err)
	}
	readWake, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		_ = windows.CloseHandle(closeEv)
		return nil, fmt.Errorf("create pipe read wake event: %w", err)
	}
	writeWake, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		_ = windows.CloseHandle(closeEv)
		_ = windows.CloseHandle(readWake)
		return nil, fmt.Errorf("create pipe write wake event: %w", err)
	}
	return &winPipeConn{
		path:       path,
		handle:     h,
		closeEvent: closeEv,
		readWake:   readWake,
		writeWake:  writeWake,
	}, nil
}

func (c *winPipeConn) Read(p []byte) (int, error) {
	return c.doOverlappedIO(p, true)
}

func (c *winPipeConn) Write(p []byte) (int, error) {
	return c.doOverlappedIO(p, false)
}

func (c *winPipeConn) doOverlappedIO(p []byte, isRead bool) (int, error) {
	c.ioMu.RLock()
	defer c.ioMu.RUnlock()

	if c.closing.Load() {
		return 0, net.ErrClosed
	}

	dl := c.getDeadline(isRead)
	if !dl.IsZero() && !time.Now().Before(dl) {
		return 0, os.ErrDeadlineExceeded
	}

	ioEv, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(ioEv)

	var (
		ol   windows.Overlapped
		done uint32
	)
	ol.HEvent = ioEv

	if isRead {
		err = windows.ReadFile(c.handle, p, nil, &ol)
	} else {
		err = windows.WriteFile(c.handle, p, nil, &ol)
	}
	if err == nil {
		gerr := windows.GetOverlappedResult(c.handle, &ol, &done, false)
		if gerr == nil {
			if !isRead && int(done) < len(p) {
				return int(done), io.ErrShortWrite
			}
			return int(done), nil
		}
		return int(done), c.mapPipeIOErr(gerr, isRead)
	}
	if !errors.Is(err, windows.ERROR_IO_PENDING) {
		return 0, c.mapPipeIOErr(err, isRead)
	}

	wakeEv := c.writeWake
	if isRead {
		wakeEv = c.readWake
	}
	handles := []windows.Handle{ioEv, c.closeEvent, wakeEv}

	for {
		var waitMs uint32 = windows.INFINITE
		clamped := false
		dl = c.getDeadline(isRead)
		if !dl.IsZero() {
			rem := time.Until(dl)
			if rem <= 0 {
				return c.cancelAndFinish(&ol, isRead, len(p), os.ErrDeadlineExceeded)
			}
			ms := rem.Milliseconds()
			if ms < 1 {
				ms = 1
			}
			if ms > math.MaxInt32 {
				ms = math.MaxInt32
				clamped = true
			}
			waitMs = uint32(ms)
		}

		res, werr := windows.WaitForMultipleObjects(handles, false, waitMs)
		switch {
		case res == windows.WAIT_OBJECT_0:
			gerr := windows.GetOverlappedResult(c.handle, &ol, &done, false)
			if gerr == nil {
				if !isRead && int(done) < len(p) {
					return int(done), io.ErrShortWrite
				}
				return int(done), nil
			}
			return int(done), c.mapPipeIOErr(gerr, isRead)
		case res == windows.WAIT_OBJECT_0+1:
			return c.cancelAndFinish(&ol, isRead, len(p), net.ErrClosed)
		case res == windows.WAIT_OBJECT_0+2:
			_ = windows.ResetEvent(wakeEv)
			continue
		case res == uint32(windows.WAIT_TIMEOUT):
			if clamped {
				dl = c.getDeadline(isRead)
				if dl.IsZero() || time.Until(dl) > 0 {
					continue
				}
			}
			return c.cancelAndFinish(&ol, isRead, len(p), os.ErrDeadlineExceeded)
		default:
			if werr == nil {
				werr = fmt.Errorf("WaitForMultipleObjects unexpected result %d", res)
			}
			return c.cancelAndFinish(&ol, isRead, len(p), werr)
		}
	}
}

func (c *winPipeConn) mapPipeIOErr(err error, isRead bool) error {
	if errors.Is(err, windows.ERROR_OPERATION_ABORTED) && c.closing.Load() {
		return net.ErrClosed
	}
	if isRead && (errors.Is(err, windows.ERROR_BROKEN_PIPE) || errors.Is(err, windows.ERROR_PIPE_NOT_CONNECTED)) {
		return io.EOF
	}
	return err
}

func (c *winPipeConn) cancelAndFinish(ol *windows.Overlapped, isRead bool, want int, reason error) (int, error) {
	_ = windows.CancelIoEx(c.handle, ol)
	var done uint32
	gerr := windows.GetOverlappedResult(c.handle, ol, &done, true)
	if gerr == nil && done > 0 {
		if isRead || int(done) == want {
			return int(done), nil
		}
		if reason != nil {
			return int(done), reason
		}
		return int(done), io.ErrShortWrite
	}
	if gerr != nil {
		if errors.Is(gerr, windows.ERROR_OPERATION_ABORTED) {
			if c.closing.Load() {
				return int(done), net.ErrClosed
			}
			return int(done), reason
		}
		if isRead && (errors.Is(gerr, windows.ERROR_BROKEN_PIPE) || errors.Is(gerr, windows.ERROR_PIPE_NOT_CONNECTED)) {
			return int(done), io.EOF
		}
	}
	return int(done), reason
}

func (c *winPipeConn) getDeadline(isRead bool) time.Time {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	if isRead {
		return c.readDeadline
	}
	return c.writeDeadline
}

func (c *winPipeConn) Close() error {
	c.closeOnce.Do(func() {
		c.closing.Store(true)
		_ = windows.SetEvent(c.closeEvent)
		_ = windows.CancelIoEx(c.handle, nil)

		c.ioMu.Lock()
		defer c.ioMu.Unlock()

		c.closeErr = windows.CloseHandle(c.handle)
		_ = windows.CloseHandle(c.closeEvent)
		_ = windows.CloseHandle(c.readWake)
		_ = windows.CloseHandle(c.writeWake)
	})
	return c.closeErr
}

func (c *winPipeConn) LocalAddr() net.Addr  { return pipeAddr(c.path) }
func (c *winPipeConn) RemoteAddr() net.Addr { return pipeAddr(c.path) }

func (c *winPipeConn) SetDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	c.readDeadline = t
	c.writeDeadline = t
	c.deadlineMu.Unlock()

	c.ioMu.RLock()
	defer c.ioMu.RUnlock()
	if !c.closing.Load() {
		_ = windows.SetEvent(c.readWake)
		_ = windows.SetEvent(c.writeWake)
	}
	return nil
}

func (c *winPipeConn) SetReadDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	c.readDeadline = t
	c.deadlineMu.Unlock()

	c.ioMu.RLock()
	defer c.ioMu.RUnlock()
	if !c.closing.Load() {
		_ = windows.SetEvent(c.readWake)
	}
	return nil
}

func (c *winPipeConn) SetWriteDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	c.writeDeadline = t
	c.deadlineMu.Unlock()

	c.ioMu.RLock()
	defer c.ioMu.RUnlock()
	if !c.closing.Load() {
		_ = windows.SetEvent(c.writeWake)
	}
	return nil
}
