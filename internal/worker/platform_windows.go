//go:build windows

package worker

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/gosuda/cohotfs/internal/store"
	"golang.org/x/sys/windows"
)

const (
	// ioReparseTagAFUnix is the NTFS reparse tag assigned to Windows AF_UNIX sockets.
	ioReparseTagAFUnix uint32 = 0x80000023

	winProcessTerminate uint32 = 0x0001
	winProcessSetQuota  uint32 = 0x0100
)

var (
	modKernel32                 = windows.NewLazySystemDLL("kernel32.dll")
	procSetInformationJobObject = modKernel32.NewProc("SetInformationJobObject")
)

func maxSocketPathLen() int {
	return store.MaxWindowsAFUnixPath
}

func isNamedPipeAddr(addr string) bool {
	return strings.HasPrefix(strings.ToLower(addr), `\\.\pipe\`)
}

type tokenOwnerData struct {
	Owner *windows.SID
}

func isOwnedByCurrentWindowsUser(owner *windows.SID) (bool, error) {
	if owner == nil {
		return false, nil
	}
	tok := windows.GetCurrentProcessToken()
	tu, err := tok.GetTokenUser()
	if err != nil {
		return false, fmt.Errorf("query current TokenUser SID: %w", err)
	}
	if tu != nil && tu.User.Sid != nil && owner.Equals(tu.User.Sid) {
		return true, nil
	}

	// Also check TokenOwner (e.g. elevated administrators group owner).
	const wordSize = unsafe.Sizeof(uintptr(0))
	var n uint32 = 64
	for {
		wordCount := (uintptr(n) + wordSize - 1) / wordSize
		if wordCount == 0 {
			wordCount = 1
		}
		words := make([]uintptr, wordCount)
		byteLen := uint32(uintptr(len(words)) * wordSize)
		bufPtr := (*byte)(unsafe.Pointer(&words[0]))
		err := windows.GetTokenInformation(tok, windows.TokenOwner, bufPtr, byteLen, &n)
		if err == nil {
			info := (*tokenOwnerData)(unsafe.Pointer(&words[0]))
			matched := info.Owner != nil && owner.Equals(info.Owner)
			goruntime.KeepAlive(words)
			return matched, nil
		}
		goruntime.KeepAlive(words)
		if !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
			return false, fmt.Errorf("query current TokenOwner SID: %w", err)
		}
		if n <= byteLen {
			return false, fmt.Errorf("query current TokenOwner SID: invalid size %d", n)
		}
	}
}

// removeStaleSocket verifies the parent directory is private, rejects
// directories, regular files, symlinks/junctions, and sockets owned by other
// users, probes whether a live listener is active, and unlinks only stale
// current-user AF_UNIX sockets. Named Pipe paths are skipped.
func removeStaleSocket(path string) error {
	if path == "" || isNamedPipeAddr(path) {
		return nil
	}
	path = filepath.Clean(path)
	if err := store.EnsurePrivateDir(filepath.Dir(path)); err != nil {
		return fmt.Errorf("ensure socket dir %q: %w", filepath.Dir(path), err)
	}

	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return fmt.Errorf("encode socket path %q: %w", path, err)
	}

	var fd windows.Win32finddata
	fh, err := windows.FindFirstFile(p16, &fd)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil
		}
		return fmt.Errorf("inspect socket %q: %w", path, err)
	}
	_ = windows.FindClose(fh)

	if fd.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		return fmt.Errorf("refusing to remove directory at socket path %q", path)
	}
	if fd.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0 {
		return fmt.Errorf("refusing to remove regular file at socket path %q", path)
	}
	if fd.Reserved0 != ioReparseTagAFUnix {
		return fmt.Errorf("refusing to remove non-AF_UNIX reparse point (tag 0x%x) at %q", fd.Reserved0, path)
	}

	const access = windows.FILE_READ_ATTRIBUTES | windows.READ_CONTROL
	const shareAll = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE
	const flags = windows.FILE_FLAG_OPEN_REPARSE_POINT | windows.FILE_FLAG_BACKUP_SEMANTICS
	h, err := windows.CreateFile(p16, access, shareAll, nil, windows.OPEN_EXISTING, flags, 0)
	if err != nil {
		if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return nil
		}
		return fmt.Errorf("open socket %q for owner check: %w", path, err)
	}
	sd, sdErr := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	_ = windows.CloseHandle(h)
	if sdErr != nil {
		return fmt.Errorf("query owner of socket %q: %w", path, sdErr)
	}
	owner, _, ownerErr := sd.Owner()
	if ownerErr != nil {
		return fmt.Errorf("extract owner of socket %q: %w", path, ownerErr)
	}
	owned, checkErr := isOwnedByCurrentWindowsUser(owner)
	if checkErr != nil {
		return checkErr
	}
	if !owned {
		return fmt.Errorf("refusing to remove socket %q owned by another user", path)
	}

	if conn, dialErr := net.DialTimeout("unix", path, 100*time.Millisecond); dialErr == nil {
		_ = conn.Close()
		return fmt.Errorf("AF_UNIX socket %q: socket already in use", path)
	}

	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove stale socket %q: %w", path, err)
	}
	return nil
}

// listenL3SocketPlatform binds the workspace L3 AF_UNIX SOCK_STREAM listener
// inside the SDDL-protected runtime directory on Windows.
func listenL3SocketPlatform(path string) (net.Listener, error) {
	if path == "" {
		return nil, fmt.Errorf("l3 socket path must not be empty")
	}
	path = filepath.Clean(path)
	if len(path) > store.MaxWindowsAFUnixPath {
		return nil, fmt.Errorf("l3 socket path exceeds windows AF_UNIX limit (%d > %d): %q", len(path), store.MaxWindowsAFUnixPath, path)
	}
	if err := store.EnsurePrivateDir(filepath.Dir(path)); err != nil {
		return nil, fmt.Errorf("ensure l3 socket dir: %w", err)
	}
	if err := removeStaleSocket(path); err != nil {
		return nil, err
	}

	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("listen l3 AF_UNIX socket %q: %w", path, err)
	}
	return ln, nil
}

func configureSandboxCmd(_ *exec.Cmd) {}

type platformSandboxHandle struct {
	mu  sync.Mutex
	job windows.Handle
}

// newPlatformSandboxHandle attaches the spawned rungvx process to a Windows
// Job Object configured with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE so no child
// process can outlive the sandbox or worker.
func newPlatformSandboxHandle(cmd *exec.Cmd) (*platformSandboxHandle, error) {
	if cmd == nil || cmd.Process == nil || cmd.Process.Pid <= 0 {
		return &platformSandboxHandle{}, nil
	}

	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return &platformSandboxHandle{}, nil
	}

	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	r1, _, _ := procSetInformationJobObject.Call(
		uintptr(job),
		uintptr(windows.JobObjectExtendedLimitInformation),
		uintptr(unsafe.Pointer(&info)),
		uintptr(unsafe.Sizeof(info)),
	)
	if r1 == 0 {
		_ = windows.CloseHandle(job)
		return &platformSandboxHandle{}, nil
	}

	procHandle, err := windows.OpenProcess(winProcessSetQuota|winProcessTerminate, false, uint32(cmd.Process.Pid))
	if err != nil {
		_ = windows.CloseHandle(job)
		return &platformSandboxHandle{}, nil
	}
	assignErr := windows.AssignProcessToJobObject(job, procHandle)
	_ = windows.CloseHandle(procHandle)
	if assignErr != nil {
		_ = windows.CloseHandle(job)
		return &platformSandboxHandle{}, nil
	}

	return &platformSandboxHandle{job: job}, nil
}

func (h *platformSandboxHandle) Terminate(p *os.Process) error {
	return h.Kill(p)
}

func (h *platformSandboxHandle) Kill(p *os.Process) error {
	h.mu.Lock()
	job := h.job
	h.job = 0
	h.mu.Unlock()

	if job != 0 {
		termErr := windows.TerminateJobObject(job, 1)
		_ = windows.CloseHandle(job)
		if termErr == nil {
			return nil
		}
	}
	if p == nil {
		return nil
	}
	return p.Kill()
}

func (h *platformSandboxHandle) Close() {
	h.mu.Lock()
	job := h.job
	h.job = 0
	h.mu.Unlock()

	if job != 0 {
		_ = windows.CloseHandle(job)
	}
}
