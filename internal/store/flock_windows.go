//go:build windows

package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/sys/windows"
)

// FileLock holds an exclusive advisory file lock on a sidecar .lock file.
type FileLock struct {
	mu   sync.Mutex
	file *os.File
	path string
}

// AcquireFileLock ensures the lock directory is private, opens (creating if
// necessary, rejecting reparse points) the lock file at path, verifies regular
// file and ownership, and acquires an exclusive blocking LockFileEx lock.
func AcquireFileLock(path string) (*FileLock, error) {
	return acquireFileLock(path, false)
}

// TryAcquireFileLock ensures the lock directory is private, opens (creating if
// necessary, rejecting reparse points) the lock file at path, verifies regular
// file and ownership, and attempts a non-blocking exclusive LockFileEx lock.
// It returns an error wrapping ErrLockBusy if the lock is already held.
func TryAcquireFileLock(path string) (*FileLock, error) {
	return acquireFileLock(path, true)
}

func acquireFileLock(path string, nonBlocking bool) (*FileLock, error) {
	if path == "" {
		return nil, fmt.Errorf("lock file path must not be empty")
	}
	path = filepath.Clean(path)
	if err := EnsurePrivateDir(filepath.Dir(path)); err != nil {
		return nil, fmt.Errorf("ensure lock dir for %q: %w", path, err)
	}

	f, err := openNoFollowFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open lock file %q: %w", path, err)
	}

	if _, err := verifyPrivateRegularFile(f, path); err != nil {
		_ = f.Close()
		return nil, err
	}

	flags := uint32(windows.LOCKFILE_EXCLUSIVE_LOCK)
	if nonBlocking {
		flags |= windows.LOCKFILE_FAIL_IMMEDIATELY
	}

	var ol windows.Overlapped
	if err := windows.LockFileEx(
		windows.Handle(f.Fd()),
		flags,
		0,
		1,
		0,
		&ol,
	); err != nil {
		_ = f.Close()
		if nonBlocking && errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
			return nil, fmt.Errorf("acquire file lock on %q: %w", path, ErrLockBusy)
		}
		return nil, fmt.Errorf("acquire file lock on %q: %w", path, err)
	}

	return &FileLock{
		file: f,
		path: path,
	}, nil
}

func (l *FileLock) isHeld() bool {
	if l == nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.file != nil
}

// Release releases the exclusive file lock and closes the file handle.
// The sidecar lock file is intentionally left on disk to avoid unlink races.
func (l *FileLock) Release() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.file == nil {
		return nil
	}
	f := l.file
	l.file = nil

	var ol windows.Overlapped
	unlockErr := windows.UnlockFileEx(windows.Handle(f.Fd()), 0, 1, 0, &ol)
	closeErr := f.Close()
	if unlockErr != nil {
		return fmt.Errorf("release file lock on %q: %w", l.path, unlockErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close lock file %q: %w", l.path, closeErr)
	}
	return nil
}
