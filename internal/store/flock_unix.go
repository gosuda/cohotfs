//go:build unix

package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"golang.org/x/sys/unix"
)

// FileLock holds an exclusive advisory file lock on a sidecar .lock file.
type FileLock struct {
	mu   sync.Mutex
	file *os.File
	path string
}

// AcquireFileLock ensures the lock directory is private, opens (creating if
// necessary, without following symlinks) the lock file at path, verifies it is
// a regular file owned by the current UID, and acquires an exclusive blocking
// flock(LOCK_EX).
func AcquireFileLock(path string) (*FileLock, error) {
	return acquireFileLock(path, false)
}

// TryAcquireFileLock ensures the lock directory is private, opens (creating if
// necessary, without following symlinks) the lock file at path, verifies it is
// a regular file owned by the current UID, and attempts a non-blocking
// exclusive flock(LOCK_EX|LOCK_NB). It returns an error wrapping ErrLockBusy
// if the lock is already held.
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

	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("fstat lock file %q: %w", path, err)
	}
	if uint32(st.Mode)&unix.S_IFMT != unix.S_IFREG {
		_ = f.Close()
		return nil, fmt.Errorf("lock path %q is not a regular file", path)
	}
	expectedUID := uint32(os.Getuid())
	if st.Uid != expectedUID {
		_ = f.Close()
		return nil, fmt.Errorf("lock file %q is owned by uid %d, expected %d", path, st.Uid, expectedUID)
	}
	if uint32(st.Mode)&0o777 != 0o600 {
		if err := unix.Fchmod(int(f.Fd()), 0o600); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("chmod 0600 lock file %q: %w", path, err)
		}
	}

	how := unix.LOCK_EX
	if nonBlocking {
		how |= unix.LOCK_NB
	}
	for {
		err = unix.Flock(int(f.Fd()), how)
		if !errors.Is(err, unix.EINTR) {
			break
		}
	}
	if err != nil {
		_ = f.Close()
		if nonBlocking && (errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, unix.EAGAIN)) {
			return nil, fmt.Errorf("acquire flock on %q: %w", path, ErrLockBusy)
		}
		return nil, fmt.Errorf("acquire flock on %q: %w", path, err)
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

// Release releases the exclusive file lock and closes the file descriptor.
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

	var unlockErr error
	for {
		unlockErr = unix.Flock(int(f.Fd()), unix.LOCK_UN)
		if !errors.Is(unlockErr, unix.EINTR) {
			break
		}
	}
	closeErr := f.Close()
	if unlockErr != nil {
		return fmt.Errorf("release flock on %q: %w", l.path, unlockErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close lock file %q: %w", l.path, closeErr)
	}
	return nil
}
