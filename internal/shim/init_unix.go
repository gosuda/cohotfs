//go:build unix

package shim

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"syscall"
)

func isAllowedSystemRootSymlink(p string, fi os.FileInfo) bool {
	if runtime.GOOS != "darwin" {
		return false
	}
	var expectedA, expectedB string
	switch p {
	case "/var":
		expectedA, expectedB = "private/var", "/private/var"
	case "/tmp":
		expectedA, expectedB = "private/tmp", "/private/tmp"
	case "/etc":
		expectedA, expectedB = "private/etc", "/private/etc"
	default:
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 {
		return false
	}
	target, err := os.Readlink(p)
	if err != nil {
		return false
	}
	return target == expectedA || target == expectedB
}

func chmodRealDir(dir string, perm os.FileMode) error {
	flags := syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	var fd int
	var err error
	for {
		fd, err = syscall.Open(dir, flags, 0)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		break
	}
	if err != nil {
		if fi, lerr := os.Lstat(dir); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlink directory %q", dir)
		}
		if errors.Is(err, syscall.ELOOP) {
			return fmt.Errorf("refusing symlink directory %q", dir)
		}
		return err
	}
	defer syscall.Close(fd)

	return syscall.Fchmod(fd, uint32(perm.Perm()))
}

// writeFileDirectNoFollow writes data directly to path without following
// symlinks or introducing an Lstat-to-Open TOCTOU race.
func writeFileDirectNoFollow(path string, data []byte, perm os.FileMode) error {
	if err := verifyNoSymlinkParents(path); err != nil {
		return err
	}

	flags := syscall.O_WRONLY | syscall.O_CREAT | syscall.O_TRUNC | syscall.O_NOFOLLOW | syscall.O_CLOEXEC | syscall.O_NONBLOCK
	var fd int
	var err error
	for {
		fd, err = syscall.Open(path, flags, uint32(perm.Perm()))
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		break
	}
	if err != nil {
		if fi, lerr := os.Lstat(path); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing direct write to symlink %q", path)
		}
		if errors.Is(err, syscall.ELOOP) {
			return fmt.Errorf("refusing direct write to symlink %q", path)
		}
		return err
	}

	f := os.NewFile(uintptr(fd), path)
	closed := false
	defer func() {
		if !closed {
			_ = f.Close()
		}
	}()

	fi, err := f.Stat()
	if err != nil {
		return fmt.Errorf("fstat %q: %w", path, err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("refusing direct write to non-regular file %q", path)
	}
	if err := syscall.Fchmod(fd, uint32(perm.Perm())); err != nil {
		return fmt.Errorf("fchmod %q: %w", path, err)
	}
	if err := writeAll(f, data); err != nil {
		return err
	}
	closed = true
	return f.Close()
}
