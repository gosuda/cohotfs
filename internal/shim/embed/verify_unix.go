//go:build unix

package embed

import (
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
)

func openAndVerifyExistingShim(path string, maxBytes int64) ([]byte, error) {
	flags := syscall.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC | syscall.O_NONBLOCK
	var fd int
	var err error
	for {
		fd, err = syscall.Open(path, flags, 0)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		break
	}
	if err != nil {
		if fi, lerr := os.Lstat(path); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("refusing symlink at immutable shim path %q", path)
		}
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("refusing symlink at immutable shim path %q", path)
		}
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}

	f := os.NewFile(uintptr(fd), path)
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("fstat immutable shim %q: %w", path, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("immutable shim path %q is not a regular file", path)
	}

	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, fmt.Errorf("fstat immutable shim %q: missing unix stat info", path)
	}
	expectedUID := uint32(os.Getuid())
	if st.Uid != expectedUID {
		return nil, fmt.Errorf("immutable shim %q owned by uid %d, want %d", path, st.Uid, expectedUID)
	}

	perm := fi.Mode().Perm()
	if perm&0o022 != 0 {
		return nil, fmt.Errorf("immutable shim %q must not be group/world writable (mode %#o)", path, perm)
	}
	if perm&0o555 != 0o555 {
		return nil, fmt.Errorf("immutable shim %q must be readable and executable by all users (mode %#o)", path, perm)
	}

	if fi.Size() <= 0 {
		return nil, fmt.Errorf("immutable shim path %q is empty", path)
	}
	if maxBytes > 0 && fi.Size() > maxBytes {
		return nil, fmt.Errorf("immutable shim %q exceeds maximum size (%d > %d bytes)", path, fi.Size(), maxBytes)
	}

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read immutable shim %q: %w", path, err)
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("immutable shim path %q is empty", path)
	}
	if maxBytes > 0 && int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("immutable shim %q exceeds maximum size (%d bytes)", path, maxBytes)
	}
	return data, nil
}

func syncDir(dir string) {
	flags := syscall.O_RDONLY | syscall.O_DIRECTORY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	for {
		fd, err := syscall.Open(dir, flags, 0)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return
		}
		_ = syscall.Fsync(fd)
		_ = syscall.Close(fd)
		return
	}
}

func isLinkUnsupported(err error) bool {
	return errors.Is(err, syscall.EPERM) ||
		errors.Is(err, syscall.EOPNOTSUPP) ||
		errors.Is(err, syscall.ENOTSUP) ||
		errors.Is(err, syscall.ENOSYS) ||
		errors.Is(err, syscall.EXDEV) ||
		errors.Is(err, syscall.EINVAL)
}
