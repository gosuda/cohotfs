//go:build unix

package policy

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// CheckSecureFile verifies via non-following file descriptors that path is a
// regular non-symlink file with no group or other permission bits
// (mode & 0o077 == 0), that its immediate parent directory is a non-symlink
// directory with no group or other permission bits (mode & 0o077 == 0), and
// that both are owned by the current effective user.
func CheckSecureFile(path string) error {
	f, err := openSecureFile(path)
	if err != nil {
		return err
	}
	return f.Close()
}

// ReadSecureFile verifies path with the same FD-based security checks as
// CheckSecureFile and reads at most maxBytes from the exact verified file
// descriptor, eliminating symlink TOCTOU between validation and read.
func ReadSecureFile(path string, maxBytes int64) ([]byte, error) {
	if maxBytes < 0 {
		return nil, errors.New("policy: maxBytes must be >= 0")
	}
	f, err := openSecureFile(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("policy: read %q: %w", path, err)
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("policy: file %q exceeds maximum size %d bytes", path, maxBytes)
	}
	return data, nil
}

func openSecureFile(path string) (*os.File, error) {
	if path == "" {
		return nil, errors.New("policy: file path is empty")
	}
	if strings.HasSuffix(path, "/") {
		return nil, fmt.Errorf("policy: file %q must be a regular file, not a directory", path)
	}

	cleanPath := filepath.Clean(path)
	parent := filepath.Dir(cleanPath)
	base := filepath.Base(cleanPath)
	if base == "" || base == "." || base == ".." || base == "/" {
		return nil, fmt.Errorf("policy: invalid file path %q", path)
	}

	uid := uint32(os.Getuid())

	dirfd, err := unix.Open(parent, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("policy: open parent directory %q: %w", parent, err)
	}
	defer unix.Close(dirfd)

	var dst unix.Stat_t
	if err := unix.Fstat(dirfd, &dst); err != nil {
		return nil, fmt.Errorf("policy: fstat parent directory %q: %w", parent, err)
	}
	dmode := uint32(dst.Mode)
	if dmode&uint32(unix.S_IFMT) != uint32(unix.S_IFDIR) {
		return nil, fmt.Errorf("policy: parent path %q is not a directory", parent)
	}
	if dperm := dmode & 0o7777; dperm&0o077 != 0 {
		return nil, fmt.Errorf("policy: parent directory %q has insecure permissions %04o (group/other bits must be 0)", parent, dperm&0o777)
	}
	if dst.Uid != uid {
		return nil, fmt.Errorf("policy: parent directory %q owned by uid %d, want uid %d", parent, dst.Uid, uid)
	}

	fd, err := unix.Openat(dirfd, base, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("policy: open file %q: %w", cleanPath, err)
	}

	var fst unix.Stat_t
	if err := unix.Fstat(fd, &fst); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("policy: fstat file %q: %w", cleanPath, err)
	}
	fmode := uint32(fst.Mode)
	if fmode&uint32(unix.S_IFMT) != uint32(unix.S_IFREG) {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("policy: file %q must be a regular file", cleanPath)
	}
	if fperm := fmode & 0o7777; fperm&0o077 != 0 {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("policy: file %q has insecure permissions %04o (group/other bits must be 0)", cleanPath, fperm&0o777)
	}
	if fst.Uid != uid {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("policy: file %q owned by uid %d, want uid %d", cleanPath, fst.Uid, uid)
	}

	f := os.NewFile(uintptr(fd), cleanPath)
	if f == nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("policy: wrap descriptor for %q", cleanPath)
	}
	return f, nil
}
