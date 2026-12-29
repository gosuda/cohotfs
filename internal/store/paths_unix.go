//go:build unix

package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

func resolvePlatformSIDHash() (string, error) {
	return "", nil
}

func resolvePlatformDirs(homeDir string) (configDir, stateDir, dataDir, cacheDir string) {
	configDir = filepath.Join(homeDir, ".config", "cohotfs")
	stateDir = filepath.Join(homeDir, ".local", "state", "cohotfs")
	dataDir = filepath.Join(homeDir, ".local", "share", "cohotfs")
	cacheDir = filepath.Join(homeDir, ".cache", "cohotfs")
	return configDir, stateDir, dataDir, cacheDir
}

func defaultRuntimeBaseDir(_ string) (string, error) {
	uid := os.Getuid()
	parent, err := selectUnixRuntimeParent(
		runtime.GOOS,
		uid,
		os.Getenv("XDG_RUNTIME_DIR"),
		fmt.Sprintf("/run/user/%d", uid),
		"/tmp",
	)
	if err != nil {
		return "", err
	}
	return filepath.Join(parent, fmt.Sprintf("cohotfs-%d", uid)), nil
}

func unixCandidateFitsSocketLimit(parent string, uid int) bool {
	sample := filepath.Join(parent, fmt.Sprintf("cohotfs-%d", uid), "000000000000", "uplink.sock")
	return len(sample) <= MaxUnixSocketPath
}

func selectUnixRuntimeParent(goos string, uid int, xdgDir, runUserDir, tmpDir string) (string, error) {
	if goos == "darwin" {
		cleanTmp := filepath.Clean(tmpDir)
		if err := verifyTempBaseDir(cleanTmp); err != nil {
			return "", err
		}
		if !unixCandidateFitsSocketLimit(cleanTmp, uid) {
			return "", fmt.Errorf("runtime temp base %q exceeds unix socket path limit", cleanTmp)
		}
		return cleanTmp, nil
	}

	if xdgDir != "" && filepath.IsAbs(xdgDir) {
		cleanXDG := filepath.Clean(xdgDir)
		if unixCandidateFitsSocketLimit(cleanXDG, uid) && verifyStrictPrivateDir(cleanXDG, uid) == nil {
			return cleanXDG, nil
		}
	}

	if runUserDir != "" && filepath.IsAbs(runUserDir) {
		cleanRunUser := filepath.Clean(runUserDir)
		if unixCandidateFitsSocketLimit(cleanRunUser, uid) && verifyStrictPrivateDir(cleanRunUser, uid) == nil {
			return cleanRunUser, nil
		}
	}

	cleanTmp := filepath.Clean(tmpDir)
	if err := verifyTempBaseDir(cleanTmp); err != nil {
		return "", err
	}
	if !unixCandidateFitsSocketLimit(cleanTmp, uid) {
		return "", fmt.Errorf("runtime temp base %q exceeds unix socket path limit", cleanTmp)
	}
	return cleanTmp, nil
}

func brokerAddrForBase(runtimeBase, _ string) (string, error) {
	addr := filepath.Join(runtimeBase, "broker.sock")
	if len(addr) > MaxUnixSocketPath {
		return "", fmt.Errorf("broker socket path exceeds unix limit (%d > %d): %q", len(addr), MaxUnixSocketPath, addr)
	}
	return addr, nil
}

func workerIPCAddrPlatform(rtDir, _, _ string) string {
	return filepath.Join(rtDir, "worker.sock")
}

func uplinkIPCAddrPlatform(rtDir, _, _ string) string {
	return filepath.Join(rtDir, "uplink.sock")
}

func pipeNamespaceForBase(_, sidHash string) string {
	return sidHash
}

func maxSocketPathLen() int {
	return MaxUnixSocketPath
}

func verifyRuntimeParentPlatform(runtimeBase string) error {
	parent := filepath.Dir(filepath.Clean(runtimeBase))
	if parent == "/tmp" || (runtime.GOOS == "darwin" && parent == "/private/tmp") {
		return verifyTempBaseDir(parent)
	}
	return nil
}

func openUnixNoFollow(path string, flags int, perm uint32) (int, error) {
	for {
		fd, err := unix.Open(path, flags|unix.O_NOFOLLOW|unix.O_CLOEXEC, perm)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		return fd, err
	}
}

func verifyStrictPrivateDir(dir string, expectedUID int) error {
	fd, err := openUnixNoFollow(dir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Uid != uint32(expectedUID) {
		return fmt.Errorf("directory %q owned by uid %d, want %d", dir, st.Uid, expectedUID)
	}
	if uint32(st.Mode)&0o777 != 0o700 {
		return fmt.Errorf("directory %q has mode %04o, want 0700", dir, uint32(st.Mode)&0o777)
	}
	return nil
}

func verifyTempBaseDir(dir string) error {
	if dir == "" {
		return fmt.Errorf("runtime temp base directory is empty")
	}
	clean := filepath.Clean(dir)
	fi, err := os.Lstat(clean)
	if err != nil {
		return fmt.Errorf("lstat runtime temp base %q: %w", clean, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		// On macOS, /tmp is a system-managed root symlink to private/tmp.
		if runtime.GOOS == "darwin" && clean == "/tmp" {
			st, ok := fi.Sys().(*syscall.Stat_t)
			if !ok || st.Uid != 0 {
				return fmt.Errorf("runtime temp base %q is an untrusted symlink", clean)
			}
			target, err := os.Readlink(clean)
			if err != nil {
				return fmt.Errorf("readlink %q: %w", clean, err)
			}
			if target != "private/tmp" && target != "/private/tmp" {
				return fmt.Errorf("runtime temp base %q points to unexpected target %q", clean, target)
			}
			tfi, err := os.Lstat("/private/tmp")
			if err != nil {
				return fmt.Errorf("lstat /private/tmp: %w", err)
			}
			if tfi.Mode()&os.ModeSymlink != 0 || !tfi.IsDir() {
				return fmt.Errorf("/private/tmp is not a real directory")
			}
			tst, ok := tfi.Sys().(*syscall.Stat_t)
			if !ok || tst.Uid != 0 {
				return fmt.Errorf("/private/tmp is not owned by root")
			}
			if tfi.Mode()&os.ModeSticky == 0 {
				return fmt.Errorf("/private/tmp does not have sticky bit set")
			}
			return nil
		}
		return fmt.Errorf("runtime temp base %q must not be a symlink", clean)
	}
	if !fi.IsDir() {
		return fmt.Errorf("runtime temp base %q is not a directory", clean)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 {
		return fmt.Errorf("runtime temp base %q is not owned by root", clean)
	}
	if fi.Mode()&os.ModeSticky == 0 {
		return fmt.Errorf("runtime temp base %q does not have sticky bit set", clean)
	}
	return nil
}

func isStrictSubpath(path, base string) bool {
	if base == "" {
		return false
	}
	path = filepath.Clean(path)
	base = filepath.Clean(base)
	if base == "/" {
		return path != "/"
	}
	return strings.HasPrefix(path, base+string(filepath.Separator))
}

func verifyOrCreateParentUnix(p string, expectedUID uint32, homeDir string) error {
	p = filepath.Clean(p)
	if p == "/" {
		return nil
	}
	if p == "/tmp" || (runtime.GOOS == "darwin" && p == "/private/tmp") {
		return verifyTempBaseDir(p)
	}
	if homeDir != "" && p == homeDir {
		fd, err := openUnixNoFollow(p, unix.O_RDONLY|unix.O_DIRECTORY, 0)
		if err != nil {
			if fi, lerr := os.Lstat(p); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("refusing symlink home directory %q", p)
			}
			return fmt.Errorf("open home directory %q: %w", p, err)
		}
		defer unix.Close(fd)
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			return fmt.Errorf("fstat home directory %q: %w", p, err)
		}
		if st.Uid != expectedUID {
			return fmt.Errorf("home directory %q is owned by uid %d, expected %d", p, st.Uid, expectedUID)
		}
		return nil
	}
	if p == fmt.Sprintf("/run/user/%d", expectedUID) {
		return verifyStrictPrivateDir(p, int(expectedUID))
	}

	if _, err := os.Lstat(p); err != nil {
		if !os.IsNotExist(err) {
			return fmt.Errorf("lstat parent directory %q: %w", p, err)
		}
		if err := verifyOrCreateParentUnix(filepath.Dir(p), expectedUID, homeDir); err != nil {
			return err
		}
		if err := os.Mkdir(p, 0o700); err != nil && !os.IsExist(err) {
			return fmt.Errorf("create parent directory %q: %w", p, err)
		}
		fd, err := openUnixNoFollow(p, unix.O_RDONLY|unix.O_DIRECTORY, 0)
		if err != nil {
			if fi, lerr := os.Lstat(p); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("refusing symlink parent directory %q", p)
			}
			return fmt.Errorf("open created parent directory %q: %w", p, err)
		}
		defer unix.Close(fd)
		var st unix.Stat_t
		if err := unix.Fstat(fd, &st); err != nil {
			return fmt.Errorf("fstat created parent directory %q: %w", p, err)
		}
		if st.Uid != expectedUID {
			return fmt.Errorf("parent directory %q is owned by uid %d, expected %d", p, st.Uid, expectedUID)
		}
		if uint32(st.Mode)&0o777 != 0o700 {
			if err := unix.Fchmod(fd, 0o700); err != nil {
				return fmt.Errorf("chmod 0700 parent directory %q: %w", p, err)
			}
		}
		return nil
	}

	fd, err := openUnixNoFollow(p, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		if fi, lerr := os.Lstat(p); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlink parent directory %q", p)
		}
		if errors.Is(err, unix.ELOOP) {
			return fmt.Errorf("refusing symlink parent directory %q", p)
		}
		return fmt.Errorf("open parent directory %q: %w", p, err)
	}
	var st unix.Stat_t
	fstatErr := unix.Fstat(fd, &st)
	_ = unix.Close(fd)
	if fstatErr != nil {
		return fmt.Errorf("fstat parent directory %q: %w", p, fstatErr)
	}

	if st.Uid == expectedUID {
		return verifyOrCreateParentUnix(filepath.Dir(p), expectedUID, homeDir)
	}

	// Reject any directory planted inside /tmp or $HOME by another user (including root).
	inControlledBase := isStrictSubpath(p, "/tmp") ||
		(runtime.GOOS == "darwin" && isStrictSubpath(p, "/private/tmp")) ||
		isStrictSubpath(p, homeDir)
	if st.Uid == 0 && !inControlledBase {
		mode := uint32(st.Mode)
		if mode&0o022 != 0 && mode&0o1000 == 0 {
			return fmt.Errorf("system parent directory %q is writable (%04o)", p, mode&0o7777)
		}
		return nil
	}

	return fmt.Errorf("parent directory %q is owned by uid %d, expected %d", p, st.Uid, expectedUID)
}

func ensurePrivateDirPlatform(dir string) error {
	if dir == "" {
		return fmt.Errorf("directory path must not be empty")
	}
	absDir, err := filepath.Abs(filepath.Clean(dir))
	if err != nil {
		return fmt.Errorf("resolve directory path %q: %w", dir, err)
	}
	dir = absDir

	expectedUID := uint32(os.Getuid())
	homeDir, err := os.UserHomeDir()
	if err == nil && homeDir != "" {
		homeDir = filepath.Clean(homeDir)
	} else {
		homeDir = ""
	}

	parent := filepath.Dir(dir)
	if parent != dir {
		if err := verifyOrCreateParentUnix(parent, expectedUID, homeDir); err != nil {
			return err
		}
	}

	if _, err := os.Lstat(dir); err != nil {
		if !os.IsNotExist(err) {
			return fmt.Errorf("lstat %q: %w", dir, err)
		}
		if err := os.Mkdir(dir, 0o700); err != nil && !os.IsExist(err) {
			return fmt.Errorf("create private directory %q: %w", dir, err)
		}
	}

	fd, err := openUnixNoFollow(dir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		if fi, lerr := os.Lstat(dir); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlink directory %q", dir)
		}
		if errors.Is(err, unix.ELOOP) {
			return fmt.Errorf("refusing symlink directory %q", dir)
		}
		return fmt.Errorf("open private directory %q: %w", dir, err)
	}
	defer unix.Close(fd)

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return fmt.Errorf("fstat private directory %q: %w", dir, err)
	}
	if st.Uid != expectedUID {
		return fmt.Errorf("directory %q is owned by uid %d, expected %d", dir, st.Uid, expectedUID)
	}
	if uint32(st.Mode)&0o777 != 0o700 {
		if err := unix.Fchmod(fd, 0o700); err != nil {
			return fmt.Errorf("chmod 0700 %q: %w", dir, err)
		}
	}
	return nil
}

func openNoFollowFile(path string, flags int, perm os.FileMode) (*os.File, error) {
	openFlags := flags
	if flags&(os.O_RDONLY|os.O_WRONLY|os.O_RDWR) == os.O_RDONLY {
		openFlags |= unix.O_NONBLOCK
	}
	fd, err := openUnixNoFollow(path, openFlags, uint32(perm.Perm()))
	if err != nil {
		if fi, lerr := os.Lstat(path); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("refusing symlink file %q", path)
		}
		if errors.Is(err, unix.ELOOP) {
			return nil, fmt.Errorf("refusing symlink file %q", path)
		}
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(fd), path), nil
}

func verifyPrivateRegularFile(f *os.File, path string) (os.FileInfo, error) {
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("fstat %q: %w", path, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("file %q is not a regular file", path)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, fmt.Errorf("fstat %q: missing unix stat info", path)
	}
	expectedUID := uint32(os.Getuid())
	if st.Uid != expectedUID {
		return nil, fmt.Errorf("file %q is owned by uid %d, expected %d", path, st.Uid, expectedUID)
	}
	return fi, nil
}

func syncDirPlatform(dir string) {
	fd, err := openUnixNoFollow(dir, unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		return
	}
	_ = unix.Fsync(fd)
	_ = unix.Close(fd)
}
