//go:build unix

package runtime

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// FileAllocatedBytes returns the actual disk space allocated to path in bytes
// using lstat(2) st_blocks * 512 so sparse ext4 images are measured accurately
// and symlinks or non-regular files are rejected.
func FileAllocatedBytes(path string) (int64, error) {
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		return 0, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return 0, fmt.Errorf("path %q is not a regular file", path)
	}
	if st.Blocks <= 0 {
		return 0, nil
	}
	return int64(st.Blocks) * 512, nil
}

// DiskFreePercent returns the percentage of usable filesystem space available
// to unprivileged processes at dir.
func DiskFreePercent(dir string) (float64, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return 0, err
	}
	if st.Blocks == 0 {
		return 0, fmt.Errorf("filesystem at %q reports zero total blocks", dir)
	}
	bavail := float64(st.Bavail)
	if bavail < 0 {
		bavail = 0
	}
	pct := (bavail / float64(st.Blocks)) * 100.0
	if pct > 100.0 {
		pct = 100.0
	}
	return pct, nil
}
