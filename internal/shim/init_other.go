//go:build !unix

package shim

import (
	"fmt"
	"os"
)

func isAllowedSystemRootSymlink(_ string, _ os.FileInfo) bool {
	return false
}

func chmodRealDir(dir string, perm os.FileMode) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlink directory %q", dir)
	}
	if !fi.IsDir() {
		return fmt.Errorf("path %q exists and is not a directory", dir)
	}
	return os.Chmod(dir, perm)
}

func writeFileDirectNoFollow(path string, data []byte, perm os.FileMode) error {
	if err := verifyNoSymlinkParents(path); err != nil {
		return err
	}
	if lfi, err := os.Lstat(path); err == nil {
		if lfi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing direct write to symlink %q", path)
		}
		if !lfi.Mode().IsRegular() {
			return fmt.Errorf("refusing direct write to non-regular file %q", path)
		}
	}
	if err := os.WriteFile(path, data, perm); err != nil {
		return err
	}
	return os.Chmod(path, perm)
}
