//go:build darwin

package runtime

import (
	"errors"

	"golang.org/x/sys/unix"
)

func clearQuarantine(path string) error {
	err := unix.Removexattr(path, "com.apple.quarantine")
	if err == nil {
		return nil
	}
	if errors.Is(err, unix.ENOATTR) || errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ENOTSUP) {
		return nil
	}
	return err
}
