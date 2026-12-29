//go:build windows

package runtime

import (
	"errors"
	"os"
)

func clearQuarantine(path string) error {
	err := os.Remove(path + ":Zone.Identifier")
	if err == nil || errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
