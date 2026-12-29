//go:build !windows

package runtime

import (
	"os"
	"testing"
)

func markSparseForTest(t *testing.T, f *os.File) {
	t.Helper()
	_ = f
}
