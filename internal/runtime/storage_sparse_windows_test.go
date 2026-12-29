//go:build windows

package runtime

import (
	"os"
	"testing"

	"golang.org/x/sys/windows"
)

func markSparseForTest(t *testing.T, f *os.File) {
	t.Helper()
	var bytesReturned uint32
	if err := windows.DeviceIoControl(
		windows.Handle(f.Fd()),
		windows.FSCTL_SET_SPARSE,
		nil, 0,
		nil, 0,
		&bytesReturned,
		nil,
	); err != nil {
		t.Fatalf("DeviceIoControl(FSCTL_SET_SPARSE): %v", err)
	}
}
