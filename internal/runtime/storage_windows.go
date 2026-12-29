//go:build windows

package runtime

import (
	"fmt"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modKernel32                = windows.NewLazySystemDLL("kernel32.dll")
	procGetCompressedFileSizeW = modKernel32.NewProc("GetCompressedFileSizeW")
)

// FileAllocatedBytes returns the actual disk space allocated to path in bytes
// via GetCompressedFileSizeW so sparse ext4 images are measured accurately.
// Reparse points (symlinks/junctions) and directories are rejected.
func FileAllocatedBytes(path string) (int64, error) {
	pathPtr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}

	handle, err := windows.CreateFile(
		pathPtr,
		0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS,
		0,
	)
	if err != nil {
		return 0, err
	}
	defer func() { _ = windows.CloseHandle(handle) }()

	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return 0, err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return 0, fmt.Errorf("path %q is a reparse point, not a regular file", path)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		return 0, fmt.Errorf("path %q is a directory, not a regular file", path)
	}

	var high uint32
	ret, _, lastErr := procGetCompressedFileSizeW.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		uintptr(unsafe.Pointer(&high)),
	)
	const invalidFileSize = 0xFFFFFFFF
	if uint32(ret) == invalidFileSize {
		if errno, ok := lastErr.(syscall.Errno); ok && errno != 0 {
			return 0, fmt.Errorf("GetCompressedFileSizeW(%q): %w", path, errno)
		}
	}
	return (int64(high) << 32) | int64(uint32(ret)), nil
}

// DiskFreePercent returns the percentage of filesystem space available to the
// current user at dir via GetDiskFreeSpaceEx.
func DiskFreePercent(dir string) (float64, error) {
	dirPtr, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return 0, err
	}
	var freeBytesAvailable, totalBytes, totalFreeBytes uint64
	if err := windows.GetDiskFreeSpaceEx(dirPtr, &freeBytesAvailable, &totalBytes, &totalFreeBytes); err != nil {
		return 0, err
	}
	if totalBytes == 0 {
		return 0, fmt.Errorf("filesystem at %q reports zero total bytes", dir)
	}
	pct := (float64(freeBytesAvailable) / float64(totalBytes)) * 100.0
	if pct > 100.0 {
		pct = 100.0
	}
	return pct, nil
}
