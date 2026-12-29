//go:build windows

package policy

import (
	"bytes"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	// Win32 directory access right FILE_DELETE_CHILD (0x0040), not exported by
	// golang.org/x/sys/windows. FILE_ADD_FILE (0x0002) and FILE_ADD_SUBDIRECTORY
	// (0x0004) share values with FILE_WRITE_DATA and FILE_APPEND_DATA.
	winFileDeleteChild = 0x00000040

	winWriteAccessMask = uint32(
		windows.GENERIC_WRITE |
			windows.GENERIC_ALL |
			windows.WRITE_DAC |
			windows.WRITE_OWNER |
			windows.DELETE |
			windows.FILE_WRITE_DATA |
			windows.FILE_APPEND_DATA |
			windows.FILE_WRITE_EA |
			windows.FILE_WRITE_ATTRIBUTES,
	)

	winDirWriteAccessMask = winWriteAccessMask | winFileDeleteChild
)

type winTokenOwner struct {
	Owner *windows.SID
}

// CheckSecureFile verifies on opened handles that both the immediate parent
// directory and target file are not reparse points, that the parent is a real
// directory and the target is a regular file, that both are owned by the
// current process token user or owner SID, and that both have present non-null
// DACLs granting no untrusted SID write/modify/delete access.
func CheckSecureFile(path string) error {
	h, _, err := openAndVerifySecureHandle(path)
	if err != nil {
		return err
	}
	return windows.CloseHandle(h)
}

// ReadSecureFile verifies path with the same handle-based security checks as
// CheckSecureFile and reads at most maxBytes directly from the verified handle,
// preventing reparse-point TOCTOU between validation and read.
func ReadSecureFile(path string, maxBytes int64) ([]byte, error) {
	if maxBytes < 0 {
		return nil, errors.New("policy: maxBytes must be >= 0")
	}
	h, fileSize, err := openAndVerifySecureHandle(path)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(h)

	if fileSize > maxBytes {
		return nil, fmt.Errorf("policy: file %q exceeds maximum size %d bytes", path, maxBytes)
	}

	var out bytes.Buffer
	if fileSize > 0 {
		out.Grow(int(fileSize))
	}
	chunk := make([]byte, 32*1024)
	for {
		var n uint32
		err := windows.ReadFile(h, chunk, &n, nil)
		if n > 0 {
			if int64(out.Len())+int64(n) > maxBytes {
				return nil, fmt.Errorf("policy: file %q exceeds maximum size %d bytes", path, maxBytes)
			}
			out.Write(chunk[:n])
		}
		if err != nil {
			if errors.Is(err, windows.ERROR_HANDLE_EOF) {
				break
			}
			return nil, fmt.Errorf("policy: read %q: %w", path, err)
		}
		if n == 0 {
			break
		}
	}
	return out.Bytes(), nil
}

func openAndVerifySecureHandle(path string) (windows.Handle, int64, error) {
	if path == "" {
		return windows.InvalidHandle, 0, errors.New("policy: file path is empty")
	}
	if strings.HasSuffix(path, "\\") || strings.HasSuffix(path, "/") {
		return windows.InvalidHandle, 0, fmt.Errorf("policy: file %q must be a regular file, not a directory", path)
	}

	cleanPath := filepath.Clean(path)
	base := filepath.Base(cleanPath)
	if base == "" || base == "." || base == ".." || base == `\` || base == "/" {
		return windows.InvalidHandle, 0, fmt.Errorf("policy: invalid file path %q", path)
	}

	// Open and verify the immediate parent directory BEFORE opening the child,
	// keeping the parent directory handle open across opening the child handle.
	parent := filepath.Dir(cleanPath)
	parentPtr, err := windows.UTF16PtrFromString(parent)
	if err != nil {
		return windows.InvalidHandle, 0, fmt.Errorf("policy: invalid parent directory path %q: %w", parent, err)
	}

	dirHandle, err := windows.CreateFile(
		parentPtr,
		windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
	if err != nil {
		return windows.InvalidHandle, 0, fmt.Errorf("policy: open parent directory %q: %w", parent, err)
	}
	defer windows.CloseHandle(dirHandle)

	var dirInfo windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(dirHandle, &dirInfo); err != nil {
		return windows.InvalidHandle, 0, fmt.Errorf("policy: stat parent directory %q: %w", parent, err)
	}
	if dirInfo.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return windows.InvalidHandle, 0, fmt.Errorf("policy: parent directory %q must not be a symlink or reparse point", parent)
	}
	if dirInfo.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return windows.InvalidHandle, 0, fmt.Errorf("policy: parent path %q is not a directory", parent)
	}
	if err := verifyHandleSecurity(dirHandle, parent, winDirWriteAccessMask); err != nil {
		return windows.InvalidHandle, 0, err
	}

	pathPtr, err := windows.UTF16PtrFromString(cleanPath)
	if err != nil {
		return windows.InvalidHandle, 0, fmt.Errorf("policy: invalid file path %q: %w", path, err)
	}

	h, err := windows.CreateFile(
		pathPtr,
		windows.GENERIC_READ|windows.READ_CONTROL,
		windows.FILE_SHARE_READ,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS,
		0,
	)
	if err != nil {
		return windows.InvalidHandle, 0, fmt.Errorf("policy: open %q: %w", cleanPath, err)
	}

	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		_ = windows.CloseHandle(h)
		return windows.InvalidHandle, 0, fmt.Errorf("policy: stat handle %q: %w", cleanPath, err)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = windows.CloseHandle(h)
		return windows.InvalidHandle, 0, fmt.Errorf("policy: file %q must not be a symlink or reparse point", cleanPath)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		_ = windows.CloseHandle(h)
		return windows.InvalidHandle, 0, fmt.Errorf("policy: file %q must be a regular file, not a directory", cleanPath)
	}

	if err := verifyHandleSecurity(h, cleanPath, winWriteAccessMask); err != nil {
		_ = windows.CloseHandle(h)
		return windows.InvalidHandle, 0, err
	}

	fileSize := (int64(info.FileSizeHigh) << 32) | int64(info.FileSizeLow)
	return h, fileSize, nil
}

func verifyHandleSecurity(h windows.Handle, cleanPath string, forbiddenMask uint32) error {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &tok); err != nil {
		return fmt.Errorf("policy: open process token: %w", err)
	}
	defer tok.Close()

	tu, err := tok.GetTokenUser()
	if err != nil {
		return fmt.Errorf("policy: query token user SID: %w", err)
	}
	if tu == nil || tu.User.Sid == nil {
		return errors.New("policy: token user SID is nil")
	}
	userSID := tu.User.Sid

	tokenOwnerSID, err := getTokenOwnerSID(tok)
	if err != nil {
		return fmt.Errorf("policy: query token owner SID: %w", err)
	}

	sd, err := windows.GetSecurityInfo(
		h,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION,
	)
	if err != nil {
		return fmt.Errorf("policy: get security info for %q: %w", cleanPath, err)
	}

	ownerSID, _, err := sd.Owner()
	if err != nil || ownerSID == nil {
		return fmt.Errorf("policy: missing owner SID on %q", cleanPath)
	}
	if !ownerSID.Equals(userSID) && (tokenOwnerSID == nil || !ownerSID.Equals(tokenOwnerSID)) {
		return fmt.Errorf("policy: path %q owned by unexpected SID %s", cleanPath, ownerSID.String())
	}

	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("policy: missing DACL on %q: %w", cleanPath, err)
	}
	if dacl == nil {
		return fmt.Errorf("policy: path %q has permissive NULL DACL", cleanPath)
	}

	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return fmt.Errorf("policy: read ACE %d on %q: %w", i, cleanPath, err)
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			continue
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			if uint32(ace.Mask)&forbiddenMask == 0 {
				continue
			}
			aceSID := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			if isTrustedWindowsWriteSID(aceSID, ownerSID, userSID, tokenOwnerSID) {
				continue
			}
			return fmt.Errorf("policy: path %q grants write/modify access to untrusted SID %s", cleanPath, aceSID.String())
		default:
			return fmt.Errorf("policy: path %q contains unsupported ACE type %d", cleanPath, ace.Header.AceType)
		}
	}

	runtime.KeepAlive(sd)
	return nil
}

func isTrustedWindowsWriteSID(aceSID, ownerSID, userSID, tokenOwnerSID *windows.SID) bool {
	if aceSID == nil {
		return false
	}
	if ownerSID != nil && aceSID.Equals(ownerSID) {
		return true
	}
	if userSID != nil && aceSID.Equals(userSID) {
		return true
	}
	if tokenOwnerSID != nil && aceSID.Equals(tokenOwnerSID) {
		return true
	}
	if aceSID.IsWellKnown(windows.WinLocalSystemSid) || aceSID.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
		return true
	}
	return false
}

func getTokenOwnerSID(tok windows.Token) (*windows.SID, error) {
	const ptrSize = uint32(unsafe.Sizeof(uintptr(0)))
	n := uint32(64)
	for {
		words := make([]uintptr, (n+ptrSize-1)/ptrSize)
		buf := unsafe.Slice((*byte)(unsafe.Pointer(&words[0])), len(words)*int(ptrSize))
		err := windows.GetTokenInformation(tok, windows.TokenOwner, &buf[0], uint32(len(buf)), &n)
		if err == nil {
			to := (*winTokenOwner)(unsafe.Pointer(&words[0]))
			if to.Owner == nil {
				runtime.KeepAlive(words)
				return nil, nil
			}
			cp, cpErr := to.Owner.Copy()
			runtime.KeepAlive(words)
			return cp, cpErr
		}
		if err != windows.ERROR_INSUFFICIENT_BUFFER {
			return nil, err
		}
		if n <= uint32(len(buf)) {
			return nil, err
		}
	}
}
