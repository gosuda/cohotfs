//go:build windows

package store

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

type windowsUserInfo struct {
	userSID     *windows.SID
	userSIDStr  string
	ownerSID    *windows.SID
	ownerSIDStr string
	sidHash     string
}

type tokenOwnerInfo struct {
	Owner *windows.SID
}

var (
	winUserOnce sync.Once
	winUser     *windowsUserInfo
	winUserErr  error
)

func queryTokenOwnerSID(tok windows.Token) (*windows.SID, string, error) {
	const wordSize = unsafe.Sizeof(uintptr(0))
	var n uint32 = 64
	for {
		wordCount := (uintptr(n) + wordSize - 1) / wordSize
		if wordCount == 0 {
			wordCount = 1
		}
		words := make([]uintptr, wordCount)
		byteLen := uint32(uintptr(len(words)) * wordSize)
		bufPtr := (*byte)(unsafe.Pointer(&words[0]))

		err := windows.GetTokenInformation(tok, windows.TokenOwner, bufPtr, byteLen, &n)
		if err == nil {
			info := (*tokenOwnerInfo)(unsafe.Pointer(&words[0]))
			if info.Owner == nil {
				runtime.KeepAlive(words)
				return nil, "", errors.New("current user token has nil TokenOwner SID")
			}
			sidStr := info.Owner.String()
			runtime.KeepAlive(words)
			copied, cerr := windows.StringToSid(sidStr)
			if cerr != nil {
				return nil, "", fmt.Errorf("parse TokenOwner SID %q: %w", sidStr, cerr)
			}
			return copied, sidStr, nil
		}
		runtime.KeepAlive(words)
		if !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
			return nil, "", fmt.Errorf("GetTokenInformation(TokenOwner): %w", err)
		}
		if n <= byteLen {
			return nil, "", fmt.Errorf("GetTokenInformation(TokenOwner): invalid size %d", n)
		}
	}
}

func currentWindowsUserInfo() (*windowsUserInfo, error) {
	winUserOnce.Do(func() {
		tok := windows.GetCurrentProcessToken()
		tu, err := tok.GetTokenUser()
		if err != nil {
			winUserErr = fmt.Errorf("query current TokenUser SID: %w", err)
			return
		}
		if tu == nil || tu.User.Sid == nil {
			winUserErr = errors.New("current user token has nil TokenUser SID")
			return
		}
		userSIDStr := tu.User.Sid.String()
		userSID, err := windows.StringToSid(userSIDStr)
		if err != nil {
			winUserErr = fmt.Errorf("parse TokenUser SID %q: %w", userSIDStr, err)
			return
		}

		ownerSID, ownerSIDStr, err := queryTokenOwnerSID(tok)
		if err != nil {
			winUserErr = err
			return
		}

		// Hash TokenUser SID (never TokenOwner) so elevated and non-elevated
		// shells of the same user share the pipe namespace without colliding
		// across distinct Administrator accounts on S-1-5-32-544.
		sum := sha256.Sum256([]byte(userSIDStr))
		winUser = &windowsUserInfo{
			userSID:     userSID,
			userSIDStr:  userSIDStr,
			ownerSID:    ownerSID,
			ownerSIDStr: ownerSIDStr,
			sidHash:     hex.EncodeToString(sum[:8]),
		}
	})
	return winUser, winUserErr
}

func isCurrentTokenOwner(sid *windows.SID, info *windowsUserInfo) bool {
	if sid == nil || info == nil {
		return false
	}
	if info.userSID != nil && sid.Equals(info.userSID) {
		return true
	}
	if info.ownerSID != nil && sid.Equals(info.ownerSID) {
		return true
	}
	return false
}

func resolvePlatformSIDHash() (string, error) {
	info, err := currentWindowsUserInfo()
	if err != nil {
		return "", err
	}
	return info.sidHash, nil
}

func resolvePlatformDirs(homeDir string) (configDir, stateDir, dataDir, cacheDir string) {
	base := filepath.Join(homeDir, "AppData", "Local", "cohotfs")
	configDir = filepath.Join(base, "config")
	stateDir = filepath.Join(base, "state")
	dataDir = filepath.Join(base, "data")
	cacheDir = filepath.Join(base, "cache")
	return configDir, stateDir, dataDir, cacheDir
}

func defaultRuntimeBaseDir(homeDir string) (string, error) {
	localAppData := os.Getenv("LOCALAPPDATA")
	if localAppData == "" {
		localAppData = filepath.Join(homeDir, "AppData", "Local")
	}
	return filepath.Join(filepath.Clean(localAppData), "cohotfs", "run"), nil
}

// pipeNamespaceForBase keeps the canonical user SID hash for the default user
// runtime directory (so elevated and non-elevated shells share the same broker
// pipe) while isolating non-default runtime bases (such as parallel test runs)
// into distinct deterministic pipe namespaces.
func pipeNamespaceForBase(runtimeBase, sidHash string) string {
	if sidHash == "" || runtimeBase == "" {
		return sidHash
	}
	cleanRT := filepath.Clean(runtimeBase)
	if home, err := os.UserHomeDir(); err == nil {
		if defRT, derr := defaultRuntimeBaseDir(home); derr == nil &&
			strings.EqualFold(cleanRT, filepath.Clean(defRT)) {
			return sidHash
		}
	}
	sum := sha256.Sum256([]byte(sidHash + "\x00" + strings.ToLower(cleanRT)))
	return hex.EncodeToString(sum[:8])
}

func brokerAddrForBase(_, sidHash string) (string, error) {
	if sidHash == "" {
		return "", errors.New("windows user SID hash is empty")
	}
	return fmt.Sprintf(`\\.\pipe\cohotfs-%s-broker`, sidHash), nil
}

func workerIPCAddrPlatform(_, sidHash, wsID string) string {
	if sidHash == "" {
		return ""
	}
	return fmt.Sprintf(`\\.\pipe\cohotfs-%s-w-%s`, sidHash, wsID)
}

func uplinkIPCAddrPlatform(_, sidHash, wsID string) string {
	if sidHash == "" {
		return ""
	}
	return fmt.Sprintf(`\\.\pipe\cohotfs-%s-u-%s`, sidHash, wsID)
}

func maxSocketPathLen() int {
	return MaxWindowsAFUnixPath
}

func verifyRuntimeParentPlatform(_ string) error {
	return nil
}

func openDirHandleNoFollow(path string, access uint32) (windows.Handle, error) {
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, fmt.Errorf("encode path %q: %w", path, err)
	}
	const shareAll = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE
	const flags = windows.FILE_FLAG_BACKUP_SEMANTICS | windows.FILE_FLAG_OPEN_REPARSE_POINT
	return windows.CreateFile(p16, access, shareAll, nil, windows.OPEN_EXISTING, flags, 0)
}

func verifyDirHandleNoReparse(h windows.Handle, path string) error {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return fmt.Errorf("GetFileInformationByHandle %q: %w", path, err)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return fmt.Errorf("refusing symlink or reparse point directory %q", path)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return fmt.Errorf("path %q is not a directory", path)
	}
	return nil
}

func walkAndEnsureWindowsParents(absDir string, sa *windows.SecurityAttributes) error {
	vol := filepath.VolumeName(absDir)
	rest := strings.TrimPrefix(absDir, vol)
	rest = strings.TrimLeft(rest, `\/`)
	if rest == "" {
		return nil
	}
	parts := strings.Split(rest, string(filepath.Separator))
	if len(parts) <= 1 {
		return nil
	}

	cur := vol + string(filepath.Separator)
	for _, seg := range parts[:len(parts)-1] {
		if seg == "" {
			continue
		}
		cur = filepath.Join(cur, seg)
		h, err := openDirHandleNoFollow(cur, windows.FILE_READ_ATTRIBUTES)
		if err != nil {
			if !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) && !errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
				return fmt.Errorf("open parent directory %q: %w", cur, err)
			}
			p16, perr := windows.UTF16PtrFromString(cur)
			if perr != nil {
				return fmt.Errorf("encode parent directory %q: %w", cur, perr)
			}
			if cerr := windows.CreateDirectory(p16, sa); cerr != nil && !errors.Is(cerr, windows.ERROR_ALREADY_EXISTS) {
				return fmt.Errorf("create parent directory %q: %w", cur, cerr)
			}
			h, err = openDirHandleNoFollow(cur, windows.FILE_READ_ATTRIBUTES)
			if err != nil {
				return fmt.Errorf("reopen created parent directory %q: %w", cur, err)
			}
		}
		verr := verifyDirHandleNoReparse(h, cur)
		_ = windows.CloseHandle(h)
		if verr != nil {
			return verr
		}
	}
	return nil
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

	userInfo, err := currentWindowsUserInfo()
	if err != nil {
		return err
	}

	sddl := formatOwnerDirSDDL(userInfo.userSIDStr, userInfo.ownerSIDStr)
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("parse directory SDDL: %w", err)
	}
	sa := &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: sd,
	}

	if err := walkAndEnsureWindowsParents(dir, sa); err != nil {
		return err
	}

	const dirAccess = windows.FILE_READ_ATTRIBUTES | windows.READ_CONTROL | windows.WRITE_DAC
	h, err := openDirHandleNoFollow(dir, dirAccess)
	if err != nil {
		if !errors.Is(err, windows.ERROR_FILE_NOT_FOUND) && !errors.Is(err, windows.ERROR_PATH_NOT_FOUND) {
			return fmt.Errorf("open private directory %q: %w", dir, err)
		}
		p16, perr := windows.UTF16PtrFromString(dir)
		if perr != nil {
			return fmt.Errorf("encode directory path %q: %w", dir, perr)
		}
		if cerr := windows.CreateDirectory(p16, sa); cerr != nil && !errors.Is(cerr, windows.ERROR_ALREADY_EXISTS) {
			return fmt.Errorf("create private directory %q: %w", dir, cerr)
		}
		h, err = openDirHandleNoFollow(dir, dirAccess)
		if err != nil {
			return fmt.Errorf("open created private directory %q: %w", dir, err)
		}
	}
	defer windows.CloseHandle(h)

	if err := verifyDirHandleNoReparse(h, dir); err != nil {
		return err
	}

	existingSD, err := windows.GetSecurityInfo(
		h,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION,
	)
	if err != nil {
		return fmt.Errorf("query directory owner for %q: %w", dir, err)
	}
	existingOwner, _, err := existingSD.Owner()
	if err != nil {
		return fmt.Errorf("extract directory owner for %q: %w", dir, err)
	}
	if !isCurrentTokenOwner(existingOwner, userInfo) {
		return fmt.Errorf("directory %q is not owned by current user", dir)
	}

	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("extract DACL from SDDL: %w", err)
	}
	if err := windows.SetSecurityInfo(
		h,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	); err != nil {
		return fmt.Errorf("apply protected DACL to %q: %w", dir, err)
	}

	return nil
}

func openNoFollowFile(path string, flags int, _ os.FileMode) (*os.File, error) {
	p16, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}

	var access uint32 = windows.FILE_READ_ATTRIBUTES | windows.READ_CONTROL | windows.SYNCHRONIZE
	switch flags & (os.O_RDONLY | os.O_WRONLY | os.O_RDWR) {
	case os.O_RDONLY:
		access |= windows.GENERIC_READ
	case os.O_WRONLY:
		if flags&os.O_APPEND != 0 {
			access |= windows.FILE_APPEND_DATA | windows.FILE_WRITE_ATTRIBUTES
		} else {
			access |= windows.GENERIC_WRITE
		}
	case os.O_RDWR:
		access |= windows.GENERIC_READ | windows.GENERIC_WRITE
	default:
		access |= windows.GENERIC_READ
	}

	var createmode uint32
	switch {
	case flags&(os.O_CREATE|os.O_EXCL) == os.O_CREATE|os.O_EXCL:
		createmode = windows.CREATE_NEW
	case flags&(os.O_CREATE|os.O_TRUNC) == os.O_CREATE|os.O_TRUNC:
		createmode = windows.CREATE_ALWAYS
	case flags&os.O_CREATE != 0:
		createmode = windows.OPEN_ALWAYS
	case flags&os.O_TRUNC != 0:
		createmode = windows.TRUNCATE_EXISTING
	default:
		createmode = windows.OPEN_EXISTING
	}

	const shareAll = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE
	const fileFlags = windows.FILE_ATTRIBUTE_NORMAL | windows.FILE_FLAG_OPEN_REPARSE_POINT

	h, err := windows.CreateFile(p16, access, shareAll, nil, createmode, fileFlags, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}

	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("GetFileInformationByHandle %q: %w", path, err)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("refusing symlink or reparse point file %q", path)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("refusing directory %q where regular file expected", path)
	}

	return os.NewFile(uintptr(h), path), nil
}

func verifyPrivateRegularFile(f *os.File, path string) (os.FileInfo, error) {
	fi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("fstat %q: %w", path, err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("file %q is not a regular file", path)
	}
	userInfo, err := currentWindowsUserInfo()
	if err != nil {
		return nil, err
	}
	h := windows.Handle(f.Fd())
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		return nil, fmt.Errorf("GetFileInformationByHandle %q: %w", path, err)
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return nil, fmt.Errorf("refusing symlink or reparse point file %q", path)
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return nil, fmt.Errorf("GetSecurityInfo %q: %w", path, err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return nil, fmt.Errorf("extract file owner %q: %w", path, err)
	}
	if !isCurrentTokenOwner(owner, userInfo) {
		return nil, fmt.Errorf("file %q is not owned by current user", path)
	}
	return fi, nil
}

func syncDirPlatform(_ string) {}
