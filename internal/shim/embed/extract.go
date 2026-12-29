package embed

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/gosuda/cohotfs/internal/store"
)

const (
	// EnvShimBin overrides embedded shim lookup in local development builds
	// compiled without the embed_shim build tag.
	EnvShimBin = "COHOTFS_SHIM_BIN"

	// MaxShimBinaryBytes bounds cohotfs-shim binary reads.
	MaxShimBinaryBytes int64 = 64 << 20

	elf64HeaderSize = 64
	elfClass64      = 2
	elfData2LSB     = 1
	elfMachineAMD64 = 62
	elfMachineARM64 = 183
)

// Test seams for unit testing embedded and sibling binary fallback behavior.
var (
	embeddedBinaryFunc = EmbeddedBinary
	executablePathFunc = os.Executable
)

// ExtractShim ensures the immutable versioned cohotfs-shim binary exists at
// <shimsDir>/cohotfs-shim-<version>-<goarch>-<sha256[:12]> (omitting the digest
// suffix only if source bytes are unavailable) with mode 0755 and returns its
// path.
//
// If the target path already exists, ExtractShim verifies it is a non-symlink
// regular file owned by the current user with safe world-executable mode
// (0555 bits set, 0022 bits clear on Unix), a valid Linux ELF64 header
// matching goarch, and a matching full SHA-256 digest when source bytes are
// available. New extractions publish via os.Link (never replacing an existing
// inode via os.Rename) so running Linux Landlock sandboxes remain intact.
func ExtractShim(shimsDir, version, goarch string) (string, error) {
	if strings.TrimSpace(shimsDir) == "" {
		return "", errors.New("shims directory must not be empty")
	}
	if err := validateVersionToken(version); err != nil {
		return "", err
	}
	if goarch == "" {
		goarch = runtime.GOARCH
	}
	if _, err := expectedELFMachine(goarch); err != nil {
		return "", err
	}

	shimsDir = filepath.Clean(shimsDir)
	if err := store.EnsurePrivateDir(shimsDir); err != nil {
		return "", fmt.Errorf("ensure shims dir %q: %w", shimsDir, err)
	}

	srcBytes, hasSrc, err := resolveExpectedShimBytes(goarch)
	if err != nil {
		return "", err
	}

	var (
		expectedHash *[sha256.Size]byte
		digestPrefix string
	)
	if hasSrc {
		sum := sha256.Sum256(srcBytes)
		expectedHash = &sum
		digestPrefix = hex.EncodeToString(sum[:6])
	}

	dstPath := (&store.Paths{ShimsDir: shimsDir}).ShimBinaryPath(version, goarch, digestPrefix)
	if err := verifyExistingShim(dstPath, goarch, expectedHash); err == nil {
		return dstPath, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}

	if !hasSrc {
		return "", fmt.Errorf(
			"embedded cohotfs-shim binary for linux/%s is unavailable (built without -tags embed_shim); set %s or place cohotfs-shim next to the cohotfs binary",
			goarch, EnvShimBin,
		)
	}

	existed, err := publishImmutableShim(shimsDir, dstPath, srcBytes)
	if err != nil {
		return "", err
	}
	if existed {
		if err := verifyExistingShim(dstPath, goarch, expectedHash); err != nil {
			return "", err
		}
	}
	return dstPath, nil
}

func verifyExistingShim(path, goarch string, expectedHash *[sha256.Size]byte) error {
	data, err := openAndVerifyExistingShim(path, MaxShimBinaryBytes)
	if err != nil {
		return err
	}
	if err := validateLinuxELF64(data, goarch); err != nil {
		return fmt.Errorf("immutable shim %q invalid ELF64: %w", path, err)
	}
	if expectedHash != nil {
		actual := sha256.Sum256(data)
		if actual != *expectedHash {
			return fmt.Errorf("immutable shim %q SHA-256 digest mismatch (possible tampering or version collision)", path)
		}
	}
	return nil
}

// publishImmutableShim writes data to a temporary file inside shimsDir with
// mode 0755, fsyncs and closes it, and publishes it at dstPath using os.Link
// so an existing immutable inode is never replaced. If dstPath already exists
// (race), existed=true is returned so the caller re-verifies dstPath.
func publishImmutableShim(shimsDir, dstPath string, data []byte) (existed bool, err error) {
	tmp, err := os.CreateTemp(shimsDir, "."+filepath.Base(dstPath)+".tmp-*")
	if err != nil {
		return false, fmt.Errorf("create temp shim for %q: %w", dstPath, err)
	}
	tmpName := tmp.Name()
	closed := false
	defer func() {
		if !closed {
			_ = tmp.Close()
		}
		if tmpName != "" {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		return false, fmt.Errorf("write temp shim for %q: %w", dstPath, err)
	}
	if err := tmp.Chmod(0o755); err != nil {
		return false, fmt.Errorf("chmod temp shim for %q: %w", dstPath, err)
	}
	if err := tmp.Sync(); err != nil {
		return false, fmt.Errorf("sync temp shim for %q: %w", dstPath, err)
	}
	if err := tmp.Close(); err != nil {
		closed = true
		return false, fmt.Errorf("close temp shim for %q: %w", dstPath, err)
	}
	closed = true

	linkErr := os.Link(tmpName, dstPath)
	if linkErr == nil {
		_ = os.Remove(tmpName)
		tmpName = ""
		syncDir(shimsDir)
		return false, nil
	}
	if errors.Is(linkErr, os.ErrExist) {
		return true, nil
	}
	if !isLinkUnsupported(linkErr) {
		return false, fmt.Errorf("link immutable shim %q: %w", dstPath, linkErr)
	}

	// Filesystem does not support hard links: fall back to exclusive O_CREATE|O_EXCL
	// creation without ever overwriting an existing inode.
	_ = os.Remove(tmpName)
	tmpName = ""
	return publishExclusiveFallback(shimsDir, dstPath, data)
}

func publishExclusiveFallback(shimsDir, dstPath string, data []byte) (existed bool, err error) {
	lock, err := store.AcquireFileLock(filepath.Join(shimsDir, ".lock"))
	if err != nil {
		return false, fmt.Errorf("lock shim dir %q: %w", shimsDir, err)
	}
	defer func() { _ = lock.Release() }()

	f, err := os.OpenFile(dstPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return true, nil
		}
		return false, fmt.Errorf("create immutable shim %q exclusively: %w", dstPath, err)
	}

	succeeded := false
	defer func() {
		if !succeeded {
			_ = f.Close()
			_ = os.Remove(dstPath)
		}
	}()

	if _, err := f.Write(data); err != nil {
		return false, fmt.Errorf("write immutable shim %q: %w", dstPath, err)
	}
	if err := f.Chmod(0o755); err != nil {
		return false, fmt.Errorf("chmod immutable shim %q: %w", dstPath, err)
	}
	if err := f.Sync(); err != nil {
		return false, fmt.Errorf("sync immutable shim %q: %w", dstPath, err)
	}
	if err := f.Close(); err != nil {
		return false, fmt.Errorf("close immutable shim %q: %w", dstPath, err)
	}
	succeeded = true
	syncDir(shimsDir)
	return false, nil
}

func resolveExpectedShimBytes(goarch string) ([]byte, bool, error) {
	if data, ok := embeddedBinaryFunc(goarch); ok && len(data) > 0 {
		if err := validateLinuxELF64(data, goarch); err != nil {
			return nil, false, fmt.Errorf("embedded cohotfs-shim for linux/%s invalid ELF64: %w", goarch, err)
		}
		return data, true, nil
	}

	if envPath := strings.TrimSpace(os.Getenv(EnvShimBin)); envPath != "" {
		data, err := readShimCandidate(envPath, goarch)
		if err != nil {
			return nil, false, fmt.Errorf("load %s=%q: %w", EnvShimBin, envPath, err)
		}
		return data, true, nil
	}

	if exePath, err := executablePathFunc(); err == nil && exePath != "" {
		exeDir := filepath.Dir(exePath)
		candidates := []string{
			filepath.Join(exeDir, "cohotfs-shim-linux-"+goarch),
			filepath.Join(exeDir, "cohotfs-shim"),
		}
		for _, cand := range candidates {
			data, err := readShimCandidate(cand, goarch)
			if err == nil {
				return data, true, nil
			}
			if !errors.Is(err, os.ErrNotExist) {
				return nil, false, fmt.Errorf("load sibling shim %q: %w", cand, err)
			}
		}
	}

	return nil, false, nil
}

func readShimCandidate(path, goarch string) ([]byte, error) {
	data, err := store.ReadFileNoFollow(path, MaxShimBinaryBytes)
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("shim candidate %q is empty", path)
	}
	if err := validateLinuxELF64(data, goarch); err != nil {
		return nil, fmt.Errorf("shim candidate %q invalid ELF64: %w", path, err)
	}
	return data, nil
}

func expectedELFMachine(goarch string) (uint16, error) {
	switch goarch {
	case "amd64":
		return elfMachineAMD64, nil
	case "arm64":
		return elfMachineARM64, nil
	default:
		return 0, fmt.Errorf("unsupported shim architecture %q (want amd64 or arm64)", goarch)
	}
}

func validateLinuxELF64(data []byte, goarch string) error {
	wantMachine, err := expectedELFMachine(goarch)
	if err != nil {
		return err
	}
	if len(data) < elf64HeaderSize {
		return fmt.Errorf("binary too small (%d < %d bytes)", len(data), elf64HeaderSize)
	}
	if data[0] != 0x7f || data[1] != 'E' || data[2] != 'L' || data[3] != 'F' {
		return errors.New("missing ELF magic header")
	}
	if data[4] != elfClass64 {
		return fmt.Errorf("unexpected ELF class %d (want ELFCLASS64=%d)", data[4], elfClass64)
	}
	if data[5] != elfData2LSB {
		return fmt.Errorf("unexpected ELF byte order %d (want ELFDATA2LSB=%d)", data[5], elfData2LSB)
	}
	gotMachine := binary.LittleEndian.Uint16(data[18:20])
	if gotMachine != wantMachine {
		return fmt.Errorf("unexpected ELF e_machine %d for linux/%s (want %d)", gotMachine, goarch, wantMachine)
	}
	return nil
}

func validateVersionToken(version string) error {
	if version == "" {
		return errors.New("shim version must not be empty")
	}
	if len(version) > 128 {
		return fmt.Errorf("shim version %q exceeds maximum length", version)
	}
	if version == "." || version == ".." {
		return fmt.Errorf("invalid shim version %q", version)
	}
	for i := 0; i < len(version); i++ {
		c := version[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		isAllowedPunct := c == '.' || c == '_' || c == '+' || c == '-'
		if !isAlpha && !isDigit && !isAllowedPunct {
			return fmt.Errorf("invalid character in shim version %q", version)
		}
	}
	return nil
}
