package embed

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func shimDigestPrefix(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:6])
}

func makeSyntheticELF64(goarch string, payload []byte) []byte {
	hdr := make([]byte, elf64HeaderSize)
	hdr[0] = 0x7f
	hdr[1] = 'E'
	hdr[2] = 'L'
	hdr[3] = 'F'
	hdr[4] = elfClass64
	hdr[5] = elfData2LSB
	hdr[6] = 1 // EV_CURRENT
	hdr[7] = 0 // ELFOSABI_NONE
	binary.LittleEndian.PutUint16(hdr[16:18], 2) // ET_EXEC
	switch goarch {
	case "amd64":
		binary.LittleEndian.PutUint16(hdr[18:20], elfMachineAMD64)
	case "arm64":
		binary.LittleEndian.PutUint16(hdr[18:20], elfMachineARM64)
	}
	binary.LittleEndian.PutUint32(hdr[20:24], 1) // EV_CURRENT
	binary.LittleEndian.PutUint16(hdr[52:54], elf64HeaderSize)
	return append(hdr, payload...)
}

func TestExtractShimEmbeddedImmutableAndTamperRejection(t *testing.T) {
	origEmbed := embeddedBinaryFunc
	origExe := executablePathFunc
	t.Cleanup(func() {
		embeddedBinaryFunc = origEmbed
		executablePathFunc = origExe
	})

	fakeBin := makeSyntheticELF64("amd64", []byte("cohotfs-shim-v0.2.0"))
	embeddedBinaryFunc = func(goarch string) ([]byte, bool) {
		if goarch == "amd64" {
			return fakeBin, true
		}
		return nil, false
	}

	shimsDir := filepath.Join(t.TempDir(), "shims")
	dstPath, err := ExtractShim(shimsDir, "v0.2.0", "amd64")
	if err != nil {
		t.Fatalf("ExtractShim failed: %v", err)
	}
	wantDigest := shimDigestPrefix(fakeBin)
	wantPath := filepath.Join(shimsDir, "cohotfs-shim-v0.2.0-amd64-"+wantDigest)
	if dstPath != wantPath {
		t.Fatalf("ExtractShim path = %q, want %q", dstPath, wantPath)
	}

	gotBytes, err := os.ReadFile(dstPath)
	if err != nil {
		t.Fatalf("read extracted shim: %v", err)
	}
	if !bytes.Equal(gotBytes, fakeBin) {
		t.Fatalf("extracted bytes mismatch")
	}
	fiBefore, err := os.Lstat(dstPath)
	if err != nil {
		t.Fatalf("lstat extracted shim: %v", err)
	}
	if runtime.GOOS != "windows" && fiBefore.Mode().Perm() != 0o755 {
		t.Fatalf("extracted shim mode = %#o, want 0755", fiBefore.Mode().Perm())
	}

	// Calling ExtractShim again with identical embedded bytes must keep the
	// exact same inode without replacing the file.
	dstPathAgain, err := ExtractShim(shimsDir, "v0.2.0", "amd64")
	if err != nil {
		t.Fatalf("second ExtractShim failed: %v", err)
	}
	if dstPathAgain != dstPath {
		t.Fatalf("second path = %q, want %q", dstPathAgain, dstPath)
	}
	fiAfter, err := os.Lstat(dstPath)
	if err != nil {
		t.Fatalf("lstat after second ExtractShim: %v", err)
	}
	if !os.SameFile(fiBefore, fiAfter) {
		t.Fatalf("immutable shim inode changed on second ExtractShim call")
	}

	// Distinct embedded bytes with the same version token (e.g. dev builds)
	// receive a distinct digest-scoped path without colliding or mutating the
	// existing immutable inode.
	otherBin := makeSyntheticELF64("amd64", []byte("different-payload-distinct-digest"))
	embeddedBinaryFunc = func(goarch string) ([]byte, bool) {
		if goarch == "amd64" {
			return otherBin, true
		}
		return nil, false
	}
	dstPathOther, err := ExtractShim(shimsDir, "v0.2.0", "amd64")
	if err != nil {
		t.Fatalf("ExtractShim with distinct payload failed: %v", err)
	}
	if dstPathOther == dstPath {
		t.Fatalf("distinct payload collided on path %q", dstPath)
	}

	// A tampered file pre-existing at the exact digest-scoped path must fail
	// closed with SHA-256 mismatch and leave the existing inode untouched.
	embeddedBinaryFunc = func(goarch string) ([]byte, bool) {
		if goarch == "amd64" {
			return fakeBin, true
		}
		return nil, false
	}
	tamperPath := filepath.Join(shimsDir, "cohotfs-shim-v0.2.1-amd64-"+wantDigest)
	if err := os.WriteFile(tamperPath, otherBin, 0o755); err != nil {
		t.Fatalf("write tampered shim: %v", err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(tamperPath, 0o755); err != nil {
			t.Fatalf("chmod tampered shim: %v", err)
		}
	}
	fiTamperBefore, err := os.Lstat(tamperPath)
	if err != nil {
		t.Fatalf("lstat tampered shim: %v", err)
	}
	if _, err := ExtractShim(shimsDir, "v0.2.1", "amd64"); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("expected SHA-256 digest mismatch rejection, got %v", err)
	}
	fiTamperAfter, err := os.Lstat(tamperPath)
	if err != nil {
		t.Fatalf("lstat after tamper check: %v", err)
	}
	if !os.SameFile(fiTamperBefore, fiTamperAfter) {
		t.Fatalf("failed tamper check must not replace existing inode")
	}
}

func TestExtractShimConcurrentInodePreservation(t *testing.T) {
	origEmbed := embeddedBinaryFunc
	t.Cleanup(func() {
		embeddedBinaryFunc = origEmbed
	})

	fakeBin := makeSyntheticELF64("amd64", []byte("concurrent-shim-payload"))
	embeddedBinaryFunc = func(goarch string) ([]byte, bool) {
		if goarch == "amd64" {
			return fakeBin, true
		}
		return nil, false
	}

	shimsDir := filepath.Join(t.TempDir(), "shims-concurrent")
	const workers = 12

	start := make(chan struct{})
	paths := make([]string, workers)
	errs := make([]error, workers)
	infos := make([]os.FileInfo, workers)

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			p, err := ExtractShim(shimsDir, "v0.4.0", "amd64")
			paths[idx] = p
			errs[idx] = err
			if err == nil {
				infos[idx], _ = os.Lstat(p)
			}
		}(i)
	}
	close(start)
	wg.Wait()

	for i := 0; i < workers; i++ {
		if errs[i] != nil {
			t.Fatalf("worker %d ExtractShim failed: %v", i, errs[i])
		}
		if paths[i] != paths[0] {
			t.Fatalf("worker %d path %q != %q", i, paths[i], paths[0])
		}
		if infos[i] == nil || !os.SameFile(infos[0], infos[i]) {
			t.Fatalf("worker %d observed different inode than worker 0", i)
		}
	}

	got, err := os.ReadFile(paths[0])
	if err != nil {
		t.Fatalf("read concurrently extracted shim: %v", err)
	}
	if !bytes.Equal(got, fakeBin) {
		t.Fatalf("concurrently extracted shim contents mismatch")
	}
}

func TestExtractShimWrongArchAndELFValidation(t *testing.T) {
	origEmbed := embeddedBinaryFunc
	origExe := executablePathFunc
	t.Cleanup(func() {
		embeddedBinaryFunc = origEmbed
		executablePathFunc = origExe
	})

	tmp := t.TempDir()
	shimsDir := filepath.Join(tmp, "shims-elf")

	// 1. Embedded arm64 binary supplied for amd64 must fail before writing dst.
	embeddedBinaryFunc = func(string) ([]byte, bool) {
		return makeSyntheticELF64("arm64", []byte("wrong-arch")), true
	}
	if _, err := ExtractShim(shimsDir, "v0.5.0", "amd64"); err == nil {
		t.Fatalf("expected wrong-arch ELF rejection for embedded binary")
	}
	if entries, rerr := os.ReadDir(shimsDir); rerr == nil && len(entries) != 0 {
		t.Fatalf("wrong-arch embedded binary must not create immutable dst file, found %v", entries)
	}

	// 2. Non-ELF / ELF32 / big-endian ELF64 candidates rejected before writing.
	badSamples := []struct {
		name string
		data []byte
	}{
		{"too_small", []byte("\x7fELFshort")},
		{"non_elf", bytes.Repeat([]byte("A"), 128)},
		{
			"elf32",
			func() []byte {
				b := makeSyntheticELF64("amd64", nil)
				b[4] = 1 // ELFCLASS32
				return b
			}(),
		},
		{
			"big_endian",
			func() []byte {
				b := makeSyntheticELF64("amd64", nil)
				b[5] = 2 // ELFDATA2MSB
				return b
			}(),
		},
		{"wrong_machine", makeSyntheticELF64("amd64", nil)},
	}

	embeddedBinaryFunc = func(string) ([]byte, bool) { return nil, false }
	for _, tc := range badSamples {
		t.Run(tc.name, func(t *testing.T) {
			candPath := filepath.Join(tmp, "bad-"+tc.name)
			if err := os.WriteFile(candPath, tc.data, 0o755); err != nil {
				t.Fatalf("write candidate: %v", err)
			}
			t.Setenv(EnvShimBin, candPath)
			if _, err := ExtractShim(shimsDir, "v0.5.1-"+tc.name, "arm64"); err == nil {
				t.Fatalf("expected ELF validation failure for %s", tc.name)
			}
			if entries, rerr := os.ReadDir(shimsDir); rerr == nil && len(entries) != 0 {
				t.Fatalf("invalid ELF candidate %s must not write any files into %q", tc.name, shimsDir)
			}
		})
	}
}

func TestExtractShimFallbacksAndSymlinkCandidateRefusal(t *testing.T) {
	origEmbed := embeddedBinaryFunc
	origExe := executablePathFunc
	t.Cleanup(func() {
		embeddedBinaryFunc = origEmbed
		executablePathFunc = origExe
	})

	embeddedBinaryFunc = func(string) ([]byte, bool) {
		return nil, false
	}

	tmp := t.TempDir()

	// 1. COHOTFS_SHIM_BIN env fallback with valid arm64 ELF64.
	envBinPath := filepath.Join(tmp, "custom-shim")
	envBinBytes := makeSyntheticELF64("arm64", []byte("env-shim-bytes"))
	if err := os.WriteFile(envBinPath, envBinBytes, 0o755); err != nil {
		t.Fatalf("write env shim: %v", err)
	}
	t.Setenv(EnvShimBin, envBinPath)

	shimsDir := filepath.Join(tmp, "shims-env")
	dst, err := ExtractShim(shimsDir, "v0.3.0", "arm64")
	if err != nil {
		t.Fatalf("ExtractShim via env failed: %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatalf("read env-extracted shim: %v", err)
	}
	if !bytes.Equal(got, envBinBytes) {
		t.Fatalf("env fallback content mismatch")
	}

	// 2. COHOTFS_SHIM_BIN symlink must be refused via ReadFileNoFollow.
	if runtime.GOOS != "windows" {
		linkCand := filepath.Join(tmp, "symlink-shim")
		if err := os.Symlink(envBinPath, linkCand); err != nil {
			t.Fatalf("symlink candidate: %v", err)
		}
		t.Setenv(EnvShimBin, linkCand)
		if _, err := ExtractShim(filepath.Join(tmp, "shims-link"), "v0.3.9", "arm64"); err == nil {
			t.Fatalf("expected symlink refusal for COHOTFS_SHIM_BIN")
		}
	}

	// 3. Sibling binary fallback next to os.Executable().
	t.Setenv(EnvShimBin, "")
	exeDir := filepath.Join(tmp, "bin")
	if err := os.MkdirAll(exeDir, 0o755); err != nil {
		t.Fatalf("mkdir exeDir: %v", err)
	}
	siblingBytes := makeSyntheticELF64("amd64", []byte("sibling-shim-bytes"))
	if err := os.WriteFile(filepath.Join(exeDir, "cohotfs-shim"), siblingBytes, 0o755); err != nil {
		t.Fatalf("write sibling shim: %v", err)
	}
	executablePathFunc = func() (string, error) {
		return filepath.Join(exeDir, "cohotfs"), nil
	}

	shimsDirSibling := filepath.Join(tmp, "shims-sibling")
	dst, err = ExtractShim(shimsDirSibling, "v0.3.1", "amd64")
	if err != nil {
		t.Fatalf("ExtractShim via sibling failed: %v", err)
	}
	got, err = os.ReadFile(dst)
	if err != nil {
		t.Fatalf("read sibling-extracted shim: %v", err)
	}
	if !bytes.Equal(got, siblingBytes) {
		t.Fatalf("sibling fallback content mismatch")
	}

	// 4. Failure when no embedded, env, or sibling binary exists.
	emptyExeDir := filepath.Join(tmp, "empty-bin")
	if err := os.MkdirAll(emptyExeDir, 0o755); err != nil {
		t.Fatalf("mkdir emptyExeDir: %v", err)
	}
	executablePathFunc = func() (string, error) {
		return filepath.Join(emptyExeDir, "cohotfs"), nil
	}
	_, err = ExtractShim(filepath.Join(tmp, "shims-none"), "v0.3.2", "amd64")
	if err == nil || !strings.Contains(err.Error(), EnvShimBin) {
		t.Fatalf("expected clear error mentioning %s, got %v", EnvShimBin, err)
	}
}

func TestExtractShimSecurityAndValidation(t *testing.T) {
	origEmbed := embeddedBinaryFunc
	t.Cleanup(func() {
		embeddedBinaryFunc = origEmbed
	})
	validAMD64 := makeSyntheticELF64("amd64", []byte("valid-security-test"))
	embeddedBinaryFunc = func(string) ([]byte, bool) {
		return validAMD64, true
	}

	tmp := t.TempDir()
	shimsDir := filepath.Join(tmp, "shims")
	if err := os.MkdirAll(shimsDir, 0o700); err != nil {
		t.Fatalf("mkdir shims: %v", err)
	}

	// Invalid arguments.
	if _, err := ExtractShim("", "v1.0.0", "amd64"); err == nil {
		t.Fatalf("expected error for empty shimsDir")
	}
	for _, badVer := range []string{"", ".", "..", "../escape", "a/b", "v1 0"} {
		if _, err := ExtractShim(shimsDir, badVer, "amd64"); err == nil {
			t.Fatalf("expected error for invalid version %q", badVer)
		}
	}
	if _, err := ExtractShim(shimsDir, "v1.0.0", "386"); err == nil {
		t.Fatalf("expected error for unsupported goarch")
	}

	// Refusal of existing symlink, bad permissions (0644, 0700, 0775), and empty file.
	validDigest := shimDigestPrefix(validAMD64)
	if runtime.GOOS != "windows" {
		target := filepath.Join(tmp, "real-file")
		if err := os.WriteFile(target, validAMD64, 0o755); err != nil {
			t.Fatalf("write target: %v", err)
		}
		symlinkDst := filepath.Join(shimsDir, "cohotfs-shim-v1.0.0-amd64-"+validDigest)
		if err := os.Symlink(target, symlinkDst); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		if _, err := ExtractShim(shimsDir, "v1.0.0", "amd64"); err == nil {
			t.Fatalf("expected refusal for symlink at immutable shim path")
		}

		badModes := []struct {
			ver  string
			mode os.FileMode
		}{
			{"v1.0.1", 0o644}, // missing exec bits
			{"v1.0.2", 0o700}, // missing group/world read+exec (guest UID 1000 cannot execute)
			{"v1.0.3", 0o775}, // group writable forbidden
			{"v1.0.4", 0o777}, // world writable forbidden
		}
		for _, tc := range badModes {
			dst := filepath.Join(shimsDir, "cohotfs-shim-"+tc.ver+"-amd64-"+validDigest)
			if err := os.WriteFile(dst, validAMD64, tc.mode); err != nil {
				t.Fatalf("write %s: %v", tc.ver, err)
			}
			if err := os.Chmod(dst, tc.mode); err != nil {
				t.Fatalf("chmod %s: %v", tc.ver, err)
			}
			if _, err := ExtractShim(shimsDir, tc.ver, "amd64"); err == nil {
				t.Fatalf("expected refusal for mode %#o at immutable shim path", tc.mode)
			}
		}
	}

	emptyDst := filepath.Join(shimsDir, "cohotfs-shim-v1.0.9-amd64-"+validDigest)
	if err := os.WriteFile(emptyDst, nil, 0o755); err != nil {
		t.Fatalf("write empty file: %v", err)
	}
	if _, err := ExtractShim(shimsDir, "v1.0.9", "amd64"); err == nil {
		t.Fatalf("expected refusal for empty file at immutable shim path")
	}
}
