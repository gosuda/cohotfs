package store

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gosuda/cohotfs/internal/policy"
)

func shortRuntimeBase(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		return t.TempDir()
	}
	dir, err := os.MkdirTemp("/tmp", "ch-t-")
	if err != nil {
		t.Fatalf("create short temp dir: %v", err)
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(dir)
	})
	return dir
}

func TestFormatOwnerSDDL(t *testing.T) {
	tests := []struct {
		name     string
		userSID  string
		ownerSID string
		wantDir  string
		wantPipe string
	}{
		{
			name:     "standard_user",
			userSID:  "S-1-5-21-100-200-300-1001",
			ownerSID: "S-1-5-21-100-200-300-1001",
			wantDir:  "O:S-1-5-21-100-200-300-1001D:P(A;OICI;GA;;;S-1-5-21-100-200-300-1001)(A;OICI;GA;;;SY)",
			wantPipe: "O:S-1-5-21-100-200-300-1001D:P(A;;GA;;;S-1-5-21-100-200-300-1001)(A;;GA;;;SY)",
		},
		{
			name:     "local_system_dedup",
			userSID:  "S-1-5-18",
			ownerSID: "S-1-5-18",
			wantDir:  "O:S-1-5-18D:P(A;OICI;GA;;;S-1-5-18)",
			wantPipe: "O:S-1-5-18D:P(A;;GA;;;S-1-5-18)",
		},
		{
			name:     "elevated_distinct_token_owner",
			userSID:  "S-1-5-21-100-200-300-1001",
			ownerSID: "S-1-5-32-544",
			wantDir:  "O:S-1-5-32-544D:P(A;OICI;GA;;;S-1-5-21-100-200-300-1001)(A;OICI;GA;;;S-1-5-32-544)(A;OICI;GA;;;SY)",
			wantPipe: "O:S-1-5-32-544D:P(A;;GA;;;S-1-5-21-100-200-300-1001)(A;;GA;;;S-1-5-32-544)(A;;GA;;;SY)",
		},
		{
			name:     "system_user_with_admin_owner_dedup",
			userSID:  "S-1-5-18",
			ownerSID: "S-1-5-32-544",
			wantDir:  "O:S-1-5-32-544D:P(A;OICI;GA;;;S-1-5-18)(A;OICI;GA;;;S-1-5-32-544)",
			wantPipe: "O:S-1-5-32-544D:P(A;;GA;;;S-1-5-18)(A;;GA;;;S-1-5-32-544)",
		},
		{
			name:     "empty_owner_falls_back_to_user",
			userSID:  "S-1-5-21-100-200-300-1002",
			ownerSID: "",
			wantDir:  "O:S-1-5-21-100-200-300-1002D:P(A;OICI;GA;;;S-1-5-21-100-200-300-1002)(A;OICI;GA;;;SY)",
			wantPipe: "O:S-1-5-21-100-200-300-1002D:P(A;;GA;;;S-1-5-21-100-200-300-1002)(A;;GA;;;SY)",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := formatOwnerDirSDDL(tc.userSID, tc.ownerSID); got != tc.wantDir {
				t.Errorf("formatOwnerDirSDDL(%q, %q) = %q, want %q", tc.userSID, tc.ownerSID, got, tc.wantDir)
			}
			if got := formatOwnerPipeSDDL(tc.userSID, tc.ownerSID); got != tc.wantPipe {
				t.Errorf("formatOwnerPipeSDDL(%q, %q) = %q, want %q", tc.userSID, tc.ownerSID, got, tc.wantPipe)
			}
		})
	}
}

func TestValidateWSID(t *testing.T) {
	valid := []string{
		"k7m2p9q4r8x1",
		"000000000000",
		"zzzzzzzzzzzz",
		"bcdefghijk23",
	}
	for _, id := range valid {
		if err := ValidateWSID(id); err != nil {
			t.Errorf("ValidateWSID(%q) unexpected error: %v", id, err)
		}
	}

	invalid := []string{
		"",
		"k7m2p9q4r8x",
		"k7m2p9q4r8x12",
		"K7m2p9q4r8x1",
		"k7m2p9q4-8x1",
		"k7m2p9q4_8x1",
		"k7m2p9/4r8x1",
		"../etcpasswd",
		"..k7m2p9q4r8",
		"k7m2p9\x004r8x1",
		"k7m2p9 4r8x1",
		"k7m2p9q4r8\u00e9",
	}
	for _, id := range invalid {
		if err := ValidateWSID(id); err == nil {
			t.Errorf("ValidateWSID(%q) succeeded, expected error", id)
		}
	}
}

func TestGenerateWSID(t *testing.T) {
	seen := make(map[string]struct{}, 200)
	for i := 0; i < 200; i++ {
		id, err := GenerateWSID()
		if err != nil {
			t.Fatalf("GenerateWSID() error: %v", err)
		}
		if err := ValidateWSID(id); err != nil {
			t.Fatalf("generated invalid id %q: %v", id, err)
		}
		if _, dup := seen[id]; dup {
			t.Fatalf("duplicate generated id %q", id)
		}
		seen[id] = struct{}{}
	}
}

func TestWriteFileAtomicAndJSON(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "sub", "data.txt")

	if err := WriteFileAtomic(target, []byte("first"), 0o600); err != nil {
		t.Fatalf("WriteFileAtomic initial: %v", err)
	}
	got, err := ReadFileNoFollow(target, 1024)
	if err != nil {
		t.Fatalf("ReadFileNoFollow initial: %v", err)
	}
	if string(got) != "first" {
		t.Fatalf("got %q, want %q", string(got), "first")
	}
	if _, err := ReadFileNoFollow(target, 3); err == nil {
		t.Fatalf("ReadFileNoFollow expected size limit error")
	}
	if _, err := ReadFileNoFollow(filepath.Dir(target), 1024); err == nil {
		t.Fatalf("ReadFileNoFollow must refuse directory")
	}

	if err := WriteFileAtomic(target, []byte("second-version"), 0o600); err != nil {
		t.Fatalf("WriteFileAtomic overwrite: %v", err)
	}
	got, err = os.ReadFile(target)
	if err != nil {
		t.Fatalf("read overwrite: %v", err)
	}
	if string(got) != "second-version" {
		t.Fatalf("got %q, want %q", string(got), "second-version")
	}

	if runtime.GOOS != "windows" {
		fi, err := os.Stat(target)
		if err != nil {
			t.Fatalf("stat target: %v", err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("perm = %04o, want 0600", fi.Mode().Perm())
		}

		// Symlinks (live and dangling) must fail closed and NOT report os.ErrNotExist.
		liveLink := filepath.Join(dir, "live-link.txt")
		if err := os.Symlink(target, liveLink); err != nil {
			t.Fatalf("symlink live: %v", err)
		}
		if _, err := ReadFileNoFollow(liveLink, 1024); err == nil || errors.Is(err, os.ErrNotExist) {
			t.Fatalf("ReadFileNoFollow(liveLink) = %v, want non-ErrNotExist error", err)
		}

		danglingLink := filepath.Join(dir, "dangling-link.txt")
		if err := os.Symlink(filepath.Join(dir, "does-not-exist"), danglingLink); err != nil {
			t.Fatalf("symlink dangling: %v", err)
		}
		if _, err := ReadFileNoFollow(danglingLink, 1024); err == nil || errors.Is(err, os.ErrNotExist) {
			t.Fatalf("ReadFileNoFollow(danglingLink) = %v, want non-ErrNotExist error", err)
		}
	}

	entries, err := os.ReadDir(filepath.Dir(target))
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "data.txt" {
		t.Fatalf("unexpected temp files left behind: %v", entries)
	}

	type sample struct {
		Key string `json:"key"`
		Num int    `json:"num"`
	}
	jsonPath := filepath.Join(dir, "sample.json")
	if err := WriteJSONAtomic(jsonPath, sample{Key: "ok", Num: 42}, 0o600); err != nil {
		t.Fatalf("WriteJSONAtomic: %v", err)
	}
	decoded, err := ReadJSON[sample](jsonPath)
	if err != nil {
		t.Fatalf("ReadJSON: %v", err)
	}
	if decoded.Key != "ok" || decoded.Num != 42 {
		t.Fatalf("unexpected decoded JSON: %+v", decoded)
	}

	if _, err := ReadJSON[sample](filepath.Join(dir, "missing.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing ReadJSON error = %v, want os.ErrNotExist", err)
	}
	corruptPath := filepath.Join(dir, "corrupt.json")
	if err := os.WriteFile(corruptPath, []byte("{bad"), 0o600); err != nil {
		t.Fatalf("write corrupt: %v", err)
	}
	if _, err := ReadJSON[sample](corruptPath); err == nil {
		t.Fatalf("expected error decoding corrupt JSON")
	}
}

func TestEnsurePrivateDir(t *testing.T) {
	base := t.TempDir()
	priv := filepath.Join(base, "nested", "private")
	if err := EnsurePrivateDir(priv); err != nil {
		t.Fatalf("EnsurePrivateDir create: %v", err)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Lstat(priv)
		if err != nil {
			t.Fatalf("lstat private dir: %v", err)
		}
		if fi.Mode().Perm() != 0o700 {
			t.Fatalf("perm = %04o, want 0700", fi.Mode().Perm())
		}
		if err := os.Chmod(priv, 0o755); err != nil {
			t.Fatalf("chmod 0755: %v", err)
		}
		if err := EnsurePrivateDir(priv); err != nil {
			t.Fatalf("EnsurePrivateDir tighten: %v", err)
		}
		fi, err = os.Lstat(priv)
		if err != nil {
			t.Fatalf("lstat tightened dir: %v", err)
		}
		if fi.Mode().Perm() != 0o700 {
			t.Fatalf("tightened perm = %04o, want 0700", fi.Mode().Perm())
		}
	}

	regFile := filepath.Join(base, "regular")
	if err := os.WriteFile(regFile, []byte("x"), 0o600); err != nil {
		t.Fatalf("write regular file: %v", err)
	}
	if err := EnsurePrivateDir(regFile); err == nil {
		t.Fatalf("EnsurePrivateDir succeeded on regular file, expected error")
	}

	if runtime.GOOS != "windows" {
		realTarget := filepath.Join(base, "real")
		if err := os.Mkdir(realTarget, 0o700); err != nil {
			t.Fatalf("mkdir real: %v", err)
		}
		linkPath := filepath.Join(base, "link")
		if err := os.Symlink(realTarget, linkPath); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		if err := EnsurePrivateDir(linkPath); err == nil {
			t.Fatalf("EnsurePrivateDir succeeded on symlink, expected error")
		}
		// Symlink parent component must also fail closed without creating children.
		if err := EnsurePrivateDir(filepath.Join(linkPath, "child")); err == nil {
			t.Fatalf("EnsurePrivateDir succeeded under symlink parent, expected error")
		}
		if _, err := os.Lstat(filepath.Join(realTarget, "child")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("child should not have been created through symlink parent")
		}
	}
}

func TestAcquireFileLockSerialization(t *testing.T) {
	dir := t.TempDir()
	lockPath := filepath.Join(dir, "ws", ".lock")

	lock1, err := AcquireFileLock(lockPath)
	if err != nil {
		t.Fatalf("AcquireFileLock #1: %v", err)
	}

	acquired2 := make(chan struct{})
	errCh := make(chan error, 1)
	go func() {
		lock2, err := AcquireFileLock(lockPath)
		if err != nil {
			errCh <- err
			return
		}
		close(acquired2)
		errCh <- lock2.Release()
	}()

	select {
	case <-acquired2:
		t.Fatalf("second AcquireFileLock acquired while first lock was held")
	case err := <-errCh:
		t.Fatalf("second AcquireFileLock failed unexpectedly: %v", err)
	case <-time.After(80 * time.Millisecond):
	}

	if err := lock1.Release(); err != nil {
		t.Fatalf("lock1.Release(): %v", err)
	}
	if err := lock1.Release(); err != nil {
		t.Fatalf("second lock1.Release() must be idempotent: %v", err)
	}

	select {
	case <-acquired2:
	case <-time.After(3 * time.Second):
		t.Fatalf("second AcquireFileLock did not acquire after lock1.Release()")
	}
	if err := <-errCh; err != nil {
		t.Fatalf("lock2.Release(): %v", err)
	}

	if _, err := os.Stat(lockPath); err != nil {
		t.Fatalf("sidecar lock file should persist after Release: %v", err)
	}

	if runtime.GOOS != "windows" {
		realLock := filepath.Join(dir, "real.lock")
		if err := os.WriteFile(realLock, nil, 0o600); err != nil {
			t.Fatalf("write real lock: %v", err)
		}
		symLock := filepath.Join(dir, "sym.lock")
		if err := os.Symlink(realLock, symLock); err != nil {
			t.Fatalf("symlink lock: %v", err)
		}
		if _, err := AcquireFileLock(symLock); err == nil {
			t.Fatalf("AcquireFileLock succeeded on symlink, expected error")
		}
	}
}

func TestTryAcquireFileLock(t *testing.T) {
	dir := t.TempDir()
	lockPath := filepath.Join(dir, "state", "broker.lock")

	if _, err := TryAcquireFileLock(""); err == nil {
		t.Fatalf("TryAcquireFileLock empty path should fail")
	}

	lock1, err := TryAcquireFileLock(lockPath)
	if err != nil {
		t.Fatalf("TryAcquireFileLock #1: %v", err)
	}

	// Second non-blocking attempt while lock1 is held must immediately return ErrLockBusy.
	if lock2, err := TryAcquireFileLock(lockPath); !errors.Is(err, ErrLockBusy) {
		if lock2 != nil {
			_ = lock2.Release()
		}
		t.Fatalf("TryAcquireFileLock #2 while held = (%v, %v), want ErrLockBusy", lock2, err)
	}

	if err := lock1.Release(); err != nil {
		t.Fatalf("lock1.Release(): %v", err)
	}

	// After Release(), TryAcquireFileLock must succeed.
	lock3, err := TryAcquireFileLock(lockPath)
	if err != nil {
		t.Fatalf("TryAcquireFileLock #3 after Release: %v", err)
	}

	// Busy again while lock3 is held.
	if lock4, err := TryAcquireFileLock(lockPath); !errors.Is(err, ErrLockBusy) {
		if lock4 != nil {
			_ = lock4.Release()
		}
		t.Fatalf("TryAcquireFileLock #4 while lock3 held = (%v, %v), want ErrLockBusy", lock4, err)
	}
	if err := lock3.Release(); err != nil {
		t.Fatalf("lock3.Release(): %v", err)
	}

	// Also verify interoperability with blocking AcquireFileLock.
	blocking, err := AcquireFileLock(lockPath)
	if err != nil {
		t.Fatalf("AcquireFileLock: %v", err)
	}
	if lock5, err := TryAcquireFileLock(lockPath); !errors.Is(err, ErrLockBusy) {
		if lock5 != nil {
			_ = lock5.Release()
		}
		_ = blocking.Release()
		t.Fatalf("TryAcquireFileLock while blocking lock held = (%v, %v), want ErrLockBusy", lock5, err)
	}
	if err := blocking.Release(); err != nil {
		t.Fatalf("blocking.Release(): %v", err)
	}

	if runtime.GOOS != "windows" {
		realLock := filepath.Join(dir, "real-try.lock")
		if err := os.WriteFile(realLock, nil, 0o600); err != nil {
			t.Fatalf("write real lock: %v", err)
		}
		symLock := filepath.Join(dir, "sym-try.lock")
		if err := os.Symlink(realLock, symLock); err != nil {
			t.Fatalf("symlink lock: %v", err)
		}
		if _, err := TryAcquireFileLock(symLock); err == nil || errors.Is(err, ErrLockBusy) {
			t.Fatalf("TryAcquireFileLock on symlink = %v, want non-ErrLockBusy refusal", err)
		}
	}
}

func TestMergeMetaTombstonesAndSaveLocked(t *testing.T) {
	bools := []bool{false, true}
	for _, exD := range bools {
		for _, exN := range bools {
			for _, inD := range bools {
				for _, inN := range bools {
					existing := WorkspaceMeta{Detached: exD, NetworkCut: exN}
					incoming := WorkspaceMeta{WSID: "k7m2p9q4r8x1", Detached: inD, NetworkCut: inN}
					merged := MergeMetaTombstones(existing, incoming)
					wantN := exN || inN
					wantD := exD || inD || wantN
					if merged.Detached != wantD || merged.NetworkCut != wantN {
						t.Errorf("MergeMetaTombstones((%v,%v),(%v,%v)) = (%v,%v), want (%v,%v)",
							exD, exN, inD, inN, merged.Detached, merged.NetworkCut, wantD, wantN)
					}
				}
			}
		}
	}

	wsDir := filepath.Join(t.TempDir(), "k7m2p9q4r8x1")
	metaPath := filepath.Join(wsDir, "meta.json")
	lockPath := filepath.Join(wsDir, ".lock")

	initial := WorkspaceMeta{
		WSID:         "k7m2p9q4r8x1",
		Name:         "backend",
		AuthMode:     "broker",
		Profile:      "work",
		ImageRef:     "ghcr.io/gosuda/cohotfs-baseimages/dev-cli:stable",
		ImageDigest:  "sha256:9f4e7c20deadbeef",
		RuntimeDir:   "/tmp/cohotfs-1000/k7m2p9q4r8x1",
		State:        StateRunning,
		Detached:     false,
		NetworkCut:   false,
		BrokerPubKey: "ed25519:bbbbccccdddd",
		DNSServers:   []string{"1.1.1.1", "8.8.8.8"},
		MITMDomains:  []string{"github.com", "api.github.com"},
		SignCommits:  true,
		NetOptions:   NetOptions{AllowLAN: false, AllowNet: false, CustomPolicyPath: ""},
		Volumes:      WorkspaceVolumes{Root: "k7m2p9q4r8x1-root", Home: "k7m2p9q4r8x1-home", Work: "k7m2p9q4r8x1-work"},
		Sizes:        WorkspaceSizes{Home: "8g", Work: "32g", RootMaxBlocks: "8g", Tmp: "1g"},
		Resources:    WorkspaceResources{CPUs: 4, Memory: "8g", PIDsLimit: 4096},
	}

	// nil lock must be rejected.
	if _, err := SaveWorkspaceMetaLocked(nil, metaPath, initial); err == nil {
		t.Fatalf("SaveWorkspaceMetaLocked(nil, ...) must fail")
	}

	// Released lock must be rejected.
	releasedLock, err := AcquireFileLock(lockPath)
	if err != nil {
		t.Fatalf("AcquireFileLock released test: %v", err)
	}
	if err := releasedLock.Release(); err != nil {
		t.Fatalf("Release: %v", err)
	}
	if _, err := SaveWorkspaceMetaLocked(releasedLock, metaPath, initial); err == nil {
		t.Fatalf("SaveWorkspaceMetaLocked with released lock must fail")
	}

	// Lock for a different workspace directory must be rejected.
	otherLockPath := filepath.Join(t.TempDir(), "otherws00001", ".lock")
	otherLock, err := AcquireFileLock(otherLockPath)
	if err != nil {
		t.Fatalf("AcquireFileLock other workspace: %v", err)
	}
	defer otherLock.Release()
	if _, err := SaveWorkspaceMetaLocked(otherLock, metaPath, initial); err == nil {
		t.Fatalf("SaveWorkspaceMetaLocked with wrong workspace lock must fail")
	}

	lock, err := AcquireFileLock(lockPath)
	if err != nil {
		t.Fatalf("AcquireFileLock: %v", err)
	}
	defer lock.Release()

	saved, err := SaveWorkspaceMetaLocked(lock, metaPath, initial)
	if err != nil {
		t.Fatalf("SaveWorkspaceMetaLocked initial: %v", err)
	}
	if saved.Detached || saved.NetworkCut {
		t.Fatalf("initial tombstones should be false: %+v", saved)
	}

	// Set detached = true.
	detachUpdate := initial
	detachUpdate.Detached = true
	saved, err = SaveWorkspaceMetaLocked(lock, metaPath, detachUpdate)
	if err != nil {
		t.Fatalf("SaveWorkspaceMetaLocked detach: %v", err)
	}
	if !saved.Detached || saved.NetworkCut {
		t.Fatalf("expected detached=true network_cut=false, got %+v", saved)
	}

	// Concurrent/stale write attempting to clear detached must NOT clear it.
	stale := initial
	stale.State = StateStopped
	stale.Detached = false
	stale.NetworkCut = false
	saved, err = SaveWorkspaceMetaLocked(lock, metaPath, stale)
	if err != nil {
		t.Fatalf("SaveWorkspaceMetaLocked stale: %v", err)
	}
	if !saved.Detached || saved.NetworkCut || saved.State != StateStopped {
		t.Fatalf("tombstone lost or state wrong: %+v", saved)
	}

	// Upgrade to network_cut = true.
	cutUpdate := stale
	cutUpdate.Detached = false
	cutUpdate.NetworkCut = true
	saved, err = SaveWorkspaceMetaLocked(lock, metaPath, cutUpdate)
	if err != nil {
		t.Fatalf("SaveWorkspaceMetaLocked cut: %v", err)
	}
	if !saved.Detached || !saved.NetworkCut {
		t.Fatalf("expected both tombstones true, got %+v", saved)
	}

	loaded, err := LoadWorkspaceMeta(metaPath)
	if err != nil {
		t.Fatalf("LoadWorkspaceMeta: %v", err)
	}
	if !loaded.Detached || !loaded.NetworkCut || loaded.Resources.PIDsLimit != 4096 || loaded.Volumes.Work != "k7m2p9q4r8x1-work" {
		t.Fatalf("unexpected reloaded meta: %+v", loaded)
	}

	// Fail-closed when existing meta.json is corrupt.
	if err := os.WriteFile(metaPath, []byte("{corrupt"), 0o600); err != nil {
		t.Fatalf("corrupt meta.json: %v", err)
	}
	if _, err := SaveWorkspaceMetaLocked(lock, metaPath, initial); err == nil {
		t.Fatalf("expected fail-closed error on corrupt meta.json")
	}

	// Fail-closed when meta.json is a dangling symlink (must NOT treat as missing and reset tombstones).
	if runtime.GOOS != "windows" {
		danglingDir := filepath.Join(t.TempDir(), "m2n3p4q5r6s7")
		danglingLock, err := AcquireFileLock(filepath.Join(danglingDir, ".lock"))
		if err != nil {
			t.Fatalf("AcquireFileLock dangling: %v", err)
		}
		defer danglingLock.Release()

		danglingMeta := filepath.Join(danglingDir, "meta.json")
		missingTarget := filepath.Join(danglingDir, "nonexistent-target.json")
		if err := os.Symlink(missingTarget, danglingMeta); err != nil {
			t.Fatalf("symlink dangling meta: %v", err)
		}
		if _, err := SaveWorkspaceMetaLocked(danglingLock, danglingMeta, initial); err == nil {
			t.Fatalf("SaveWorkspaceMetaLocked must fail closed on dangling symlink")
		}
		fi, err := os.Lstat(danglingMeta)
		if err != nil || fi.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("dangling symlink should not have been overwritten")
		}
	}
}

func TestWorkspaceIndexSessionsBootUsageSchemas(t *testing.T) {
	dir := t.TempDir()

	// workspaces.json
	idxPath := filepath.Join(dir, "workspaces.json")
	idx, err := LoadWorkspaceIndex(idxPath)
	if err != nil {
		t.Fatalf("LoadWorkspaceIndex missing: %v", err)
	}
	if len(idx.Workspaces) != 0 {
		t.Fatalf("expected empty workspace index")
	}
	idx.Upsert(WorkspaceEntry{
		WSID:             "k7m2p9q4r8x1",
		Name:             "api",
		Target:           "remote-dev",
		AuthMode:         "broker",
		Profile:          "work",
		CustomPolicyPath: "/etc/cohotfs/net-policy.yaml",
	})
	if err := SaveWorkspaceIndex(idxPath, idx); err != nil {
		t.Fatalf("SaveWorkspaceIndex: %v", err)
	}
	reloadedIdx, err := LoadWorkspaceIndex(idxPath)
	if err != nil {
		t.Fatalf("LoadWorkspaceIndex reload: %v", err)
	}
	entry, ok := reloadedIdx.FindByNameOrID("api")
	if !ok || entry.WSID != "k7m2p9q4r8x1" || entry.Target != "remote-dev" || entry.CustomPolicyPath != "/etc/cohotfs/net-policy.yaml" {
		t.Fatalf("FindByNameOrID(name) failed: %+v %v", entry, ok)
	}
	entry, ok = reloadedIdx.FindByNameOrID("k7m2p9q4r8x1")
	if !ok || entry.Name != "api" {
		t.Fatalf("FindByNameOrID(ws_id) failed: %+v %v", entry, ok)
	}
	reloadedIdx.DeleteByWSID("k7m2p9q4r8x1")
	if _, ok := reloadedIdx.FindByNameOrID("api"); ok {
		t.Fatalf("DeleteByWSID did not remove entry")
	}

	// sessions.json
	sessPath := filepath.Join(dir, "sessions.json")
	sf, err := LoadSessions(sessPath)
	if err != nil {
		t.Fatalf("LoadSessions missing: %v", err)
	}
	sf.Sessions["k7m2p9q4r8x1"] = SessionRecord{
		WSID:             "k7m2p9q4r8x1",
		Target:           "remote-dev",
		Profile:          "work",
		CAGenerationHash: "9f4e7c20",
		WorkerPubKey:     "ed25519:c0ffee42",
		PlaceholderHashes: map[string]string{
			"gh_git": "sha256:deadbeef",
		},
		EffectivePolicy: policy.EffectivePolicy{
			AllowedRepos:   []string{"myorg/backend"},
			AllowPushRefs:  []string{"refs/heads/work/**"},
			DenyPushRefs:   []string{"refs/heads/main"},
			DenyDeleteRefs: true,
		},
		Detached:   false,
		NetworkCut: false,
	}
	if err := SaveSessions(sessPath, sf); err != nil {
		t.Fatalf("SaveSessions: %v", err)
	}
	reloadedSF, err := LoadSessions(sessPath)
	if err != nil {
		t.Fatalf("LoadSessions reload: %v", err)
	}
	rec := reloadedSF.Sessions["k7m2p9q4r8x1"]
	if rec.CAGenerationHash != "9f4e7c20" || !rec.EffectivePolicy.DenyDeleteRefs || len(rec.EffectivePolicy.AllowedRepos) != 1 {
		t.Fatalf("unexpected reloaded session: %+v", rec)
	}

	// boot.json
	bootPath := filepath.Join(dir, "boot.json")
	bootCfg := BootConfig{
		WSID:      "k7m2p9q4r8x1",
		BootNonce: "nonce-998877",
		AuthMode:  "broker",
		Profile:   "work",
		Git: BootGitInfo{
			Name:          "dev",
			Email:         "dev@example.com",
			SignCommits:   true,
			SigningPubKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA",
		},
		Hosts: []BootHostEntry{
			{
				Host:          "github.com",
				Slot:          "gh_git",
				BasicUsername: "x-access-token",
				Placeholder:   "cohotfs_ph_k7m2p9q4r8x1_gh_git_xyz",
			},
		},
	}
	if err := WriteJSONAtomic(bootPath, bootCfg, 0o644); err != nil {
		t.Fatalf("write boot.json: %v", err)
	}
	reloadedBoot, err := ReadJSON[BootConfig](bootPath)
	if err != nil {
		t.Fatalf("read boot.json: %v", err)
	}
	if reloadedBoot.BootNonce != "nonce-998877" || len(reloadedBoot.Hosts) != 1 || reloadedBoot.Hosts[0].Slot != "gh_git" {
		t.Fatalf("unexpected boot config: %+v", reloadedBoot)
	}

	// usage.json
	usagePath := filepath.Join(dir, "usage.json")
	uf, err := LoadUsage(usagePath)
	if err != nil {
		t.Fatalf("LoadUsage missing: %v", err)
	}
	uf.Counters["work/api.anthropic.com"] = UsageCounter{DateUTC: "2026-12-29", Requests: 17}
	if err := SaveUsage(usagePath, uf); err != nil {
		t.Fatalf("SaveUsage: %v", err)
	}
	reloadedUF, err := LoadUsage(usagePath)
	if err != nil {
		t.Fatalf("LoadUsage reload: %v", err)
	}
	if got := reloadedUF.Counters["work/api.anthropic.com"]; got.DateUTC != "2026-12-29" || got.Requests != 17 {
		t.Fatalf("unexpected usage counter: %+v", got)
	}
}

func TestPathsAndWorkspaceRuntimeDir(t *testing.T) {
	home := t.TempDir()
	rtBase := shortRuntimeBase(t)
	wsID := "k7m2p9q4r8x1"

	p, err := ResolvePathsWithBase(home, rtBase)
	if err != nil {
		t.Fatalf("ResolvePathsWithBase: %v", err)
	}

	if !strings.HasSuffix(p.ProfilesPath(), "profiles.yaml") {
		t.Errorf("unexpected ProfilesPath: %q", p.ProfilesPath())
	}
	if !strings.HasSuffix(p.TargetsPath(), "targets.yaml") {
		t.Errorf("unexpected TargetsPath: %q", p.TargetsPath())
	}
	if !strings.HasSuffix(p.WorkspacesIndexPath(), "workspaces.json") {
		t.Errorf("unexpected WorkspacesIndexPath: %q", p.WorkspacesIndexPath())
	}
	if !strings.HasSuffix(p.SessionsPath(), "sessions.json") {
		t.Errorf("unexpected SessionsPath: %q", p.SessionsPath())
	}
	if want := filepath.Join(p.StateDir, "broker.lock"); p.BrokerLockPath() != want {
		t.Errorf("BrokerLockPath = %q, want %q", p.BrokerLockPath(), want)
	}
	if !strings.HasSuffix(p.UsagePath(), "usage.json") {
		t.Errorf("unexpected UsagePath: %q", p.UsagePath())
	}
	if !strings.HasSuffix(p.AuditLogPath(), "audit.jsonl") {
		t.Errorf("unexpected AuditLogPath: %q", p.AuditLogPath())
	}
	if !strings.HasSuffix(p.UplinkBrokerKeyPath(), "uplink_broker.key") {
		t.Errorf("unexpected UplinkBrokerKeyPath: %q", p.UplinkBrokerKeyPath())
	}
	if !strings.HasSuffix(p.UplinkBrokerPubPath(), "uplink_broker.pub") {
		t.Errorf("unexpected UplinkBrokerPubPath: %q", p.UplinkBrokerPubPath())
	}
	if want := filepath.Join(p.StateDir, "ca", "work", "9f4e7c20"); p.CADir("work", "9f4e7c20") != want {
		t.Errorf("CADir = %q, want %q", p.CADir("work", "9f4e7c20"), want)
	}
	if want := filepath.Join(p.WorkspacesDir, wsID); p.WorkspaceDir(wsID) != want {
		t.Errorf("WorkspaceDir = %q, want %q", p.WorkspaceDir(wsID), want)
	}
	if want := filepath.Join(p.WorkspacesDir, wsID, "meta.json"); p.WorkspaceMetaPath(wsID) != want {
		t.Errorf("WorkspaceMetaPath = %q, want %q", p.WorkspaceMetaPath(wsID), want)
	}
	if want := filepath.Join(p.WorkspacesDir, wsID, ".lock"); p.WorkspaceLockPath(wsID) != want {
		t.Errorf("WorkspaceLockPath = %q, want %q", p.WorkspaceLockPath(wsID), want)
	}
	if want := filepath.Join(p.ShimsDir, "cohotfs-shim-v2.0.0-amd64"); p.ShimBinaryPath("v2.0.0", "amd64", "") != want {
		t.Errorf("ShimBinaryPath(empty digest) = %q, want %q", p.ShimBinaryPath("v2.0.0", "amd64", ""), want)
	}
	if want := filepath.Join(p.ShimsDir, "cohotfs-shim-v2.0.0-amd64-0123456789bc"); p.ShimBinaryPath("v2.0.0", "amd64", "0123456789bc") != want {
		t.Errorf("ShimBinaryPath(with digest) = %q, want %q", p.ShimBinaryPath("v2.0.0", "amd64", "0123456789bc"), want)
	}

	rtDir, err := p.EnsureWorkspaceRuntimeDir(wsID)
	if err != nil {
		t.Fatalf("EnsureWorkspaceRuntimeDir: %v", err)
	}
	if rtDir != filepath.Join(rtBase, wsID) {
		t.Fatalf("rtDir = %q, want %q", rtDir, filepath.Join(rtBase, wsID))
	}
	if p.CtrlSocketPath(rtDir) != filepath.Join(rtDir, "ctrl.sock") {
		t.Errorf("CtrlSocketPath = %q", p.CtrlSocketPath(rtDir))
	}
	if p.L3SocketPath(rtDir) != filepath.Join(rtDir, "l3.sock") {
		t.Errorf("L3SocketPath = %q", p.L3SocketPath(rtDir))
	}
	if runtime.GOOS != "windows" {
		if p.WorkerIPCAddr(rtDir, wsID) != filepath.Join(rtDir, "worker.sock") {
			t.Errorf("WorkerIPCAddr = %q", p.WorkerIPCAddr(rtDir, wsID))
		}
		if p.UplinkIPCAddr(rtDir, wsID) != filepath.Join(rtDir, "uplink.sock") {
			t.Errorf("UplinkIPCAddr = %q", p.UplinkIPCAddr(rtDir, wsID))
		}
		fi, err := os.Lstat(rtDir)
		if err != nil {
			t.Fatalf("lstat rtDir: %v", err)
		}
		if fi.Mode().Perm() != 0o700 {
			t.Errorf("rtDir perm = %04o, want 0700", fi.Mode().Perm())
		}
	}

	// Invalid wsID must fail.
	if _, err := p.EnsureWorkspaceRuntimeDir("bad-id"); err == nil {
		t.Fatalf("expected error for invalid wsID")
	}

	// BrokerAddr length guard in ResolvePathsWithBase (Unix) and workspace socket length guard.
	if runtime.GOOS != "windows" {
		overBrokerBase := filepath.Join(rtBase, strings.Repeat("x", MaxUnixSocketPath))
		if _, err := ResolvePathsWithBase(home, overBrokerBase); err == nil {
			t.Fatalf("ResolvePathsWithBase must reject runtimeBase whose BrokerAddr > MaxUnixSocketPath")
		}

		// Craft a runtimeBase where BrokerAddr (len+12) <= 100, but <rt>/worker.sock (len+25) > 100.
		padLen := 82 - len(rtBase) - 1
		if padLen > 0 {
			edgeBase := filepath.Join(rtBase, strings.Repeat("b", padLen))
			edgePaths, err := ResolvePathsWithBase(home, edgeBase)
			if err != nil {
				t.Fatalf("ResolvePathsWithBase edgeBase (%d bytes): %v", len(edgeBase), err)
			}
			if _, err := edgePaths.EnsureWorkspaceRuntimeDir(wsID); err == nil {
				t.Fatalf("EnsureWorkspaceRuntimeDir must reject oversized workspace socket path")
			}
			if _, err := os.Lstat(filepath.Join(edgeBase, wsID)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("oversized runtime dir should not have been created")
			}
		}
	} else {
		longBase := filepath.Join(home, strings.Repeat("x", 40), strings.Repeat("y", 40), strings.Repeat("z", 40))
		longPaths, err := ResolvePathsWithBase(home, longBase)
		if err != nil {
			t.Fatalf("ResolvePathsWithBase longBase: %v", err)
		}
		if _, err := longPaths.EnsureWorkspaceRuntimeDir(wsID); err == nil {
			t.Fatalf("expected socket path length error for long runtime base")
		}
	}

	// Symlink at workspace runtime dir must be refused on Unix.
	if runtime.GOOS != "windows" {
		symWSID := "m2n3p4q5r6s7"
		targetDir := filepath.Join(rtBase, "other")
		if err := os.Mkdir(targetDir, 0o700); err != nil {
			t.Fatalf("mkdir target: %v", err)
		}
		if err := os.Symlink(targetDir, filepath.Join(rtBase, symWSID)); err != nil {
			t.Fatalf("symlink rtDir: %v", err)
		}
		if _, err := p.EnsureWorkspaceRuntimeDir(symWSID); err == nil {
			t.Fatalf("expected error for symlink workspace runtime dir")
		}
	}
}

func TestLocalIPCAndHTTPClient(t *testing.T) {
	rtBase := shortRuntimeBase(t)
	wsID := "b2c3d4e5f607"
	p, err := ResolvePathsWithBase(t.TempDir(), rtBase)
	if err != nil {
		t.Fatalf("ResolvePathsWithBase: %v", err)
	}
	rtDir, err := p.EnsureWorkspaceRuntimeDir(wsID)
	if err != nil {
		t.Fatalf("EnsureWorkspaceRuntimeDir: %v", err)
	}
	addr := p.WorkerIPCAddr(rtDir, wsID)

	ln, err := ListenLocalIPC(addr)
	if err != nil {
		t.Fatalf("ListenLocalIPC(%q): %v", addr, err)
	}
	defer ln.Close()

	if runtime.GOOS != "windows" {
		fi, err := os.Lstat(addr)
		if err != nil {
			t.Fatalf("lstat socket: %v", err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("socket perm = %04o, want 0600", fi.Mode().Perm())
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/ping", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("pong"))
	})
	srv := &http.Server{Handler: mux}
	go func() {
		_ = srv.Serve(ln)
	}()
	defer srv.Close()

	// Ensure host HTTP_PROXY never intercepts IPC traffic.
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")

	client := HTTPClientForIPC(addr, 3*time.Second)
	resp, err := client.Get("http://ipc/ping")
	if err != nil {
		t.Fatalf("HTTPClientForIPC GET /ping: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	if resp.StatusCode != http.StatusOK || string(body) != "pong" {
		t.Fatalf("unexpected response: status=%d body=%q", resp.StatusCode, string(body))
	}

	// Direct DialLocalIPC check against a raw echo listener.
	echoAddr := p.UplinkIPCAddr(rtDir, wsID)
	echoLn, err := ListenLocalIPC(echoAddr)
	if err != nil {
		t.Fatalf("ListenLocalIPC echo(%q): %v", echoAddr, err)
	}
	defer echoLn.Close()
	go func() {
		conn, aerr := echoLn.Accept()
		if aerr != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 4)
		if _, rerr := io.ReadFull(conn, buf); rerr == nil {
			_, _ = conn.Write(buf)
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c, err := DialLocalIPC(ctx, echoAddr)
	if err != nil {
		t.Fatalf("DialLocalIPC(%q): %v", echoAddr, err)
	}
	if _, err := c.Write([]byte("ping")); err != nil {
		_ = c.Close()
		t.Fatalf("DialLocalIPC write: %v", err)
	}
	reply := make([]byte, 4)
	if _, err := io.ReadFull(c, reply); err != nil {
		_ = c.Close()
		t.Fatalf("DialLocalIPC read: %v", err)
	}
	_ = c.Close()
	if string(reply) != "ping" {
		t.Fatalf("DialLocalIPC echo = %q, want %q", string(reply), "ping")
	}

	// VerifyUnixPeerUID edge cases.
	if err := VerifyUnixPeerUID(nil); err == nil {
		t.Errorf("VerifyUnixPeerUID(nil) expected error")
	}
	if runtime.GOOS != "windows" {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()
		if err := VerifyUnixPeerUID(c1); err == nil {
			t.Errorf("VerifyUnixPeerUID(net.Pipe) expected error on Unix")
		}
	}
}

func TestAuditLoggerRotationAndSchema(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "state", "audit.jsonl")

	const (
		maxBytes   = 280
		maxBackups = 3
	)
	logger, err := NewAuditLogger(logPath, maxBytes, maxBackups)
	if err != nil {
		t.Fatalf("NewAuditLogger: %v", err)
	}

	// Write 20 sequentially numbered entries so each triggers rotation cleanly.
	for i := 0; i < 20; i++ {
		err := logger.Log(AuditEntry{
			WSID:            "k7m2p9q4r8x1",
			Event:           "http_request",
			Profile:         "work",
			Host:            "api.github.com",
			Method:          "GET",
			Path:            fmt.Sprintf("/repos/myorg/backend/pulls/%d", i),
			Decision:        "allow",
			Status:          200,
			Detail:          fmt.Sprintf("%02d", i),
			SuppressedCount: int64(i % 3),
		})
		if err != nil {
			t.Fatalf("Log #%d: %v", i, err)
		}
	}

	// Simulate transient rotation failure leaving file nil, then verify lazy reopen.
	logger.mu.Lock()
	_ = logger.file.Close()
	logger.file = nil
	logger.size = 0
	logger.mu.Unlock()

	if err := logger.Log(AuditEntry{
		WSID:     "k7m2p9q4r8x1",
		Event:    "http_request",
		Profile:  "work",
		Host:     "api.github.com",
		Method:   "GET",
		Path:     "/repos/myorg/backend/pulls/20",
		Decision: "allow",
		Status:   200,
		Detail:   "20",
	}); err != nil {
		t.Fatalf("Log after nil file lazy reopen failed: %v", err)
	}

	if err := logger.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := logger.Close(); err != nil {
		t.Fatalf("second Close must be idempotent: %v", err)
	}
	if err := logger.Log(AuditEntry{Event: "after_close"}); err == nil {
		t.Fatalf("Log after Close must fail")
	}

	// Backup .1 .. .3 must exist; .4 must NOT exist.
	for i := 1; i <= maxBackups; i++ {
		bp := fmt.Sprintf("%s.%d", logPath, i)
		fi, err := os.Stat(bp)
		if err != nil {
			t.Fatalf("expected backup %s to exist: %v", bp, err)
		}
		if fi.Size() > maxBytes {
			t.Errorf("backup %s size = %d exceeds maxBytes %d", bp, fi.Size(), maxBytes)
		}
		if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
			t.Errorf("backup %s perm = %04o, want 0600", bp, fi.Mode().Perm())
		}
	}
	if _, err := os.Stat(fmt.Sprintf("%s.%d", logPath, maxBackups+1)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("backup .%d should not exist", maxBackups+1)
	}

	activeFI, err := os.Stat(logPath)
	if err != nil {
		t.Fatalf("stat active audit log: %v", err)
	}
	if activeFI.Size() > maxBytes {
		t.Errorf("active audit log size = %d exceeds maxBytes %d", activeFI.Size(), maxBytes)
	}

	allowedKeys := map[string]bool{
		"ts":               true,
		"ws_id":            true,
		"event":            true,
		"profile":          true,
		"host":             true,
		"method":           true,
		"path":             true,
		"decision":         true,
		"status":           true,
		"detail":           true,
		"suppressed_count": true,
	}

	// Verify oldest-to-newest rotation ordering across .3 -> .2 -> .1 -> active.
	filesOldestFirst := []string{
		fmt.Sprintf("%s.3", logPath),
		fmt.Sprintf("%s.2", logPath),
		fmt.Sprintf("%s.1", logPath),
		logPath,
	}
	prevSeq := -1
	totalLines := 0
	for _, fp := range filesOldestFirst {
		f, err := os.Open(fp)
		if err != nil {
			t.Fatalf("open %s: %v", fp, err)
		}
		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			totalLines++
			var obj map[string]any
			if err := json.Unmarshal(scanner.Bytes(), &obj); err != nil {
				_ = f.Close()
				t.Fatalf("invalid JSONL in %s: %v", fp, err)
			}
			if _, ok := obj["ts"]; !ok {
				_ = f.Close()
				t.Fatalf("missing auto-populated ts in %s", fp)
			}
			for k := range obj {
				if !allowedKeys[k] {
					_ = f.Close()
					t.Fatalf("disallowed audit key %q in %s", k, fp)
				}
			}
			detailStr, _ := obj["detail"].(string)
			seq, err := strconv.Atoi(detailStr)
			if err != nil {
				_ = f.Close()
				t.Fatalf("parse sequence detail %q in %s: %v", detailStr, fp, err)
			}
			if seq <= prevSeq {
				_ = f.Close()
				t.Fatalf("rotation ordering violated in %s: seq %d <= previous %d", fp, seq, prevSeq)
			}
			prevSeq = seq
		}
		if err := scanner.Err(); err != nil {
			_ = f.Close()
			t.Fatalf("scan %s: %v", fp, err)
		}
		_ = f.Close()
	}
	if totalLines == 0 || prevSeq != 20 {
		t.Fatalf("unexpected audit lines=%d lastSeq=%d, want lastSeq=20", totalLines, prevSeq)
	}

	// Concurrent logging: verify EVERY Log call succeeds and produces strictly valid JSONL.
	concPath := filepath.Join(dir, "state", "concurrent.jsonl")
	concLogger, err := NewAuditLogger(concPath, DefaultAuditMaxBytes, DefaultAuditMaxBackups)
	if err != nil {
		t.Fatalf("NewAuditLogger concurrent: %v", err)
	}
	errCh := make(chan error, 8*25)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				if lerr := concLogger.Log(AuditEntry{
					WSID:   "k7m2p9q4r8x1",
					Event:  "concurrent",
					Detail: fmt.Sprintf("g=%d j=%d", id, j),
				}); lerr != nil {
					errCh <- lerr
				}
			}
		}(g)
	}
	wg.Wait()
	close(errCh)
	for lerr := range errCh {
		t.Fatalf("concurrent Log returned error: %v", lerr)
	}
	if err := concLogger.Close(); err != nil {
		t.Fatalf("close concurrent logger: %v", err)
	}
	data, err := os.ReadFile(concPath)
	if err != nil {
		t.Fatalf("read concurrent audit log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 200 {
		t.Fatalf("concurrent line count = %d, want 200", len(lines))
	}
	for idx, line := range lines {
		var entry AuditEntry
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("corrupt JSONL at line %d: %v", idx, err)
		}
	}

	// Reject symlink audit log path on Unix.
	if runtime.GOOS != "windows" {
		target := filepath.Join(dir, "state", "real.jsonl")
		if err := os.WriteFile(target, nil, 0o600); err != nil {
			t.Fatalf("write target: %v", err)
		}
		symLog := filepath.Join(dir, "state", "sym.jsonl")
		if err := os.Symlink(target, symLog); err != nil {
			t.Fatalf("symlink audit log: %v", err)
		}
		if _, err := NewAuditLogger(symLog, 0, 0); err == nil {
			t.Fatalf("NewAuditLogger must refuse symlink path")
		}
	}
}
