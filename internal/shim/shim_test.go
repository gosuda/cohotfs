package shim

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func writeJSONFile(t *testing.T, path string, v any) {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal JSON: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir parent for %q: %v", path, err)
	}
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatalf("write %q: %v", path, err)
	}
}

func makeReadyExitCh() chan os.Signal {
	ch := make(chan os.Signal, 1)
	ch <- os.Interrupt
	return ch
}

func parseReadyLine(t *testing.T, output string) ReadyEvent {
	t.Helper()
	lines := strings.Split(strings.TrimSuffix(output, "\n"), "\n")
	if !strings.HasSuffix(output, "\n") {
		t.Fatalf("ready stdout missing trailing newline: %q", output)
	}
	if len(lines) != 1 {
		t.Fatalf("expected exactly 1 line on stdout, got %d: %q", len(lines), output)
	}
	var ev ReadyEvent
	if err := json.Unmarshal([]byte(lines[0]), &ev); err != nil {
		t.Fatalf("decode ready event JSON %q: %v", lines[0], err)
	}
	return ev
}

func TestLoadBootConfigRoundTripAndBounds(t *testing.T) {
	dir := t.TempDir()
	bootPath := filepath.Join(dir, "boot.json")

	want := BootConfig{
		WSID:       "k7m2p9q4r8x2",
		BootNonce:  "nonce-7f3c9b2e0d48",
		AuthMode:   "broker",
		Detached:   false,
		NetworkCut: false,
		Profile:    "work",
		Git: BootGitInfo{
			Name:          "work-dev",
			Email:         "dev@company.local",
			SignCommits:   true,
			SigningPubKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyMaterialForUnitTestOnly",
		},
		Hosts: []BootHostEntry{
			{
				Host:          "github.com",
				Slot:          "gh_git",
				BasicUsername: "x-access-token",
				Placeholder:   "cohotfs_ph_k7m2p9q4r8x2_gh_git_9z8y7x6w",
			},
			{
				Host:        "api.github.com",
				Slot:        "gh_api",
				GHHost:      "github.com",
				GHUser:      "work-dev",
				Placeholder: "cohotfs_ph_k7m2p9q4r8x2_gh_api_5v4u3t2s",
			},
			{
				Host:          "npm.internal.local",
				Slot:          "npm_corp",
				NPMRCRegistry: "https://npm.internal.local/",
				Placeholder:   "cohotfs_ph_k7m2p9q4r8x2_npm_corp_6r5q4p3n",
			},
		},
	}
	writeJSONFile(t, bootPath, want)

	got, err := LoadBootConfig(bootPath)
	if err != nil {
		t.Fatalf("LoadBootConfig failed: %v", err)
	}
	if got.WSID != want.WSID || got.BootNonce != want.BootNonce || got.AuthMode != want.AuthMode ||
		got.Profile != want.Profile || got.Git != want.Git || len(got.Hosts) != len(want.Hosts) {
		t.Fatalf("LoadBootConfig mismatch:\ngot:  %+v\nwant: %+v", got, want)
	}
	for i := range want.Hosts {
		if got.Hosts[i] != want.Hosts[i] {
			t.Fatalf("host[%d] mismatch: got %+v, want %+v", i, got.Hosts[i], want.Hosts[i])
		}
	}

	// Oversized boot.json (> 1 MiB) must be rejected.
	bigPath := filepath.Join(dir, "big-boot.json")
	bigData := bytes.Repeat([]byte(" "), int(MaxBootConfigBytes)+10)
	if err := os.WriteFile(bigPath, bigData, 0o644); err != nil {
		t.Fatalf("write big boot.json: %v", err)
	}
	if _, err := LoadBootConfig(bigPath); err == nil {
		t.Fatalf("expected error for oversized boot.json")
	}

	// Symlink boot.json must be refused on Unix.
	if runtime.GOOS != "windows" {
		linkPath := filepath.Join(dir, "boot-link.json")
		if err := os.Symlink(bootPath, linkPath); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		if _, err := LoadBootConfig(linkPath); err == nil {
			t.Fatalf("expected symlink refusal for boot.json")
		}
	}
}

func TestRunInitBrokerActiveMode(t *testing.T) {
	dir := t.TempDir()
	runDir := filepath.Join(dir, "run", "cohotfs")
	homeDir := filepath.Join(dir, "home", "dev")
	workDir := filepath.Join(dir, "workspace")
	resolvPath := filepath.Join(dir, "etc", "resolv.conf")
	sysCAPath := filepath.Join(dir, "etc", "ssl", "certs", "ca-certificates.crt")
	profileCAPath := filepath.Join(runDir, "profile-ca.crt")
	bootPath := filepath.Join(runDir, "boot.json")

	// Create mountpoints with nested subdirectories and lost+found to verify
	// chown is strictly non-recursive.
	for _, sub := range []string{
		filepath.Join(homeDir, "lost+found"),
		filepath.Join(homeDir, ".cache", "nested"),
		filepath.Join(workDir, "lost+found"),
		filepath.Join(workDir, "repo", "src"),
	} {
		if err := os.MkdirAll(sub, 0o755); err != nil {
			t.Fatalf("mkdir %q: %v", sub, err)
		}
	}

	// Seed pre-existing non-empty resolv.conf to verify forced overwrite.
	if err := os.MkdirAll(filepath.Dir(resolvPath), 0o755); err != nil {
		t.Fatalf("mkdir resolv parent: %v", err)
	}
	if err := os.WriteFile(resolvPath, []byte("nameserver 8.8.8.8\nsearch corp.local\n"), 0o644); err != nil {
		t.Fatalf("seed resolv.conf: %v", err)
	}

	// Seed system CA and profile CA intentionally WITHOUT trailing newlines
	// to verify newline boundary insertion during merge.
	const sysCAContent = "-----BEGIN CERTIFICATE-----\nSYSTEM-CA-BODY\n-----END CERTIFICATE-----"
	const profileCAContent = "-----BEGIN CERTIFICATE-----\nPROFILE-CA-BODY\n-----END CERTIFICATE-----"
	if err := os.MkdirAll(filepath.Dir(sysCAPath), 0o755); err != nil {
		t.Fatalf("mkdir sysCA parent: %v", err)
	}
	if err := os.WriteFile(sysCAPath, []byte(sysCAContent), 0o644); err != nil {
		t.Fatalf("write sysCA: %v", err)
	}
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatalf("mkdir runDir: %v", err)
	}
	if err := os.WriteFile(profileCAPath, []byte(profileCAContent), 0o644); err != nil {
		t.Fatalf("write profileCA: %v", err)
	}

	bootCfg := BootConfig{
		WSID:       "k7m2p9q4r8x2",
		BootNonce:  "nonce-broker-active-09",
		AuthMode:   "broker",
		Detached:   false,
		NetworkCut: false,
		Profile:    "work",
		Hosts: []BootHostEntry{
			{
				Host:          "github.com",
				Slot:          "gh_git",
				BasicUsername: "x-access-token",
				Placeholder:   "cohotfs_ph_ws_gh_git_token",
			},
			{
				Host:        "api.github.com",
				Slot:        "gh_api",
				GHHost:      "github.com",
				GHUser:      "work-dev",
				Placeholder: "cohotfs_ph_ws_gh_api_token",
			},
			{
				Host:          "npm.internal.local",
				Slot:          "npm_corp",
				NPMRCRegistry: "https://npm.internal.local/",
				Placeholder:   "cohotfs_ph_ws_npm_corp_token",
			},
			{
				Host:          "pkg.example.org",
				Slot:          "npm_sub",
				NPMRCRegistry: "https://PKG.Example.Org/artifactory/npm",
				Placeholder:   "cohotfs_ph_ws_npm_sub_token",
			},
		},
	}
	writeJSONFile(t, bootPath, bootCfg)

	type chownCall struct {
		path string
		uid  int
		gid  int
	}
	var chownCalls []chownCall
	var stdout bytes.Buffer

	err := RunInit(context.Background(), InitOptions{
		BootJSONPath:       bootPath,
		ProfileCAPath:      profileCAPath,
		SystemCABundlePath: sysCAPath,
		ResolvConfPath:     resolvPath,
		RuntimeRunDir:      runDir,
		HomeMountPath:      homeDir,
		WorkMountPath:      workDir,
		Stdout:             &stdout,
		ChownFunc: func(path string, uid, gid int) error {
			chownCalls = append(chownCalls, chownCall{path: path, uid: uid, gid: gid})
			return nil
		},
		ExitSignalCh: makeReadyExitCh(),
	})
	if err != nil {
		t.Fatalf("RunInit failed: %v", err)
	}

	// Verify non-recursive chown happened on ONLY HomeMountPath and WorkMountPath.
	if len(chownCalls) != 2 {
		t.Fatalf("expected exactly 2 chown calls, got %d: %+v", len(chownCalls), chownCalls)
	}
	if chownCalls[0] != (chownCall{path: homeDir, uid: 1000, gid: 1000}) {
		t.Fatalf("unexpected first chown call: %+v", chownCalls[0])
	}
	if chownCalls[1] != (chownCall{path: workDir, uid: 1000, gid: 1000}) {
		t.Fatalf("unexpected second chown call: %+v", chownCalls[1])
	}

	// Verify /etc/resolv.conf was forcibly overwritten.
	resolvBytes, err := os.ReadFile(resolvPath)
	if err != nil {
		t.Fatalf("read resolv.conf: %v", err)
	}
	if string(resolvBytes) != "nameserver 10.0.2.3\n" {
		t.Fatalf("resolv.conf mismatch: got %q, want %q", string(resolvBytes), "nameserver 10.0.2.3\n")
	}

	// Verify merged CA bundle with newline boundary and mode 0644.
	caBundlePath := filepath.Join(runDir, "ca-bundle.crt")
	caBytes, err := os.ReadFile(caBundlePath)
	if err != nil {
		t.Fatalf("read ca-bundle.crt: %v", err)
	}
	wantCA := sysCAContent + "\n" + profileCAContent + "\n"
	if string(caBytes) != wantCA {
		t.Fatalf("ca-bundle.crt mismatch:\ngot:\n%s\nwant:\n%s", string(caBytes), wantCA)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(caBundlePath)
		if err != nil {
			t.Fatalf("stat ca-bundle.crt: %v", err)
		}
		if fi.Mode().Perm() != 0o644 {
			t.Fatalf("ca-bundle.crt mode = %#o, want 0644", fi.Mode().Perm())
		}
	}

	// Verify gh/hosts.yml content and permissions.
	ghDir := filepath.Join(runDir, "gh")
	ghHostsPath := filepath.Join(ghDir, "hosts.yml")
	ghBytes, err := os.ReadFile(ghHostsPath)
	if err != nil {
		t.Fatalf("read gh/hosts.yml: %v", err)
	}
	wantGH := "\"github.com\":\n    oauth_token: \"cohotfs_ph_ws_gh_api_token\"\n    user: \"work-dev\"\n    git_protocol: \"https\"\n"
	if string(ghBytes) != wantGH {
		t.Fatalf("gh/hosts.yml mismatch:\ngot:\n%q\nwant:\n%q", string(ghBytes), wantGH)
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(ghDir); err != nil || fi.Mode().Perm() != 0o755 {
			t.Fatalf("gh dir mode = %v (err=%v), want 0755", fi, err)
		}
		if fi, err := os.Stat(ghHostsPath); err != nil || fi.Mode().Perm() != 0o644 {
			t.Fatalf("gh/hosts.yml mode = %v (err=%v), want 0644", fi, err)
		}
	}

	// Verify npmrc content: scoped auth lines only, NEVER global registry=.
	npmrcPath := filepath.Join(runDir, "npmrc")
	npmrcBytes, err := os.ReadFile(npmrcPath)
	if err != nil {
		t.Fatalf("read npmrc: %v", err)
	}
	wantNPMRC := "//npm.internal.local/:_authToken=cohotfs_ph_ws_npm_corp_token\n" +
		"//pkg.example.org/artifactory/npm/:_authToken=cohotfs_ph_ws_npm_sub_token\n"
	if string(npmrcBytes) != wantNPMRC {
		t.Fatalf("npmrc mismatch:\ngot:\n%q\nwant:\n%q", string(npmrcBytes), wantNPMRC)
	}
	if strings.Contains(string(npmrcBytes), "registry=") {
		t.Fatalf("npmrc must never emit global registry= line: %q", string(npmrcBytes))
	}

	// Verify apt-ca.conf exact line.
	aptConfPath := filepath.Join(runDir, "apt-ca.conf")
	aptBytes, err := os.ReadFile(aptConfPath)
	if err != nil {
		t.Fatalf("read apt-ca.conf: %v", err)
	}
	wantAPT := "Acquire::https::CaInfo \"" + filepath.ToSlash(caBundlePath) + "\";\n"
	if string(aptBytes) != wantAPT {
		t.Fatalf("apt-ca.conf mismatch:\ngot:  %q\nwant: %q", string(aptBytes), wantAPT)
	}

	// Verify exact single-line JSON readiness marker.
	ev := parseReadyLine(t, stdout.String())
	if ev.Event != "ready" || ev.BootNonce != "nonce-broker-active-09" {
		t.Fatalf("unexpected ready event: %+v", ev)
	}
	if stdout.String() != `{"event":"ready","boot_nonce":"nonce-broker-active-09"}`+"\n" {
		t.Fatalf("unexpected raw ready line: %q", stdout.String())
	}

	// Verify dangling symlink at /etc/resolv.conf is replaced with a real file.
	if runtime.GOOS != "windows" {
		if err := os.Remove(resolvPath); err != nil {
			t.Fatalf("remove resolv.conf: %v", err)
		}
		if err := os.Symlink(filepath.Join(dir, "nonexistent-stub-resolv.conf"), resolvPath); err != nil {
			t.Fatalf("create dangling resolv symlink: %v", err)
		}
		stdout.Reset()
		if err := RunInit(context.Background(), InitOptions{
			BootJSONPath:       bootPath,
			ProfileCAPath:      profileCAPath,
			SystemCABundlePath: sysCAPath,
			ResolvConfPath:     resolvPath,
			RuntimeRunDir:      runDir,
			HomeMountPath:      homeDir,
			WorkMountPath:      workDir,
			Stdout:             &stdout,
			SkipChown:          true,
			ExitSignalCh:       makeReadyExitCh(),
		}); err != nil {
			t.Fatalf("RunInit with dangling resolv.conf symlink failed: %v", err)
		}
		lfi, err := os.Lstat(resolvPath)
		if err != nil {
			t.Fatalf("lstat replaced resolv.conf: %v", err)
		}
		if lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular() {
			t.Fatalf("resolv.conf should be a regular file after replacement, got mode %v", lfi.Mode())
		}
		gotResolv, err := os.ReadFile(resolvPath)
		if err != nil {
			t.Fatalf("read replaced resolv.conf: %v", err)
		}
		if string(gotResolv) != BrokerResolvConfContent {
			t.Fatalf("replaced resolv.conf = %q, want %q", string(gotResolv), BrokerResolvConfContent)
		}
	}
}

func TestRunInitNonActiveBrokerModesSkipStep4(t *testing.T) {
	cases := []struct {
		name               string
		authMode           string
		detached           bool
		networkCut         bool
		wantResolvOverride bool
	}{
		{
			name:               "broker_detached",
			authMode:           "broker",
			detached:           true,
			networkCut:         false,
			wantResolvOverride: true,
		},
		{
			name:               "broker_network_cut",
			authMode:           "broker",
			detached:           true,
			networkCut:         true,
			wantResolvOverride: false,
		},
		{
			name:               "self_mode",
			authMode:           "self",
			detached:           false,
			networkCut:         false,
			wantResolvOverride: false,
		},
		{
			name:               "none_mode",
			authMode:           "none",
			detached:           false,
			networkCut:         false,
			wantResolvOverride: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			runDir := filepath.Join(dir, "run", "cohotfs")
			resolvPath := filepath.Join(dir, "etc", "resolv.conf")
			bootPath := filepath.Join(runDir, "boot.json")
			missingProfileCA := filepath.Join(runDir, "profile-ca.crt") // intentionally absent

			const originalResolv = "nameserver 9.9.9.9\n"
			if err := os.MkdirAll(filepath.Dir(resolvPath), 0o755); err != nil {
				t.Fatalf("mkdir resolv dir: %v", err)
			}
			if err := os.WriteFile(resolvPath, []byte(originalResolv), 0o644); err != nil {
				t.Fatalf("seed resolv.conf: %v", err)
			}

			nonce := "nonce-" + tc.name
			writeJSONFile(t, bootPath, BootConfig{
				WSID:       "k7m2p9q4r8x2",
				BootNonce:  nonce,
				AuthMode:   tc.authMode,
				Detached:   tc.detached,
				NetworkCut: tc.networkCut,
				Hosts: []BootHostEntry{
					{
						Host:          "api.github.com",
						Slot:          "gh_api",
						GHHost:        "github.com",
						GHUser:        "user",
						NPMRCRegistry: "https://npm.internal.local/",
						Placeholder:   "cohotfs_ph_unused",
					},
				},
			})

			var stdout bytes.Buffer
			err := RunInit(context.Background(), InitOptions{
				BootJSONPath:       bootPath,
				ProfileCAPath:      missingProfileCA,
				SystemCABundlePath: filepath.Join(dir, "missing-sys-ca.crt"),
				ResolvConfPath:     resolvPath,
				RuntimeRunDir:      runDir,
				HomeMountPath:      filepath.Join(dir, "nonexistent-home"),
				WorkMountPath:      filepath.Join(dir, "nonexistent-work"),
				Stdout:             &stdout,
				SkipChown:          true,
				ExitSignalCh:       makeReadyExitCh(),
			})
			if err != nil {
				t.Fatalf("RunInit(%s) failed: %v", tc.name, err)
			}

			// Verify resolv.conf behavior.
			resolvData, err := os.ReadFile(resolvPath)
			if err != nil {
				t.Fatalf("read resolv.conf: %v", err)
			}
			if tc.wantResolvOverride {
				if string(resolvData) != BrokerResolvConfContent {
					t.Fatalf("resolv.conf = %q, want %q", string(resolvData), BrokerResolvConfContent)
				}
			} else {
				if string(resolvData) != originalResolv {
					t.Fatalf("resolv.conf was modified unexpectedly: got %q, want %q", string(resolvData), originalResolv)
				}
			}

			// Verify NONE of step 4 files were created.
			for _, rel := range []string{"ca-bundle.crt", filepath.Join("gh", "hosts.yml"), "npmrc", "apt-ca.conf"} {
				p := filepath.Join(runDir, rel)
				if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("step 4 file %q should not exist in mode %s (err=%v)", rel, tc.name, err)
				}
			}

			ev := parseReadyLine(t, stdout.String())
			if ev.Event != "ready" || ev.BootNonce != nonce {
				t.Fatalf("unexpected ready event: %+v", ev)
			}
		})
	}
}

func TestRunInitChownSymlinkRefusalAndValidation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink mountpoint refusal test requires Unix")
	}

	dir := t.TempDir()
	runDir := filepath.Join(dir, "run")
	bootPath := filepath.Join(runDir, "boot.json")
	writeJSONFile(t, bootPath, BootConfig{
		WSID:      "k7m2p9q4r8x2",
		BootNonce: "nonce-symlink-test",
		AuthMode:  "self",
	})

	targetDir := filepath.Join(dir, "sensitive-target")
	if err := os.MkdirAll(targetDir, 0o755); err != nil {
		t.Fatalf("mkdir target: %v", err)
	}
	homeSymlink := filepath.Join(dir, "home-symlink")
	if err := os.Symlink(targetDir, homeSymlink); err != nil {
		t.Fatalf("create symlink: %v", err)
	}

	called := false
	var stdout bytes.Buffer
	err := RunInit(context.Background(), InitOptions{
		BootJSONPath:  bootPath,
		RuntimeRunDir: runDir,
		HomeMountPath: homeSymlink,
		WorkMountPath: filepath.Join(dir, "missing-work"),
		Stdout:        &stdout,
		ChownFunc: func(path string, uid, gid int) error {
			called = true
			return nil
		},
		ExitSignalCh: makeReadyExitCh(),
	})
	if err == nil {
		t.Fatalf("expected symlink refusal error from RunInit")
	}
	if called {
		t.Fatalf("ChownFunc must NOT be called on a symlink mountpoint")
	}
	if stdout.Len() != 0 {
		t.Fatalf("stdout must remain empty on failed init, got %q", stdout.String())
	}

	// Regular file at WorkMountPath must also be refused.
	fileWork := filepath.Join(dir, "work-file")
	if err := os.WriteFile(fileWork, []byte("not-a-dir"), 0o644); err != nil {
		t.Fatalf("write work file: %v", err)
	}
	err = RunInit(context.Background(), InitOptions{
		BootJSONPath:  bootPath,
		RuntimeRunDir: runDir,
		HomeMountPath: filepath.Join(dir, "missing-home"),
		WorkMountPath: fileWork,
		Stdout:        &stdout,
		ChownFunc: func(path string, uid, gid int) error {
			called = true
			return nil
		},
		ExitSignalCh: makeReadyExitCh(),
	})
	if err == nil || called {
		t.Fatalf("expected refusal for non-directory mountpoint (err=%v, called=%v)", err, called)
	}
}

func TestRunInitBrokerErrorCasesAndSystemCAOptional(t *testing.T) {
	dir := t.TempDir()
	runDir := filepath.Join(dir, "run")
	resolvPath := filepath.Join(dir, "etc", "resolv.conf")
	bootPath := filepath.Join(runDir, "boot.json")
	profileCAPath := filepath.Join(runDir, "profile-ca.crt")

	// 1. Contradictory broker config (network_cut=true, detached=false) fails closed.
	writeJSONFile(t, bootPath, BootConfig{
		WSID:       "k7m2p9q4r8x2",
		BootNonce:  "nonce-bad",
		AuthMode:   "broker",
		Detached:   false,
		NetworkCut: true,
	})
	var stdout bytes.Buffer
	if err := RunInit(context.Background(), InitOptions{
		BootJSONPath:   bootPath,
		ResolvConfPath: resolvPath,
		RuntimeRunDir:  runDir,
		Stdout:         &stdout,
		SkipChown:      true,
		ExitSignalCh:   makeReadyExitCh(),
	}); err == nil {
		t.Fatalf("expected error for network_cut=true && detached=false")
	}

	// 2. Missing profile-ca.crt in active broker mode must fail.
	writeJSONFile(t, bootPath, BootConfig{
		WSID:      "k7m2p9q4r8x2",
		BootNonce: "nonce-missing-ca",
		AuthMode:  "broker",
	})
	if err := RunInit(context.Background(), InitOptions{
		BootJSONPath:       bootPath,
		ProfileCAPath:      profileCAPath,
		SystemCABundlePath: filepath.Join(dir, "missing-sys.crt"),
		ResolvConfPath:     resolvPath,
		RuntimeRunDir:      runDir,
		Stdout:             &stdout,
		SkipChown:          true,
		ExitSignalCh:       makeReadyExitCh(),
	}); err == nil {
		t.Fatalf("expected error when profile-ca.crt is missing")
	}

	// 3. Empty/whitespace profile-ca.crt must fail.
	if err := os.WriteFile(profileCAPath, []byte("   \n\t\n"), 0o644); err != nil {
		t.Fatalf("write empty profile CA: %v", err)
	}
	if err := RunInit(context.Background(), InitOptions{
		BootJSONPath:       bootPath,
		ProfileCAPath:      profileCAPath,
		SystemCABundlePath: filepath.Join(dir, "missing-sys.crt"),
		ResolvConfPath:     resolvPath,
		RuntimeRunDir:      runDir,
		Stdout:             &stdout,
		SkipChown:          true,
		ExitSignalCh:       makeReadyExitCh(),
	}); err == nil {
		t.Fatalf("expected error when profile-ca.crt is empty")
	}

	// 4. Valid profile-ca.crt with missing SystemCABundlePath succeeds.
	const onlyProfileCA = "-----BEGIN CERTIFICATE-----\nONLY-PROFILE\n-----END CERTIFICATE-----\n"
	if err := os.WriteFile(profileCAPath, []byte(onlyProfileCA), 0o644); err != nil {
		t.Fatalf("write valid profile CA: %v", err)
	}
	stdout.Reset()
	ctx, cancel := context.WithCancel(context.Background())
	// Use a pipe-like writer that cancels ctx once ready marker is written.
	w := &callbackWriter{
		buf: &stdout,
		onWrite: func() {
			cancel()
		},
	}
	if err := RunInit(ctx, InitOptions{
		BootJSONPath:       bootPath,
		ProfileCAPath:      profileCAPath,
		SystemCABundlePath: filepath.Join(dir, "missing-sys.crt"),
		ResolvConfPath:     resolvPath,
		RuntimeRunDir:      runDir,
		Stdout:             w,
		SkipChown:          true,
	}); err != nil {
		t.Fatalf("RunInit with missing system CA failed: %v", err)
	}

	merged, err := os.ReadFile(filepath.Join(runDir, "ca-bundle.crt"))
	if err != nil {
		t.Fatalf("read ca-bundle.crt: %v", err)
	}
	if string(merged) != onlyProfileCA {
		t.Fatalf("ca-bundle.crt = %q, want %q", string(merged), onlyProfileCA)
	}
	ev := parseReadyLine(t, stdout.String())
	if ev.BootNonce != "nonce-missing-ca" {
		t.Fatalf("unexpected ready nonce: %+v", ev)
	}

	// 5. Non-https npmrc_registry must be rejected.
	writeJSONFile(t, bootPath, BootConfig{
		WSID:      "k7m2p9q4r8x2",
		BootNonce: "nonce-bad-npm",
		AuthMode:  "broker",
		Hosts: []BootHostEntry{
			{
				Host:          "npm.internal.local",
				Slot:          "npm",
				NPMRCRegistry: "http://npm.internal.local/",
				Placeholder:   "cohotfs_ph_test",
			},
		},
	})
	if err := RunInit(context.Background(), InitOptions{
		BootJSONPath:       bootPath,
		ProfileCAPath:      profileCAPath,
		SystemCABundlePath: filepath.Join(dir, "missing-sys.crt"),
		ResolvConfPath:     resolvPath,
		RuntimeRunDir:      runDir,
		Stdout:             &bytes.Buffer{},
		SkipChown:          true,
		ExitSignalCh:       makeReadyExitCh(),
	}); err == nil {
		t.Fatalf("expected error for non-https npmrc_registry")
	}
}

type callbackWriter struct {
	buf     *bytes.Buffer
	onWrite func()
}

func (w *callbackWriter) Write(p []byte) (int, error) {
	n, err := w.buf.Write(p)
	if w.onWrite != nil {
		w.onWrite()
	}
	return n, err
}

func TestRunCredentialHelper(t *testing.T) {
	dir := t.TempDir()
	bootPath := filepath.Join(dir, "boot.json")

	writeJSONFile(t, bootPath, BootConfig{
		WSID:      "k7m2p9q4r8x2",
		BootNonce: "nonce-cred",
		AuthMode:  "broker",
		Hosts: []BootHostEntry{
			{
				Host:          "github.com",
				Slot:          "gh_git",
				BasicUsername: "x-access-token",
				Placeholder:   "cohotfs_ph_k7m2p9q4r8x2_gh_git_9z8y7x6w",
			},
			{
				Host:        "api.github.com",
				Slot:        "gh_api",
				Placeholder: "cohotfs_ph_k7m2p9q4r8x2_gh_api_5v4u3t2s",
				// No BasicUsername: should not be emitted by git credential helper.
			},
		},
	})

	// 1. store and erase return nil silently even with non-existent bootPath.
	for _, op := range []string{"store", "erase"} {
		var out bytes.Buffer
		if err := RunCredentialHelper(filepath.Join(dir, "missing.json"), op, strings.NewReader("protocol=https\nhost=github.com\n\n"), &out); err != nil {
			t.Fatalf("op %q failed: %v", op, err)
		}
		if out.Len() != 0 {
			t.Fatalf("op %q wrote unexpected output %q", op, out.String())
		}
	}

	// 2. Unsupported op fails.
	if err := RunCredentialHelper(bootPath, "fill", strings.NewReader(""), &bytes.Buffer{}); err == nil {
		t.Fatalf("expected error for unsupported op")
	}

	// 3. Matching HTTPS host emits username/password.
	var out bytes.Buffer
	in := strings.NewReader("protocol=https\nhost=github.com\npath=myorg/repo.git\n\n")
	if err := RunCredentialHelper(bootPath, "get", in, &out); err != nil {
		t.Fatalf("get github.com failed: %v", err)
	}
	want := "username=x-access-token\npassword=cohotfs_ph_k7m2p9q4r8x2_gh_git_9z8y7x6w\n\n"
	if out.String() != want {
		t.Fatalf("get output mismatch:\ngot:  %q\nwant: %q", out.String(), want)
	}

	// 4. Case-insensitive host and default :443 stripping with CRLF input.
	out.Reset()
	in = strings.NewReader("protocol=HTTPS\r\nhost=GitHub.COM:443\r\n\r\n")
	if err := RunCredentialHelper(bootPath, "get", in, &out); err != nil {
		t.Fatalf("get GitHub.COM:443 failed: %v", err)
	}
	if out.String() != want {
		t.Fatalf("get GitHub.COM:443 mismatch: got %q, want %q", out.String(), want)
	}

	// 5. Live pipe stopping on blank line without EOF (must not deadlock).
	pr, pw := io.Pipe()
	defer pr.Close()
	defer pw.Close()
	go func() {
		_, _ = io.WriteString(pw, "protocol=https\nhost=github.com\n\n")
	}()
	out.Reset()
	done := make(chan error, 1)
	go func() {
		done <- RunCredentialHelper(bootPath, "get", pr, &out)
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("live pipe get failed: %v", err)
		}
		if out.String() != want {
			t.Fatalf("live pipe output mismatch: got %q, want %q", out.String(), want)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("RunCredentialHelper deadlocked waiting for EOF after blank line")
	}

	// 6. Non-https protocols, unknown hosts, non-443 ports, and hosts without
	// BasicUsername must exit cleanly with empty output.
	refusedInputs := []struct {
		name  string
		input string
	}{
		{"http_protocol", "protocol=http\nhost=github.com\n\n"},
		{"ssh_protocol", "protocol=ssh\nhost=github.com\n\n"},
		{"missing_protocol", "host=github.com\n\n"},
		{"empty_host", "protocol=https\nhost=\n\n"},
		{"non_443_port", "protocol=https\nhost=github.com:8443\n\n"},
		{"unknown_host", "protocol=https\nhost=gitlab.com\n\n"},
		{"missing_basic_username", "protocol=https\nhost=api.github.com\n\n"},
		{"conflicting_host", "protocol=https\nhost=github.com\nhost=evil.example\n\n"},
	}
	for _, tc := range refusedInputs {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := RunCredentialHelper(bootPath, "get", strings.NewReader(tc.input), &buf); err != nil {
				t.Fatalf("unexpected error for %s: %v", tc.name, err)
			}
			if buf.Len() != 0 {
				t.Fatalf("expected empty output for %s, got %q", tc.name, buf.String())
			}
		})
	}

	// 7. Detached and non-broker (including empty AuthMode) boot configs must
	// fail closed with empty output.
	for _, tc := range []struct {
		name     string
		authMode string
		detached bool
	}{
		{"detached_broker", "broker", true},
		{"empty_auth_mode", "", false},
		{"self_auth_mode", "self", false},
		{"none_auth_mode", "none", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath := filepath.Join(dir, "boot-"+tc.name+".json")
			writeJSONFile(t, cfgPath, BootConfig{
				AuthMode: tc.authMode,
				Detached: tc.detached,
				Hosts: []BootHostEntry{
					{Host: "github.com", BasicUsername: "x-access-token", Placeholder: "cohotfs_ph_old"},
				},
			})
			var buf bytes.Buffer
			if err := RunCredentialHelper(cfgPath, "get", strings.NewReader("protocol=https\nhost=github.com\n\n"), &buf); err != nil {
				t.Fatalf("%s get failed: %v", tc.name, err)
			}
			if buf.Len() != 0 {
				t.Fatalf("%s emitted credentials unexpectedly: %q", tc.name, buf.String())
			}
		})
	}

	// 8. Control characters (newline/CR) in username or placeholder must error
	// and write nothing to stdout.
	badBoot := filepath.Join(dir, "boot-inject.json")
	writeJSONFile(t, badBoot, BootConfig{
		AuthMode: "broker",
		Hosts: []BootHostEntry{
			{Host: "github.com", BasicUsername: "user\nquit=1", Placeholder: "cohotfs_ph_valid"},
		},
	})
	out.Reset()
	if err := RunCredentialHelper(badBoot, "get", strings.NewReader("protocol=https\nhost=github.com\n\n"), &out); err == nil {
		t.Fatalf("expected error for newline in basic_username")
	}
	if out.Len() != 0 {
		t.Fatalf("expected empty stdout on injection error, got %q", out.String())
	}

	badBootCR := filepath.Join(dir, "boot-inject-cr.json")
	writeJSONFile(t, badBootCR, BootConfig{
		AuthMode: "broker",
		Hosts: []BootHostEntry{
			{Host: "github.com", BasicUsername: "x-access-token", Placeholder: "ph\rpassword=evil"},
		},
	})
	out.Reset()
	if err := RunCredentialHelper(badBootCR, "get", strings.NewReader("protocol=https\nhost=github.com\n\n"), &out); err == nil {
		t.Fatalf("expected error for CR in placeholder")
	}

	// 9. Oversized stdin (> 64 KiB) must be rejected.
	huge := strings.Repeat("x=y\n", int(MaxCredHelperInputBytes/4)+10)
	if err := RunCredentialHelper(bootPath, "get", strings.NewReader(huge), &bytes.Buffer{}); err == nil {
		t.Fatalf("expected error for oversized credential helper input")
	}
}

func startMockSignServer(t *testing.T, handler func(conn net.Conn)) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen tcp: %v", err)
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer c.Close()
				handler(c)
			}(conn)
		}
	}()
	return ln.Addr().String(), func() {
		_ = ln.Close()
		wg.Wait()
	}
}

func readSignRPCFrame(conn net.Conn) (SignRPCRequest, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return SignRPCRequest{}, err
	}
	n := binary.BigEndian.Uint32(lenBuf[:])
	if n == 0 || n > MaxSignReqFrameBytes {
		return SignRPCRequest{}, errors.New("invalid req frame length")
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(conn, body); err != nil {
		return SignRPCRequest{}, err
	}
	var req SignRPCRequest
	if err := json.Unmarshal(body, &req); err != nil {
		return SignRPCRequest{}, err
	}
	return req, nil
}

func writeSignRPCFrame(conn net.Conn, resp SignRPCResponse) error {
	body, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(body)))
	if _, err := conn.Write(lenBuf[:]); err != nil {
		return err
	}
	_, err = conn.Write(body)
	return err
}

func TestRunSSHSignProgramFileAndStdin(t *testing.T) {
	const testSig = "-----BEGIN SSH SIGNATURE-----\nU1NIU0lH-TEST-SIGNATURE\n-----END SSH SIGNATURE-----\n"
	const commitPayload = "tree 0000000000000000000000000000000000000000\nauthor Dev <dev@example.local> 1700000000 +0000\ncommitter Dev <dev@example.local> 1700000000 +0000\n\ninitial commit\n"

	var lastDecoded []byte
	var mu sync.Mutex
	addr, closeSrv := startMockSignServer(t, func(conn net.Conn) {
		req, err := readSignRPCFrame(conn)
		if err != nil {
			t.Errorf("server read req: %v", err)
			return
		}
		if req.Op != "sign" {
			t.Errorf("unexpected op %q", req.Op)
		}
		decoded, err := base64.StdEncoding.DecodeString(req.Payload)
		if err != nil {
			t.Errorf("decode payload base64: %v", err)
			return
		}
		mu.Lock()
		lastDecoded = decoded
		mu.Unlock()
		if err := writeSignRPCFrame(conn, SignRPCResponse{OK: true, Signature: testSig}); err != nil {
			t.Errorf("server write resp: %v", err)
		}
	})
	defer closeSrv()

	dir := t.TempDir()
	bufFile := filepath.Join(dir, "commit-msg")
	if err := os.WriteFile(bufFile, []byte(commitPayload), 0o600); err != nil {
		t.Fatalf("write buffer file: %v", err)
	}

	// 1. Standard Git invocation: -Y sign -n git -f <key> -U <bufferfile> -> <bufferfile>.sig
	var stdout, stderr bytes.Buffer
	args := []string{"-Y", "sign", "-n", "git", "-f", filepath.Join(dir, "pub.key"), "-U", bufFile}
	if err := RunSSHSignProgram(context.Background(), args, addr, "", nil, &stdout, &stderr); err != nil {
		t.Fatalf("RunSSHSignProgram file mode failed: %v", err)
	}
	if stdout.Len() != 0 {
		t.Fatalf("expected empty stdout in file mode, got %q", stdout.String())
	}

	sigPath := bufFile + ".sig"
	sigBytes, err := os.ReadFile(sigPath)
	if err != nil {
		t.Fatalf("read .sig file: %v", err)
	}
	if string(sigBytes) != testSig {
		t.Fatalf(".sig mismatch:\ngot:  %q\nwant: %q", string(sigBytes), testSig)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(sigPath)
		if err != nil {
			t.Fatalf("stat .sig: %v", err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf(".sig mode = %#o, want 0600", fi.Mode().Perm())
		}

		// Refusing symlink at <bufferFile>.sig and symlink parent dir.
		symBuf := filepath.Join(dir, "commit-sym-sig")
		if err := os.WriteFile(symBuf, []byte(commitPayload), 0o600); err != nil {
			t.Fatalf("write symBuf: %v", err)
		}
		targetFile := filepath.Join(dir, "do-not-overwrite")
		if err := os.WriteFile(targetFile, []byte("original"), 0o600); err != nil {
			t.Fatalf("write targetFile: %v", err)
		}
		if err := os.Symlink(targetFile, symBuf+".sig"); err != nil {
			t.Fatalf("symlink .sig: %v", err)
		}
		if err := RunSSHSignProgram(context.Background(), []string{"-Y", "sign", "-n", "git", symBuf}, addr, "", nil, &stdout, &stderr); err == nil {
			t.Fatalf("expected refusal when <bufferFile>.sig is a symlink")
		}
		gotTarget, err := os.ReadFile(targetFile)
		if err != nil || string(gotTarget) != "original" {
			t.Fatalf("symlink target was modified: %q (err=%v)", string(gotTarget), err)
		}
	}
	mu.Lock()
	if string(lastDecoded) != commitPayload {
		t.Fatalf("server decoded payload mismatch: got %q, want %q", string(lastDecoded), commitPayload)
	}
	mu.Unlock()

	// 2. Stdin mode with combined flags (-UYsign -ngit -f...) and omitted bufferfile -> stdout.
	stdout.Reset()
	combinedArgs := []string{"-UYsign", "-ngit", "-f" + filepath.Join(dir, "pub.key")}
	if err := RunSSHSignProgram(context.Background(), combinedArgs, addr, "", strings.NewReader(commitPayload), &stdout, &stderr); err != nil {
		t.Fatalf("RunSSHSignProgram stdin mode failed: %v", err)
	}
	if stdout.String() != testSig {
		t.Fatalf("stdin mode signature mismatch: got %q, want %q", stdout.String(), testSig)
	}

	// 3. Stdin mode with explicit "-" positional argument.
	stdout.Reset()
	dashArgs := []string{"-Y", "sign", "-n", "git", "-f", filepath.Join(dir, "pub.key"), "-"}
	if err := RunSSHSignProgram(context.Background(), dashArgs, addr, "", strings.NewReader(commitPayload), &stdout, &stderr); err != nil {
		t.Fatalf("RunSSHSignProgram '-' stdin mode failed: %v", err)
	}
	if stdout.String() != testSig {
		t.Fatalf("'-' stdin mode signature mismatch: got %q, want %q", stdout.String(), testSig)
	}

	// 4. Exact 65536-byte boundary payload succeeds.
	maxPayload := bytes.Repeat([]byte("z"), MaxSignPayloadBytes)
	stdout.Reset()
	if err := RunSSHSignProgram(context.Background(), []string{"-Y", "sign", "-n", "git"}, addr, "", bytes.NewReader(maxPayload), &stdout, &stderr); err != nil {
		t.Fatalf("exact 64 KiB payload failed: %v", err)
	}
	mu.Lock()
	if !bytes.Equal(lastDecoded, maxPayload) {
		t.Fatalf("server received %d bytes, want %d", len(lastDecoded), len(maxPayload))
	}
	mu.Unlock()
}

func TestRunSSHSignProgramRejections(t *testing.T) {
	var connections atomic.Int32
	addr, closeSrv := startMockSignServer(t, func(conn net.Conn) {
		connections.Add(1)
		if _, err := readSignRPCFrame(conn); err != nil {
			t.Errorf("server read req: %v", err)
			return
		}
		if err := writeSignRPCFrame(conn, SignRPCResponse{OK: false, Error: "broker_offline"}); err != nil {
			t.Errorf("server write resp: %v", err)
		}
	})
	defer closeSrv()

	dir := t.TempDir()

	// 1. Oversized payload (> 65536 bytes) rejected locally before connecting.
	oversized := bytes.Repeat([]byte("x"), MaxSignPayloadBytes+1)
	oversizedFile := filepath.Join(dir, "too-big")
	if err := os.WriteFile(oversizedFile, oversized, 0o600); err != nil {
		t.Fatalf("write oversized file: %v", err)
	}
	if err := RunSSHSignProgram(context.Background(), []string{"-Y", "sign", "-n", "git", oversizedFile}, addr, "", nil, &bytes.Buffer{}, &bytes.Buffer{}); err == nil {
		t.Fatalf("expected error for payload > 64 KiB from file")
	}
	if err := RunSSHSignProgram(context.Background(), []string{"-Y", "sign", "-n", "git"}, addr, "", bytes.NewReader(oversized), &bytes.Buffer{}, &bytes.Buffer{}); err == nil {
		t.Fatalf("expected error for payload > 64 KiB from stdin")
	}

	// 2. Non-git namespace, missing namespace, and flag-parsing bypass attempts
	// must be rejected locally before connecting.
	for _, args := range [][]string{
		{"-Y", "sign", "-n", "file"},
		{"-Y", "sign", "-n", "ssh"},
		{"-Y", "sign"},
		{"-Y", "keygen"},
		{"-Y", "unknown-op"},
		{"-n", "git"},
		{"-Y", "sign", "-n", "git", "file-one", "file-two"},
		{"-Z", "-Y", "verify", "-Y", "sign"},
		{"-Z", "-Y", "sign", "-Y", "verify"},
		{"--Yverify"},
		{"--Ysign", "-n", "git"},
		{"-Y", "sign", "--badopt", "-n", "git"},
	} {
		if err := RunSSHSignProgram(context.Background(), args, addr, "", strings.NewReader("payload"), &bytes.Buffer{}, &bytes.Buffer{}); err == nil {
			t.Fatalf("expected fail-closed rejection for args %v", args)
		}
	}

	if got := connections.Load(); got != 0 {
		t.Fatalf("rejected invocations must not dial sign server, got %d connections", got)
	}

	// 3. Broker rejection (ok=false) returns error containing server detail
	// and does not create .sig file.
	okFile := filepath.Join(dir, "commit-denied")
	if err := os.WriteFile(okFile, []byte("payload"), 0o600); err != nil {
		t.Fatalf("write commit-denied: %v", err)
	}
	err := RunSSHSignProgram(context.Background(), []string{"-Y", "sign", "-n", "git", okFile}, addr, "", nil, &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "broker_offline") {
		t.Fatalf("expected broker_offline error, got %v", err)
	}
	if _, statErr := os.Stat(okFile + ".sig"); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("denied sign must not create .sig file")
	}
}

func TestRunSSHSignProgramOversizedResponseFrameRejectedBeforeAlloc(t *testing.T) {
	// Malicious server advertises a 2 GiB (or 16 KiB + 1) response frame and
	// never sends body bytes. Client must fail immediately upon reading the
	// 4-byte length prefix without attempting huge allocation or hanging.
	for _, advertisedLen := range []uint32{0, MaxSignRespFrameBytes + 1, 0x7fffffff} {
		addr, closeSrv := startMockSignServer(t, func(conn net.Conn) {
			if _, err := readSignRPCFrame(conn); err != nil {
				t.Errorf("server read req: %v", err)
				return
			}
			var lenBuf [4]byte
			binary.BigEndian.PutUint32(lenBuf[:], advertisedLen)
			_, _ = conn.Write(lenBuf[:])
			// Keep connection open briefly to ensure client rejects based on
			// length header immediately rather than waiting for EOF.
			time.Sleep(200 * time.Millisecond)
		})

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		err := RunSSHSignProgram(ctx, []string{"-Y", "sign", "-n", "git"}, addr, "", strings.NewReader("payload"), &bytes.Buffer{}, &bytes.Buffer{})
		cancel()
		closeSrv()

		if err == nil {
			t.Fatalf("expected error for advertised response length %d", advertisedLen)
		}
	}
}

func TestRunSSHSignProgramLocalDelegation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell script delegation test requires Unix")
	}

	dir := t.TempDir()
	fakeKeygen := filepath.Join(dir, "fake-ssh-keygen")
	script := `#!/bin/sh
printf "ARGS:%s\n" "$*"
printf "STDIN:"
cat
printf "\n"
printf "STDERR-MARKER\n" >&2
`
	if err := os.WriteFile(fakeKeygen, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake ssh-keygen script: %v", err)
	}

	for _, action := range []string{"verify", "check-novalidate", "find-principals"} {
		t.Run(action, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			args := []string{"-Y", action, "-n", "git", "-f", "/tmp/allowed", "-I", "dev@example.local", "-s", "/tmp/test.sig", "-O", "hashalg=sha512", "-r", "/tmp/revoked", "-v", "-q"}
			err := RunSSHSignProgram(
				context.Background(),
				args,
				"127.0.0.1:1", // unused; must NOT dial sign RPC for verification actions
				fakeKeygen,
				strings.NewReader("verify-input-data"),
				&stdout,
				&stderr,
			)
			if err != nil {
				t.Fatalf("delegation for -Y %s failed: %v", action, err)
			}
			wantArgsLine := "ARGS:-Y " + action + " -n git -f /tmp/allowed -I dev@example.local -s /tmp/test.sig -O hashalg=sha512 -r /tmp/revoked -v -q\n"
			if !strings.Contains(stdout.String(), wantArgsLine) {
				t.Fatalf("delegated stdout missing args line %q: got %q", wantArgsLine, stdout.String())
			}
			if !strings.Contains(stdout.String(), "STDIN:verify-input-data\n") {
				t.Fatalf("delegated stdout missing stdin content: got %q", stdout.String())
			}
			if strings.TrimSpace(stderr.String()) != "STDERR-MARKER" {
				t.Fatalf("delegated stderr mismatch: got %q", stderr.String())
			}
		})
	}

	// Disallowed flags in verify delegation must fail closed WITHOUT invoking ssh-keygen.
	markerFile := filepath.Join(dir, "invoked-marker")
	sentinelKeygen := filepath.Join(dir, "sentinel-ssh-keygen")
	sentinelScript := "#!/bin/sh\ntouch " + markerFile + "\nexit 0\n"
	if err := os.WriteFile(sentinelKeygen, []byte(sentinelScript), 0o755); err != nil {
		t.Fatalf("write sentinel ssh-keygen: %v", err)
	}
	disallowedVerifyCases := [][]string{
		{"-Y", "verify", "-Z", "aes256-ctr"},
		{"-Z", "-Y", "verify", "-Y", "sign"},
		{"-Z", "-Y", "sign", "-Y", "verify"},
		{"--Yverify"},
		{"-Y", "verify", "--unknown"},
		{"-Y", "verify", "-t", "ed25519"},
		{"-Y", "verify", "-N", ""},
		{"-Y", "verify", "-C", "comment"},
		{"-Y", "verify", "-U"},
		{"-Y", "find-principals", "-t", "rsa"},
		{"-Y", "check-novalidate", "-Z", "none"},
	}
	for _, args := range disallowedVerifyCases {
		if err := RunSSHSignProgram(context.Background(), args, "127.0.0.1:1", sentinelKeygen, strings.NewReader(""), &bytes.Buffer{}, &bytes.Buffer{}); err == nil {
			t.Fatalf("expected disallowed verify args %v to fail closed", args)
		}
	}
	if _, err := os.Lstat(markerFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("sentinel ssh-keygen must never be executed for disallowed verify args")
	}
}

func TestRenderGHHostsYAMLSpecialValuesAndAPTCAConfRejections(t *testing.T) {
	// YAML-special values (booleans, numbers, colons, aliases, nulls, comments)
	// must be emitted as JSON double-quoted YAML 1.2 strings.
	specialUsers := []struct {
		host      string
		user      string
		wantQuote string
	}{
		{"gh-bool.local", "true", `"true"`},
		{"gh-num.local", "1234", `"1234"`},
		{"gh-map.local", "a: b", `"a: b"`},
		{"gh-alias.local", "*alias", `"*alias"`},
		{"gh-null.local", "null", `"null"`},
		{"gh-comment.local", "dev # team", `"dev # team"`},
	}

	var entries []BootHostEntry
	for _, tc := range specialUsers {
		entries = append(entries, BootHostEntry{
			Host:        tc.host,
			Slot:        "slot_" + tc.host,
			GHHost:      tc.host,
			GHUser:      tc.user,
			Placeholder: "cohotfs_ph_tok: # *ref",
		})
	}

	out, ok, err := renderGHHostsYAML(entries)
	if err != nil || !ok {
		t.Fatalf("renderGHHostsYAML failed: ok=%v err=%v", ok, err)
	}
	for _, tc := range specialUsers {
		wantBlock := `"` + tc.host + `":` + "\n" +
			`    oauth_token: "cohotfs_ph_tok: # *ref"` + "\n" +
			`    user: ` + tc.wantQuote + "\n" +
			`    git_protocol: "https"` + "\n"
		if !strings.Contains(out, wantBlock) {
			t.Fatalf("gh/hosts.yml missing expected quoted block for %s:\ngot:\n%s\nwant substring:\n%s", tc.host, out, wantBlock)
		}
	}

	// renderAPTCAConf must reject backslash, semicolon, quote, and control chars.
	for _, badPath := range []string{
		"",
		`/run/cohotfs/ca\bundle.crt`,
		`/run/cohotfs/ca;evil.crt`,
		`/run/cohotfs/ca"bundle.crt`,
		"/run/cohotfs/ca\nbundle.crt",
		"/run/cohotfs/ca\rbundle.crt",
		"/run/cohotfs/ca\x00bundle.crt",
	} {
		if _, err := renderAPTCAConf(badPath); err == nil {
			t.Fatalf("expected renderAPTCAConf to reject %q", badPath)
		}
	}
}

func TestRunInitParentSymlinkRefusalAndDirectWriteNoFollow(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("parent symlink refusal test requires Unix")
	}

	dir := t.TempDir()
	runDir := filepath.Join(dir, "run", "cohotfs")
	bootPath := filepath.Join(runDir, "boot.json")
	profileCAPath := filepath.Join(runDir, "profile-ca.crt")

	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatalf("mkdir runDir: %v", err)
	}
	if err := os.WriteFile(profileCAPath, []byte("-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----\n"), 0o644); err != nil {
		t.Fatalf("write profileCA: %v", err)
	}
	writeJSONFile(t, bootPath, BootConfig{
		WSID:      "k7m2p9q4r8x2",
		BootNonce: "nonce-parent-sym",
		AuthMode:  "broker",
	})

	// 1. Symlink parent on /etc/resolv.conf must be refused without writing target.
	realEtc := filepath.Join(dir, "real-etc")
	if err := os.MkdirAll(realEtc, 0o755); err != nil {
		t.Fatalf("mkdir realEtc: %v", err)
	}
	etcLink := filepath.Join(dir, "etc-link")
	if err := os.Symlink(realEtc, etcLink); err != nil {
		t.Fatalf("symlink etcLink: %v", err)
	}
	if err := RunInit(context.Background(), InitOptions{
		BootJSONPath:       bootPath,
		ProfileCAPath:      profileCAPath,
		SystemCABundlePath: filepath.Join(dir, "missing-sys.crt"),
		ResolvConfPath:     filepath.Join(etcLink, "resolv.conf"),
		RuntimeRunDir:      runDir,
		Stdout:             &bytes.Buffer{},
		SkipChown:          true,
		ExitSignalCh:       makeReadyExitCh(),
	}); err == nil {
		t.Fatalf("expected refusal when /etc/resolv.conf parent directory is a symlink")
	}
	if _, err := os.Lstat(filepath.Join(realEtc, "resolv.conf")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("resolv.conf must not be written through symlink parent directory")
	}

	// 2. Symlink parent on /home/dev must be refused before chown.
	realHomeParent := filepath.Join(dir, "real-home-parent")
	if err := os.MkdirAll(filepath.Join(realHomeParent, "dev"), 0o755); err != nil {
		t.Fatalf("mkdir realHomeParent/dev: %v", err)
	}
	homeParentLink := filepath.Join(dir, "home-parent-link")
	if err := os.Symlink(realHomeParent, homeParentLink); err != nil {
		t.Fatalf("symlink homeParentLink: %v", err)
	}
	chownCalled := false
	if err := RunInit(context.Background(), InitOptions{
		BootJSONPath:       bootPath,
		ProfileCAPath:      profileCAPath,
		SystemCABundlePath: filepath.Join(dir, "missing-sys.crt"),
		ResolvConfPath:     filepath.Join(dir, "etc-real", "resolv.conf"),
		RuntimeRunDir:      runDir,
		HomeMountPath:      filepath.Join(homeParentLink, "dev"),
		WorkMountPath:      filepath.Join(dir, "missing-work"),
		Stdout:             &bytes.Buffer{},
		ChownFunc: func(path string, uid, gid int) error {
			chownCalled = true
			return nil
		},
		ExitSignalCh: makeReadyExitCh(),
	}); err == nil || chownCalled {
		t.Fatalf("expected refusal when /home/dev parent is a symlink (err=%v, chownCalled=%v)", err, chownCalled)
	}

	// 3. writeFileDirectNoFollow must refuse symlink leaf without modifying target.
	directTarget := filepath.Join(dir, "direct-target")
	if err := os.WriteFile(directTarget, []byte("untouched"), 0o600); err != nil {
		t.Fatalf("write directTarget: %v", err)
	}
	directLink := filepath.Join(dir, "direct-link")
	if err := os.Symlink(directTarget, directLink); err != nil {
		t.Fatalf("symlink directLink: %v", err)
	}
	if err := writeFileDirectNoFollow(directLink, []byte("overwrite"), 0o644); err == nil {
		t.Fatalf("expected writeFileDirectNoFollow to refuse symlink target")
	}
	got, err := os.ReadFile(directTarget)
	if err != nil || string(got) != "untouched" {
		t.Fatalf("directTarget was modified through symlink: %q (err=%v)", string(got), err)
	}
}

func TestHasSSHSignFlag(t *testing.T) {
	cases := []struct {
		args []string
		want bool
	}{
		{[]string{"-Y", "sign", "-n", "git"}, true},
		{[]string{"-Ysign", "-ngit"}, true},
		{[]string{"-U", "-Y", "verify"}, true},
		{[]string{"-UY", "sign"}, true},
		{[]string{"init"}, false},
		{[]string{"credential-helper", "get"}, false},
		{[]string{"-f", "-Y"}, false},
		{[]string{"-Z", "-Y"}, false},
		{[]string{"--Yverify"}, false},
		{[]string{"--", "-Y", "sign"}, false},
		{nil, false},
	}
	for _, tc := range cases {
		if got := HasSSHSignFlag(tc.args); got != tc.want {
			t.Errorf("HasSSHSignFlag(%v) = %v, want %v", tc.args, got, tc.want)
		}
	}
}
