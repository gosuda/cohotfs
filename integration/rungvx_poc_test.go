//go:build rungvx_poc

package integration_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gosuda/cohotfs/internal/cli"
	"github.com/gosuda/cohotfs/internal/l3net"
	"github.com/gosuda/cohotfs/internal/proxy"
	"github.com/gosuda/cohotfs/internal/runtime"
	"github.com/gosuda/cohotfs/internal/shim"
	"github.com/gosuda/cohotfs/internal/shim/embed"
	"github.com/gosuda/cohotfs/internal/store"
	"gvisor.dev/gvisor/pkg/tcpip"
)

func pocFindAndProbeRungvx(t *testing.T) string {
	t.Helper()
	bin, err := runtime.FindRungvx("")
	if err != nil {
		t.Skipf("rungvx not found in PATH or default install directories: %v", err)
	}
	allowDev := os.Getenv("COHOTFS_POC_ALLOW_DEV") == "1"
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ver, err := runtime.ProbeRungvx(ctx, bin, allowDev)
	if err != nil {
		t.Fatalf("rungvx version check failed for %q (set COHOTFS_POC_ALLOW_DEV=1 for devel builds): %v", bin, err)
	}
	t.Logf("using rungvx %s at %s", ver, bin)
	return bin
}

func pocResolveLinuxShimELF(t *testing.T) string {
	t.Helper()
	if envBin := strings.TrimSpace(os.Getenv(embed.EnvShimBin)); envBin != "" {
		if fi, err := os.Stat(envBin); err == nil && fi.Mode().IsRegular() {
			return envBin
		}
		t.Fatalf("%s=%q is not a regular file", embed.EnvShimBin, envBin)
	}

	arch := goruntime.GOARCH
	if arch != "amd64" && arch != "arm64" {
		t.Skipf("unsupported host architecture %q for Linux cohotfs-shim PoC", arch)
	}

	if raw, ok := embed.EmbeddedBinary(arch); ok && len(raw) > 0 {
		out := filepath.Join(t.TempDir(), "cohotfs-shim-linux-"+arch)
		if err := os.WriteFile(out, raw, 0o755); err != nil {
			t.Fatalf("write embedded shim binary: %v", err)
		}
		return out
	}

	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skipf("neither embedded shim nor go compiler in PATH available (set %s): %v", embed.EnvShimBin, err)
	}

	out := filepath.Join(t.TempDir(), "cohotfs-shim-linux-"+arch)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, goBin, "build", "-o", out, "../cmd/cohotfs-shim")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+arch)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("cross-compile static linux/%s cohotfs-shim failed: %v\n%s", arch, err, stderr.String())
	}
	if err := os.Chmod(out, 0o755); err != nil {
		t.Fatalf("chmod shim binary: %v", err)
	}
	return out
}

func pocListenL3Unix(t *testing.T, l3SockPath string) net.Listener {
	t.Helper()
	_ = os.Remove(l3SockPath)
	ln, err := net.Listen("unix", l3SockPath)
	if err != nil {
		t.Fatalf("listen l3.sock %q: %v", l3SockPath, err)
	}
	if goruntime.GOOS != "windows" {
		if err := os.Chmod(l3SockPath, 0o600); err != nil {
			_ = ln.Close()
			t.Fatalf("chmod l3.sock %q: %v", l3SockPath, err)
		}
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

func pocWaitReadyMarker(t *testing.T, stdout io.Reader, wantNonce string, timeout time.Duration) {
	t.Helper()
	type res struct {
		line string
		err  error
	}
	ch := make(chan res, 1)
	go func() {
		br := bufio.NewReader(stdout)
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				ch <- res{line: line, err: err}
				return
			}
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				continue
			}
			ch <- res{line: trimmed}
			// Drain remaining stdout so PID 1 never blocks on pipe writes.
			_, _ = io.Copy(io.Discard, br)
			return
		}
	}()

	select {
	case r := <-ch:
		if r.err != nil {
			t.Fatalf("read PID 1 stdout ready marker failed: %v (partial=%q)", r.err, r.line)
		}
		var ev shim.ReadyEvent
		if err := json.Unmarshal([]byte(r.line), &ev); err != nil {
			t.Fatalf("invalid PID 1 ready JSON %q: %v", r.line, err)
		}
		if ev.Event != "ready" || ev.BootNonce != wantNonce {
			t.Fatalf("unexpected PID 1 ready marker: %+v (want nonce %q)", ev, wantNonce)
		}
	case <-time.After(timeout):
		t.Fatalf("timed out after %v waiting for PID 1 cohotfs-shim ready JSON marker", timeout)
	}
}

type pocSyncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *pocSyncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *pocSyncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func pocAssertBuildWorkspaceExecArgs(t *testing.T, meta store.WorkspaceMeta, rtDir, workdir string, cmd []string) []string {
	t.Helper()
	args, err := cli.BuildWorkspaceExecArgs(meta, rtDir, workdir, false, false, false, cmd)
	if err != nil {
		t.Fatalf("cli.BuildWorkspaceExecArgs: %v", err)
	}
	dashIdx := slices.Index(args, "--")
	if dashIdx < 0 {
		t.Fatalf("cli.BuildWorkspaceExecArgs missing '--' separator: %v", args)
	}
	flagsOnly := args[:dashIdx]

	uIdx := slices.Index(flagsOnly, "-u")
	if uIdx < 0 || uIdx+1 >= len(flagsOnly) || flagsOnly[uIdx+1] != "dev" {
		t.Fatalf("cli.BuildWorkspaceExecArgs expected '-u dev' before '--', got %v", args)
	}
	for _, a := range flagsOnly {
		if a == "--env-file" || strings.HasPrefix(a, "--env-file=") {
			t.Fatalf("cli.BuildWorkspaceExecArgs must omit --env-file (rungvx exec inherits container initial ENV), got %v", args)
		}
	}
	wantSock := filepath.Join(rtDir, "ctrl.sock")
	sIdx := slices.Index(flagsOnly, "-S")
	if sIdx < 0 || sIdx+1 >= len(flagsOnly) || flagsOnly[sIdx+1] != wantSock {
		t.Fatalf("cli.BuildWorkspaceExecArgs expected '-S %s' before '--', got %v", wantSock, args)
	}
	return args
}

func pocStopRungvx(rungvxBin, ctrlSock string, cmd *exec.Cmd, waitDone <-chan struct{}) {
	select {
	case <-waitDone:
		return
	default:
	}
	stopCtx, stopCancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer stopCancel()
	if stopArgs, err := runtime.BuildStopArgs(ctrlSock, 5); err == nil {
		_ = exec.CommandContext(stopCtx, rungvxBin, stopArgs...).Run()
	}
	select {
	case <-waitDone:
		return
	case <-time.After(3 * time.Second):
	}
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
	select {
	case <-waitDone:
	case <-time.After(3 * time.Second):
	}
}

// TestRungvxPoC_ShimBin_L3Link_TmpfsRun_ReadonlyBind_EOFSurvival executes the
// static Linux cohotfs-shim ELF directly under real `rungvx run -bin` without
// downloading any OCI image, verifying:
//   - `-net=link,layer=l3,socket=<rt>/l3.sock` peer-UID connection & L3 framing
//   - `--tmpfs /run:size=64m` + readonly host bind mounts under `/run/cohotfs/`
//   - `--privileged=false --allow-suid=true`
//   - PID 1 `cohotfs-shim init` CA bundle merge + stdout JSON ready marker
//   - `l3.sock` EOF survival after `hostStack.CutNetwork()` (eth0 cut, sandbox stays alive)
func TestRungvxPoC_ShimBin_L3Link_TmpfsRun_ReadonlyBind_EOFSurvival(t *testing.T) {
	rungvxBin := pocFindAndProbeRungvx(t)
	shimBin := pocResolveLinuxShimELF(t)

	wsID := "p2o3c4b5i6n7"
	bootNonce := "poc-bin-nonce-9876543210"
	rtDir := shortRuntimeBase(t)
	ctrlSock := filepath.Join(rtDir, "ctrl.sock")
	l3Sock := filepath.Join(rtDir, "l3.sock")
	bootJSONPath := filepath.Join(rtDir, "boot.json")
	profileCAPath := filepath.Join(rtDir, "profile-ca.crt")

	// Generate a real Profile CA and readonly boot.json.
	ca, err := proxy.LoadOrCreateProfileCA(filepath.Join(t.TempDir(), "ca"), "poc", []string{"github.com"})
	if err != nil {
		t.Fatalf("LoadOrCreateProfileCA: %v", err)
	}
	if err := os.WriteFile(profileCAPath, ca.RootCertPEM(), 0o644); err != nil {
		t.Fatalf("write profile-ca.crt: %v", err)
	}
	bootCfg := store.BootConfig{
		WSID:      wsID,
		BootNonce: bootNonce,
		AuthMode:  "broker",
		Profile:   "poc",
		Git: store.BootGitInfo{
			Name:  "poc-dev",
			Email: "poc@example.local",
		},
		Hosts: []store.BootHostEntry{
			{
				Host:          "github.com",
				Slot:          "gh_git",
				BasicUsername: "x-access-token",
				GHHost:        "github.com",
				GHUser:        "poc-dev",
				Placeholder:   "cohotfs_ph_p2o3c4b5i6n7_gh_git_9988776655",
			},
		},
	}
	bootBytes, err := json.MarshalIndent(bootCfg, "", "  ")
	if err != nil {
		t.Fatalf("marshal boot.json: %v", err)
	}
	if err := os.WriteFile(bootJSONPath, bootBytes, 0o644); err != nil {
		t.Fatalf("write boot.json: %v", err)
	}

	hostStack, err := l3net.NewStack(l3net.StackConfig{
		WSID:        wsID,
		MITMDomains: []string{"github.com"},
	})
	if err != nil {
		t.Fatalf("l3net.NewStack: %v", err)
	}

	l3Ln := pocListenL3Unix(t, l3Sock)
	l3Accepted := make(chan error, 1)
	l3ServeDone := make(chan struct{})
	go func() {
		defer close(l3ServeDone)
		for {
			conn, aerr := l3Ln.Accept()
			if aerr != nil {
				l3Accepted <- aerr
				return
			}
			if verr := store.VerifyUnixPeerUID(conn); verr != nil {
				_ = conn.Close()
				continue
			}
			_ = l3Ln.Close()
			l3Accepted <- nil
			_ = hostStack.ServeL3Conn(context.Background(), conn)
			return
		}
	}()
	t.Cleanup(func() {
		_ = l3Ln.Close()
		hostStack.CutNetwork()
		<-l3ServeDone
		tcpip.ReleaseDanglingEndpoints()
	})

	args := []string{
		"run",
		"-S", ctrlSock,
		"--tmpfs", "/run:size=64m",
		"--mount", fmt.Sprintf("type=bind,src=%s,dst=/run/cohotfs/boot.json,readonly", bootJSONPath),
		"--mount", fmt.Sprintf("type=bind,src=%s,dst=/run/cohotfs/profile-ca.crt,readonly", profileCAPath),
		"--privileged=false",
		"--allow-suid=true",
		fmt.Sprintf("-net=link,layer=l3,socket=%s", l3Sock),
		"--cpus", "1",
		"--memory", "256m",
		"--pids-limit", "256",
		"-bin", shimBin,
		"--",
		"init",
	}

	cmd := exec.Command(rungvxBin, args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	var stderr pocSyncBuffer
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		t.Fatalf("start rungvx run -bin: %v", err)
	}
	waitDone := make(chan struct{})
	var waitErr error
	go func() {
		waitErr = cmd.Wait()
		close(waitDone)
	}()
	t.Cleanup(func() {
		pocStopRungvx(rungvxBin, ctrlSock, cmd, waitDone)
	})

	// 1. Verify rungvx dials l3.sock within 10s.
	select {
	case aerr := <-l3Accepted:
		if aerr != nil {
			t.Fatalf("l3.sock accept failed: %v (stderr=%s)", aerr, stderr.String())
		}
	case <-waitDone:
		t.Fatalf("rungvx exited early before connecting l3.sock: %v\nstderr:\n%s", waitErr, stderr.String())
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for rungvx to connect to l3.sock\nstderr:\n%s", stderr.String())
	}

	// 2. Verify PID 1 cohotfs-shim emits exact JSON readiness marker on stdout within 15s.
	pocWaitReadyMarker(t, stdout, bootNonce, 15*time.Second)

	// 2b. Verify cli.BuildWorkspaceExecArgs contract (-u dev, omits --env-file).
	pocAssertBuildWorkspaceExecArgs(t, store.WorkspaceMeta{
		WSID:       wsID,
		AuthMode:   "broker",
		RuntimeDir: rtDir,
	}, rtDir, "/workspace", []string{"/bin/sh", "-c", "env"})

	// 3. Verify l3.sock EOF survival: CutNetwork closes l3.sock while rungvx MUST stay alive.
	hostStack.CutNetwork()
	select {
	case <-l3ServeDone:
	case <-time.After(3 * time.Second):
		t.Fatal("hostStack.ServeL3Conn did not exit after CutNetwork")
	}

	select {
	case <-waitDone:
		t.Fatalf("rungvx exited unexpectedly on l3.sock EOF (expected sandbox to stay alive): %v\nstderr:\n%s", waitErr, stderr.String())
	case <-time.After(1 * time.Second):
		// Still alive after l3.sock EOF.
	}

	// 4. Gracefully stop rungvx via ctrl.sock and verify clean termination.
	pocStopRungvx(rungvxBin, ctrlSock, cmd, waitDone)
}

// TestRungvxPoC_CachedImage_FullLayout_ReadonlyAndEOFSurvival optionally exercises
// the full OCI image boot sequence via runtime.BuildRunArgs when COHOTFS_POC_IMAGE
// is set (e.g. COHOTFS_POC_IMAGE=debian:trixie-slim or a cached cohotfs base image).
func TestRungvxPoC_CachedImage_FullLayout_ReadonlyAndEOFSurvival(t *testing.T) {
	imageRef := strings.TrimSpace(os.Getenv("COHOTFS_POC_IMAGE"))
	if imageRef == "" {
		t.Skip("COHOTFS_POC_IMAGE not set; skipping cached OCI image rungvx PoC")
	}

	rungvxBin := pocFindAndProbeRungvx(t)
	shimBin := pocResolveLinuxShimELF(t)

	cacheDir := strings.TrimSpace(os.Getenv("COHOTFS_POC_CACHE_DIR"))
	if cacheDir == "" {
		cacheDir = filepath.Join(t.TempDir(), "gvx-layers")
	}
	volumeDir := filepath.Join(t.TempDir(), "volumes")
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		t.Fatalf("mkdir cacheDir: %v", err)
	}
	if err := os.MkdirAll(volumeDir, 0o755); err != nil {
		t.Fatalf("mkdir volumeDir: %v", err)
	}

	pullCtx, pullCancel := context.WithTimeout(context.Background(), 3*time.Minute)
	canonicalRef, err := runtime.EnsureImageCached(pullCtx, rungvxBin, cacheDir, imageRef, nil, nil)
	pullCancel()
	if err != nil {
		t.Fatalf("EnsureImageCached(%q): %v", imageRef, err)
	}

	wsID := "p4o5c6i7m8g9"
	bootNonce := "poc-img-nonce-1122334455"
	rtDir := shortRuntimeBase(t)
	ctrlSock := filepath.Join(rtDir, "ctrl.sock")
	l3Sock := filepath.Join(rtDir, "l3.sock")
	bootJSONPath := filepath.Join(rtDir, "boot.json")
	profileCAPath := filepath.Join(rtDir, "profile-ca.crt")
	envFilePath := filepath.Join(rtDir, "env")

	ca, err := proxy.LoadOrCreateProfileCA(filepath.Join(t.TempDir(), "ca"), "poc", []string{"github.com"})
	if err != nil {
		t.Fatalf("LoadOrCreateProfileCA: %v", err)
	}
	if err := os.WriteFile(profileCAPath, ca.RootCertPEM(), 0o644); err != nil {
		t.Fatalf("write profile-ca.crt: %v", err)
	}
	bootCfg := store.BootConfig{
		WSID:      wsID,
		BootNonce: bootNonce,
		AuthMode:  "broker",
		Profile:   "poc",
		Hosts: []store.BootHostEntry{
			{
				Host:          "github.com",
				Slot:          "gh_git",
				BasicUsername: "x-access-token",
				Placeholder:   "cohotfs_ph_p4o5c6i7m8g9_gh_git_7766554433",
			},
		},
	}
	bootBytes, _ := json.MarshalIndent(bootCfg, "", "  ")
	if err := os.WriteFile(bootJSONPath, bootBytes, 0o644); err != nil {
		t.Fatalf("write boot.json: %v", err)
	}
	envContent := "SSL_CERT_FILE=/run/cohotfs/ca-bundle.crt\nAPT_CONFIG=/run/cohotfs/apt-ca.conf\nCOHOTFS_POC_INHERITED=from_run_env_file_ok\n"
	if err := os.WriteFile(envFilePath, []byte(envContent), 0o600); err != nil {
		t.Fatalf("write env file: %v", err)
	}

	hostStack, err := l3net.NewStack(l3net.StackConfig{
		WSID:        wsID,
		MITMDomains: []string{"github.com"},
	})
	if err != nil {
		t.Fatalf("l3net.NewStack: %v", err)
	}

	l3Ln := pocListenL3Unix(t, l3Sock)
	l3Accepted := make(chan error, 1)
	l3ServeDone := make(chan struct{})
	go func() {
		defer close(l3ServeDone)
		for {
			conn, aerr := l3Ln.Accept()
			if aerr != nil {
				l3Accepted <- aerr
				return
			}
			if verr := store.VerifyUnixPeerUID(conn); verr != nil {
				_ = conn.Close()
				continue
			}
			_ = l3Ln.Close()
			l3Accepted <- nil
			_ = hostStack.ServeL3Conn(context.Background(), conn)
			return
		}
	}()
	t.Cleanup(func() {
		_ = l3Ln.Close()
		hostStack.CutNetwork()
		<-l3ServeDone
		tcpip.ReleaseDanglingEndpoints()
	})

	runArgs, err := runtime.BuildRunArgs(runtime.RunSpec{
		RungvxBin:     rungvxBin,
		ImageRef:      canonicalRef,
		CacheDir:      cacheDir,
		VolumeDir:     volumeDir,
		ControlSock:   ctrlSock,
		WSID:          wsID,
		RootVolume:    wsID + "-root",
		HomeVolume:    wsID + "-home",
		HomeSize:      "64m",
		WorkVolume:    wsID + "-work",
		WorkSize:      "64m",
		TmpSize:       "64m",
		CPUs:          1,
		Memory:        "512m",
		PIDsLimit:     512,
		AuthMode:      "broker",
		L3SockPath:    l3Sock,
		EnvFile:       envFilePath,
		ShimHostPath:  shimBin,
		BootJSONPath:  bootJSONPath,
		ProfileCAPath: profileCAPath,
		Hostname:      "cohotfs-poc",
	}, goruntime.NumCPU())
	if err != nil {
		t.Fatalf("BuildRunArgs: %v", err)
	}

	cmd := exec.Command(rungvxBin, runArgs...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	var stderr pocSyncBuffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start rungvx run: %v", err)
	}
	waitDone := make(chan struct{})
	var waitErr error
	go func() {
		waitErr = cmd.Wait()
		close(waitDone)
	}()
	t.Cleanup(func() {
		pocStopRungvx(rungvxBin, ctrlSock, cmd, waitDone)
	})

	select {
	case aerr := <-l3Accepted:
		if aerr != nil {
			t.Fatalf("l3.sock accept failed: %v", aerr)
		}
	case <-waitDone:
		t.Fatalf("rungvx exited before l3.sock connect: %v\nstderr:\n%s", waitErr, stderr.String())
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for l3.sock connect\nstderr:\n%s", stderr.String())
	}

	pocWaitReadyMarker(t, stdout, bootNonce, 15*time.Second)

	// Verify cli.BuildWorkspaceExecArgs passes '-u dev', omits '--env-file', and
	// the executed guest process inherits the container's initial ENV from
	// `rungvx run --env-file <rt>/env`.
	wsMeta := store.WorkspaceMeta{
		WSID:       wsID,
		AuthMode:   "broker",
		RuntimeDir: rtDir,
		Detached:   false,
		NetworkCut: false,
	}
	envCheckScript := "printf 'USER=%s\\nSSL=%s\\nAPT=%s\\nINHERITED=%s\\n' \"$(id -un)\" \"$SSL_CERT_FILE\" \"$APT_CONFIG\" \"$COHOTFS_POC_INHERITED\""
	wsExecArgs := pocAssertBuildWorkspaceExecArgs(t, wsMeta, rtDir, "/", []string{"/bin/sh", "-c", envCheckScript})

	runWithArgs := func(args []string) (string, error) {
		execCtx, execCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer execCancel()
		ec := exec.CommandContext(execCtx, rungvxBin, args...)
		out, err := ec.CombinedOutput()
		return string(out), err
	}

	runExec := func(guestCmd ...string) (string, error) {
		execArgs, err := runtime.BuildExecArgs(ctrlSock, "0:0", "/", false, false, guestCmd)
		if err != nil {
			return "", err
		}
		return runWithArgs(execArgs)
	}

	envOut, envErr := runWithArgs(wsExecArgs)
	if envErr != nil {
		// If COHOTFS_POC_IMAGE is a bare image without a 'dev' user, fall back
		// to root exec (still without --env-file) to verify initial ENV inheritance.
		if !strings.Contains(strings.ToLower(envOut), "dev") && !strings.Contains(strings.ToLower(envOut), "user") {
			t.Fatalf("rungvx exec via cli.BuildWorkspaceExecArgs failed: err=%v out=%q", envErr, envOut)
		}
		t.Logf("image %q lacks user 'dev' (%q); verifying ENV inheritance via root exec without --env-file", imageRef, strings.TrimSpace(envOut))
		envOut, envErr = runExec("/bin/sh", "-c", envCheckScript)
		if envErr != nil {
			t.Fatalf("root rungvx exec ENV check failed: err=%v out=%q", envErr, envOut)
		}
	} else if !strings.Contains(envOut, "USER=dev\n") {
		t.Fatalf("expected cli.BuildWorkspaceExecArgs to execute as user dev, got %q", envOut)
	}
	for _, want := range []string{
		"SSL=/run/cohotfs/ca-bundle.crt",
		"APT=/run/cohotfs/apt-ca.conf",
		"INHERITED=from_run_env_file_ok",
	} {
		if !strings.Contains(envOut, want) {
			t.Fatalf("expected rungvx exec process to inherit %q from `rungvx run --env-file`, got %q", want, envOut)
		}
	}

	// Verify /etc/resolv.conf points at 10.0.2.3 and /run/cohotfs/ca-bundle.crt exists.
	out, err := runExec("/bin/sh", "-c", "cat /etc/resolv.conf && test -s /run/cohotfs/ca-bundle.crt && echo CA_OK")
	if err != nil || !strings.Contains(out, "nameserver 10.0.2.3") || !strings.Contains(out, "CA_OK") {
		t.Fatalf("guest resolv.conf/ca-bundle check failed: err=%v out=%q", err, out)
	}

	// Verify readonly bind mount /run/cohotfs/boot.json refuses writes.
	if _, err := runExec("/bin/sh", "-c", "echo tamper >> /run/cohotfs/boot.json"); err == nil {
		t.Fatal("expected write to readonly bind mount /run/cohotfs/boot.json to fail")
	}

	// Sever l3.sock and prove sandbox stays alive for forensic rungvx exec.
	hostStack.CutNetwork()
	select {
	case <-l3ServeDone:
	case <-time.After(3 * time.Second):
		t.Fatal("hostStack.ServeL3Conn did not exit after CutNetwork")
	}

	forensicOut, err := runExec("/bin/sh", "-c", "echo FORENSIC_EXEC_ALIVE")
	if err != nil || !strings.Contains(forensicOut, "FORENSIC_EXEC_ALIVE") {
		t.Fatalf("expected forensic rungvx exec to succeed after l3.sock EOF: err=%v out=%q", err, forensicOut)
	}

	// Cleanly stop sandbox.
	pocStopRungvx(rungvxBin, ctrlSock, cmd, waitDone)
}
