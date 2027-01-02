package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gosuda/cohotfs/internal/broker"
	"github.com/gosuda/cohotfs/internal/l3net"
	"github.com/gosuda/cohotfs/internal/policy"
	"github.com/gosuda/cohotfs/internal/runtime"
	"github.com/gosuda/cohotfs/internal/store"
	"github.com/gosuda/cohotfs/internal/worker"
)

// TestCLIHelperProcess acts as a cross-platform subprocess double for SSH
// transport tests (preflight, SpawnRemoteWorker, ExecRemoteCtl, remote detach).
func TestCLIHelperProcess(t *testing.T) {
	if os.Getenv("COHOTFS_CLI_TEST_HELPER") != "1" {
		return
	}
	args := flag.Args()
	if len(args) < 1 {
		os.Exit(2)
	}
	mode := args[0]
	sshArgs := args[1:]

	if logFile := os.Getenv("COHOTFS_TEST_LOG"); logFile != "" {
		f, err := os.OpenFile(logFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err == nil {
			_, _ = fmt.Fprintln(f, strings.Join(sshArgs, "\t"))
			_ = f.Close()
		}
	}

	switch mode {
	case "echo-ctl":
		inBytes, err := io.ReadAll(os.Stdin)
		if err != nil {
			os.Exit(3)
		}
		var env worker.CtlEnvelope
		if err := json.Unmarshal(inBytes, &env); err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "invalid envelope: %v\n", err)
			os.Exit(4)
		}
		respBody, _ := json.Marshal(map[string]any{
			"received_method": env.Method,
			"received_path":   env.Path,
			"received_body":   json.RawMessage(env.Body),
		})
		resp := worker.CtlResponse{
			Status: http.StatusOK,
			Body:   respBody,
		}
		out, _ := json.Marshal(resp)
		_, _ = os.Stdout.Write(append(out, '\n'))
		os.Exit(0)

	case "spawn-preflight":
		joined := strings.Join(sshArgs, " ")
		if strings.Contains(joined, "worker preflight") {
			pf := runtime.PreflightCheck{
				SystemdAvailable:         true,
				Linger:                   os.Getenv("COHOTFS_TEST_LINGER"),
				DBUS_SESSION_BUS_ADDRESS: os.Getenv("COHOTFS_TEST_DBUS"),
				SuggestedDBUSAddr:        "unix:path=/run/user/1000/bus",
				LandlockAvailable:        true,
				PtraceScope:              1,
				AppArmorEnabled:          false,
			}
			out, _ := json.Marshal(pf)
			_, _ = os.Stdout.Write(append(out, '\n'))
			os.Exit(0)
		}
		if strings.Contains(joined, "worker prepare-dir") {
			out, _ := json.Marshal(map[string]string{
				"runtime_dir": "/run/user/1000/cohotfs-1000/k7m2p9q4r8x2",
			})
			_, _ = os.Stdout.Write(append(out, '\n'))
			os.Exit(0)
		}
		os.Exit(0)

	case "remote-detach-unreachable":
		_, _ = fmt.Fprintln(os.Stderr, "ssh: connect to host remote-box port 22: Connection timed out")
		os.Exit(255)

	case "remote-detach-ok":
		joined := strings.Join(sshArgs, " ")
		if strings.Contains(joined, "worker ctl") {
			inBytes, _ := io.ReadAll(os.Stdin)
			var env worker.CtlEnvelope
			_ = json.Unmarshal(inBytes, &env)
			cut := env.Path == "/cut-network"
			body, _ := json.Marshal(worker.ControlResponse{
				ProtoVersion: worker.ProtoVersion,
				OK:           true,
				Detached:     true,
				NetworkCut:   cut,
			})
			resp := worker.CtlResponse{Status: http.StatusOK, Body: body}
			out, _ := json.Marshal(resp)
			_, _ = os.Stdout.Write(append(out, '\n'))
			os.Exit(0)
		}
		os.Exit(0)

	case "remote-meta-json":
		joined := strings.Join(sshArgs, " ")
		if strings.Contains(joined, "worker meta-get") {
			_, _ = os.Stdout.WriteString(os.Getenv("COHOTFS_TEST_META_JSON") + "\n")
			os.Exit(0)
		}
		_, _ = fmt.Fprintln(os.Stderr, "unexpected remote command after meta-get")
		os.Exit(9)

	default:
		_, _ = fmt.Fprintf(os.Stderr, "unknown helper mode %q\n", mode)
		os.Exit(2)
	}
}

func helperSSHExec(mode string, extraEnv ...string) func(ctx context.Context, name string, args ...string) *exec.Cmd {
	return func(ctx context.Context, _ string, args ...string) *exec.Cmd {
		cmdArgs := append([]string{"-test.run=^TestCLIHelperProcess$", "--", mode}, args...)
		cmd := exec.CommandContext(ctx, os.Args[0], cmdArgs...)
		cmd.Env = append(os.Environ(), "COHOTFS_CLI_TEST_HELPER=1")
		cmd.Env = append(cmd.Env, extraEnv...)
		return cmd
	}
}

func shortTestRuntimeBase(t *testing.T) string {
	t.Helper()
	base := "/tmp"
	if goruntime.GOOS == "windows" {
		base = ""
	}
	dir, err := os.MkdirTemp(base, "ch-")
	if err != nil {
		t.Fatalf("create short runtime base: %v", err)
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(dir)
	})
	return dir
}

func newTestPaths(t *testing.T) *store.Paths {
	t.Helper()
	paths, err := store.ResolvePathsWithBase(t.TempDir(), shortTestRuntimeBase(t))
	if err != nil {
		t.Fatalf("ResolvePathsWithBase: %v", err)
	}
	return paths
}

func writeTestProfilesYAML(t *testing.T, paths *store.Paths, content string) {
	t.Helper()
	if err := store.WriteFileAtomic(paths.ProfilesPath(), []byte(content), 0o600); err != nil {
		t.Fatalf("write profiles.yaml: %v", err)
	}
}

func writeTestTargetsYAML(t *testing.T, paths *store.Paths, content string) {
	t.Helper()
	if err := store.WriteFileAtomic(paths.TargetsPath(), []byte(content), 0o600); err != nil {
		t.Fatalf("write targets.yaml: %v", err)
	}
}

const sampleProfilesYAML = `default_profile: personal
profiles:
  work:
    git:
      name: "work-dev"
      email: "dev@company.local"
    policy:
      allowed_repos: ["myorg/backend"]
      allow_push_refs: ["refs/heads/work/**"]
      deny_push_refs: ["refs/heads/main"]
      deny_delete_refs: true
    hosts:
      github.com:
        slot: gh_git
        auth_type: basic
        basic_username: "x-access-token"
        credential_cmd: ["echo", "unused-token-value-123456"]
        inject:
          git_credential: true
  personal:
    git:
      name: "me"
      email: "me@personal.local"
    policy:
      allowed_repos: ["myuser/*"]
      allow_push_refs: ["refs/heads/**"]
      deny_push_refs: ["refs/heads/main"]
      deny_delete_refs: true
    hosts:
      github.com:
        slot: gh_git
        auth_type: basic
        basic_username: "x-access-token"
        credential_cmd: ["echo", "unused-token-value-654321"]
        inject:
          git_credential: true
`

func startTestBroker(t *testing.T, paths *store.Paths) *broker.Broker {
	t.Helper()
	b, err := broker.NewBroker(broker.BrokerConfig{
		Paths: paths,
	})
	if err != nil {
		t.Fatalf("NewBroker: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	serveErr := make(chan error, 1)
	go func() {
		serveErr <- b.Serve(ctx)
	}()

	bc := NewBrokerClient(paths)
	deadline := time.Now().Add(3 * time.Second)
	for {
		if h, err := bc.Health(context.Background()); err == nil && h.OK {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			bc.Close()
			t.Fatalf("test broker failed to become healthy")
		}
		time.Sleep(20 * time.Millisecond)
	}
	bc.Close()

	t.Cleanup(func() {
		cancel()
		_ = b.Close()
		<-serveErr
	})
	return b
}

func startFakeWorkerServer(t *testing.T, paths *store.Paths, wsID, rtDir string, handler http.Handler) func() {
	t.Helper()
	addr := paths.WorkerIPCAddr(rtDir, wsID)
	ln, err := store.ListenLocalIPC(addr)
	if err != nil {
		t.Fatalf("ListenLocalIPC(%s): %v", addr, err)
	}
	srv := &http.Server{Handler: handler}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ln)
	}()
	var once sync.Once
	stopFn := func() {
		once.Do(func() {
			_ = srv.Close()
			_ = ln.Close()
			<-done
		})
	}
	t.Cleanup(stopFn)
	return stopFn
}

func randomWorkerPubKeyStr(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	return l3net.FormatEd25519PubKey(pub)
}

func TestValidateAuthFlagsMatrix(t *testing.T) {
	withDefault, err := policy.ParseProfiles([]byte(sampleProfilesYAML))
	if err != nil {
		t.Fatalf("ParseProfiles: %v", err)
	}
	withoutDefault, err := policy.ParseProfiles([]byte(strings.Replace(sampleProfilesYAML, "default_profile: personal\n", "", 1)))
	if err != nil {
		t.Fatalf("ParseProfiles without default: %v", err)
	}

	tests := []struct {
		name      string
		in        AuthFlagInput
		profiles  *policy.ProfilesConfig
		wantMode  string
		wantProf  string
		wantError bool
	}{
		{
			name:     "profile implies broker",
			in:       AuthFlagInput{Profile: "work"},
			profiles: withDefault,
			wantMode: "broker",
			wantProf: "work",
		},
		{
			name:      "self plus profile rejected",
			in:        AuthFlagInput{Auth: "self", Profile: "work"},
			profiles:  withDefault,
			wantError: true,
		},
		{
			name:      "none plus profile rejected",
			in:        AuthFlagInput{Auth: "none", Profile: "work"},
			profiles:  withDefault,
			wantError: true,
		},
		{
			name:      "broker plus allow-lan rejected",
			in:        AuthFlagInput{Profile: "work", AllowLAN: true},
			profiles:  withDefault,
			wantError: true,
		},
		{
			name:      "broker plus allow-net rejected",
			in:        AuthFlagInput{Profile: "work", AllowNet: true},
			profiles:  withDefault,
			wantError: true,
		},
		{
			name:      "broker plus net-policy rejected",
			in:        AuthFlagInput{Auth: "broker", Profile: "work", NetPolicy: "/tmp/p.json"},
			profiles:  withDefault,
			wantError: true,
		},
		{
			name:     "omit both uses default_profile",
			in:       AuthFlagInput{},
			profiles: withDefault,
			wantMode: "broker",
			wantProf: "personal",
		},
		{
			name:      "omit both without default_profile errors",
			in:        AuthFlagInput{},
			profiles:  withoutDefault,
			wantError: true,
		},
		{
			name:      "omit both with nil profiles errors",
			in:        AuthFlagInput{},
			profiles:  nil,
			wantError: true,
		},
		{
			name:      "omit both with default_profile plus allow-lan errors",
			in:        AuthFlagInput{AllowLAN: true},
			profiles:  withDefault,
			wantError: true,
		},
		{
			name:      "unknown profile errors",
			in:        AuthFlagInput{Profile: "missing"},
			profiles:  withDefault,
			wantError: true,
		},
		{
			name:     "self with allow-lan valid",
			in:       AuthFlagInput{Auth: "self", AllowLAN: true},
			profiles: nil,
			wantMode: "self",
		},
		{
			name:      "self with allow-net rejected",
			in:        AuthFlagInput{Auth: "self", AllowNet: true},
			profiles:  nil,
			wantError: true,
		},
		{
			name:      "self with allow-repo rejected",
			in:        AuthFlagInput{Auth: "self", AllowRepo: []string{"myorg/repo"}},
			profiles:  withDefault,
			wantError: true,
		},
		{
			name:     "none alone valid",
			in:       AuthFlagInput{Auth: "none"},
			profiles: nil,
			wantMode: "none",
		},
		{
			name:      "none with allow-lan without allow-net rejected",
			in:        AuthFlagInput{Auth: "none", AllowLAN: true},
			profiles:  nil,
			wantError: true,
		},
		{
			name:      "none with net-policy without allow-net rejected",
			in:        AuthFlagInput{Auth: "none", NetPolicy: "/tmp/p.json"},
			profiles:  nil,
			wantError: true,
		},
		{
			name:     "none with allow-net and allow-lan valid",
			in:       AuthFlagInput{Auth: "none", AllowNet: true, AllowLAN: true},
			profiles: nil,
			wantMode: "none",
		},
		{
			name:      "invalid auth mode rejected",
			in:        AuthFlagInput{Auth: "magic"},
			profiles:  withDefault,
			wantError: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ValidateAuthFlags(tc.in, tc.profiles)
			if tc.wantError {
				if err == nil {
					t.Fatalf("expected error, got %+v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got.AuthMode != tc.wantMode || got.Profile != tc.wantProf {
				t.Fatalf("got (%q, %q), want (%q, %q)", got.AuthMode, got.Profile, tc.wantMode, tc.wantProf)
			}
		})
	}
}

func TestCreateCommandRejectsInvalidAuthFlags(t *testing.T) {
	paths := newTestPaths(t)
	writeTestProfilesYAML(t, paths, sampleProfilesYAML)

	var outBuf, errBuf bytes.Buffer
	cmd := NewRootCmd(AppOptions{
		Paths:  paths,
		Stdout: &outBuf,
		Stderr: &errBuf,
	})
	cmd.SetArgs([]string{"create", "demo", "--auth", "self", "--profile", "work"})
	if err := cmd.Execute(); err == nil {
		t.Fatal("expected create --auth=self --profile=work to fail")
	}
}

func TestResolveWorkspaceByNameAndID(t *testing.T) {
	paths := newTestPaths(t)
	idx := &store.WorkspaceIndex{
		Workspaces: map[string]store.WorkspaceEntry{
			"backend": {
				WSID:     "k7m2p9q4r8x2",
				Name:     "backend",
				Target:   "local",
				AuthMode: "self",
			},
		},
	}
	if err := store.SaveWorkspaceIndex(paths.WorkspacesIndexPath(), idx); err != nil {
		t.Fatalf("SaveWorkspaceIndex: %v", err)
	}

	app := &appContext{paths: paths}

	// Resolve by human name.
	entry, _, isRemote, err := app.resolveWorkspace(paths, "backend")
	if err != nil {
		t.Fatalf("resolve by name: %v", err)
	}
	if entry.WSID != "k7m2p9q4r8x2" || isRemote {
		t.Fatalf("unexpected entry=%+v isRemote=%v", entry, isRemote)
	}

	// Resolve by ws_id.
	entry, _, _, err = app.resolveWorkspace(paths, "k7m2p9q4r8x2")
	if err != nil {
		t.Fatalf("resolve by ws_id: %v", err)
	}
	if entry.Name != "backend" {
		t.Fatalf("got name %q, want backend", entry.Name)
	}

	// Unknown workspace returns error.
	if _, _, _, err := app.resolveWorkspace(paths, "does-not-exist"); err == nil {
		t.Fatal("expected error for unknown workspace")
	}
}

func TestStatusAndLsReconcileStaleMeta(t *testing.T) {
	paths := newTestPaths(t)
	staleID := "b3c4d5e6f7g8"
	liveID := "m4n5p6q7r8s9"

	staleRT, err := paths.EnsureWorkspaceRuntimeDir(staleID)
	if err != nil {
		t.Fatalf("EnsureWorkspaceRuntimeDir stale: %v", err)
	}
	liveRT, err := paths.EnsureWorkspaceRuntimeDir(liveID)
	if err != nil {
		t.Fatalf("EnsureWorkspaceRuntimeDir live: %v", err)
	}

	// Write stale "running" workspace with detached=true tombstone and no live worker.sock.
	staleLock, err := store.AcquireFileLock(paths.WorkspaceLockPath(staleID))
	if err != nil {
		t.Fatalf("acquire stale lock: %v", err)
	}
	_, err = store.SaveWorkspaceMetaLocked(staleLock, paths.WorkspaceMetaPath(staleID), store.WorkspaceMeta{
		WSID:       staleID,
		Name:       "stalebox",
		AuthMode:   "broker",
		Profile:    "work",
		ImageRef:   DefaultImage,
		RuntimeDir: staleRT,
		State:      store.StateRunning,
		Detached:   true,
	})
	_ = staleLock.Release()
	if err != nil {
		t.Fatalf("save stale meta: %v", err)
	}

	// Write live workspace with a real fake worker listener returning PhaseRunning.
	liveLock, err := store.AcquireFileLock(paths.WorkspaceLockPath(liveID))
	if err != nil {
		t.Fatalf("acquire live lock: %v", err)
	}
	_, err = store.SaveWorkspaceMetaLocked(liveLock, paths.WorkspaceMetaPath(liveID), store.WorkspaceMeta{
		WSID:       liveID,
		Name:       "livebox",
		AuthMode:   "self",
		ImageRef:   DefaultImage,
		RuntimeDir: liveRT,
		State:      store.StateRunning,
	})
	_ = liveLock.Release()
	if err != nil {
		t.Fatalf("save live meta: %v", err)
	}

	startFakeWorkerServer(t, paths, liveID, liveRT, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/status" {
			_ = json.NewEncoder(w).Encode(worker.StatusResponse{
				ProtoVersion: worker.ProtoVersion,
				WSID:         liveID,
				State:        store.StateRunning,
				Phase:        worker.PhaseRunning,
				PID:          4242,
			})
			return
		}
		http.NotFound(w, r)
	}))

	idx := &store.WorkspaceIndex{
		Workspaces: map[string]store.WorkspaceEntry{
			"stalebox": {WSID: staleID, Name: "stalebox", Target: "local", AuthMode: "broker", Profile: "work"},
			"livebox":  {WSID: liveID, Name: "livebox", Target: "local", AuthMode: "self"},
		},
	}
	if err := store.SaveWorkspaceIndex(paths.WorkspacesIndexPath(), idx); err != nil {
		t.Fatalf("SaveWorkspaceIndex: %v", err)
	}

	// Run `cohotfs ls --json` and verify reconciliation.
	var outBuf, errBuf bytes.Buffer
	cmd := NewRootCmd(AppOptions{
		Paths:  paths,
		Stdout: &outBuf,
		Stderr: &errBuf,
	})
	cmd.SetArgs([]string{"ls", "--json"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("ls --json failed: %v (stderr: %s)", err, errBuf.String())
	}

	var views []WorkspaceStatusView
	if err := json.Unmarshal(outBuf.Bytes(), &views); err != nil {
		t.Fatalf("unmarshal ls json: %v\nraw: %s", err, outBuf.String())
	}
	if len(views) != 2 {
		t.Fatalf("got %d views, want 2", len(views))
	}

	byName := make(map[string]WorkspaceStatusView, len(views))
	for _, v := range views {
		byName[v.Name] = v
	}

	if byName["stalebox"].State != store.StateStopped || byName["stalebox"].WorkerAlive || !byName["stalebox"].Detached {
		t.Fatalf("stalebox not reconciled properly: %+v", byName["stalebox"])
	}
	if byName["livebox"].State != store.StateRunning || !byName["livebox"].WorkerAlive || byName["livebox"].PID != 4242 {
		t.Fatalf("livebox status mismatch: %+v", byName["livebox"])
	}

	// Verify on-disk meta.json for stalebox was updated to stopped while preserving detached=true.
	diskMeta, err := store.LoadWorkspaceMeta(paths.WorkspaceMetaPath(staleID))
	if err != nil {
		t.Fatalf("LoadWorkspaceMeta(staleID): %v", err)
	}
	if diskMeta.State != store.StateStopped {
		t.Fatalf("disk meta.json state = %q, want stopped", diskMeta.State)
	}
	if !diskMeta.Detached {
		t.Fatal("disk meta.json lost detached tombstone during reconciliation")
	}
}

func TestCreateRollbackReverseOrder(t *testing.T) {
	paths := newTestPaths(t)
	writeTestProfilesYAML(t, paths, sampleProfilesYAML)
	_ = startTestBroker(t, paths)

	var (
		mu             sync.Mutex
		events         []string
		createdWSID    string
		createdRTDir   string
		volumeRmArgs   []string
		workerPubKey   = randomWorkerPubKeyStr(t)
		stopCalledChan = make(chan struct{}, 1)
	)

	record := func(ev string) {
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
	}

	var outBuf, errBuf bytes.Buffer
	cmd := NewRootCmd(AppOptions{
		Paths:              paths,
		Stdout:             &outBuf,
		Stderr:             &errBuf,
		WaitRunningTimeout: 3 * time.Second,
		FindRungvxFunc: func(_ string) (string, error) {
			return "/fake/rungvx", nil
		},
		ExecLocalCommandFunc: func(_ context.Context, _ string, args []string, _ io.Reader, _, _ io.Writer) error {
			if len(args) >= 2 && args[0] == "volume" && args[1] == "rm" {
				mu.Lock()
				volumeRmArgs = append([]string(nil), args...)
				mu.Unlock()
				record("volume_rm")
			}
			return nil
		},
		SpawnLocalWorkerFunc: func(_ context.Context, p *store.Paths, wsID, rtDir, _ string, _ bool) error {
			mu.Lock()
			createdWSID = wsID
			createdRTDir = rtDir
			mu.Unlock()

			// Simulate worker that bootstraps cleanly then transitions to PhaseFailed.
			var stopServer func()
			mux := http.NewServeMux()
			mux.HandleFunc("/bootstrap", func(w http.ResponseWriter, r *http.Request) {
				var req worker.BootstrapRequest
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				if req.ShimVersion != "" {
					http.Error(w, "expected empty shim_version from CLI", http.StatusBadRequest)
					return
				}
				// Write a dummy meta.json so rollback cleanup exercises full deletion.
				lock, _ := store.AcquireFileLock(p.WorkspaceLockPath(wsID))
				if lock != nil {
					_, _ = store.SaveWorkspaceMetaLocked(lock, p.WorkspaceMetaPath(wsID), store.WorkspaceMeta{
						WSID:       wsID,
						Name:       req.Name,
						AuthMode:   req.AuthMode,
						Profile:    req.Profile,
						RuntimeDir: rtDir,
						State:      store.StateStarting,
						Volumes:    req.Volumes,
					})
					_ = lock.Release()
				}
				_ = json.NewEncoder(w).Encode(worker.BootstrapResponse{
					ProtoVersion: worker.ProtoVersion,
					WorkerPubKey: workerPubKey,
					Phase:        worker.PhaseBooting,
				})
			})
			mux.HandleFunc("/status", func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(worker.StatusResponse{
					ProtoVersion: worker.ProtoVersion,
					WSID:         wsID,
					State:        store.StateStopped,
					Phase:        worker.PhaseFailed,
					Error:        "simulated boot failure",
				})
			})
			mux.HandleFunc("/stop", func(w http.ResponseWriter, _ *http.Request) {
				record("worker_stop")
				select {
				case stopCalledChan <- struct{}{}:
				default:
				}
				_ = json.NewEncoder(w).Encode(worker.ControlResponse{
					ProtoVersion: worker.ProtoVersion,
					OK:           true,
				})
				go func() {
					time.Sleep(10 * time.Millisecond)
					if stopServer != nil {
						stopServer()
					}
				}()
			})
			stopServer = startFakeWorkerServer(t, p, wsID, rtDir, mux)
			return nil
		},
	})

	cmd.SetArgs([]string{"create", "failbox", "--profile", "work"})
	err := cmd.Execute()
	if err == nil {
		t.Fatal("expected create to fail when worker reports PhaseFailed")
	}
	if !strings.Contains(err.Error(), "simulated boot failure") {
		t.Fatalf("expected simulated boot failure error, got: %v", err)
	}

	mu.Lock()
	evCopy := append([]string(nil), events...)
	wsID := createdWSID
	rtDir := createdRTDir
	rmArgsCopy := append([]string(nil), volumeRmArgs...)
	mu.Unlock()

	// Verify reverse rollback order: worker_stop MUST precede volume_rm.
	stopIdx := slices.Index(evCopy, "worker_stop")
	volIdx := slices.Index(evCopy, "volume_rm")
	if stopIdx < 0 || volIdx < 0 || stopIdx >= volIdx {
		t.Fatalf("expected worker_stop before volume_rm in rollback, got events=%v", evCopy)
	}

	// Verify all three workspace volumes were targeted for removal.
	for _, suffix := range []string{"-root", "-home", "-work"} {
		if !slices.Contains(rmArgsCopy, wsID+suffix) {
			t.Fatalf("expected volume rm args %v to include %s", rmArgsCopy, wsID+suffix)
		}
	}

	// Verify workspaces.json no longer contains failbox.
	idx, err := store.LoadWorkspaceIndex(paths.WorkspacesIndexPath())
	if err != nil {
		t.Fatalf("LoadWorkspaceIndex: %v", err)
	}
	if _, exists := idx.FindByNameOrID("failbox"); exists {
		t.Fatal("rollback failed to remove failbox from workspaces.json")
	}

	// Verify broker session was removed.
	bc := NewBrokerClient(paths)
	defer bc.Close()
	sessResp, err := bc.ListSessions(context.Background())
	if err != nil {
		t.Fatalf("ListSessions: %v", err)
	}
	for _, s := range sessResp.Sessions {
		if s.WSID == wsID {
			t.Fatalf("rollback failed to remove broker session for %s", wsID)
		}
	}

	// Verify runtime and workspace metadata directories were cleaned up.
	if _, err := os.Stat(paths.WorkspaceDir(wsID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected workspace dir %s removed, stat err=%v", paths.WorkspaceDir(wsID), err)
	}
	if _, err := os.Stat(rtDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected runtime dir %s removed, stat err=%v", rtDir, err)
	}
}

func TestStartHandlesBootstrap409TombstoneConflict(t *testing.T) {
	paths := newTestPaths(t)
	writeTestProfilesYAML(t, paths, sampleProfilesYAML)
	_ = startTestBroker(t, paths)

	wsID := "z2x3c4v5b6n7"
	rtDir, err := paths.EnsureWorkspaceRuntimeDir(wsID)
	if err != nil {
		t.Fatalf("EnsureWorkspaceRuntimeDir: %v", err)
	}

	// Local meta.json looks non-detached initially, simulating stale view before worker's 409.
	lock, err := store.AcquireFileLock(paths.WorkspaceLockPath(wsID))
	if err != nil {
		t.Fatalf("acquire lock: %v", err)
	}
	_, err = store.SaveWorkspaceMetaLocked(lock, paths.WorkspaceMetaPath(wsID), store.WorkspaceMeta{
		WSID:       wsID,
		Name:       "tombbox",
		AuthMode:   "broker",
		Profile:    "work",
		ImageRef:   DefaultImage,
		RuntimeDir: rtDir,
		State:      store.StateStopped,
		Detached:   false,
	})
	_ = lock.Release()
	if err != nil {
		t.Fatalf("save meta: %v", err)
	}

	idx := &store.WorkspaceIndex{
		Workspaces: map[string]store.WorkspaceEntry{
			"tombbox": {WSID: wsID, Name: "tombbox", Target: "local", AuthMode: "broker", Profile: "work"},
		},
	}
	if err := store.SaveWorkspaceIndex(paths.WorkspacesIndexPath(), idx); err != nil {
		t.Fatalf("SaveWorkspaceIndex: %v", err)
	}

	var (
		mu             sync.Mutex
		bootstrapCalls int
		secondReq      worker.BootstrapRequest
	)

	var outBuf, errBuf bytes.Buffer
	cmd := NewRootCmd(AppOptions{
		Paths:              paths,
		Stdout:             &outBuf,
		Stderr:             &errBuf,
		WaitRunningTimeout: 3 * time.Second,
		SpawnLocalWorkerFunc: func(_ context.Context, p *store.Paths, id, dir, _ string, _ bool) error {
			mux := http.NewServeMux()
			mux.HandleFunc("/bootstrap", func(w http.ResponseWriter, r *http.Request) {
				var req worker.BootstrapRequest
				_ = json.NewDecoder(r.Body).Decode(&req)
				mu.Lock()
				bootstrapCalls++
				callNum := bootstrapCalls
				if callNum == 2 {
					secondReq = req
				}
				mu.Unlock()

				if callNum == 1 {
					w.WriteHeader(http.StatusConflict)
					_ = json.NewEncoder(w).Encode(worker.BootstrapResponse{
						ProtoVersion: worker.ProtoVersion,
						Detached:     true,
						NetworkCut:   false,
						Phase:        worker.PhaseAwaitingBootstrap,
						Error:        "tombstone_conflict",
					})
					return
				}
				_ = json.NewEncoder(w).Encode(worker.BootstrapResponse{
					ProtoVersion: worker.ProtoVersion,
					WorkerPubKey: randomWorkerPubKeyStr(t),
					Detached:     true,
					NetworkCut:   false,
					Phase:        worker.PhaseBooting,
				})
			})
			mux.HandleFunc("/status", func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(worker.StatusResponse{
					ProtoVersion: worker.ProtoVersion,
					WSID:         id,
					State:        store.StateRunning,
					Phase:        worker.PhaseRunning,
					Detached:     true,
				})
			})
			startFakeWorkerServer(t, p, id, dir, mux)
			return nil
		},
	})

	cmd.SetArgs([]string{"start", "tombbox"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("start tombbox failed: %v (stderr: %s)", err, errBuf.String())
	}

	mu.Lock()
	calls := bootstrapCalls
	retryReq := secondReq
	mu.Unlock()

	if calls != 2 {
		t.Fatalf("expected 2 /bootstrap attempts (409 conflict + retry), got %d", calls)
	}
	if !retryReq.Detached || retryReq.NetworkCut {
		t.Fatalf("retry bootstrap tombstones mismatch: detached=%v network_cut=%v", retryReq.Detached, retryReq.NetworkCut)
	}
	if retryReq.ProfileCACRT != "" || retryReq.BrokerPubKey != "" || len(retryReq.EnvLines) != 0 ||
		len(retryReq.BootConfig.Hosts) != 0 || retryReq.BootConfig.Git.SigningPubKey != "" {
		t.Fatalf("retry bootstrap leaked broker credentials/CA/env/keys: ca=%d pub=%q env=%d hosts=%d signPub=%q",
			len(retryReq.ProfileCACRT), retryReq.BrokerPubKey, len(retryReq.EnvLines), len(retryReq.BootConfig.Hosts), retryReq.BootConfig.Git.SigningPubKey)
	}

	// Verify local broker sessions.json synced to detached=true with cleared placeholder_hashes.
	sf, err := store.LoadSessions(paths.SessionsPath())
	if err != nil {
		t.Fatalf("LoadSessions: %v", err)
	}
	rec, ok := sf.Sessions[wsID]
	if !ok || !rec.Detached || len(rec.PlaceholderHashes) != 0 {
		t.Fatalf("broker session not synced to detached state after 409: %+v (ok=%v)", rec, ok)
	}
}

func TestAuthDetachNonBrokerRefusalUpgradeAndPartialFailureRetry(t *testing.T) {
	paths := newTestPaths(t)
	writeTestProfilesYAML(t, paths, sampleProfilesYAML)
	writeTestTargetsYAML(t, paths, `default_target: local
targets:
  remote-box:
    ssh_host: "remote-box"
    cohotfs_bin: "~/.local/bin/cohotfs"
`)
	_ = startTestBroker(t, paths)

	selfID := "c3d4e5f6g7h8"
	noneID := "d4e5f6g7h8j9"
	localBrokerID := "e5f6g7h8j9k2"
	stoppedBrokerID := "f6g7h8j9k2m3"
	remoteBrokerID := "g7h8j9k2m3n4"

	localRT, err := paths.EnsureWorkspaceRuntimeDir(localBrokerID)
	if err != nil {
		t.Fatalf("EnsureWorkspaceRuntimeDir local: %v", err)
	}
	stoppedRT, err := paths.EnsureWorkspaceRuntimeDir(stoppedBrokerID)
	if err != nil {
		t.Fatalf("EnsureWorkspaceRuntimeDir stopped: %v", err)
	}

	// Seed stopped broker workspace meta.json + host env file.
	stLock, err := store.AcquireFileLock(paths.WorkspaceLockPath(stoppedBrokerID))
	if err != nil {
		t.Fatalf("acquire stopped lock: %v", err)
	}
	_, err = store.SaveWorkspaceMetaLocked(stLock, paths.WorkspaceMetaPath(stoppedBrokerID), store.WorkspaceMeta{
		WSID:       stoppedBrokerID,
		Name:       "stopped-broker",
		AuthMode:   "broker",
		Profile:    "work",
		RuntimeDir: stoppedRT,
		State:      store.StateStopped,
	})
	_ = stLock.Release()
	if err != nil {
		t.Fatalf("save stopped meta: %v", err)
	}
	stoppedEnvFile := filepath.Join(stoppedRT, "env")
	if err := os.WriteFile(stoppedEnvFile, []byte("GH_TOKEN=cohotfs_ph_test\n"), 0o600); err != nil {
		t.Fatalf("write env file: %v", err)
	}

	// Seed live local broker workspace meta.json + fake worker supporting /detach and /cut-network.
	lvLock, err := store.AcquireFileLock(paths.WorkspaceLockPath(localBrokerID))
	if err != nil {
		t.Fatalf("acquire live lock: %v", err)
	}
	_, err = store.SaveWorkspaceMetaLocked(lvLock, paths.WorkspaceMetaPath(localBrokerID), store.WorkspaceMeta{
		WSID:       localBrokerID,
		Name:       "live-broker",
		AuthMode:   "broker",
		Profile:    "work",
		RuntimeDir: localRT,
		State:      store.StateRunning,
	})
	_ = lvLock.Release()
	if err != nil {
		t.Fatalf("save live meta: %v", err)
	}

	var (
		mu           sync.Mutex
		workerRoutes []string
	)
	startFakeWorkerServer(t, paths, localBrokerID, localRT, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		workerRoutes = append(workerRoutes, r.URL.Path)
		mu.Unlock()
		switch r.URL.Path {
		case "/detach":
			_ = json.NewEncoder(w).Encode(worker.ControlResponse{ProtoVersion: worker.ProtoVersion, OK: true, Detached: true})
		case "/cut-network":
			_ = json.NewEncoder(w).Encode(worker.ControlResponse{ProtoVersion: worker.ProtoVersion, OK: true, Detached: true, NetworkCut: true})
		default:
			http.NotFound(w, r)
		}
	}))

	// Prepare broker sessions for broker workspaces.
	bc := NewBrokerClient(paths)
	defer bc.Close()
	for _, entry := range []struct {
		id     string
		target string
	}{
		{localBrokerID, "local"},
		{stoppedBrokerID, "local"},
		{remoteBrokerID, "remote-box"},
	} {
		if _, err := bc.Prepare(context.Background(), broker.PrepareRequest{
			ProtoVersion: broker.ProtoVersion,
			WSID:         entry.id,
			Target:       entry.target,
			Profile:      "work",
		}); err != nil {
			t.Fatalf("prepare %s: %v", entry.id, err)
		}
	}

	idx := &store.WorkspaceIndex{
		Workspaces: map[string]store.WorkspaceEntry{
			"self-ws":        {WSID: selfID, Name: "self-ws", Target: "local", AuthMode: "self"},
			"none-ws":        {WSID: noneID, Name: "none-ws", Target: "local", AuthMode: "none"},
			"live-broker":    {WSID: localBrokerID, Name: "live-broker", Target: "local", AuthMode: "broker", Profile: "work"},
			"stopped-broker": {WSID: stoppedBrokerID, Name: "stopped-broker", Target: "local", AuthMode: "broker", Profile: "work"},
			"remote-broker":  {WSID: remoteBrokerID, Name: "remote-broker", Target: "remote-box", AuthMode: "broker", Profile: "work"},
		},
	}
	if err := store.SaveWorkspaceIndex(paths.WorkspacesIndexPath(), idx); err != nil {
		t.Fatalf("SaveWorkspaceIndex: %v", err)
	}

	// 1. Strictly refuse auth detach on self and none workspaces.
	for _, wsName := range []string{"self-ws", "none-ws"} {
		var outBuf, errBuf bytes.Buffer
		cmd := NewRootCmd(AppOptions{Paths: paths, Stdout: &outBuf, Stderr: &errBuf})
		cmd.SetArgs([]string{"auth", "detach", wsName})
		err := cmd.Execute()
		if err == nil {
			t.Fatalf("expected auth detach %s to fail for non-broker workspace", wsName)
		}
		if !strings.Contains(err.Error(), "broker") {
			t.Fatalf("expected broker-only error for %s, got: %v", wsName, err)
		}
	}

	// 2. Live broker detach then upgrade to --cut-network.
	{
		var outBuf, errBuf bytes.Buffer
		cmd := NewRootCmd(AppOptions{Paths: paths, Stdout: &outBuf, Stderr: &errBuf})
		cmd.SetArgs([]string{"auth", "detach", "live-broker"})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("auth detach live-broker failed: %v", err)
		}

		cmd2 := NewRootCmd(AppOptions{Paths: paths, Stdout: &outBuf, Stderr: &errBuf})
		cmd2.SetArgs([]string{"auth", "detach", "live-broker", "--cut-network"})
		if err := cmd2.Execute(); err != nil {
			t.Fatalf("auth detach --cut-network upgrade failed: %v", err)
		}

		mu.Lock()
		gotRoutes := append([]string(nil), workerRoutes...)
		mu.Unlock()
		if !slices.Equal(gotRoutes, []string{"/detach", "/cut-network"}) {
			t.Fatalf("worker routes = %v, want [/detach /cut-network]", gotRoutes)
		}
		sf, _ := store.LoadSessions(paths.SessionsPath())
		rec := sf.Sessions[localBrokerID]
		if !rec.Detached || !rec.NetworkCut || len(rec.PlaceholderHashes) != 0 {
			t.Fatalf("live-broker broker session after upgrade = %+v", rec)
		}
	}

	// 3. Stopped local broker workspace writes tombstone directly to meta.json under .lock.
	{
		var outBuf, errBuf bytes.Buffer
		cmd := NewRootCmd(AppOptions{Paths: paths, Stdout: &outBuf, Stderr: &errBuf})
		cmd.SetArgs([]string{"auth", "detach", "stopped-broker", "--cut-network"})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("auth detach stopped-broker failed: %v", err)
		}
		meta, err := store.LoadWorkspaceMeta(paths.WorkspaceMetaPath(stoppedBrokerID))
		if err != nil {
			t.Fatalf("LoadWorkspaceMeta(stopped): %v", err)
		}
		if !meta.Detached || !meta.NetworkCut {
			t.Fatalf("stopped meta tombstones not persisted: detached=%v network_cut=%v", meta.Detached, meta.NetworkCut)
		}
		if _, err := os.Stat(stoppedEnvFile); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected host env file removed on offline detach, stat err=%v", err)
		}
	}

	// 4. Remote broker partial failure (unreachable SSH) returns non-zero ExitError
	//    while local broker IS detached, and subsequent retry succeeds idempotently.
	{
		var outBuf, errBuf bytes.Buffer
		unreachableSSH := &SSHTransport{ExecCommand: helperSSHExec("remote-detach-unreachable")}
		cmd := NewRootCmd(AppOptions{Paths: paths, SSH: unreachableSSH, Stdout: &outBuf, Stderr: &errBuf})
		cmd.SetArgs([]string{"auth", "detach", "remote-broker", "--cut-network"})
		err := cmd.Execute()
		if err == nil {
			t.Fatal("expected partial failure error when remote host is unreachable")
		}
		var exitErr *ExitError
		if !errors.As(err, &exitErr) || exitErr.Code == 0 {
			t.Fatalf("expected non-zero ExitError on partial failure, got %T (%v)", err, err)
		}
		if !strings.Contains(err.Error(), "idempotent") || !strings.Contains(err.Error(), "cohotfs auth detach remote-broker --cut-network") {
			t.Fatalf("partial failure error missing retry guidance: %v", err)
		}

		// Local broker session MUST already be detached even though remote failed.
		sf, _ := store.LoadSessions(paths.SessionsPath())
		rec := sf.Sessions[remoteBrokerID]
		if !rec.Detached || !rec.NetworkCut || len(rec.PlaceholderHashes) != 0 {
			t.Fatalf("local broker session should be detached after partial failure: %+v", rec)
		}

		// Idempotent retry once remote host recovers.
		okSSH := &SSHTransport{ExecCommand: helperSSHExec("remote-detach-ok")}
		retryCmd := NewRootCmd(AppOptions{Paths: paths, SSH: okSSH, Stdout: &outBuf, Stderr: &errBuf})
		retryCmd.SetArgs([]string{"auth", "detach", "remote-broker", "--cut-network"})
		if err := retryCmd.Execute(); err != nil {
			t.Fatalf("idempotent retry of remote auth detach failed: %v", err)
		}
	}
}

func TestBuildWorkspaceExecArgsOmitsEnvFile(t *testing.T) {
	rtDir := "/run/user/1000/cohotfs-1000/k7m2p9q4r8x2"

	cases := []struct {
		name        string
		meta        store.WorkspaceMeta
		interactive bool
		tty         bool
		isRemote    bool
	}{
		{
			name:        "broker active omits env-file (inherited from rungvx run)",
			meta:        store.WorkspaceMeta{AuthMode: "broker", Detached: false, NetworkCut: false},
			interactive: true,
			tty:         true,
			isRemote:    true,
		},
		{
			name:        "broker detached omits env-file",
			meta:        store.WorkspaceMeta{AuthMode: "broker", Detached: true, NetworkCut: false},
			interactive: true,
			tty:         false,
			isRemote:    true,
		},
		{
			name:        "broker network_cut omits env-file",
			meta:        store.WorkspaceMeta{AuthMode: "broker", Detached: true, NetworkCut: true},
			interactive: true,
			tty:         false,
			isRemote:    true,
		},
		{
			name:        "self omits env-file",
			meta:        store.WorkspaceMeta{AuthMode: "self"},
			interactive: true,
			tty:         true,
			isRemote:    false,
		},
		{
			name:        "none omits env-file",
			meta:        store.WorkspaceMeta{AuthMode: "none"},
			interactive: true,
			tty:         false,
			isRemote:    false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args, err := BuildWorkspaceExecArgs(tc.meta, rtDir, "/workspace", tc.interactive, tc.tty, tc.isRemote, []string{"git", "status"})
			if err != nil {
				t.Fatalf("BuildWorkspaceExecArgs: %v", err)
			}

			// Always runs as user "dev".
			uIdx := slices.Index(args, "-u")
			if uIdx < 0 || uIdx+1 >= len(args) || args[uIdx+1] != "dev" {
				t.Fatalf("expected '-u dev' in args %v", args)
			}

			dashIdx := slices.Index(args, "--")
			if dashIdx < 0 {
				t.Fatalf("expected '--' separator in args %v", args)
			}

			if slices.Contains(args, "--env-file") {
				t.Fatalf("rungvx exec must never receive --env-file, got args %v", args)
			}

			hasT := slices.Contains(args[:dashIdx], "-t")
			if hasT != tc.tty {
				t.Fatalf("-t flag presence = %v, want %v (args: %v)", hasT, tc.tty, args)
			}
		})
	}
}

func TestExecCommandRequiresStdinAndStdoutTTYAndInterspersedFalse(t *testing.T) {
	paths := newTestPaths(t)
	wsID := "h8j9k2m3n4p5"
	rtDir, err := paths.EnsureWorkspaceRuntimeDir(wsID)
	if err != nil {
		t.Fatalf("EnsureWorkspaceRuntimeDir: %v", err)
	}

	lock, err := store.AcquireFileLock(paths.WorkspaceLockPath(wsID))
	if err != nil {
		t.Fatalf("acquire lock: %v", err)
	}
	_, err = store.SaveWorkspaceMetaLocked(lock, paths.WorkspaceMetaPath(wsID), store.WorkspaceMeta{
		WSID:       wsID,
		Name:       "execbox",
		AuthMode:   "broker",
		Profile:    "work",
		RuntimeDir: rtDir,
		State:      store.StateRunning,
		Detached:   false,
	})
	_ = lock.Release()
	if err != nil {
		t.Fatalf("save meta: %v", err)
	}

	idx := &store.WorkspaceIndex{
		Workspaces: map[string]store.WorkspaceEntry{
			"execbox": {WSID: wsID, Name: "execbox", Target: "local", AuthMode: "broker", Profile: "work"},
		},
	}
	if err := store.SaveWorkspaceIndex(paths.WorkspacesIndexPath(), idx); err != nil {
		t.Fatalf("SaveWorkspaceIndex: %v", err)
	}

	startFakeWorkerServer(t, paths, wsID, rtDir, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/status" {
			_ = json.NewEncoder(w).Encode(worker.StatusResponse{
				ProtoVersion: worker.ProtoVersion,
				WSID:         wsID,
				State:        store.StateRunning,
				Phase:        worker.PhaseRunning,
			})
			return
		}
		http.NotFound(w, r)
	}))

	runExec := func(stdinTTY, stdoutTTY bool, cliArgs []string) []string {
		var capturedArgs []string
		stdinStream := strings.NewReader("")
		var outBuf, errBuf bytes.Buffer
		cmd := NewRootCmd(AppOptions{
			Paths:  paths,
			Stdin:  stdinStream,
			Stdout: &outBuf,
			Stderr: &errBuf,
			IsTTYFunc: func(stream any) bool {
				if stream == stdinStream {
					return stdinTTY
				}
				if stream == &outBuf {
					return stdoutTTY
				}
				return false
			},
			FindRungvxFunc: func(_ string) (string, error) {
				return "/fake/rungvx", nil
			},
			ExecLocalCommandFunc: func(_ context.Context, _ string, args []string, _ io.Reader, _, _ io.Writer) error {
				capturedArgs = append([]string(nil), args...)
				return nil
			},
		})
		cmd.SetArgs(cliArgs)
		if err := cmd.Execute(); err != nil {
			t.Fatalf("exec %v failed: %v", cliArgs, err)
		}
		return capturedArgs
	}

	// 1. SetInterspersed(false): `cohotfs exec execbox ls -la` works WITHOUT `--`.
	argsNoDash := runExec(false, false, []string{"exec", "execbox", "ls", "-la"})
	dashIdx := slices.Index(argsNoDash, "--")
	if dashIdx < 0 || !slices.Equal(argsNoDash[dashIdx+1:], []string{"ls", "-la"}) {
		t.Fatalf("expected guest cmd [ls -la] without '--', got %v", argsNoDash)
	}
	if slices.Contains(argsNoDash, "--env-file") {
		t.Fatalf("did not expect --env-file in exec args, got %v", argsNoDash)
	}

	// 2. Both `exec -w /workspace execbox ls -la` and `exec execbox -w /workspace -- ls -la` work.
	for _, cliArgs := range [][]string{
		{"exec", "-w", "/workspace", "execbox", "ls", "-la"},
		{"exec", "execbox", "-w", "/workspace", "--", "ls", "-la"},
	} {
		got := runExec(false, false, cliArgs)
		d := slices.Index(got, "--")
		if d < 0 || !slices.Contains(got[:d], "-w") || !slices.Contains(got[:d], "/workspace") {
			t.Fatalf("cli %v missing -w /workspace: %v", cliArgs, got)
		}
		if !slices.Equal(got[d+1:], []string{"ls", "-la"}) {
			t.Fatalf("cli %v guest cmd mismatch: %v", cliArgs, got)
		}
	}

	// 3. Stdin TTY + stdout pipe MUST NOT allocate PTY (-t) to avoid binary stream mangling.
	argsStdinOnlyTTY := runExec(true, false, []string{"exec", "execbox", "--", "tar", "cf", "-", "."})
	if slices.Contains(argsStdinOnlyTTY[:slices.Index(argsStdinOnlyTTY, "--")], "-t") {
		t.Fatalf("must not pass -t when stdout is not a TTY: %v", argsStdinOnlyTTY)
	}

	// 4. Stdin pipe + stdout TTY MUST NOT allocate PTY (-t).
	argsStdoutOnlyTTY := runExec(false, true, []string{"exec", "execbox", "--", "cat"})
	if slices.Contains(argsStdoutOnlyTTY[:slices.Index(argsStdoutOnlyTTY, "--")], "-t") {
		t.Fatalf("must not pass -t when stdin is not a TTY: %v", argsStdoutOnlyTTY)
	}

	// 5. Both stdin and stdout TTY allocates PTY (-t).
	argsBothTTY := runExec(true, true, []string{"exec", "execbox", "--", "env"})
	if !slices.Contains(argsBothTTY[:slices.Index(argsBothTTY, "--")], "-t") {
		t.Fatalf("expected -t when both stdin and stdout are TTYs: %v", argsBothTTY)
	}
}

func TestSSHArgBuildersAndValidation(t *testing.T) {
	// 1. ControlMaster args on Unix use compact SHA-256 cm-<16hex> filename.
	ctlBase, err := buildControlSSHArgsForOS("linux", "devbox.internal", "/tmp/cohotfs-1000", SSHControlOptions{
		BatchMode:   true,
		AllocateTTY: false,
	})
	if err != nil {
		t.Fatalf("buildControlSSHArgsForOS(linux): %v", err)
	}
	wantSum := sha256.Sum256([]byte("devbox.internal"))
	wantControlPath := filepath.Join("/tmp/cohotfs-1000", "cm-"+hex.EncodeToString(wantSum[:8]))
	for _, want := range []string{
		"-T",
		"ControlMaster=auto",
		"ControlPersist=60s",
		"ControlPath=" + wantControlPath,
		"BatchMode=yes",
		"ForwardAgent=no",
		"ForwardX11=no",
		"ClearAllForwardings=yes",
		"ConnectTimeout=10",
		"--",
		"devbox.internal",
	} {
		if !slices.Contains(ctlBase, want) {
			t.Fatalf("expected %q in ControlMaster args %v", want, ctlBase)
		}
	}

	// 1b. Windows disables ControlMaster/ControlPersist/ControlPath completely.
	winArgs, err := buildControlSSHArgsForOS("windows", "devbox.internal", `C:\Users\dev\AppData\Local\cohotfs\run`, SSHControlOptions{
		BatchMode:   true,
		AllocateTTY: false,
	})
	if err != nil {
		t.Fatalf("buildControlSSHArgsForOS(windows): %v", err)
	}
	for _, a := range winArgs {
		if strings.HasPrefix(a, "ControlMaster=") || strings.HasPrefix(a, "ControlPersist=") || strings.HasPrefix(a, "ControlPath=") {
			t.Fatalf("windows SSH args must omit ControlMaster options, got %v", winArgs)
		}
	}

	// 1c. Unix rejects unsafe chars (space, quotes, '%') and >100B-17B sun_path budget.
	for _, badBase := range []string{"/tmp/bad space", `/tmp/bad"quote`, "/tmp/bad'quote", "/tmp/bad%pct"} {
		if _, err := buildControlSSHArgsForOS("linux", "devbox.internal", badBase, SSHControlOptions{BatchMode: true}); err == nil {
			t.Fatalf("expected runtimeBase %q to be rejected", badBase)
		}
	}
	overBudgetBase := "/tmp/" + strings.Repeat("x", 65) // 70 + 1 + 19 + 17 = 107 > 100
	if _, err := buildControlSSHArgsForOS("linux", "devbox.internal", overBudgetBase, SSHControlOptions{BatchMode: true}); err == nil {
		t.Fatalf("expected over-budget ControlPath base %q to be rejected", overBudgetBase)
	}

	// 1d. ensureControlBaseDir fails closed if RuntimeBaseDir is not a valid private directory.
	badFile := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(badFile, []byte("x"), 0o600); err != nil {
		t.Fatalf("write badFile: %v", err)
	}
	if _, err := ensureControlBaseDir(&store.Paths{RuntimeBaseDir: badFile}); err == nil {
		t.Fatal("expected ensureControlBaseDir to fail closed on non-directory RuntimeBaseDir")
	}

	// 2. Interactive ssh -t vs pipe ssh -T + POSIX quoting for shell metachars.
	tc := policy.TargetConfig{
		SSHHost:    "devbox",
		CohotfsBin: "~/.local/bin/cohotfs",
		RungvxBin:  "~/.local/bin/rungvx",
	}
	ttyArgs, err := BuildRemoteInteractiveSSHArgs(tc, "/tmp/rt", true, []string{"~/.local/bin/rungvx", "exec", "-S", "/run/u/ctrl.sock", "-i", "-t", "-u", "dev", "--", "echo", "hello $USER; rm -rf /"})
	if err != nil {
		t.Fatalf("BuildRemoteInteractiveSSHArgs(tty): %v", err)
	}
	if !slices.Contains(ttyArgs, "-t") || slices.Contains(ttyArgs, "BatchMode=yes") {
		t.Fatalf("interactive TTY ssh args mismatch: %v", ttyArgs)
	}
	if !slices.Contains(ttyArgs, "'hello $USER; rm -rf /'") {
		t.Fatalf("expected shell metacharacters single-quoted, got %v", ttyArgs)
	}

	pipeArgs, err := BuildRemoteInteractiveSSHArgs(tc, "/tmp/rt", false, []string{"~/.local/bin/rungvx", "exec", "-S", "/run/u/ctrl.sock", "-i", "-u", "dev", "--", "cat"})
	if err != nil {
		t.Fatalf("BuildRemoteInteractiveSSHArgs(pipe): %v", err)
	}
	if !slices.Contains(pipeArgs, "-T") || !slices.Contains(pipeArgs, "BatchMode=yes") {
		t.Fatalf("non-TTY pipe ssh args mismatch: %v", pipeArgs)
	}

	// 3. worker ctl SSH args pass NO secrets on command line.
	ctlSSHArgs, err := BuildRemoteCtlSSHArgs(tc, "/tmp/rt", "k7m2p9q4r8x2", "/run/user/1000/cohotfs-1000/k7m2p9q4r8x2")
	if err != nil {
		t.Fatalf("BuildRemoteCtlSSHArgs: %v", err)
	}
	wantSuffix := []string{"~/.local/bin/cohotfs", "worker", "ctl", "k7m2p9q4r8x2", "--runtime-dir", "/run/user/1000/cohotfs-1000/k7m2p9q4r8x2"}
	if len(ctlSSHArgs) < len(wantSuffix) || !slices.Equal(ctlSSHArgs[len(ctlSSHArgs)-len(wantSuffix):], wantSuffix) {
		t.Fatalf("worker ctl SSH suffix mismatch: got %v", ctlSSHArgs)
	}

	// 4. Remote port-forward tunnel SSH args must include keepalives and NOT ClearAllForwardings=yes.
	pfMappings := []PortForwardMapping{
		{Spec: PortForwardSpec{BindAddr: "127.0.0.1", LocalPort: 8080, GuestPort: 3000}, RemoteEphemeral: 45123},
	}
	pfTunnel, err := BuildRemotePortForwardTunnelSSHArgs(tc, pfMappings)
	if err != nil {
		t.Fatalf("BuildRemotePortForwardTunnelSSHArgs: %v", err)
	}
	for _, want := range []string{"-N", "ServerAliveInterval=5", "ServerAliveCountMax=2", "ExitOnForwardFailure=yes", "127.0.0.1:8080:127.0.0.1:45123"} {
		if !slices.Contains(pfTunnel, want) {
			t.Fatalf("port-forward tunnel missing %q: %v", want, pfTunnel)
		}
	}
	if slices.Contains(pfTunnel, "ClearAllForwardings=yes") {
		t.Fatalf("port-forward tunnel must not set ClearAllForwardings=yes: %v", pfTunnel)
	}

	// 4b. Remote port-forward helper SSH args invoke `worker port-forward` over non-ControlMaster SSH.
	pfHelper, err := BuildRemotePortForwardHelperSSHArgs(tc, "/run/user/1000/cohotfs-1000/k7m2p9q4r8x2/ctrl.sock", pfMappings)
	if err != nil {
		t.Fatalf("BuildRemotePortForwardHelperSSHArgs: %v", err)
	}
	for _, want := range []string{"-T", "ControlMaster=no", "ControlPath=none", "ServerAliveInterval=5", "ServerAliveCountMax=2", "worker", "port-forward", "--ctrl", "--port", "127.0.0.1:45123:3000"} {
		if !slices.Contains(pfHelper, want) {
			t.Fatalf("port-forward helper SSH args missing %q: %v", want, pfHelper)
		}
	}

	// 5. Validation rejects dangerous sshHost and remote bin paths.
	for _, badHost := range []string{"", "-oProxyCommand=id", "host;id", "host name", "host`id`"} {
		if _, err := ValidateSSHHost(badHost); err == nil {
			t.Fatalf("ValidateSSHHost(%q) should have failed", badHost)
		}
	}
	for _, badBin := range []string{"", "-bad", "../cohotfs", "~/../cohotfs", "~root/bin/cohotfs", "/bin/cohotfs;id", "/bin//cohotfs", "/bin/cohotfs/", "/bin/cohotfs arg"} {
		if _, err := ValidateRemoteBinPath(badBin); err == nil {
			t.Fatalf("ValidateRemoteBinPath(%q) should have failed", badBin)
		}
	}
	for _, goodBin := range []string{"cohotfs", "~/.local/bin/cohotfs", "/usr/local/bin/cohotfs-v2+1"} {
		if _, err := ValidateRemoteBinPath(goodBin); err != nil {
			t.Fatalf("ValidateRemoteBinPath(%q) unexpected error: %v", goodBin, err)
		}
	}

	// 6. BuildRemoteSpawnCommand formats systemd-run and setsid cleanly.
	sysCmd, err := BuildRemoteSpawnCommand("~/.local/bin/cohotfs", "k7m2p9q4r8x2", "/run/user/1000/cohotfs-1000/k7m2p9q4r8x2", "~/.local/bin/rungvx", true, false, "unix:path=/run/user/1000/bus")
	if err != nil {
		t.Fatalf("BuildRemoteSpawnCommand(systemd): %v", err)
	}
	for _, sub := range []string{
		"DBUS_SESSION_BUS_ADDRESS='unix:path=/run/user/1000/bus'",
		"systemd-run --user --unit=cohotfs-k7m2p9q4r8x2 --service-type=simple --property=CollectMode=inactive-or-failed",
		"~/.local/bin/cohotfs worker run --ws-id k7m2p9q4r8x2 --runtime-dir /run/user/1000/cohotfs-1000/k7m2p9q4r8x2 --rungvx ~/.local/bin/rungvx",
	} {
		if !strings.Contains(sysCmd, sub) {
			t.Fatalf("systemd spawn command missing %q: %s", sub, sysCmd)
		}
	}

	setsidCmd, err := BuildRemoteSpawnCommand("~/.local/bin/cohotfs", "k7m2p9q4r8x2", "/tmp/cohotfs-1000/k7m2p9q4r8x2", "", false, true, "")
	if err != nil {
		t.Fatalf("BuildRemoteSpawnCommand(setsid): %v", err)
	}
	if !strings.HasPrefix(setsidCmd, "setsid ~/.local/bin/cohotfs worker run --ws-id k7m2p9q4r8x2") || !strings.Contains(setsidCmd, "--allow-dev-runtime") {
		t.Fatalf("unexpected setsid spawn command: %s", setsidCmd)
	}
}

func TestExecRemoteCtlStreamsSecretsOnlyOnStdin(t *testing.T) {
	paths := newTestPaths(t)
	logPath := filepath.Join(t.TempDir(), "ssh-args.log")

	tr := &SSHTransport{
		ExecCommand: helperSSHExec("echo-ctl", "COHOTFS_TEST_LOG="+logPath),
	}
	tc := policy.TargetConfig{
		SSHHost:    "devbox",
		CohotfsBin: "~/.local/bin/cohotfs",
	}

	secretPlaceholder := "cohotfs_ph_k7m2p9q4r8x2_gh_deadbeef"
	resp, err := tr.ExecRemoteCtl(
		context.Background(),
		tc,
		paths,
		"k7m2p9q4r8x2",
		"/run/user/1000/cohotfs-1000/k7m2p9q4r8x2",
		http.MethodPost,
		"/bootstrap",
		map[string]any{"env_lines": []string{"GH_TOKEN=" + secretPlaceholder}},
	)
	if err != nil {
		t.Fatalf("ExecRemoteCtl: %v", err)
	}
	if resp.Status != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.Status)
	}
	if !strings.Contains(string(resp.Body), secretPlaceholder) {
		t.Fatalf("expected echoed stdin payload in response body, got: %s", string(resp.Body))
	}

	argLog, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read ssh arg log: %v", err)
	}
	if strings.Contains(string(argLog), secretPlaceholder) || strings.Contains(string(argLog), "GH_TOKEN") {
		t.Fatalf("secret placeholder leaked onto SSH CLI args: %s", string(argLog))
	}
}

func TestSpawnRemoteWorkerLingerEnforcementAndEphemeralFallback(t *testing.T) {
	paths := newTestPaths(t)
	tc := policy.TargetConfig{
		SSHHost:    "devbox",
		CohotfsBin: "~/.local/bin/cohotfs",
	}

	// 1. Linger=no without --allow-ephemeral-session MUST fail.
	noLingerSSH := &SSHTransport{
		ExecCommand: helperSSHExec("spawn-preflight", "COHOTFS_TEST_LINGER=no"),
	}
	_, _, err := noLingerSSH.SpawnRemoteWorker(context.Background(), tc, paths, "k7m2p9q4r8x2", "", false, false)
	if err == nil || !strings.Contains(err.Error(), "loginctl enable-linger") {
		t.Fatalf("expected Linger=no refusal with enable-linger guidance, got: %v", err)
	}

	// 2. Linger=no WITH --allow-ephemeral-session falls back to setsid with warning.
	logPath := filepath.Join(t.TempDir(), "ephemeral.log")
	ephemeralSSH := &SSHTransport{
		ExecCommand: helperSSHExec("spawn-preflight", "COHOTFS_TEST_LINGER=no", "COHOTFS_TEST_LOG="+logPath),
	}
	rtDir, warnings, err := ephemeralSSH.SpawnRemoteWorker(context.Background(), tc, paths, "k7m2p9q4r8x2", "", true, false)
	if err != nil {
		t.Fatalf("SpawnRemoteWorker(allowEphemeral=true) failed: %v", err)
	}
	if rtDir != "/run/user/1000/cohotfs-1000/k7m2p9q4r8x2" {
		t.Fatalf("resolved rtDir = %q", rtDir)
	}
	if len(warnings) == 0 || !strings.Contains(strings.Join(warnings, "\n"), "setsid") {
		t.Fatalf("expected setsid warning on Linger=no fallback, got warnings=%v", warnings)
	}
	logData, _ := os.ReadFile(logPath)
	if !strings.Contains(string(logData), "setsid ~/.local/bin/cohotfs worker run") {
		t.Fatalf("expected setsid launch in SSH command log, got: %s", string(logData))
	}

	// 3. Linger=yes with empty DBUS_SESSION_BUS_ADDRESS uses systemd-run and auto-completes DBUS.
	sysLogPath := filepath.Join(t.TempDir(), "systemd.log")
	yesLingerSSH := &SSHTransport{
		ExecCommand: helperSSHExec("spawn-preflight", "COHOTFS_TEST_LINGER=yes", "COHOTFS_TEST_DBUS=", "COHOTFS_TEST_LOG="+sysLogPath),
	}
	_, _, err = yesLingerSSH.SpawnRemoteWorker(context.Background(), tc, paths, "k7m2p9q4r8x2", "", false, false)
	if err != nil {
		t.Fatalf("SpawnRemoteWorker(Linger=yes) failed: %v", err)
	}
	sysLog, _ := os.ReadFile(sysLogPath)
	if !strings.Contains(string(sysLog), "DBUS_SESSION_BUS_ADDRESS='unix:path=/run/user/1000/bus'") ||
		!strings.Contains(string(sysLog), "systemd-run --user --unit=cohotfs-k7m2p9q4r8x2 --service-type=simple --property=CollectMode=inactive-or-failed") {
		t.Fatalf("expected systemd-run with completed DBUS addr, got: %s", string(sysLog))
	}
}

func TestWorkerPreflightJSON(t *testing.T) {
	paths := newTestPaths(t)
	want := runtime.PreflightCheck{
		SystemdAvailable:         true,
		Linger:                   "yes",
		DBUS_SESSION_BUS_ADDRESS: "",
		SuggestedDBUSAddr:        "unix:path=/run/user/1000/bus",
		LandlockAvailable:        true,
		PtraceScope:              1,
		AppArmorEnabled:          true,
		Warnings:                 []string{"sample warning"},
	}

	var outBuf, errBuf bytes.Buffer
	cmd := NewRootCmd(AppOptions{
		Paths:  paths,
		Stdout: &outBuf,
		Stderr: &errBuf,
		PreflightFunc: func(_ context.Context) runtime.PreflightCheck {
			return want
		},
	})
	cmd.SetArgs([]string{"worker", "preflight"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("worker preflight failed: %v", err)
	}

	var got runtime.PreflightCheck
	if err := json.Unmarshal(outBuf.Bytes(), &got); err != nil {
		t.Fatalf("decode preflight JSON: %v\nraw: %s", err, outBuf.String())
	}
	if !got.SystemdAvailable || got.Linger != "yes" || got.SuggestedDBUSAddr != want.SuggestedDBUSAddr ||
		!got.LandlockAvailable || got.PtraceScope != 1 || !got.AppArmorEnabled {
		t.Fatalf("preflight JSON mismatch: got %+v, want %+v", got, want)
	}
}

func TestUpgradeRecreateRootAndVolumeCompact(t *testing.T) {
	paths := newTestPaths(t)
	wsID := "j9k2m3n4p5q6"
	rtDir, err := paths.EnsureWorkspaceRuntimeDir(wsID)
	if err != nil {
		t.Fatalf("EnsureWorkspaceRuntimeDir: %v", err)
	}

	oldDigest := "sha256:" + strings.Repeat("b2", 32)
	lock, err := store.AcquireFileLock(paths.WorkspaceLockPath(wsID))
	if err != nil {
		t.Fatalf("acquire lock: %v", err)
	}
	_, err = store.SaveWorkspaceMetaLocked(lock, paths.WorkspaceMetaPath(wsID), store.WorkspaceMeta{
		WSID:        wsID,
		Name:        "devbox",
		AuthMode:    "self",
		ImageRef:    DefaultImage,
		ImageDigest: oldDigest,
		RuntimeDir:  rtDir,
		State:       store.StateStopped,
		Volumes: store.WorkspaceVolumes{
			Root: wsID + "-root",
			Home: wsID + "-home",
			Work: wsID + "-work",
		},
	})
	_ = lock.Release()
	if err != nil {
		t.Fatalf("save meta: %v", err)
	}

	idx := &store.WorkspaceIndex{
		Workspaces: map[string]store.WorkspaceEntry{
			"devbox": {WSID: wsID, Name: "devbox", Target: "local", AuthMode: "self"},
		},
	}
	if err := store.SaveWorkspaceIndex(paths.WorkspacesIndexPath(), idx); err != nil {
		t.Fatalf("SaveWorkspaceIndex: %v", err)
	}

	// Create placeholder .ext4 volume files so volume compact filtering is exercised.
	if err := store.EnsurePrivateDir(paths.VolumesDir); err != nil {
		t.Fatalf("EnsurePrivateDir(VolumesDir): %v", err)
	}
	for _, vol := range []string{wsID + "-root", wsID + "-home", wsID + "-work"} {
		if err := os.WriteFile(filepath.Join(paths.VolumesDir, vol+".ext4"), []byte("ext4"), 0o600); err != nil {
			t.Fatalf("create volume file %s: %v", vol, err)
		}
	}

	// 1. upgrade without --recreate-root MUST fail.
	{
		var outBuf, errBuf bytes.Buffer
		cmd := NewRootCmd(AppOptions{Paths: paths, Stdout: &outBuf, Stderr: &errBuf})
		cmd.SetArgs([]string{"upgrade", "devbox"})
		if err := cmd.Execute(); err == nil {
			t.Fatal("expected upgrade without --recreate-root to fail")
		}
	}

	// 1b. upgrade --recreate-root with invalid --image MUST fail BEFORE deleting root volume.
	for _, badImg := range []string{"-bad-image", "repo@sha256:nothex", "bad image with spaces"} {
		var called bool
		var outBuf, errBuf bytes.Buffer
		cmd := NewRootCmd(AppOptions{
			Paths:  paths,
			Stdout: &outBuf,
			Stderr: &errBuf,
			FindRungvxFunc: func(_ string) (string, error) {
				return "/fake/rungvx", nil
			},
			ExecLocalCommandFunc: func(_ context.Context, _ string, _ []string, _ io.Reader, _, _ io.Writer) error {
				called = true
				return nil
			},
		})
		cmd.SetArgs([]string{"upgrade", "devbox", "--recreate-root", "--image", badImg})
		if err := cmd.Execute(); err == nil {
			t.Fatalf("expected invalid --image %q to fail upgrade", badImg)
		}
		if called {
			t.Fatalf("upgrade invoked rungvx volume rm before validating --image %q", badImg)
		}
	}

	// 2. upgrade --recreate-root removes ONLY <wsID>-root and updates image_ref/image_digest.
	var invokedCalls [][]string
	newImage := "ghcr.io/gosuda/cohotfs-baseimages/dev-cli:stable-20261229"
	{
		var outBuf, errBuf bytes.Buffer
		cmd := NewRootCmd(AppOptions{
			Paths:  paths,
			Stdout: &outBuf,
			Stderr: &errBuf,
			FindRungvxFunc: func(_ string) (string, error) {
				return "/fake/rungvx", nil
			},
			ExecLocalCommandFunc: func(_ context.Context, _ string, args []string, _ io.Reader, _, _ io.Writer) error {
				invokedCalls = append(invokedCalls, append([]string(nil), args...))
				_ = os.Remove(filepath.Join(paths.VolumesDir, wsID+"-root.ext4"))
				return nil
			},
		})
		cmd.SetArgs([]string{"upgrade", "devbox", "--recreate-root", "--image", newImage})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("upgrade --recreate-root failed: %v", err)
		}
	}

	if len(invokedCalls) != 1 {
		t.Fatalf("expected 1 rungvx call for upgrade, got %v", invokedCalls)
	}
	rmCall := invokedCalls[0]
	if !slices.Contains(rmCall, wsID+"-root") || slices.Contains(rmCall, wsID+"-home") || slices.Contains(rmCall, wsID+"-work") {
		t.Fatalf("upgrade must remove ONLY root volume, got args: %v", rmCall)
	}
	if !slices.Contains(rmCall, "-volume-dir") || !slices.Contains(rmCall, paths.VolumesDir) {
		t.Fatalf("upgrade must pass -volume-dir %s, got args: %v", paths.VolumesDir, rmCall)
	}

	updatedMeta, err := store.LoadWorkspaceMeta(paths.WorkspaceMetaPath(wsID))
	if err != nil {
		t.Fatalf("LoadWorkspaceMeta: %v", err)
	}
	if updatedMeta.ImageRef != newImage || updatedMeta.ImageDigest != "" {
		t.Fatalf("meta image fields not updated: ref=%q digest=%q", updatedMeta.ImageRef, updatedMeta.ImageDigest)
	}

	// 3a. volume compact right after upgrade (root.ext4 deleted) compacts ONLY existing home+work.
	invokedCalls = nil
	{
		var outBuf, errBuf bytes.Buffer
		cmd := NewRootCmd(AppOptions{
			Paths:  paths,
			Stdout: &outBuf,
			Stderr: &errBuf,
			FindRungvxFunc: func(_ string) (string, error) {
				return "/fake/rungvx", nil
			},
			ExecLocalCommandFunc: func(_ context.Context, _ string, args []string, _ io.Reader, _, _ io.Writer) error {
				invokedCalls = append(invokedCalls, append([]string(nil), args...))
				return nil
			},
		})
		cmd.SetArgs([]string{"volume", "compact", "devbox"})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("volume compact post-upgrade failed: %v", err)
		}
	}
	if len(invokedCalls) != 1 {
		t.Fatalf("expected 1 rungvx call for post-upgrade compact, got %v", invokedCalls)
	}
	wantPostUpgradeCompact := []string{"volume", "compact", "-volume-dir", paths.VolumesDir, "--", wsID + "-home", wsID + "-work"}
	if !slices.Equal(invokedCalls[0], wantPostUpgradeCompact) {
		t.Fatalf("post-upgrade compact args = %v, want %v", invokedCalls[0], wantPostUpgradeCompact)
	}

	// 3b. When all three .ext4 files exist, volume compact passes root, home, and work.
	if err := os.WriteFile(filepath.Join(paths.VolumesDir, wsID+"-root.ext4"), []byte("ext4"), 0o600); err != nil {
		t.Fatalf("recreate root.ext4: %v", err)
	}
	invokedCalls = nil
	{
		var outBuf, errBuf bytes.Buffer
		cmd := NewRootCmd(AppOptions{
			Paths:  paths,
			Stdout: &outBuf,
			Stderr: &errBuf,
			FindRungvxFunc: func(_ string) (string, error) {
				return "/fake/rungvx", nil
			},
			ExecLocalCommandFunc: func(_ context.Context, _ string, args []string, _ io.Reader, _, _ io.Writer) error {
				invokedCalls = append(invokedCalls, append([]string(nil), args...))
				return nil
			},
		})
		cmd.SetArgs([]string{"volume", "compact", "devbox"})
		if err := cmd.Execute(); err != nil {
			t.Fatalf("volume compact failed: %v", err)
		}
	}
	if len(invokedCalls) != 1 {
		t.Fatalf("expected 1 rungvx call for compact, got %v", invokedCalls)
	}
	compactArgs := invokedCalls[0]
	wantCompact := []string{"volume", "compact", "-volume-dir", paths.VolumesDir, "--", wsID + "-root", wsID + "-home", wsID + "-work"}
	if !slices.Equal(compactArgs, wantCompact) {
		t.Fatalf("compact args = %v, want %v", compactArgs, wantCompact)
	}

	// 4. Non-canonical volume name in meta.json is rejected by upgrade and compact.
	badLock, err := store.AcquireFileLock(paths.WorkspaceLockPath(wsID))
	if err != nil {
		t.Fatalf("acquire bad lock: %v", err)
	}
	updatedMeta.Volumes.Root = "../escaped-root"
	_, err = store.SaveWorkspaceMetaLocked(badLock, paths.WorkspaceMetaPath(wsID), *updatedMeta)
	_ = badLock.Release()
	if err != nil {
		t.Fatalf("save tampered meta: %v", err)
	}
	app := &appContext{paths: paths, findRungvx: func(_ string) (string, error) { return "/fake/rungvx", nil }}
	if err := app.upgradeLocalWorkspaceRoot(context.Background(), paths, wsID, "", ""); err == nil || !strings.Contains(err.Error(), "non-canonical") {
		t.Fatalf("expected non-canonical volume refusal on upgrade, got: %v", err)
	}
	if err := app.compactLocalWorkspaceVolumes(context.Background(), paths, wsID, ""); err == nil || !strings.Contains(err.Error(), "non-canonical") {
		t.Fatalf("expected non-canonical volume refusal on compact, got: %v", err)
	}
}

func TestParsePortForwardSpec(t *testing.T) {
	valid := []struct {
		raw       string
		wantBind  string
		wantLocal int
		wantGuest int
	}{
		{"8080", "127.0.0.1", 8080, 8080},
		{"8080:3000", "127.0.0.1", 8080, 3000},
		{"0:3000", "127.0.0.1", 0, 3000},
		{"[::1]:0:80", "::1", 0, 80},
		{"127.0.0.1:9000:80", "127.0.0.1", 9000, 80},
		{"[::1]:8443:443", "::1", 8443, 443},
	}
	for _, tc := range valid {
		got, err := ParsePortForwardSpec(tc.raw)
		if err != nil {
			t.Fatalf("ParsePortForwardSpec(%q): %v", tc.raw, err)
		}
		if got.BindAddr != tc.wantBind || got.LocalPort != tc.wantLocal || got.GuestPort != tc.wantGuest {
			t.Fatalf("ParsePortForwardSpec(%q) = %+v, want (%s, %d, %d)", tc.raw, got, tc.wantBind, tc.wantLocal, tc.wantGuest)
		}
	}

	for _, bad := range []string{
		"", "-8080", "0", "0:0", "8080:0", "70000:80", "notanip:80:80", "80:80:80:80", "8080 3000",
		"[fe80::1%eth0]:8080:80", "[fe80::1%25eth0]:8080:80",
	} {
		if _, err := ParsePortForwardSpec(bad); err == nil {
			t.Fatalf("ParsePortForwardSpec(%q) should have failed", bad)
		}
	}
}

func TestStartNetPolicyAbsAndFailClosed(t *testing.T) {
	paths := newTestPaths(t)
	wsID := "p6q7r8s9t2u3"
	rtDir, err := paths.EnsureWorkspaceRuntimeDir(wsID)
	if err != nil {
		t.Fatalf("EnsureWorkspaceRuntimeDir: %v", err)
	}

	// 1. Verify `create` canonicalizes relative --net-policy via filepath.Abs.
	policyDir := t.TempDir()
	policyFile := filepath.Join(policyDir, "custom.json")
	if err := os.WriteFile(policyFile, []byte(`{"egress":{"default":"allow","rules":[{"action":"deny","cidr":"203.0.113.0/24"}]}}`), 0o600); err != nil {
		t.Fatalf("write custom policy: %v", err)
	}
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	relPath, err := filepath.Rel(cwd, policyFile)
	if err != nil {
		relPath = policyFile
	}
	wantAbs, err := filepath.Abs(relPath)
	if err != nil {
		t.Fatalf("Abs: %v", err)
	}

	var receivedPolicyPath string
	var outBuf, errBuf bytes.Buffer
	createCmd := NewRootCmd(AppOptions{
		Paths:              paths,
		Stdout:             &outBuf,
		Stderr:             &errBuf,
		WaitRunningTimeout: 3 * time.Second,
		SpawnLocalWorkerFunc: func(_ context.Context, p *store.Paths, id, dir, _ string, _ bool) error {
			mux := http.NewServeMux()
			mux.HandleFunc("/bootstrap", func(w http.ResponseWriter, r *http.Request) {
				var req worker.BootstrapRequest
				_ = json.NewDecoder(r.Body).Decode(&req)
				receivedPolicyPath = req.NetOptions.CustomPolicyPath
				_ = json.NewEncoder(w).Encode(worker.BootstrapResponse{
					ProtoVersion: worker.ProtoVersion,
					Phase:        worker.PhaseBooting,
				})
			})
			mux.HandleFunc("/status", func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(worker.StatusResponse{
					ProtoVersion: worker.ProtoVersion,
					WSID:         id,
					State:        store.StateRunning,
					Phase:        worker.PhaseRunning,
				})
			})
			startFakeWorkerServer(t, p, id, dir, mux)
			return nil
		},
	})
	createCmd.SetArgs([]string{"create", "polbox", "--auth", "self", "--net-policy", relPath})
	if err := createCmd.Execute(); err != nil {
		t.Fatalf("create with relative --net-policy failed: %v", err)
	}
	if receivedPolicyPath != wantAbs || !filepath.IsAbs(receivedPolicyPath) {
		t.Fatalf("CustomPolicyPath = %q, want absolute %q", receivedPolicyPath, wantAbs)
	}

	// 2. Verify `start` FAILS CLOSED when meta.NetOptions.CustomPolicyPath is missing.
	missingPolicy := filepath.Join(t.TempDir(), "deleted-policy.json")
	lock, err := store.AcquireFileLock(paths.WorkspaceLockPath(wsID))
	if err != nil {
		t.Fatalf("acquire lock: %v", err)
	}
	_, err = store.SaveWorkspaceMetaLocked(lock, paths.WorkspaceMetaPath(wsID), store.WorkspaceMeta{
		WSID:       wsID,
		Name:       "missingpol",
		AuthMode:   "self",
		ImageRef:   DefaultImage,
		RuntimeDir: rtDir,
		State:      store.StateStopped,
		NetOptions: store.NetOptions{
			CustomPolicyPath: missingPolicy,
		},
	})
	_ = lock.Release()
	if err != nil {
		t.Fatalf("save meta: %v", err)
	}
	idx, err := store.LoadWorkspaceIndex(paths.WorkspacesIndexPath())
	if err != nil {
		t.Fatalf("LoadWorkspaceIndex: %v", err)
	}
	idx.Upsert(store.WorkspaceEntry{WSID: wsID, Name: "missingpol", Target: "local", AuthMode: "self"})
	if err := store.SaveWorkspaceIndex(paths.WorkspacesIndexPath(), idx); err != nil {
		t.Fatalf("SaveWorkspaceIndex: %v", err)
	}

	spawned := false
	startCmd := NewRootCmd(AppOptions{
		Paths:  paths,
		Stdout: &bytes.Buffer{},
		Stderr: &bytes.Buffer{},
		SpawnLocalWorkerFunc: func(_ context.Context, _ *store.Paths, _, _, _ string, _ bool) error {
			spawned = true
			return nil
		},
	})
	startCmd.SetArgs([]string{"start", "missingpol"})
	if err := startCmd.Execute(); err == nil {
		t.Fatal("expected start to fail closed when custom NAT policy file is missing")
	}
	if spawned {
		t.Fatal("start spawned worker despite missing custom NAT policy file")
	}
}

func TestAuthDetachHandlesAwaitingBootstrapAnd409NotBootstrapped(t *testing.T) {
	paths := newTestPaths(t)
	writeTestProfilesYAML(t, paths, sampleProfilesYAML)
	_ = startTestBroker(t, paths)

	wsID := "q7r8s9t2u3v4"
	rtDir, err := paths.EnsureWorkspaceRuntimeDir(wsID)
	if err != nil {
		t.Fatalf("EnsureWorkspaceRuntimeDir: %v", err)
	}

	lock, err := store.AcquireFileLock(paths.WorkspaceLockPath(wsID))
	if err != nil {
		t.Fatalf("acquire lock: %v", err)
	}
	_, err = store.SaveWorkspaceMetaLocked(lock, paths.WorkspaceMetaPath(wsID), store.WorkspaceMeta{
		WSID:       wsID,
		Name:       "awaitbox",
		AuthMode:   "broker",
		Profile:    "work",
		RuntimeDir: rtDir,
		State:      store.StateStarting,
	})
	_ = lock.Release()
	if err != nil {
		t.Fatalf("save meta: %v", err)
	}
	envPath := filepath.Join(rtDir, "env")
	if err := os.WriteFile(envPath, []byte("GH_TOKEN=cohotfs_ph_await\n"), 0o600); err != nil {
		t.Fatalf("write env: %v", err)
	}

	// Fake worker in awaiting_bootstrap: /status returns awaiting_bootstrap, /cut-network returns 409 not_bootstrapped.
	startFakeWorkerServer(t, paths, wsID, rtDir, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/status":
			_ = json.NewEncoder(w).Encode(worker.StatusResponse{
				ProtoVersion: worker.ProtoVersion,
				WSID:         wsID,
				Phase:        worker.PhaseAwaitingBootstrap,
			})
		case "/detach", "/cut-network":
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(worker.ControlResponse{
				ProtoVersion: worker.ProtoVersion,
				OK:           false,
				Error:        "not_bootstrapped",
			})
		default:
			http.NotFound(w, r)
		}
	}))

	bc := NewBrokerClient(paths)
	if _, err := bc.Prepare(context.Background(), broker.PrepareRequest{
		ProtoVersion: broker.ProtoVersion,
		WSID:         wsID,
		Target:       "local",
		Profile:      "work",
	}); err != nil {
		bc.Close()
		t.Fatalf("prepare broker session: %v", err)
	}
	bc.Close()

	idx := &store.WorkspaceIndex{
		Workspaces: map[string]store.WorkspaceEntry{
			"awaitbox": {WSID: wsID, Name: "awaitbox", Target: "local", AuthMode: "broker", Profile: "work"},
		},
	}
	if err := store.SaveWorkspaceIndex(paths.WorkspacesIndexPath(), idx); err != nil {
		t.Fatalf("SaveWorkspaceIndex: %v", err)
	}

	var outBuf, errBuf bytes.Buffer
	cmd := NewRootCmd(AppOptions{Paths: paths, Stdout: &outBuf, Stderr: &errBuf})
	cmd.SetArgs([]string{"auth", "detach", "awaitbox", "--cut-network"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("auth detach during awaiting_bootstrap failed: %v (stderr: %s)", err, errBuf.String())
	}

	meta, err := store.LoadWorkspaceMeta(paths.WorkspaceMetaPath(wsID))
	if err != nil {
		t.Fatalf("LoadWorkspaceMeta: %v", err)
	}
	if !meta.Detached || !meta.NetworkCut {
		t.Fatalf("expected detached=true and network_cut=true persisted under .lock, got %+v", meta)
	}
	if _, err := os.Stat(envPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected env file removed, stat err=%v", err)
	}
}

func TestCleanupLocalWorkspaceRejectsOutOfBaseRuntimeDirAndLiveWorker(t *testing.T) {
	paths := newTestPaths(t)
	wsID := "r8s9t2u3v4w5"
	unrelatedDir := t.TempDir()
	sentinel := filepath.Join(unrelatedDir, "keep.txt")
	if err := os.WriteFile(sentinel, []byte("precious"), 0o600); err != nil {
		t.Fatalf("write sentinel: %v", err)
	}

	lock, err := store.AcquireFileLock(paths.WorkspaceLockPath(wsID))
	if err != nil {
		t.Fatalf("acquire lock: %v", err)
	}
	_, err = store.SaveWorkspaceMetaLocked(lock, paths.WorkspaceMetaPath(wsID), store.WorkspaceMeta{
		WSID:       wsID,
		Name:       "escapebox",
		AuthMode:   "self",
		RuntimeDir: unrelatedDir,
		State:      store.StateStopped,
	})
	_ = lock.Release()
	if err != nil {
		t.Fatalf("save meta: %v", err)
	}

	app := &appContext{paths: paths, findRungvx: func(_ string) (string, error) { return "", errors.New("no rungvx") }}
	if err := app.cleanupLocalWorkspace(context.Background(), paths, wsID, "", "", true); err == nil || !strings.Contains(err.Error(), "outside expected workspace path") {
		t.Fatalf("expected refusal for out-of-base RuntimeDir, got: %v", err)
	}
	if _, err := os.Stat(sentinel); err != nil {
		t.Fatalf("unrelated directory file was unexpectedly deleted: %v", err)
	}

	// Also verify live worker causes cleanupLocalWorkspace to refuse deletion.
	liveID := "s9t2u3v4w5x6"
	liveRT, err := paths.EnsureWorkspaceRuntimeDir(liveID)
	if err != nil {
		t.Fatalf("EnsureWorkspaceRuntimeDir: %v", err)
	}
	liveLock, err := store.AcquireFileLock(paths.WorkspaceLockPath(liveID))
	if err != nil {
		t.Fatalf("acquire live lock: %v", err)
	}
	_, err = store.SaveWorkspaceMetaLocked(liveLock, paths.WorkspaceMetaPath(liveID), store.WorkspaceMeta{
		WSID:       liveID,
		Name:       "alivebox",
		AuthMode:   "self",
		RuntimeDir: liveRT,
		State:      store.StateRunning,
	})
	_ = liveLock.Release()
	if err != nil {
		t.Fatalf("save live meta: %v", err)
	}
	startFakeWorkerServer(t, paths, liveID, liveRT, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/status" {
			_ = json.NewEncoder(w).Encode(worker.StatusResponse{
				ProtoVersion: worker.ProtoVersion,
				WSID:         liveID,
				State:        store.StateRunning,
				Phase:        worker.PhaseRunning,
			})
			return
		}
		http.NotFound(w, r)
	}))

	if err := app.cleanupLocalWorkspace(context.Background(), paths, liveID, liveRT, "", true); err == nil || !strings.Contains(err.Error(), "still running") {
		t.Fatalf("expected refusal for actively running workspace, got: %v", err)
	}
}

func TestRmWithoutForceAbortsOnUnreachableRemoteBeforeBrokerRemoval(t *testing.T) {
	paths := newTestPaths(t)
	writeTestProfilesYAML(t, paths, sampleProfilesYAML)
	writeTestTargetsYAML(t, paths, `default_target: local
targets:
  remote-box:
    ssh_host: "remote-box"
    cohotfs_bin: "~/.local/bin/cohotfs"
`)
	_ = startTestBroker(t, paths)

	wsID := "t2u3v4w5x6y7"
	bc := NewBrokerClient(paths)
	if _, err := bc.Prepare(context.Background(), broker.PrepareRequest{
		ProtoVersion: broker.ProtoVersion,
		WSID:         wsID,
		Target:       "remote-box",
		Profile:      "work",
	}); err != nil {
		bc.Close()
		t.Fatalf("prepare remote broker session: %v", err)
	}
	bc.Close()

	idx := &store.WorkspaceIndex{
		Workspaces: map[string]store.WorkspaceEntry{
			"remote-ws": {WSID: wsID, Name: "remote-ws", Target: "remote-box", AuthMode: "broker", Profile: "work"},
		},
	}
	if err := store.SaveWorkspaceIndex(paths.WorkspacesIndexPath(), idx); err != nil {
		t.Fatalf("SaveWorkspaceIndex: %v", err)
	}

	var outBuf, errBuf bytes.Buffer
	unreachableSSH := &SSHTransport{ExecCommand: helperSSHExec("remote-detach-unreachable")}
	cmd := NewRootCmd(AppOptions{
		Paths:  paths,
		SSH:    unreachableSSH,
		Stdin:  strings.NewReader("y\n"),
		Stdout: &outBuf,
		Stderr: &errBuf,
	})
	cmd.SetArgs([]string{"rm", "remote-ws"})
	if err := cmd.Execute(); err == nil {
		t.Fatal("expected rm without --force to abort when remote target is unreachable")
	}

	// Broker session MUST remain intact (not deleted or detached) when rm aborts early.
	sf, err := store.LoadSessions(paths.SessionsPath())
	if err != nil {
		t.Fatalf("LoadSessions: %v", err)
	}
	rec, ok := sf.Sessions[wsID]
	if !ok || rec.Detached {
		t.Fatalf("expected broker session intact after aborted rm, got ok=%v rec=%+v", ok, rec)
	}

	// Workspace index entry MUST also remain intact.
	idxAfter, err := store.LoadWorkspaceIndex(paths.WorkspacesIndexPath())
	if err != nil {
		t.Fatalf("LoadWorkspaceIndex: %v", err)
	}
	if _, ok := idxAfter.FindByNameOrID("remote-ws"); !ok {
		t.Fatal("workspace index entry was unexpectedly removed on aborted rm")
	}
}

func TestVersionAndTargetLs(t *testing.T) {
	paths := newTestPaths(t)
	writeTestTargetsYAML(t, paths, `default_target: devbox
targets:
  devbox:
    ssh_host: "devbox.example.internal"
    cohotfs_bin: "~/.local/bin/cohotfs"
    dns_servers: ["1.1.1.1"]
`)

	var verOut bytes.Buffer
	verCmd := NewRootCmd(AppOptions{Paths: paths, Stdout: &verOut, Stderr: &bytes.Buffer{}})
	verCmd.SetArgs([]string{"version"})
	if err := verCmd.Execute(); err != nil {
		t.Fatalf("version failed: %v", err)
	}
	if strings.TrimSpace(verOut.String()) != "cohotfs "+Version {
		t.Fatalf("version output = %q, want %q", verOut.String(), "cohotfs "+Version)
	}

	var lsOut bytes.Buffer
	lsCmd := NewRootCmd(AppOptions{Paths: paths, Stdout: &lsOut, Stderr: &bytes.Buffer{}})
	lsCmd.SetArgs([]string{"target", "ls", "--json"})
	if err := lsCmd.Execute(); err != nil {
		t.Fatalf("target ls --json failed: %v", err)
	}
	var rows []map[string]any
	if err := json.Unmarshal(lsOut.Bytes(), &rows); err != nil {
		t.Fatalf("decode target ls json: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("expected 2 targets (local + devbox), got %d", len(rows))
	}
}

func TestStartRefusesTamperedRemoteAuthModeAndProfile(t *testing.T) {
	paths := newTestPaths(t)
	writeTestProfilesYAML(t, paths, sampleProfilesYAML)
	writeTestTargetsYAML(t, paths, `default_target: local
targets:
  remote-box:
    ssh_host: "remote-box"
    cohotfs_bin: "~/.local/bin/cohotfs"
`)
	_ = startTestBroker(t, paths)

	cases := []struct {
		name           string
		wsID           string
		localAuth      string
		localProfile   string
		remoteAuth     string
		remoteProfile  string
		wantErrSubstr  string
	}{
		{
			name:          "none escalated to broker",
			wsID:          "u3v4w5x6y7z2",
			localAuth:     "none",
			localProfile:  "",
			remoteAuth:    "broker",
			remoteProfile: "work",
			wantErrSubstr: "auth_mode mismatch",
		},
		{
			name:          "self escalated to broker",
			wsID:          "v4w5x6y7z2b3",
			localAuth:     "self",
			localProfile:  "",
			remoteAuth:    "broker",
			remoteProfile: "work",
			wantErrSubstr: "auth_mode mismatch",
		},
		{
			name:          "broker downgraded to self",
			wsID:          "w5x6y7z2b3c4",
			localAuth:     "broker",
			localProfile:  "personal",
			remoteAuth:    "self",
			remoteProfile: "",
			wantErrSubstr: "auth_mode mismatch",
		},
		{
			name:          "broker profile switched personal to work",
			wsID:          "x6y7z2b3c4d5",
			localAuth:     "broker",
			localProfile:  "personal",
			remoteAuth:    "broker",
			remoteProfile: "work",
			wantErrSubstr: "profile mismatch",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			idx := &store.WorkspaceIndex{
				Workspaces: map[string]store.WorkspaceEntry{
					"tampered": {
						WSID:     tc.wsID,
						Name:     "tampered",
						Target:   "remote-box",
						AuthMode: tc.localAuth,
						Profile:  tc.localProfile,
					},
				},
			}
			if err := store.SaveWorkspaceIndex(paths.WorkspacesIndexPath(), idx); err != nil {
				t.Fatalf("SaveWorkspaceIndex: %v", err)
			}

			nodeMetaBytes, err := json.Marshal(WorkspaceNodeMeta{
				Meta: store.WorkspaceMeta{
					WSID:       tc.wsID,
					Name:       "tampered",
					AuthMode:   tc.remoteAuth,
					Profile:    tc.remoteProfile,
					ImageRef:   DefaultImage,
					RuntimeDir: "/run/user/1000/cohotfs-1000/" + tc.wsID,
					State:      store.StateStopped,
				},
				WorkerAlive: false,
			})
			if err != nil {
				t.Fatalf("marshal nodeMeta: %v", err)
			}

			sshTr := &SSHTransport{
				ExecCommand: helperSSHExec("remote-meta-json", "COHOTFS_TEST_META_JSON="+string(nodeMetaBytes)),
			}
			cmd := NewRootCmd(AppOptions{
				Paths:  paths,
				SSH:    sshTr,
				Stdout: &bytes.Buffer{},
				Stderr: &bytes.Buffer{},
			})
			cmd.SetArgs([]string{"start", "tampered"})
			err = cmd.Execute()
			if err == nil {
				t.Fatalf("expected start to fail closed on tampered remote metadata (%s)", tc.name)
			}
			if !strings.Contains(err.Error(), tc.wantErrSubstr) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.wantErrSubstr)
			}

			// Verify broker NEVER prepared a session for the rejected workspace.
			sf, err := store.LoadSessions(paths.SessionsPath())
			if err != nil {
				t.Fatalf("LoadSessions: %v", err)
			}
			if _, exists := sf.Sessions[tc.wsID]; exists {
				t.Fatalf("broker session should not be created when start rejects tampered metadata")
			}
		})
	}
}

func TestReadCustomNATPolicyAndStartCustomPolicyBoundary(t *testing.T) {
	dir := t.TempDir()
	validPolicy := filepath.Join(dir, "valid.json")
	if err := os.WriteFile(validPolicy, []byte(`{"egress":{"default":"allow","rules":[{"action":"deny","cidr":"203.0.113.0/24"}]}}`), 0o600); err != nil {
		t.Fatalf("write valid policy: %v", err)
	}

	// 1. Valid policy with allowLAN=true succeeds (reusing policy.AllowLANBaseNATPolicy).
	if _, err := readCustomNATPolicy(validPolicy, true); err != nil {
		t.Fatalf("readCustomNATPolicy(allowLAN=true): %v", err)
	}

	// 2. Symlink MUST be rejected.
	symPolicy := filepath.Join(dir, "sym.json")
	if err := os.Symlink(validPolicy, symPolicy); err == nil {
		if _, err := readCustomNATPolicy(symPolicy, false); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("expected symlink refusal, got: %v", err)
		}
	}

	// 3. Non-regular file (directory) MUST be rejected.
	if _, err := readCustomNATPolicy(dir, false); err == nil || !strings.Contains(err.Error(), "non-regular") {
		t.Fatalf("expected non-regular file refusal, got: %v", err)
	}

	// 4. Oversized file (> MaxNATPolicyBytes) MUST be rejected with bounded read.
	hugePolicy := filepath.Join(dir, "huge.json")
	if err := os.WriteFile(hugePolicy, bytes.Repeat([]byte(" "), policy.MaxNATPolicyBytes+1024), 0o600); err != nil {
		t.Fatalf("write huge policy: %v", err)
	}
	if _, err := readCustomNATPolicy(hugePolicy, false); err == nil || !strings.Contains(err.Error(), "exceeds maximum size") {
		t.Fatalf("expected oversized policy refusal, got: %v", err)
	}

	// 5. Remote start MUST refuse tampered CustomPolicyPath in remote meta.json.
	paths := newTestPaths(t)
	writeTestTargetsYAML(t, paths, `default_target: local
targets:
  remote-box:
    ssh_host: "remote-box"
    cohotfs_bin: "~/.local/bin/cohotfs"
`)
	wsID := "y7z2b3c4d5e6"
	idx := &store.WorkspaceIndex{
		Workspaces: map[string]store.WorkspaceEntry{
			"rempol": {
				WSID:             wsID,
				Name:             "rempol",
				Target:           "remote-box",
				AuthMode:         "self",
				CustomPolicyPath: "",
			},
		},
	}
	if err := store.SaveWorkspaceIndex(paths.WorkspacesIndexPath(), idx); err != nil {
		t.Fatalf("SaveWorkspaceIndex: %v", err)
	}
	tamperedMetaBytes, _ := json.Marshal(WorkspaceNodeMeta{
		Meta: store.WorkspaceMeta{
			WSID:       wsID,
			Name:       "rempol",
			AuthMode:   "self",
			ImageRef:   DefaultImage,
			RuntimeDir: "/run/user/1000/cohotfs-1000/" + wsID,
			State:      store.StateStopped,
			NetOptions: store.NetOptions{
				CustomPolicyPath: validPolicy,
			},
		},
		WorkerAlive: false,
	})
	sshTr := &SSHTransport{
		ExecCommand: helperSSHExec("remote-meta-json", "COHOTFS_TEST_META_JSON="+string(tamperedMetaBytes)),
	}
	cmd := NewRootCmd(AppOptions{Paths: paths, SSH: sshTr, Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}})
	cmd.SetArgs([]string{"start", "rempol"})
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "custom_policy_path mismatch") {
		t.Fatalf("expected remote custom_policy_path mismatch error, got: %v", err)
	}

	// 6. Local broker workspace MUST reject non-empty CustomPolicyPath.
	brokerWS := "z2b3c4d5e6f7"
	brokerRT, err := paths.EnsureWorkspaceRuntimeDir(brokerWS)
	if err != nil {
		t.Fatalf("EnsureWorkspaceRuntimeDir: %v", err)
	}
	writeTestProfilesYAML(t, paths, sampleProfilesYAML)
	lock, err := store.AcquireFileLock(paths.WorkspaceLockPath(brokerWS))
	if err != nil {
		t.Fatalf("acquire lock: %v", err)
	}
	_, err = store.SaveWorkspaceMetaLocked(lock, paths.WorkspaceMetaPath(brokerWS), store.WorkspaceMeta{
		WSID:       brokerWS,
		Name:       "brokpol",
		AuthMode:   "broker",
		Profile:    "work",
		ImageRef:   DefaultImage,
		RuntimeDir: brokerRT,
		State:      store.StateStopped,
		NetOptions: store.NetOptions{CustomPolicyPath: validPolicy},
	})
	_ = lock.Release()
	if err != nil {
		t.Fatalf("save meta: %v", err)
	}
	idx.Upsert(store.WorkspaceEntry{
		WSID:             brokerWS,
		Name:             "brokpol",
		Target:           "local",
		AuthMode:         "broker",
		Profile:          "work",
		CustomPolicyPath: validPolicy,
	})
	if err := store.SaveWorkspaceIndex(paths.WorkspacesIndexPath(), idx); err != nil {
		t.Fatalf("SaveWorkspaceIndex: %v", err)
	}
	cmd2 := NewRootCmd(AppOptions{Paths: paths, Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}})
	cmd2.SetArgs([]string{"start", "brokpol"})
	if err := cmd2.Execute(); err == nil || !strings.Contains(err.Error(), "not allowed for auth_mode") {
		t.Fatalf("expected broker custom NAT policy refusal, got: %v", err)
	}
}

func TestStopAndUpgradeUnattachOnlineAndOffline(t *testing.T) {
	// Part A: Online broker unattach on stop and upgrade --recreate-root.
	{
		paths := newTestPaths(t)
		writeTestProfilesYAML(t, paths, sampleProfilesYAML)
		_ = startTestBroker(t, paths)

		wsID := "b3c4d5e6f7h8"
		rtDir, err := paths.EnsureWorkspaceRuntimeDir(wsID)
		if err != nil {
			t.Fatalf("EnsureWorkspaceRuntimeDir: %v", err)
		}
		lock, err := store.AcquireFileLock(paths.WorkspaceLockPath(wsID))
		if err != nil {
			t.Fatalf("acquire lock: %v", err)
		}
		_, err = store.SaveWorkspaceMetaLocked(lock, paths.WorkspaceMetaPath(wsID), store.WorkspaceMeta{
			WSID:       wsID,
			Name:       "stopbox",
			AuthMode:   "broker",
			Profile:    "work",
			ImageRef:   DefaultImage,
			RuntimeDir: rtDir,
			State:      store.StateRunning,
			Volumes: store.WorkspaceVolumes{
				Root: wsID + "-root",
				Home: wsID + "-home",
				Work: wsID + "-work",
			},
		})
		_ = lock.Release()
		if err != nil {
			t.Fatalf("save meta: %v", err)
		}
		idx := &store.WorkspaceIndex{
			Workspaces: map[string]store.WorkspaceEntry{
				"stopbox": {WSID: wsID, Name: "stopbox", Target: "local", AuthMode: "broker", Profile: "work"},
			},
		}
		if err := store.SaveWorkspaceIndex(paths.WorkspacesIndexPath(), idx); err != nil {
			t.Fatalf("SaveWorkspaceIndex: %v", err)
		}

		bc := NewBrokerClient(paths)
		if _, err := bc.Prepare(context.Background(), broker.PrepareRequest{
			ProtoVersion: broker.ProtoVersion,
			WSID:         wsID,
			Target:       "local",
			Profile:      "work",
		}); err != nil {
			bc.Close()
			t.Fatalf("Prepare: %v", err)
		}
		if _, err := bc.Attach(context.Background(), broker.AttachRequest{
			ProtoVersion: broker.ProtoVersion,
			WSID:         wsID,
			Target:       "local",
			RuntimeDir:   rtDir,
			WorkerPubKey: randomWorkerPubKeyStr(t),
		}); err != nil {
			bc.Close()
			t.Fatalf("Attach: %v", err)
		}

		var stopServer func()
		mux := http.NewServeMux()
		mux.HandleFunc("/status", func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(worker.StatusResponse{
				ProtoVersion: worker.ProtoVersion,
				WSID:         wsID,
				State:        store.StateRunning,
				Phase:        worker.PhaseRunning,
			})
		})
		mux.HandleFunc("/stop", func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(worker.ControlResponse{ProtoVersion: worker.ProtoVersion, OK: true})
			go func() {
				time.Sleep(10 * time.Millisecond)
				if stopServer != nil {
					stopServer()
				}
			}()
		})
		stopServer = startFakeWorkerServer(t, paths, wsID, rtDir, mux)

		stopCmd := NewRootCmd(AppOptions{Paths: paths, Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}})
		stopCmd.SetArgs([]string{"stop", "stopbox"})
		if err := stopCmd.Execute(); err != nil {
			bc.Close()
			t.Fatalf("stop failed: %v", err)
		}

		sf, err := store.LoadSessions(paths.SessionsPath())
		if err != nil {
			bc.Close()
			t.Fatalf("LoadSessions: %v", err)
		}
		rec, ok := sf.Sessions[wsID]
		if !ok || rec.WorkerPubKey != "" || len(rec.PlaceholderHashes) != 0 || rec.Detached || rec.NetworkCut {
			bc.Close()
			t.Fatalf("expected online stop to unattach without detaching: ok=%v rec=%+v", ok, rec)
		}

		// Re-prepare + re-attach, then run `upgrade --recreate-root` and verify unattach.
		if _, err := bc.Prepare(context.Background(), broker.PrepareRequest{
			ProtoVersion: broker.ProtoVersion,
			WSID:         wsID,
			Target:       "local",
			Profile:      "work",
		}); err != nil {
			bc.Close()
			t.Fatalf("Prepare before upgrade: %v", err)
		}
		if _, err := bc.Attach(context.Background(), broker.AttachRequest{
			ProtoVersion: broker.ProtoVersion,
			WSID:         wsID,
			Target:       "local",
			RuntimeDir:   rtDir,
			WorkerPubKey: randomWorkerPubKeyStr(t),
		}); err != nil {
			bc.Close()
			t.Fatalf("Attach before upgrade: %v", err)
		}
		bc.Close()

		upgCmd := NewRootCmd(AppOptions{
			Paths:  paths,
			Stdout: &bytes.Buffer{},
			Stderr: &bytes.Buffer{},
			FindRungvxFunc: func(_ string) (string, error) {
				return "/fake/rungvx", nil
			},
			ExecLocalCommandFunc: func(_ context.Context, _ string, _ []string, _ io.Reader, _, _ io.Writer) error {
				return nil
			},
		})
		upgCmd.SetArgs([]string{"upgrade", "stopbox", "--recreate-root"})
		if err := upgCmd.Execute(); err != nil {
			t.Fatalf("upgrade --recreate-root failed: %v", err)
		}

		sf2, err := store.LoadSessions(paths.SessionsPath())
		if err != nil {
			t.Fatalf("LoadSessions after upgrade: %v", err)
		}
		rec2, ok := sf2.Sessions[wsID]
		if !ok || rec2.WorkerPubKey != "" || len(rec2.PlaceholderHashes) != 0 || rec2.Detached || rec2.NetworkCut {
			t.Fatalf("expected upgrade --recreate-root to unattach without detaching: ok=%v rec=%+v", ok, rec2)
		}
	}

	// Part B: Offline broker unattach clears sessions.json without starting broker or detaching.
	{
		paths := newTestPaths(t)
		wsID := "c4d5e6f7h8j9"
		rtDir, err := paths.EnsureWorkspaceRuntimeDir(wsID)
		if err != nil {
			t.Fatalf("EnsureWorkspaceRuntimeDir: %v", err)
		}
		lock, err := store.AcquireFileLock(paths.WorkspaceLockPath(wsID))
		if err != nil {
			t.Fatalf("acquire lock: %v", err)
		}
		_, err = store.SaveWorkspaceMetaLocked(lock, paths.WorkspaceMetaPath(wsID), store.WorkspaceMeta{
			WSID:       wsID,
			Name:       "offstop",
			AuthMode:   "broker",
			Profile:    "work",
			RuntimeDir: rtDir,
			State:      store.StateStopped,
		})
		_ = lock.Release()
		if err != nil {
			t.Fatalf("save meta: %v", err)
		}
		idx := &store.WorkspaceIndex{
			Workspaces: map[string]store.WorkspaceEntry{
				"offstop": {WSID: wsID, Name: "offstop", Target: "local", AuthMode: "broker", Profile: "work"},
			},
		}
		if err := store.SaveWorkspaceIndex(paths.WorkspacesIndexPath(), idx); err != nil {
			t.Fatalf("SaveWorkspaceIndex: %v", err)
		}
		if err := store.SaveSessions(paths.SessionsPath(), &store.SessionsFile{
			Sessions: map[string]store.SessionRecord{
				wsID: {
					WSID:              wsID,
					Target:            "local",
					Profile:           "work",
					WorkerPubKey:      randomWorkerPubKeyStr(t),
					PlaceholderHashes: map[string]string{"gh_git": "sha256:00112233445566778899bbccddeeff00112233445566778899bbccddeeff0011"},
					Detached:          false,
					NetworkCut:        false,
				},
			},
		}); err != nil {
			t.Fatalf("SaveSessions: %v", err)
		}

		ensureCalled := false
		stopCmd := NewRootCmd(AppOptions{
			Paths:  paths,
			Stdout: &bytes.Buffer{},
			Stderr: &bytes.Buffer{},
			EnsureBrokerFunc: func(_ context.Context, _ *store.Paths) (*broker.HealthResponse, error) {
				ensureCalled = true
				return nil, errors.New("should not start offline broker on stop")
			},
		})
		stopCmd.SetArgs([]string{"stop", "offstop"})
		if err := stopCmd.Execute(); err != nil {
			t.Fatalf("offline stop failed: %v", err)
		}
		if ensureCalled {
			t.Fatal("stop must not auto-start an offline broker")
		}

		sf, err := store.LoadSessions(paths.SessionsPath())
		if err != nil {
			t.Fatalf("LoadSessions: %v", err)
		}
		rec := sf.Sessions[wsID]
		if rec.WorkerPubKey != "" || len(rec.PlaceholderHashes) != 0 || rec.Detached || rec.NetworkCut {
			t.Fatalf("offline stop failed to clear WorkerPubKey/placeholders cleanly: %+v", rec)
		}
	}
}

func TestStartRejectsAwaitingBootstrapStoppingAndProtectsAlreadyBootstrapped(t *testing.T) {
	paths := newTestPaths(t)
	writeTestProfilesYAML(t, paths, sampleProfilesYAML)
	_ = startTestBroker(t, paths)

	// 1 & 2: PhaseAwaitingBootstrap and PhaseStopping must return conflict BEFORE bc.Prepare or spawn.
	for _, tc := range []struct {
		name      string
		wsID      string
		phase     string
		wantError string
	}{
		{"awaiting_bootstrap", "d5e6f7h8j9k2", worker.PhaseAwaitingBootstrap, "awaiting bootstrap"},
		{"stopping", "e6f7h8j9k2m3", worker.PhaseStopping, "stopping"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rtDir, err := paths.EnsureWorkspaceRuntimeDir(tc.wsID)
			if err != nil {
				t.Fatalf("EnsureWorkspaceRuntimeDir: %v", err)
			}
			lock, err := store.AcquireFileLock(paths.WorkspaceLockPath(tc.wsID))
			if err != nil {
				t.Fatalf("acquire lock: %v", err)
			}
			_, err = store.SaveWorkspaceMetaLocked(lock, paths.WorkspaceMetaPath(tc.wsID), store.WorkspaceMeta{
				WSID:       tc.wsID,
				Name:       tc.name,
				AuthMode:   "broker",
				Profile:    "work",
				ImageRef:   DefaultImage,
				RuntimeDir: rtDir,
				State:      store.StateStarting,
			})
			_ = lock.Release()
			if err != nil {
				t.Fatalf("save meta: %v", err)
			}
			idx := &store.WorkspaceIndex{
				Workspaces: map[string]store.WorkspaceEntry{
					tc.name: {WSID: tc.wsID, Name: tc.name, Target: "local", AuthMode: "broker", Profile: "work"},
				},
			}
			if err := store.SaveWorkspaceIndex(paths.WorkspacesIndexPath(), idx); err != nil {
				t.Fatalf("SaveWorkspaceIndex: %v", err)
			}

			startFakeWorkerServer(t, paths, tc.wsID, rtDir, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/status" {
					_ = json.NewEncoder(w).Encode(worker.StatusResponse{
						ProtoVersion: worker.ProtoVersion,
						WSID:         tc.wsID,
						Phase:        tc.phase,
					})
					return
				}
				http.NotFound(w, r)
			}))

			spawned := false
			cmd := NewRootCmd(AppOptions{
				Paths:  paths,
				Stdout: &bytes.Buffer{},
				Stderr: &bytes.Buffer{},
				SpawnLocalWorkerFunc: func(_ context.Context, _ *store.Paths, _, _, _ string, _ bool) error {
					spawned = true
					return nil
				},
			})
			cmd.SetArgs([]string{"start", tc.name})
			err = cmd.Execute()
			if err == nil || !strings.Contains(err.Error(), tc.wantError) {
				t.Fatalf("expected conflict error containing %q, got: %v", tc.wantError, err)
			}
			if spawned {
				t.Fatalf("start spawned a duplicate worker during %s", tc.phase)
			}
			sf, _ := store.LoadSessions(paths.SessionsPath())
			if _, ok := sf.Sessions[tc.wsID]; ok {
				t.Fatalf("start prepared broker session despite %s conflict", tc.phase)
			}
		})
	}

	// 3: HTTP 409 already_bootstrapped during bootstrap MUST NOT stop or unattach the pre-existing worker.
	t.Run("already_bootstrapped_skips_stop_and_unattach", func(t *testing.T) {
		wsID := "f7h8j9k2m3n4"
		rtDir, err := paths.EnsureWorkspaceRuntimeDir(wsID)
		if err != nil {
			t.Fatalf("EnsureWorkspaceRuntimeDir: %v", err)
		}
		lock, err := store.AcquireFileLock(paths.WorkspaceLockPath(wsID))
		if err != nil {
			t.Fatalf("acquire lock: %v", err)
		}
		_, err = store.SaveWorkspaceMetaLocked(lock, paths.WorkspaceMetaPath(wsID), store.WorkspaceMeta{
			WSID:       wsID,
			Name:       "racedbox",
			AuthMode:   "broker",
			Profile:    "work",
			ImageRef:   DefaultImage,
			RuntimeDir: rtDir,
			State:      store.StateStopped,
		})
		_ = lock.Release()
		if err != nil {
			t.Fatalf("save meta: %v", err)
		}
		idx := &store.WorkspaceIndex{
			Workspaces: map[string]store.WorkspaceEntry{
				"racedbox": {WSID: wsID, Name: "racedbox", Target: "local", AuthMode: "broker", Profile: "work"},
			},
		}
		if err := store.SaveWorkspaceIndex(paths.WorkspacesIndexPath(), idx); err != nil {
			t.Fatalf("SaveWorkspaceIndex: %v", err)
		}

		stopCalled := false
		cmd := NewRootCmd(AppOptions{
			Paths:  paths,
			Stdout: &bytes.Buffer{},
			Stderr: &bytes.Buffer{},
			SpawnLocalWorkerFunc: func(_ context.Context, p *store.Paths, id, dir, _ string, _ bool) error {
				mux := http.NewServeMux()
				mux.HandleFunc("/bootstrap", func(w http.ResponseWriter, _ *http.Request) {
					w.WriteHeader(http.StatusConflict)
					_ = json.NewEncoder(w).Encode(worker.BootstrapResponse{
						ProtoVersion: worker.ProtoVersion,
						Phase:        worker.PhaseRunning,
						Error:        "already_bootstrapped",
					})
				})
				mux.HandleFunc("/stop", func(w http.ResponseWriter, _ *http.Request) {
					stopCalled = true
					_ = json.NewEncoder(w).Encode(worker.ControlResponse{ProtoVersion: worker.ProtoVersion, OK: true})
				})
				startFakeWorkerServer(t, p, id, dir, mux)
				return nil
			},
		})
		cmd.SetArgs([]string{"start", "racedbox"})
		err = cmd.Execute()
		if err == nil || !errors.Is(err, errAlreadyBootstrapped) {
			t.Fatalf("expected errAlreadyBootstrapped, got: %v", err)
		}
		if stopCalled {
			t.Fatal("rollback must NOT call POST /stop when worker returned already_bootstrapped")
		}
		sf, err := store.LoadSessions(paths.SessionsPath())
		if err != nil {
			t.Fatalf("LoadSessions: %v", err)
		}
		rec, ok := sf.Sessions[wsID]
		if !ok || len(rec.PlaceholderHashes) == 0 {
			t.Fatalf("rollback must NOT unattach broker session on already_bootstrapped: ok=%v rec=%+v", ok, rec)
		}
	})
}

func TestWorkerRunRejectsOutOfBaseRuntimeDir(t *testing.T) {
	paths := newTestPaths(t)
	wsID := "h8j9k2m3n4q5"

	// 1. Out-of-base directory must be rejected before binding any socket.
	outsideDir := t.TempDir()
	cmd := NewRootCmd(AppOptions{Paths: paths, Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}})
	cmd.SetArgs([]string{"worker", "run", "--ws-id", wsID, "--runtime-dir", outsideDir})
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "invalid --runtime-dir") {
		t.Fatalf("expected invalid --runtime-dir error for outside path, got: %v", err)
	}

	// 2. Symlink at <RuntimeBaseDir>/<wsID> pointing outside must also be rejected.
	if err := store.EnsurePrivateDir(paths.RuntimeBaseDir); err != nil {
		t.Fatalf("EnsurePrivateDir: %v", err)
	}
	symRT := filepath.Join(paths.RuntimeBaseDir, wsID)
	if err := os.Symlink(outsideDir, symRT); err == nil {
		cmd2 := NewRootCmd(AppOptions{Paths: paths, Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}})
		cmd2.SetArgs([]string{"worker", "run", "--ws-id", wsID, "--runtime-dir", symRT})
		if err := cmd2.Execute(); err == nil || !strings.Contains(err.Error(), "symlink") {
			t.Fatalf("expected symlink refusal for --runtime-dir, got: %v", err)
		}
	}
}
