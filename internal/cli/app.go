package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/gosuda/cohotfs/internal/broker"
	"github.com/gosuda/cohotfs/internal/policy"
	"github.com/gosuda/cohotfs/internal/runtime"
	"github.com/gosuda/cohotfs/internal/store"
	"github.com/gosuda/cohotfs/internal/worker"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

const (
	defaultPullWaitTimeout = 10 * time.Minute
	defaultBootWaitTimeout = 30 * time.Second
	defaultWorkerHTTPTime  = 30 * time.Second
	defaultProbeHTTPTime   = 3 * time.Second
)

// ExitError carries an explicit process exit code back to Execute().
type ExitError struct {
	Code   int
	Err    error
	Silent bool
}

func (e *ExitError) Error() string {
	if e.Err != nil {
		return e.Err.Error()
	}
	return fmt.Sprintf("exit status %d", e.Code)
}

func (e *ExitError) Unwrap() error {
	return e.Err
}

// AppOptions configures the root cohotfs Cobra command with injectable I/O,
// paths, TTY detection, and runtime/broker/SSH seams for deterministic tests.
type AppOptions struct {
	Paths     *store.Paths
	Stdin     io.Reader
	Stdout    io.Writer
	Stderr    io.Writer
	IsTTYFunc func(stream any) bool
	SSH       *SSHTransport
	NowFunc   func() time.Time

	SpawnLocalWorkerFunc func(ctx context.Context, paths *store.Paths, wsID, rtDir, rungvxBin string, allowDevRuntime bool) error
	ExecLocalCommandFunc func(ctx context.Context, name string, args []string, stdin io.Reader, stdout, stderr io.Writer) error
	BrokerClientFactory  func(paths *store.Paths) *BrokerClient
	EnsureBrokerFunc     func(ctx context.Context, paths *store.Paths) (*broker.HealthResponse, error)
	InstallRungvxFunc    func(ctx context.Context, opts runtime.InstallOptions) (string, error)
	FindRungvxFunc       func(explicit string) (string, error)
	ProbeRungvxFunc      func(ctx context.Context, bin string, allowDev bool) (string, error)
	PreflightFunc        func(ctx context.Context) runtime.PreflightCheck
	WaitRunningTimeout   time.Duration
}

type appContext struct {
	paths   *store.Paths
	stdin   io.Reader
	stdout  io.Writer
	stderr  io.Writer
	isTTY   func(stream any) bool
	ssh     *SSHTransport
	nowFunc func() time.Time

	spawnLocalWorker   func(ctx context.Context, paths *store.Paths, wsID, rtDir, rungvxBin string, allowDevRuntime bool) error
	execLocal          func(ctx context.Context, name string, args []string, stdin io.Reader, stdout, stderr io.Writer) error
	brokerFactory      func(paths *store.Paths) *BrokerClient
	ensureBroker       func(ctx context.Context, paths *store.Paths) (*broker.HealthResponse, error)
	installRungvx      func(ctx context.Context, opts runtime.InstallOptions) (string, error)
	findRungvx         func(explicit string) (string, error)
	probeRungvx        func(ctx context.Context, bin string, allowDev bool) (string, error)
	preflight          func(ctx context.Context) runtime.PreflightCheck
	waitRunningTimeout time.Duration
}

// NewRootCmd constructs the complete cohotfs multicall Cobra command tree.
func NewRootCmd(opts AppOptions) *cobra.Command {
	app := &appContext{
		paths:              opts.Paths,
		stdin:              opts.Stdin,
		stdout:             opts.Stdout,
		stderr:             opts.Stderr,
		isTTY:              opts.IsTTYFunc,
		ssh:                opts.SSH,
		nowFunc:            opts.NowFunc,
		spawnLocalWorker:   opts.SpawnLocalWorkerFunc,
		execLocal:          opts.ExecLocalCommandFunc,
		brokerFactory:      opts.BrokerClientFactory,
		ensureBroker:       opts.EnsureBrokerFunc,
		installRungvx:      opts.InstallRungvxFunc,
		findRungvx:         opts.FindRungvxFunc,
		probeRungvx:        opts.ProbeRungvxFunc,
		preflight:          opts.PreflightFunc,
		waitRunningTimeout: opts.WaitRunningTimeout,
	}

	if app.stdin == nil {
		app.stdin = os.Stdin
	}
	if app.stdout == nil {
		app.stdout = os.Stdout
	}
	if app.stderr == nil {
		app.stderr = os.Stderr
	}
	if app.isTTY == nil {
		app.isTTY = defaultIsTTY
	}
	if app.ssh == nil {
		app.ssh = NewSSHTransport()
	}
	if app.nowFunc == nil {
		app.nowFunc = time.Now
	}
	if app.spawnLocalWorker == nil {
		app.spawnLocalWorker = defaultSpawnLocalWorker
	}
	if app.execLocal == nil {
		app.execLocal = defaultExecLocalCommand
	}
	if app.brokerFactory == nil {
		app.brokerFactory = NewBrokerClient
	}
	if app.ensureBroker == nil {
		app.ensureBroker = EnsureLocalBroker
	}
	if app.installRungvx == nil {
		app.installRungvx = runtime.InstallRungvx
	}
	if app.findRungvx == nil {
		app.findRungvx = runtime.FindRungvx
	}
	if app.probeRungvx == nil {
		app.probeRungvx = runtime.ProbeRungvx
	}
	if app.preflight == nil {
		app.preflight = runtime.CheckHostPreflight
	}

	rootCmd := &cobra.Command{
		Use:           "cohotfs",
		Short:         "Isolated local and remote development workspaces powered by rungvx",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	rootCmd.SetIn(app.stdin)
	rootCmd.SetOut(app.stdout)
	rootCmd.SetErr(app.stderr)

	rootCmd.AddCommand(
		app.newCreateCmd(),
		app.newStartCmd(),
		app.newStopCmd(),
		app.newStatusCmd(),
		app.newLsCmd(),
		app.newShellCmd(),
		app.newExecCmd(),
		app.newPortForwardCmd(),
		app.newUpgradeCmd(),
		app.newVolumeCmd(),
		app.newRmCmd(),
		app.newAuthCmd(),
		app.newBrokerCmd(),
		app.newWorkerCmd(),
		app.newRuntimeCmd(),
		app.newTargetCmd(),
		app.newVersionCmd(),
	)

	return rootCmd
}

// Execute runs the cohotfs CLI with signal handling and returns the process exit code.
func Execute() int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cmd := NewRootCmd(AppOptions{})
	if err := cmd.ExecuteContext(ctx); err != nil {
		var exitErr *ExitError
		if errors.As(err, &exitErr) {
			if !exitErr.Silent && exitErr.Err != nil {
				_, _ = fmt.Fprintf(os.Stderr, "Error: %v\n", exitErr.Err)
			}
			if exitErr.Code > 0 {
				return exitErr.Code
			}
			return 1
		}
		_, _ = fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		return 1
	}
	return 0
}

func defaultIsTTY(stream any) bool {
	f, ok := stream.(*os.File)
	if !ok || f == nil {
		return false
	}
	return term.IsTerminal(int(f.Fd()))
}

func defaultExecLocalCommand(ctx context.Context, name string, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return &ExitError{Code: ee.ExitCode(), Err: err, Silent: true}
		}
		return err
	}
	return nil
}

func defaultSpawnLocalWorker(_ context.Context, _ *store.Paths, wsID, rtDir, rungvxBin string, allowDevRuntime bool) error {
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve cohotfs executable: %w", err)
	}
	args := []string{"worker", "run", "--ws-id", wsID, "--runtime-dir", rtDir}
	if trimmedBin := strings.TrimSpace(rungvxBin); trimmedBin != "" {
		resolved, rerr := runtime.FindRungvx(trimmedBin)
		if rerr != nil {
			return fmt.Errorf("resolve local rungvx binary %q: %w", trimmedBin, rerr)
		}
		args = append(args, "--rungvx", resolved)
	}
	if allowDevRuntime {
		args = append(args, "--allow-dev-runtime")
	}

	cmd := exec.Command(exe, args...)
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	configureDetachedCmd(cmd)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("spawn local worker for %s: %w", wsID, err)
	}
	go func() {
		_ = cmd.Wait()
	}()
	return nil
}

func (a *appContext) resolvePaths() (*store.Paths, error) {
	if a.paths != nil {
		return a.paths, nil
	}
	p, err := store.ResolvePaths()
	if err != nil {
		return nil, err
	}
	a.paths = p
	return p, nil
}

func (a *appContext) loadTargetsOptional(paths *store.Paths) (*policy.TargetsConfig, error) {
	cfg, err := policy.LoadTargets(paths.TargetsPath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &policy.TargetsConfig{
				DefaultTarget: "local",
				Targets:       make(map[string]policy.TargetConfig),
			}, nil
		}
		return nil, err
	}
	return cfg, nil
}

func (a *appContext) loadProfilesOptional(paths *store.Paths) (*policy.ProfilesConfig, error) {
	cfg, err := policy.LoadProfiles(paths.ProfilesPath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	return cfg, nil
}

func (a *appContext) resolveTargetConfig(paths *store.Paths, requested string) (string, policy.TargetConfig, bool, error) {
	targetsCfg, err := a.loadTargetsOptional(paths)
	if err != nil {
		return "", policy.TargetConfig{}, false, err
	}

	name := strings.TrimSpace(requested)
	if name == "" {
		name = strings.TrimSpace(targetsCfg.DefaultTarget)
	}
	if name == "" || name == "local" {
		if tc, ok := targetsCfg.Targets["local"]; ok {
			return "local", tc, false, nil
		}
		return "local", policy.TargetConfig{}, false, nil
	}

	tc, ok := targetsCfg.Targets[name]
	if !ok {
		return "", policy.TargetConfig{}, false, fmt.Errorf("target %q not found in %s", name, paths.TargetsPath())
	}
	if _, err := ValidateSSHHost(tc.SSHHost); err != nil {
		return "", policy.TargetConfig{}, false, fmt.Errorf("target %q: %w", name, err)
	}
	return name, tc, true, nil
}

func (a *appContext) resolveWorkspace(paths *store.Paths, ref string) (store.WorkspaceEntry, policy.TargetConfig, bool, error) {
	trimmed := strings.TrimSpace(ref)
	if trimmed == "" {
		return store.WorkspaceEntry{}, policy.TargetConfig{}, false, errors.New("workspace name or id is required")
	}

	idx, err := store.LoadWorkspaceIndex(paths.WorkspacesIndexPath())
	if err != nil {
		return store.WorkspaceEntry{}, policy.TargetConfig{}, false, fmt.Errorf("load workspaces index: %w", err)
	}

	entry, ok := idx.FindByNameOrID(trimmed)
	if !ok {
		// Fallback: allow addressing an unindexed local workspace by exact ws_id.
		if store.ValidateWSID(trimmed) == nil {
			if meta, merr := store.LoadWorkspaceMeta(paths.WorkspaceMetaPath(trimmed)); merr == nil {
				entry = store.WorkspaceEntry{
					WSID:     trimmed,
					Name:     meta.Name,
					Target:   "local",
					AuthMode: meta.AuthMode,
					Profile:  meta.Profile,
				}
				ok = true
			}
		}
	}
	if !ok {
		return store.WorkspaceEntry{}, policy.TargetConfig{}, false, fmt.Errorf("workspace %q not found", trimmed)
	}

	targetName, tc, isRemote, err := a.resolveTargetConfig(paths, entry.Target)
	if err != nil {
		return store.WorkspaceEntry{}, policy.TargetConfig{}, false, err
	}
	entry.Target = targetName
	return entry, tc, isRemote, nil
}

func (a *appContext) mutateWorkspaceIndex(paths *store.Paths, fn func(idx *store.WorkspaceIndex) error) error {
	lockPath := filepath.Join(paths.StateDir, "workspaces.lock")
	lock, err := store.AcquireFileLock(lockPath)
	if err != nil {
		return fmt.Errorf("acquire workspace index lock: %w", err)
	}
	defer func() { _ = lock.Release() }()

	idx, err := store.LoadWorkspaceIndex(paths.WorkspacesIndexPath())
	if err != nil {
		return fmt.Errorf("load workspace index: %w", err)
	}
	if err := fn(idx); err != nil {
		return err
	}
	return store.SaveWorkspaceIndex(paths.WorkspacesIndexPath(), idx)
}

func (a *appContext) callWorker(
	ctx context.Context,
	paths *store.Paths,
	isRemote bool,
	tc policy.TargetConfig,
	wsID string,
	rtDir string,
	method string,
	endpoint string,
	reqBody any,
	timeout time.Duration,
) (int, []byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if timeout <= 0 {
		timeout = defaultWorkerHTTPTime
	}
	callCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if isRemote {
		resp, err := a.ssh.ExecRemoteCtl(callCtx, tc, paths, wsID, rtDir, method, endpoint, reqBody)
		if err != nil {
			return 0, nil, err
		}
		if len(resp.Body) == 0 && resp.Error != "" {
			return resp.Status, []byte(resp.Error), nil
		}
		return resp.Status, resp.Body, nil
	}

	resolvedRT := strings.TrimSpace(rtDir)
	if resolvedRT == "" {
		if meta, err := store.LoadWorkspaceMeta(paths.WorkspaceMetaPath(wsID)); err == nil && strings.TrimSpace(meta.RuntimeDir) != "" {
			resolvedRT = meta.RuntimeDir
		} else {
			resolvedRT = filepath.Join(paths.RuntimeBaseDir, wsID)
		}
	}

	workerAddr := paths.WorkerIPCAddr(resolvedRT, wsID)
	client := store.HTTPClientForIPC(workerAddr, timeout)
	defer client.CloseIdleConnections()

	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return 0, nil, fmt.Errorf("encode worker request %s %s: %w", method, endpoint, err)
		}
		bodyReader = strings.NewReader(string(raw))
	}

	httpReq, err := http.NewRequestWithContext(callCtx, method, "http://worker.local"+endpoint, bodyReader)
	if err != nil {
		return 0, nil, fmt.Errorf("build worker request %s %s: %w", method, endpoint, err)
	}
	if reqBody != nil {
		httpReq.Header.Set("Content-Type", "application/json")
	}

	resp, err := client.Do(httpReq)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	data, err := io.ReadAll(io.LimitReader(resp.Body, worker.MaxCtlResponseBytes+1))
	if err != nil {
		return 0, nil, fmt.Errorf("read worker response %s %s: %w", method, endpoint, err)
	}
	if len(data) > worker.MaxCtlResponseBytes {
		return 0, nil, fmt.Errorf("worker response %s %s exceeds size limit", method, endpoint)
	}
	return resp.StatusCode, data, nil
}

func (a *appContext) probeLocalWorkerStatus(ctx context.Context, paths *store.Paths, rtDir, wsID string) (*worker.StatusResponse, bool) {
	if strings.TrimSpace(rtDir) == "" {
		return nil, false
	}
	status, body, err := a.callWorker(ctx, paths, false, policy.TargetConfig{}, wsID, rtDir, http.MethodGet, "/status", nil, defaultProbeHTTPTime)
	if err != nil || status != http.StatusOK {
		return nil, false
	}
	var sr worker.StatusResponse
	if err := json.Unmarshal(body, &sr); err != nil {
		return nil, false
	}
	if sr.Phase == worker.PhaseStopped || sr.Phase == worker.PhaseFailed {
		return &sr, false
	}
	return &sr, true
}

// waitForWorkerStopped drains post-stop worker HTTP server shutdown so
// immediate follow-up operations (upgrade, compact, rm, start) do not race
// worker.sock close.
func (a *appContext) waitForWorkerStopped(ctx context.Context, paths *store.Paths, isRemote bool, tc policy.TargetConfig, wsID, rtDir string) {
	const maxDrain = 2 * time.Second
	interval := 50 * time.Millisecond
	if isRemote {
		interval = 100 * time.Millisecond
	}
	deadline := time.Now().Add(maxDrain)

	for {
		status, body, err := a.callWorker(ctx, paths, isRemote, tc, wsID, rtDir, http.MethodGet, "/status", nil, defaultProbeHTTPTime)
		if err != nil || status != http.StatusOK {
			return
		}
		var sr worker.StatusResponse
		if json.Unmarshal(body, &sr) != nil {
			return
		}
		if time.Now().After(deadline) {
			return
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (a *appContext) newVersionCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "version",
		Short: "Print cohotfs version information",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if asJSON {
				return writeIndentedJSON(a.stdout, map[string]string{
					"version": Version,
				})
			}
			_, err := fmt.Fprintf(a.stdout, "cohotfs %s\n", Version)
			return err
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output version as JSON")
	return cmd
}

func writeIndentedJSON(w io.Writer, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	_, err = w.Write(data)
	return err
}

// ValidateWorkspaceName validates a human-friendly workspace or target name
// by delegating to policy.ValidateSafeName and rejecting leading hyphens.
func ValidateWorkspaceName(name string) error {
	if err := policy.ValidateSafeName(name); err != nil {
		return err
	}
	if name[0] == '-' {
		return fmt.Errorf("workspace name %q must not start with '-'", name)
	}
	return nil
}

// validateRuntimeDirConfined verifies that candidate resolves strictly to
// <baseDir>/<wsID> with symlink resolution on baseDir and candidate (matching
// worker/ctl.go confinement rules) and refuses symlinks or non-directories.
func validateRuntimeDirConfined(baseDir, wsID, candidate string) (string, error) {
	if strings.TrimSpace(baseDir) == "" {
		return "", errors.New("runtime base directory is empty")
	}
	if err := store.ValidateWSID(wsID); err != nil {
		return "", err
	}
	if !filepath.IsAbs(candidate) {
		return "", fmt.Errorf("runtime_dir %q must be an absolute path", candidate)
	}

	absBase, err := filepath.Abs(filepath.Clean(baseDir))
	if err != nil {
		return "", fmt.Errorf("resolve runtime base dir: %w", err)
	}
	absCand, err := filepath.Abs(filepath.Clean(candidate))
	if err != nil {
		return "", fmt.Errorf("resolve runtime_dir %q: %w", candidate, err)
	}

	expectedCand := filepath.Join(absBase, wsID)
	if absCand != expectedCand {
		return "", fmt.Errorf("runtime_dir %q is outside expected workspace path %q", candidate, expectedCand)
	}

	evalBase, err := evalSymlinksWithAncestorCLI(absBase)
	if err != nil {
		return "", fmt.Errorf("resolve runtime base symlinks: %w", err)
	}
	expectedEval := filepath.Join(evalBase, wsID)

	fi, err := os.Lstat(absCand)
	if err != nil {
		if !os.IsNotExist(err) {
			return "", fmt.Errorf("lstat runtime_dir %q: %w", absCand, err)
		}
		evalCand, aerr := evalSymlinksWithAncestorCLI(absCand)
		if aerr != nil {
			return "", fmt.Errorf("resolve runtime_dir symlinks: %w", aerr)
		}
		if evalCand != expectedEval {
			return "", fmt.Errorf("resolved runtime_dir %q escapes expected workspace path %q", evalCand, expectedEval)
		}
		return absCand, nil
	}

	if fi.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("refusing symlink runtime_dir %q", absCand)
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("runtime_dir %q is not a directory", absCand)
	}

	evalCand, err := filepath.EvalSymlinks(absCand)
	if err != nil {
		return "", fmt.Errorf("eval symlinks on runtime_dir %q: %w", absCand, err)
	}
	if filepath.Clean(evalCand) != expectedEval {
		return "", fmt.Errorf("resolved runtime_dir %q escapes expected workspace path %q", evalCand, expectedEval)
	}
	return absCand, nil
}

func evalSymlinksWithAncestorCLI(p string) (string, error) {
	cur := filepath.Clean(p)
	var tail []string
	for {
		if _, err := os.Lstat(cur); err == nil {
			resolved, rerr := filepath.EvalSymlinks(cur)
			if rerr != nil {
				return "", rerr
			}
			out := filepath.Clean(resolved)
			for i := len(tail) - 1; i >= 0; i-- {
				out = filepath.Join(out, tail[i])
			}
			return filepath.Clean(out), nil
		} else if !os.IsNotExist(err) {
			return "", err
		}

		parent := filepath.Dir(cur)
		if parent == cur {
			return "", fmt.Errorf("no existing ancestor for %q", p)
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}
