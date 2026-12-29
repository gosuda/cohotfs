package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/gosuda/cohotfs/internal/broker"
	"github.com/gosuda/cohotfs/internal/policy"
	"github.com/gosuda/cohotfs/internal/runtime"
	"github.com/gosuda/cohotfs/internal/store"
	"github.com/gosuda/cohotfs/internal/worker"
	"github.com/spf13/cobra"
)

var errAlreadyBootstrapped = errors.New("workspace worker is already bootstrapped")

// AuthFlagInput holds the raw auth/profile/network flags passed to `cohotfs create`.
type AuthFlagInput struct {
	Auth      string
	Profile   string
	AllowLAN  bool
	AllowNet  bool
	NetPolicy string
	AllowRepo []string
	AllowPush []string
}

// ResolvedAuthConfig is the validated auth mode and profile selected by ValidateAuthFlags.
type ResolvedAuthConfig struct {
	AuthMode string
	Profile  string
}

// ValidateAuthFlags enforces the cohotfs v2 auth/profile flag matrix:
// - --profile implies --auth=broker
// - --auth=self or --auth=none combined with --profile is rejected
// - broker mode combined with --allow-lan, --allow-net, or --net-policy is rejected
// - omitting both --auth and --profile uses profiles.yaml default_profile if set,
//   otherwise returns an explicit error
// - non-broker modes reject --allow-repo and --allow-push
// - --auth=none rejects --allow-lan and --net-policy unless --allow-net is set
func ValidateAuthFlags(in AuthFlagInput, profilesCfg *policy.ProfilesConfig) (ResolvedAuthConfig, error) {
	authMode := strings.TrimSpace(in.Auth)
	profileName := strings.TrimSpace(in.Profile)
	netPolicy := strings.TrimSpace(in.NetPolicy)

	switch authMode {
	case "", "broker", "self", "none":
	default:
		return ResolvedAuthConfig{}, fmt.Errorf("invalid --auth mode %q (want broker, self, or none)", authMode)
	}

	if profileName != "" {
		if authMode == "self" || authMode == "none" {
			return ResolvedAuthConfig{}, fmt.Errorf("--profile %q cannot be combined with --auth=%s", profileName, authMode)
		}
		authMode = "broker"
	}

	if authMode == "" {
		if profilesCfg != nil && strings.TrimSpace(profilesCfg.DefaultProfile) != "" {
			authMode = "broker"
			profileName = strings.TrimSpace(profilesCfg.DefaultProfile)
		} else {
			return ResolvedAuthConfig{}, errors.New("must specify --profile, --auth=self, or --auth=none (no default_profile configured in profiles.yaml)")
		}
	}

	switch authMode {
	case "broker":
		if profileName == "" {
			if profilesCfg != nil && strings.TrimSpace(profilesCfg.DefaultProfile) != "" {
				profileName = strings.TrimSpace(profilesCfg.DefaultProfile)
			} else {
				return ResolvedAuthConfig{}, errors.New("--auth=broker requires --profile or default_profile in profiles.yaml")
			}
		}
		if in.AllowLAN || in.AllowNet || netPolicy != "" {
			return ResolvedAuthConfig{}, errors.New("--allow-lan, --allow-net, and --net-policy cannot be used with broker auth mode")
		}
		if profilesCfg == nil {
			return ResolvedAuthConfig{}, fmt.Errorf("profile %q requires profiles.yaml to exist", profileName)
		}
		if _, ok := profilesCfg.Profiles[profileName]; !ok {
			return ResolvedAuthConfig{}, fmt.Errorf("profile %q not found in profiles.yaml", profileName)
		}
		return ResolvedAuthConfig{AuthMode: "broker", Profile: profileName}, nil

	case "self":
		if in.AllowNet {
			return ResolvedAuthConfig{}, errors.New("--allow-net is only valid with --auth=none (self mode already enables NAT egress by default)")
		}
		if len(in.AllowRepo) > 0 || len(in.AllowPush) > 0 {
			return ResolvedAuthConfig{}, errors.New("--allow-repo and --allow-push are only supported in broker auth mode")
		}
		return ResolvedAuthConfig{AuthMode: "self"}, nil

	case "none":
		if len(in.AllowRepo) > 0 || len(in.AllowPush) > 0 {
			return ResolvedAuthConfig{}, errors.New("--allow-repo and --allow-push are only supported in broker auth mode")
		}
		if !in.AllowNet && (in.AllowLAN || netPolicy != "") {
			return ResolvedAuthConfig{}, errors.New("--allow-lan and --net-policy with --auth=none require --allow-net")
		}
		return ResolvedAuthConfig{AuthMode: "none"}, nil

	default:
		return ResolvedAuthConfig{}, fmt.Errorf("unsupported auth mode %q", authMode)
	}
}

// WorkspaceNodeMeta captures execution-node metadata and live worker probe state.
type WorkspaceNodeMeta struct {
	Meta        store.WorkspaceMeta    `json:"meta"`
	WorkerAlive bool                   `json:"worker_alive"`
	Status      *worker.StatusResponse `json:"status,omitempty"`
	VolumesDir  string                 `json:"volumes_dir,omitempty"`
}

// WorkspaceStatusView is the user-facing status/list row rendered by `status` and `ls`.
type WorkspaceStatusView struct {
	Name        string               `json:"name"`
	WSID        string               `json:"ws_id"`
	Target      string               `json:"target"`
	AuthMode    string               `json:"auth_mode"`
	Profile     string               `json:"profile,omitempty"`
	State       store.WorkspaceState `json:"state"`
	Phase       string               `json:"phase,omitempty"`
	Detached    bool                 `json:"detached"`
	NetworkCut  bool                 `json:"network_cut"`
	ImageRef    string               `json:"image_ref,omitempty"`
	ImageDigest string               `json:"image_digest,omitempty"`
	RuntimeDir  string               `json:"runtime_dir,omitempty"`
	WorkerAlive bool                 `json:"worker_alive"`
	Uplink      bool                 `json:"uplink_online,omitempty"`
	PID         int                  `json:"pid,omitempty"`
	Error       string               `json:"error,omitempty"`
}

// ReconcileLocalWorkspaceMeta loads a local workspace's meta.json, probes
// worker.sock liveness, and atomically reconciles stale starting/running/stopping
// states to stopped under the sidecar .lock when the worker is no longer alive.
func ReconcileLocalWorkspaceMeta(ctx context.Context, paths *store.Paths, wsID string, reconcile bool) (*WorkspaceNodeMeta, error) {
	app := &appContext{paths: paths}
	return app.reconcileLocalWorkspaceMeta(ctx, paths, wsID, reconcile)
}

func (a *appContext) reconcileLocalWorkspaceMeta(ctx context.Context, paths *store.Paths, wsID string, reconcile bool) (*WorkspaceNodeMeta, error) {
	if err := store.ValidateWSID(wsID); err != nil {
		return nil, err
	}
	metaPath := paths.WorkspaceMetaPath(wsID)
	meta, err := store.LoadWorkspaceMeta(metaPath)
	if err != nil {
		return nil, err
	}

	status, alive := a.probeLocalWorkerStatus(ctx, paths, meta.RuntimeDir, wsID)
	if alive && status != nil {
		if status.State != "" {
			meta.State = status.State
		}
		meta.Detached = meta.Detached || status.Detached
		meta.NetworkCut = meta.NetworkCut || status.NetworkCut
		return &WorkspaceNodeMeta{
			Meta:        *meta,
			WorkerAlive: true,
			Status:      status,
			VolumesDir:  paths.VolumesDir,
		}, nil
	}

	if reconcile && isLiveLikeState(meta.State) {
		lock, lerr := store.AcquireFileLock(paths.WorkspaceLockPath(wsID))
		if lerr != nil {
			return nil, fmt.Errorf("acquire workspace lock for state reconciliation: %w", lerr)
		}
		defer func() { _ = lock.Release() }()

		reloaded, rerr := store.LoadWorkspaceMeta(metaPath)
		if rerr != nil {
			return nil, rerr
		}
		// Re-probe under lock so we never overwrite a concurrently starting worker.
		if st, ok := a.probeLocalWorkerStatus(ctx, paths, reloaded.RuntimeDir, wsID); ok && st != nil {
			if st.State != "" {
				reloaded.State = st.State
			}
			reloaded.Detached = reloaded.Detached || st.Detached
			reloaded.NetworkCut = reloaded.NetworkCut || st.NetworkCut
			return &WorkspaceNodeMeta{
				Meta:        *reloaded,
				WorkerAlive: true,
				Status:      st,
				VolumesDir:  paths.VolumesDir,
			}, nil
		}

		if isLiveLikeState(reloaded.State) {
			reloaded.State = store.StateStopped
			saved, serr := store.SaveWorkspaceMetaLocked(lock, metaPath, *reloaded)
			if serr != nil {
				return nil, fmt.Errorf("persist reconciled stopped state: %w", serr)
			}
			meta = saved
		} else {
			meta = reloaded
		}
	}

	return &WorkspaceNodeMeta{
		Meta:        *meta,
		WorkerAlive: false,
		VolumesDir:  paths.VolumesDir,
	}, nil
}

func isLiveLikeState(st store.WorkspaceState) bool {
	return st == store.StateStarting || st == store.StateRunning || st == store.StateStopping
}

func (a *appContext) fetchWorkspaceMeta(ctx context.Context, paths *store.Paths, isRemote bool, tc policy.TargetConfig, wsID string, reconcile bool) (*WorkspaceNodeMeta, error) {
	if !isRemote {
		return a.reconcileLocalWorkspaceMeta(ctx, paths, wsID, reconcile)
	}
	subArgs := []string{"worker", "meta-get", wsID}
	if reconcile {
		subArgs = append(subArgs, "--reconcile")
	}
	out, err := a.ssh.RunRemoteCohotfs(ctx, tc, paths, subArgs...)
	if err != nil {
		return nil, err
	}
	var res WorkspaceNodeMeta
	if err := json.Unmarshal(bytes.TrimSpace(out), &res); err != nil {
		return nil, fmt.Errorf("decode remote workspace metadata: %w", err)
	}
	return &res, nil
}

func (a *appContext) newCreateCmd() *cobra.Command {
	var (
		targetFlag     string
		profileFlag    string
		authFlag       string
		imageFlag      string
		allowRepos     []string
		allowPush      []string
		allowLAN       bool
		allowNet       bool
		netPolicyPath  string
		cpus           int
		memory         string
		pidsLimit      int
		homeSize       string
		workSize       string
		rootMaxBlocks  string
		tmpSize        string
		allowEphemeral bool
		allowDevRT     bool
	)

	cmd := &cobra.Command{
		Use:   "create <name>",
		Short: "Create and start a new isolated workspace",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			name := strings.TrimSpace(args[0])
			if err := ValidateWorkspaceName(name); err != nil {
				return err
			}

			paths, err := a.resolvePaths()
			if err != nil {
				return err
			}

			existingIdx, err := store.LoadWorkspaceIndex(paths.WorkspacesIndexPath())
			if err != nil {
				return fmt.Errorf("load workspace index: %w", err)
			}
			if _, exists := existingIdx.FindByNameOrID(name); exists {
				return fmt.Errorf("workspace %q already exists", name)
			}

			targetName, tc, isRemote, err := a.resolveTargetConfig(paths, targetFlag)
			if err != nil {
				return err
			}

			profilesCfg, err := a.loadProfilesOptional(paths)
			if err != nil {
				return err
			}

			authCfg, err := ValidateAuthFlags(AuthFlagInput{
				Auth:      authFlag,
				Profile:   profileFlag,
				AllowLAN:  allowLAN,
				AllowNet:  allowNet,
				NetPolicy: netPolicyPath,
				AllowRepo: allowRepos,
				AllowPush: allowPush,
			}, profilesCfg)
			if err != nil {
				return err
			}

			sizes, resources, err := resolveCreateQuotas(
				tc.Defaults,
				cpus, memory, pidsLimit,
				homeSize, workSize, rootMaxBlocks, tmpSize,
			)
			if err != nil {
				return err
			}

			targetRungvxBin, err := a.resolveTargetRungvxBin(isRemote, tc.RungvxBin)
			if err != nil {
				return err
			}

			var customPolicyJSON []byte
			cleanNetPolicyPath := strings.TrimSpace(netPolicyPath)
			if cleanNetPolicyPath != "" {
				absPolicyPath, perr := filepath.Abs(cleanNetPolicyPath)
				if perr != nil {
					return fmt.Errorf("resolve --net-policy path %q: %w", cleanNetPolicyPath, perr)
				}
				cleanNetPolicyPath = absPolicyPath
				rawPol, rerr := readCustomNATPolicy(cleanNetPolicyPath, allowLAN)
				if rerr != nil {
					return rerr
				}
				customPolicyJSON = rawPol
			}

			wsID, err := store.GenerateWSID()
			if err != nil {
				return err
			}

			var rollbacks []func()
			runRollbacks := func() {
				for i := len(rollbacks) - 1; i >= 0; i-- {
					rollbacks[i]()
				}
			}
			committed := false
			defer func() {
				if !committed {
					runRollbacks()
				}
			}()

			// Step 1: Prepare broker session if broker auth mode.
			var prepResp *broker.PrepareResponse
			if authCfg.AuthMode == "broker" {
				if _, err := a.ensureBroker(ctx, paths); err != nil {
					return fmt.Errorf("ensure local broker: %w", err)
				}
				bc := a.brokerFactory(paths)
				defer bc.Close()

				prepResp, err = bc.Prepare(ctx, broker.PrepareRequest{
					ProtoVersion:  broker.ProtoVersion,
					WSID:          wsID,
					Target:        targetName,
					Profile:       authCfg.Profile,
					CLIAllowRepos: allowRepos,
					CLIAllowPush:  allowPush,
				})
				if err != nil {
					return fmt.Errorf("prepare broker session: %w", err)
				}
				rollbacks = append(rollbacks, func() {
					rbCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
					defer cancel()
					rbClient := a.brokerFactory(paths)
					defer rbClient.Close()
					_, _ = rbClient.Remove(rbCtx, broker.RemoveRequest{
						ProtoVersion: broker.ProtoVersion,
						WSID:         wsID,
					})
				})
			}

			// Step 2: Register workspace in local workspaces.json index.
			entry := store.WorkspaceEntry{
				WSID:             wsID,
				Name:             name,
				Target:           targetName,
				AuthMode:         authCfg.AuthMode,
				Profile:          authCfg.Profile,
				CustomPolicyPath: cleanNetPolicyPath,
				CreatedAt:        a.nowFunc().UTC(),
			}
			if err := a.mutateWorkspaceIndex(paths, func(idx *store.WorkspaceIndex) error {
				if _, dup := idx.FindByNameOrID(name); dup {
					return fmt.Errorf("workspace %q already exists", name)
				}
				idx.Upsert(entry)
				return nil
			}); err != nil {
				return err
			}
			rollbacks = append(rollbacks, func() {
				_ = a.mutateWorkspaceIndex(paths, func(idx *store.WorkspaceIndex) error {
					idx.DeleteByWSID(wsID)
					return nil
				})
			})

			// Step 3: Prepare runtime dir and spawn worker (local or remote).
			var rtDir string
			if !isRemote {
				rtDir, err = paths.EnsureWorkspaceRuntimeDir(wsID)
				if err != nil {
					return fmt.Errorf("ensure local runtime dir: %w", err)
				}
				rollbacks = append(rollbacks, func() {
					rbCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
					defer cancel()
					_ = a.cleanupLocalWorkspace(rbCtx, paths, wsID, rtDir, targetRungvxBin, false)
				})
				if err := a.spawnLocalWorker(ctx, paths, wsID, rtDir, targetRungvxBin, allowDevRT); err != nil {
					return err
				}
			} else {
				var warnings []string
				rtDir, warnings, err = a.ssh.SpawnRemoteWorker(ctx, tc, paths, wsID, "", allowEphemeral, allowDevRT)
				for _, w := range warnings {
					_, _ = fmt.Fprintln(a.stderr, w)
				}
				if err != nil {
					return err
				}
				rollbacks = append(rollbacks, func() {
					rbCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
					defer cancel()
					cleanupArgs := []string{"worker", "cleanup", wsID}
					if targetRungvxBin != "" {
						cleanupArgs = append(cleanupArgs, "--rungvx", targetRungvxBin)
					}
					_, _ = a.ssh.RunRemoteCohotfs(rbCtx, tc, paths, cleanupArgs...)
				})
			}

			// Push stop-worker rollback LAST so LIFO stops the worker BEFORE removing
			// volumes, runtime/meta files, index entry, and broker session.
			rollbacks = append(rollbacks, func() {
				rbCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				_, _, _ = a.callWorker(
					rbCtx, paths, isRemote, tc, wsID, rtDir,
					http.MethodPost, "/stop",
					worker.ControlRequest{ProtoVersion: worker.ProtoVersion},
					10*time.Second,
				)
				a.waitForWorkerStopped(rbCtx, paths, isRemote, tc, wsID, rtDir)
			})

			// Step 4: Bootstrap worker (with 409 tombstone conflict sync + retry).
			bootRungvxBin := targetRungvxBin
			if isRemote && strings.HasPrefix(bootRungvxBin, "~/") {
				// Remote worker run already received expanded --rungvx via shell; avoid
				// overwriting w.cfg.RungvxBin with an unexpanded tilde path.
				bootRungvxBin = ""
			}
			bootReq := buildBootstrapRequest(
				wsID, name, authCfg.AuthMode, authCfg.Profile,
				imageFlag, "",
				tc.DNSServers, bootRungvxBin,
				store.NetOptions{
					AllowLAN:         allowLAN,
					AllowNet:         allowNet,
					CustomPolicyPath: cleanNetPolicyPath,
				},
				customPolicyJSON,
				store.WorkspaceVolumes{
					Root: wsID + "-root",
					Home: wsID + "-home",
					Work: wsID + "-work",
				},
				sizes,
				resources,
				prepResp,
				false,
				false,
				nil,
				true,
			)

			respawnFn := func(rctx context.Context) error {
				if !isRemote {
					return a.spawnLocalWorker(rctx, paths, wsID, rtDir, targetRungvxBin, allowDevRT)
				}
				_, _, serr := a.ssh.SpawnRemoteWorker(rctx, tc, paths, wsID, rtDir, allowEphemeral, allowDevRT)
				return serr
			}

			bootResp, err := a.bootstrapWorkerWithRetry(ctx, paths, isRemote, tc, wsID, rtDir, bootReq, respawnFn)
			if err != nil {
				return err
			}

			// Step 5: Attach broker uplink when broker && !detached.
			if authCfg.AuthMode == "broker" && !bootResp.Detached {
				bc := a.brokerFactory(paths)
				defer bc.Close()
				attachRT := rtDir
				if isRemote {
					attachRT = ""
				}
				if _, err := bc.Attach(ctx, broker.AttachRequest{
					ProtoVersion: broker.ProtoVersion,
					WSID:         wsID,
					Target:       targetName,
					RuntimeDir:   attachRT,
					WorkerPubKey: bootResp.WorkerPubKey,
				}); err != nil {
					return fmt.Errorf("attach broker uplink: %w", err)
				}
			}

			// Step 6: Wait until worker reaches PhaseRunning.
			if _, err := a.waitForWorkspaceRunning(ctx, paths, isRemote, tc, wsID, rtDir); err != nil {
				return err
			}

			committed = true
			if authCfg.Profile != "" {
				_, _ = fmt.Fprintf(a.stdout, "Created workspace %s (%s) on %s [auth=%s profile=%s]\n", name, wsID, targetName, authCfg.AuthMode, authCfg.Profile)
			} else {
				_, _ = fmt.Fprintf(a.stdout, "Created workspace %s (%s) on %s [auth=%s]\n", name, wsID, targetName, authCfg.AuthMode)
			}
			return nil
		},
	}

	cmd.Flags().StringVar(&targetFlag, "target", "", "Execution target name (default from targets.yaml or 'local')")
	cmd.Flags().StringVar(&profileFlag, "profile", "", "Broker profile name from profiles.yaml (implies --auth=broker)")
	cmd.Flags().StringVar(&authFlag, "auth", "", "Auth mode: broker, self, or none")
	cmd.Flags().StringVar(&imageFlag, "image", DefaultImage, "Container image reference")
	cmd.Flags().StringArrayVar(&allowRepos, "allow-repo", nil, "Narrow allowed repositories within profile policy (repeatable)")
	cmd.Flags().StringArrayVar(&allowPush, "allow-push", nil, "Narrow allowed Git push ref patterns within profile policy (repeatable)")
	cmd.Flags().BoolVar(&allowLAN, "allow-lan", false, "Allow LAN/private egress in self or none --allow-net mode")
	cmd.Flags().BoolVar(&allowNet, "allow-net", false, "Enable isolated NAT egress in --auth=none mode")
	cmd.Flags().StringVar(&netPolicyPath, "net-policy", "", "Optional custom NAT policy JSON/YAML file (self or none --allow-net)")
	cmd.Flags().IntVar(&cpus, "cpus", 0, "Guest CPU count (default 4, clamped to host cores)")
	cmd.Flags().StringVar(&memory, "memory", "", "Guest memory limit (default 8g)")
	cmd.Flags().IntVar(&pidsLimit, "pids-limit", 0, "Guest PID limit (default 4096)")
	cmd.Flags().StringVar(&homeSize, "home-size", "", "Persistent /home/dev volume size, multiple of 16m (default 8g)")
	cmd.Flags().StringVar(&workSize, "work-size", "", "Persistent /workspace volume size, multiple of 16m (default 32g)")
	cmd.Flags().StringVar(&rootMaxBlocks, "root-max-blocks", "", "Maximum allocated size for root volume before kill (default 8g)")
	cmd.Flags().StringVar(&tmpSize, "tmp-size", "", "tmpfs size for /tmp and /var/tmp (default 1g)")
	cmd.Flags().BoolVar(&allowEphemeral, "allow-ephemeral-session", false, "Allow setsid fallback when remote systemd linger is disabled")
	cmd.Flags().BoolVar(&allowDevRT, "allow-dev-runtime", false, "Allow untagged (devel) rungvx builds")

	return cmd
}

func (a *appContext) newStartCmd() *cobra.Command {
	var (
		allowEphemeral bool
		allowDevRT     bool
	)

	cmd := &cobra.Command{
		Use:   "start <name>",
		Short: "Start a stopped workspace",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) (retErr error) {
			ctx := cmd.Context()
			paths, err := a.resolvePaths()
			if err != nil {
				return err
			}
			entry, tc, isRemote, err := a.resolveWorkspace(paths, args[0])
			if err != nil {
				return err
			}

			nodeMeta, err := a.fetchWorkspaceMeta(ctx, paths, isRemote, tc, entry.WSID, true)
			if err != nil {
				return fmt.Errorf("load workspace metadata: %w", err)
			}
			if nodeMeta.WorkerAlive && nodeMeta.Status != nil {
				switch nodeMeta.Status.Phase {
				case worker.PhaseRunning:
					_, _ = fmt.Fprintf(a.stdout, "Workspace %s (%s) is already running\n", entry.Name, entry.WSID)
					return nil
				case worker.PhaseBooting, worker.PhasePulling:
					if _, err := a.waitForWorkspaceRunning(ctx, paths, isRemote, tc, entry.WSID, nodeMeta.Meta.RuntimeDir); err != nil {
						return err
					}
					_, _ = fmt.Fprintf(a.stdout, "Workspace %s (%s) is running\n", entry.Name, entry.WSID)
					return nil
				case worker.PhaseAwaitingBootstrap:
					return fmt.Errorf("workspace %s is already starting (awaiting bootstrap)", entry.Name)
				case worker.PhaseStopping:
					return fmt.Errorf("workspace %s is currently stopping; wait and retry", entry.Name)
				}
			}

			meta := nodeMeta.Meta

			// Enforce strict trust-boundary equality against local workspaces.json so
			// a compromised or tampered remote meta.json cannot escalate auth_mode or profile.
			if entry.AuthMode != "" && meta.AuthMode != entry.AuthMode {
				return fmt.Errorf("workspace metadata auth_mode mismatch: local index has %q, node metadata has %q", entry.AuthMode, meta.AuthMode)
			}
			authMode := strings.TrimSpace(entry.AuthMode)
			if authMode == "" {
				authMode = strings.TrimSpace(meta.AuthMode)
			}
			profile := strings.TrimSpace(entry.Profile)
			if authMode == "broker" {
				if profile == "" || meta.Profile != profile {
					return fmt.Errorf("workspace metadata profile mismatch: local index has %q, node metadata has %q", entry.Profile, meta.Profile)
				}
			} else if meta.Profile != "" {
				return fmt.Errorf("workspace metadata profile mismatch: local index has %q, node metadata has %q", entry.Profile, meta.Profile)
			}

			// Enforce trusted local CustomPolicyPath: never dereference untrusted remote paths.
			trustedPolicyPath := strings.TrimSpace(entry.CustomPolicyPath)
			nodePolicyPath := strings.TrimSpace(meta.NetOptions.CustomPolicyPath)
			if isRemote {
				if nodePolicyPath != trustedPolicyPath {
					return fmt.Errorf("workspace metadata custom_policy_path mismatch: local index has %q, node metadata has %q", trustedPolicyPath, nodePolicyPath)
				}
			} else {
				if trustedPolicyPath != "" && nodePolicyPath != "" && nodePolicyPath != trustedPolicyPath {
					return fmt.Errorf("workspace metadata custom_policy_path mismatch: local index has %q, node metadata has %q", trustedPolicyPath, nodePolicyPath)
				}
				if trustedPolicyPath == "" {
					trustedPolicyPath = nodePolicyPath
				}
			}
			if trustedPolicyPath != "" && (authMode == "broker" || (authMode == "none" && !meta.NetOptions.AllowNet)) {
				return fmt.Errorf("custom NAT policy %q is not allowed for auth_mode=%q (allow_net=%t)", trustedPolicyPath, authMode, meta.NetOptions.AllowNet)
			}

			targetRungvxBin, err := a.resolveTargetRungvxBin(isRemote, tc.RungvxBin)
			if err != nil {
				return err
			}

			// Fail closed if a configured custom NAT policy is missing, non-regular, or invalid.
			var customPolicyJSON []byte
			if trustedPolicyPath != "" {
				rawPol, rerr := readCustomNATPolicy(trustedPolicyPath, meta.NetOptions.AllowLAN)
				if rerr != nil {
					return fmt.Errorf("load workspace custom NAT policy: %w", rerr)
				}
				customPolicyJSON = rawPol
			}

			mergedDetached := meta.Detached || meta.NetworkCut
			mergedNetworkCut := meta.NetworkCut

			startedOK := false
			preparedBroker := false
			workerSpawned := false
			var rtDir string

			defer func() {
				if startedOK || errors.Is(retErr, errAlreadyBootstrapped) {
					return
				}
				rbCtx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
				defer cancel()
				if workerSpawned && rtDir != "" {
					_, _, _ = a.callWorker(
						rbCtx, paths, isRemote, tc, entry.WSID, rtDir,
						http.MethodPost, "/stop",
						worker.ControlRequest{ProtoVersion: worker.ProtoVersion},
						8*time.Second,
					)
					a.waitForWorkerStopped(rbCtx, paths, isRemote, tc, entry.WSID, rtDir)
				}
				if preparedBroker {
					rbClient := a.brokerFactory(paths)
					_ = rbClient.Unattach(rbCtx, entry.WSID)
					rbClient.Close()
				}
			}()

			var prepResp *broker.PrepareResponse
			if authMode == "broker" {
				if _, err := a.ensureBroker(ctx, paths); err != nil {
					return fmt.Errorf("ensure local broker: %w", err)
				}
				bc := a.brokerFactory(paths)
				defer bc.Close()

				// Merge local sessions.json and remote/node meta.json tombstones via monotonic OR.
				if sessionsResp, serr := bc.ListSessions(ctx); serr == nil {
					for _, s := range sessionsResp.Sessions {
						if s.WSID == entry.WSID {
							mergedDetached = mergedDetached || s.Detached || s.NetworkCut
							mergedNetworkCut = mergedNetworkCut || s.NetworkCut
							break
						}
					}
				}
				if mergedNetworkCut {
					mergedDetached = true
				}

				prepResp, err = bc.Prepare(ctx, broker.PrepareRequest{
					ProtoVersion:       broker.ProtoVersion,
					WSID:               entry.WSID,
					Target:             entry.Target,
					Profile:            profile,
					ExistingDetached:   mergedDetached,
					ExistingNetworkCut: mergedNetworkCut,
				})
				if err != nil {
					return fmt.Errorf("prepare broker session: %w", err)
				}
				mergedDetached = mergedDetached || prepResp.Detached || prepResp.NetworkCut
				mergedNetworkCut = mergedNetworkCut || prepResp.NetworkCut
				if mergedNetworkCut {
					mergedDetached = true
				}
				if !mergedDetached {
					preparedBroker = true
				}
			}

			// Always acquire a fresh validated runtime directory for a stopped workspace
			// rather than reusing stale meta.RuntimeDir.
			if !isRemote {
				rtDir, err = paths.EnsureWorkspaceRuntimeDir(entry.WSID)
				if err != nil {
					return err
				}
				if err := a.spawnLocalWorker(ctx, paths, entry.WSID, rtDir, targetRungvxBin, allowDevRT); err != nil {
					return err
				}
			} else {
				var warnings []string
				rtDir, warnings, err = a.ssh.SpawnRemoteWorker(ctx, tc, paths, entry.WSID, "", allowEphemeral, allowDevRT)
				for _, w := range warnings {
					_, _ = fmt.Fprintln(a.stderr, w)
				}
				if err != nil {
					return err
				}
			}
			workerSpawned = true

			dnsServers := meta.DNSServers
			if len(dnsServers) == 0 {
				dnsServers = tc.DNSServers
			}

			bootRungvxBin := targetRungvxBin
			if isRemote && strings.HasPrefix(bootRungvxBin, "~/") {
				bootRungvxBin = ""
			}
			trustedNetOpts := meta.NetOptions
			trustedNetOpts.CustomPolicyPath = trustedPolicyPath
			bootReq := buildBootstrapRequest(
				entry.WSID, meta.Name, authMode, profile,
				meta.ImageRef, meta.ImageDigest,
				dnsServers, bootRungvxBin,
				trustedNetOpts,
				customPolicyJSON,
				meta.Volumes,
				meta.Sizes,
				meta.Resources,
				prepResp,
				mergedDetached,
				mergedNetworkCut,
				meta.MITMDomains,
				false,
			)

			respawnFn := func(rctx context.Context) error {
				if !isRemote {
					return a.spawnLocalWorker(rctx, paths, entry.WSID, rtDir, targetRungvxBin, allowDevRT)
				}
				_, _, serr := a.ssh.SpawnRemoteWorker(rctx, tc, paths, entry.WSID, rtDir, allowEphemeral, allowDevRT)
				return serr
			}

			bootResp, err := a.bootstrapWorkerWithRetry(ctx, paths, isRemote, tc, entry.WSID, rtDir, bootReq, respawnFn)
			if err != nil {
				return err
			}
			if bootResp.Detached {
				preparedBroker = false
			}

			if authMode == "broker" && !bootResp.Detached {
				bc := a.brokerFactory(paths)
				defer bc.Close()
				attachRT := rtDir
				if isRemote {
					attachRT = ""
				}
				if _, err := bc.Attach(ctx, broker.AttachRequest{
					ProtoVersion: broker.ProtoVersion,
					WSID:         entry.WSID,
					Target:       entry.Target,
					RuntimeDir:   attachRT,
					WorkerPubKey: bootResp.WorkerPubKey,
				}); err != nil {
					return fmt.Errorf("attach broker uplink: %w", err)
				}
			}

			if _, err := a.waitForWorkspaceRunning(ctx, paths, isRemote, tc, entry.WSID, rtDir); err != nil {
				return err
			}

			startedOK = true
			_, _ = fmt.Fprintf(a.stdout, "Started workspace %s (%s) on %s\n", entry.Name, entry.WSID, entry.Target)
			return nil
		},
	}

	cmd.Flags().BoolVar(&allowEphemeral, "allow-ephemeral-session", false, "Allow setsid fallback when remote systemd linger is disabled")
	cmd.Flags().BoolVar(&allowDevRT, "allow-dev-runtime", false, "Allow untagged (devel) rungvx builds")
	return cmd
}

func (a *appContext) newStopCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "stop <name>",
		Short: "Stop a running workspace",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			paths, err := a.resolvePaths()
			if err != nil {
				return err
			}
			entry, tc, isRemote, err := a.resolveWorkspace(paths, args[0])
			if err != nil {
				return err
			}

			nodeMeta, err := a.fetchWorkspaceMeta(ctx, paths, isRemote, tc, entry.WSID, true)
			if err != nil {
				return fmt.Errorf("inspect workspace: %w", err)
			}
			isBroker := entry.AuthMode == "broker" || nodeMeta.Meta.AuthMode == "broker"
			if !nodeMeta.WorkerAlive {
				if isBroker {
					a.unattachBrokerSessionBestEffort(ctx, paths, entry.WSID)
				}
				_, _ = fmt.Fprintf(a.stdout, "Workspace %s (%s) is already stopped\n", entry.Name, entry.WSID)
				return nil
			}

			status, body, err := a.callWorker(
				ctx, paths, isRemote, tc, entry.WSID, nodeMeta.Meta.RuntimeDir,
				http.MethodPost, "/stop",
				worker.ControlRequest{ProtoVersion: worker.ProtoVersion},
				30*time.Second,
			)
			if err != nil {
				return fmt.Errorf("stop workspace %s: %w", entry.Name, err)
			}
			if status != http.StatusOK {
				return fmt.Errorf("stop workspace %s failed (HTTP %d): %s", entry.Name, status, strings.TrimSpace(string(body)))
			}
			a.waitForWorkerStopped(ctx, paths, isRemote, tc, entry.WSID, nodeMeta.Meta.RuntimeDir)
			if isBroker {
				a.unattachBrokerSessionBestEffort(ctx, paths, entry.WSID)
			}

			_, _ = fmt.Fprintf(a.stdout, "Stopped workspace %s (%s)\n", entry.Name, entry.WSID)
			return nil
		},
	}
}

func (a *appContext) newStatusCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "status [name]",
		Short: "Show reconciled status of one or all workspaces",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			paths, err := a.resolvePaths()
			if err != nil {
				return err
			}
			if len(args) == 0 {
				return a.listWorkspaces(ctx, paths, asJSON)
			}

			entry, tc, isRemote, err := a.resolveWorkspace(paths, args[0])
			if err != nil {
				return err
			}
			nodeMeta, err := a.fetchWorkspaceMeta(ctx, paths, isRemote, tc, entry.WSID, true)
			if err != nil {
				return fmt.Errorf("fetch status for %s: %w", entry.Name, err)
			}

			view := buildStatusView(entry, nodeMeta, nil)
			if asJSON {
				return writeIndentedJSON(a.stdout, view)
			}
			tw := tabwriter.NewWriter(a.stdout, 0, 0, 2, ' ', 0)
			_, _ = fmt.Fprintf(tw, "NAME:\t%s\n", view.Name)
			_, _ = fmt.Fprintf(tw, "WS_ID:\t%s\n", view.WSID)
			_, _ = fmt.Fprintf(tw, "TARGET:\t%s\n", view.Target)
			_, _ = fmt.Fprintf(tw, "AUTH_MODE:\t%s\n", view.AuthMode)
			if view.Profile != "" {
				_, _ = fmt.Fprintf(tw, "PROFILE:\t%s\n", view.Profile)
			}
			_, _ = fmt.Fprintf(tw, "STATE:\t%s\n", view.State)
			if view.Phase != "" {
				_, _ = fmt.Fprintf(tw, "PHASE:\t%s\n", view.Phase)
			}
			_, _ = fmt.Fprintf(tw, "DETACHED:\t%t\n", view.Detached)
			_, _ = fmt.Fprintf(tw, "NETWORK_CUT:\t%t\n", view.NetworkCut)
			if view.ImageRef != "" {
				_, _ = fmt.Fprintf(tw, "IMAGE:\t%s\n", view.ImageRef)
			}
			if view.ImageDigest != "" {
				_, _ = fmt.Fprintf(tw, "DIGEST:\t%s\n", view.ImageDigest)
			}
			if view.RuntimeDir != "" {
				_, _ = fmt.Fprintf(tw, "RUNTIME_DIR:\t%s\n", view.RuntimeDir)
			}
			if view.WorkerAlive {
				_, _ = fmt.Fprintf(tw, "PID:\t%d\n", view.PID)
				if view.AuthMode == "broker" && !view.Detached {
					_, _ = fmt.Fprintf(tw, "UPLINK_ONLINE:\t%t\n", view.Uplink)
				}
			}
			return tw.Flush()
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output status as JSON")
	return cmd
}

func (a *appContext) newLsCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:     "ls",
		Aliases: []string{"list"},
		Short:   "List workspaces with live reconciled state",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			paths, err := a.resolvePaths()
			if err != nil {
				return err
			}
			return a.listWorkspaces(cmd.Context(), paths, asJSON)
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "Output workspace list as JSON")
	return cmd
}

func (a *appContext) listWorkspaces(ctx context.Context, paths *store.Paths, asJSON bool) error {
	idx, err := store.LoadWorkspaceIndex(paths.WorkspacesIndexPath())
	if err != nil {
		return fmt.Errorf("load workspaces index: %w", err)
	}

	keys := make([]string, 0, len(idx.Workspaces))
	for k := range idx.Workspaces {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	views := make([]WorkspaceStatusView, 0, len(keys))
	for _, k := range keys {
		entry := idx.Workspaces[k]
		targetName, tc, isRemote, terr := a.resolveTargetConfig(paths, entry.Target)
		if terr != nil {
			views = append(views, buildStatusView(entry, nil, terr))
			continue
		}
		entry.Target = targetName
		nodeMeta, ferr := a.fetchWorkspaceMeta(ctx, paths, isRemote, tc, entry.WSID, true)
		views = append(views, buildStatusView(entry, nodeMeta, ferr))
	}

	if asJSON {
		return writeIndentedJSON(a.stdout, views)
	}

	tw := tabwriter.NewWriter(a.stdout, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "NAME\tWS_ID\tTARGET\tAUTH\tPROFILE\tSTATE\tDETACHED\tNET_CUT\tIMAGE")
	for _, v := range views {
		prof := v.Profile
		if prof == "" {
			prof = "-"
		}
		img := v.ImageRef
		if img == "" {
			img = "-"
		}
		stateStr := string(v.State)
		if v.Error != "" && stateStr == "" {
			stateStr = "unreachable"
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%t\t%t\t%s\n",
			v.Name, v.WSID, v.Target, v.AuthMode, prof, stateStr, v.Detached, v.NetworkCut, img,
		)
	}
	return tw.Flush()
}

func buildStatusView(entry store.WorkspaceEntry, nodeMeta *WorkspaceNodeMeta, fetchErr error) WorkspaceStatusView {
	v := WorkspaceStatusView{
		Name:     entry.Name,
		WSID:     entry.WSID,
		Target:   entry.Target,
		AuthMode: entry.AuthMode,
		Profile:  entry.Profile,
	}
	if v.Target == "" {
		v.Target = "local"
	}
	if fetchErr != nil || nodeMeta == nil {
		v.State = store.WorkspaceState("unreachable")
		if fetchErr != nil {
			v.Error = fetchErr.Error()
		}
		return v
	}

	m := nodeMeta.Meta
	if v.Name == "" {
		v.Name = m.Name
	}
	if m.AuthMode != "" {
		v.AuthMode = m.AuthMode
	}
	if m.Profile != "" {
		v.Profile = m.Profile
	}
	v.State = m.State
	v.Detached = m.Detached
	v.NetworkCut = m.NetworkCut
	v.ImageRef = m.ImageRef
	v.ImageDigest = m.ImageDigest
	v.RuntimeDir = m.RuntimeDir
	v.WorkerAlive = nodeMeta.WorkerAlive

	if nodeMeta.Status != nil {
		v.Phase = nodeMeta.Status.Phase
		v.PID = nodeMeta.Status.PID
		v.Uplink = nodeMeta.Status.UplinkOnline
		if nodeMeta.Status.State != "" {
			v.State = nodeMeta.Status.State
		}
		if nodeMeta.Status.Error != "" {
			v.Error = nodeMeta.Status.Error
		}
	}
	return v
}

func (a *appContext) newUpgradeCmd() *cobra.Command {
	var (
		recreateRoot bool
		imageRef     string
	)
	cmd := &cobra.Command{
		Use:   "upgrade <name>",
		Short: "Recreate a workspace's disposable root volume while preserving home and work volumes",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if !recreateRoot {
				return errors.New("upgrade requires --recreate-root to replace the disposable root volume while keeping home and work volumes")
			}
			ctx := cmd.Context()
			paths, err := a.resolvePaths()
			if err != nil {
				return err
			}
			entry, tc, isRemote, err := a.resolveWorkspace(paths, args[0])
			if err != nil {
				return err
			}

			nodeMeta, err := a.fetchWorkspaceMeta(ctx, paths, isRemote, tc, entry.WSID, true)
			if err != nil {
				return fmt.Errorf("inspect workspace: %w", err)
			}
			if nodeMeta.WorkerAlive {
				status, body, serr := a.callWorker(
					ctx, paths, isRemote, tc, entry.WSID, nodeMeta.Meta.RuntimeDir,
					http.MethodPost, "/stop",
					worker.ControlRequest{ProtoVersion: worker.ProtoVersion},
					30*time.Second,
				)
				if serr != nil {
					return fmt.Errorf("stop workspace before upgrade: %w", serr)
				}
				if status != http.StatusOK {
					return fmt.Errorf("stop workspace before upgrade failed (HTTP %d): %s", status, strings.TrimSpace(string(body)))
				}
				a.waitForWorkerStopped(ctx, paths, isRemote, tc, entry.WSID, nodeMeta.Meta.RuntimeDir)
			}
			if entry.AuthMode == "broker" || nodeMeta.Meta.AuthMode == "broker" {
				a.unattachBrokerSessionBestEffort(ctx, paths, entry.WSID)
			}

			cleanImage := strings.TrimSpace(imageRef)
			if cleanImage != "" {
				if err := validateUpgradeImageRef(cleanImage); err != nil {
					return err
				}
			}

			targetRungvxBin, err := a.resolveTargetRungvxBin(isRemote, tc.RungvxBin)
			if err != nil {
				return err
			}

			if !isRemote {
				if err := a.upgradeLocalWorkspaceRoot(ctx, paths, entry.WSID, cleanImage, targetRungvxBin); err != nil {
					return err
				}
			} else {
				subArgs := []string{"worker", "upgrade-root", entry.WSID}
				if cleanImage != "" {
					subArgs = append(subArgs, "--image", cleanImage)
				}
				if targetRungvxBin != "" {
					subArgs = append(subArgs, "--rungvx", targetRungvxBin)
				}
				if _, err := a.ssh.RunRemoteCohotfs(ctx, tc, paths, subArgs...); err != nil {
					return err
				}
			}

			_, _ = fmt.Fprintf(a.stdout, "Upgraded root volume for workspace %s (%s); preserved home and work volumes\n", entry.Name, entry.WSID)
			return nil
		},
	}
	cmd.Flags().BoolVar(&recreateRoot, "recreate-root", false, "Required confirmation flag to remove only the <ws_id>-root volume")
	cmd.Flags().StringVar(&imageRef, "image", "", "Optional new container image reference")
	return cmd
}

func validateUpgradeImageRef(ref string) error {
	trimmed := strings.TrimSpace(ref)
	if trimmed == "" {
		return errors.New("image reference must not be empty")
	}
	if _, err := runtime.BuildImageInspectArgs("", trimmed); err != nil {
		return fmt.Errorf("invalid --image reference %q: %w", ref, err)
	}
	if strings.HasPrefix(trimmed, "@") || strings.HasPrefix(trimmed, ":") || strings.HasSuffix(trimmed, "@") || strings.HasSuffix(trimmed, ":") {
		return fmt.Errorf("invalid --image reference %q", ref)
	}
	if repo, digest, hasDigest := strings.Cut(trimmed, "@"); hasDigest {
		if strings.TrimSpace(repo) == "" {
			return fmt.Errorf("invalid --image reference %q: missing repository", ref)
		}
		if !isValidSHA256DigestStr(digest) {
			return fmt.Errorf("invalid --image reference %q: malformed sha256 digest %q", ref, digest)
		}
	}
	return nil
}

func isValidSHA256DigestStr(digest string) bool {
	hexPart, ok := strings.CutPrefix(digest, "sha256:")
	if !ok || len(hexPart) != 64 {
		return false
	}
	for i := 0; i < len(hexPart); i++ {
		c := hexPart[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func canonicalWorkspaceVolumes(wsID string, vols store.WorkspaceVolumes) (rootVol, homeVol, workVol string, err error) {
	if err := store.ValidateWSID(wsID); err != nil {
		return "", "", "", err
	}
	wantRoot := wsID + "-root"
	wantHome := wsID + "-home"
	wantWork := wsID + "-work"

	if r := strings.TrimSpace(vols.Root); r != "" && r != wantRoot {
		return "", "", "", fmt.Errorf("workspace %s has non-canonical root volume %q (expected %q)", wsID, r, wantRoot)
	}
	if h := strings.TrimSpace(vols.Home); h != "" && h != wantHome {
		return "", "", "", fmt.Errorf("workspace %s has non-canonical home volume %q (expected %q)", wsID, h, wantHome)
	}
	if w := strings.TrimSpace(vols.Work); w != "" && w != wantWork {
		return "", "", "", fmt.Errorf("workspace %s has non-canonical work volume %q (expected %q)", wsID, w, wantWork)
	}
	return wantRoot, wantHome, wantWork, nil
}

func (a *appContext) resolveTargetRungvxBin(isRemote bool, raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if isRemote {
		return resolveRemoteRungvxBin(trimmed)
	}
	resolved, err := a.findRungvx(trimmed)
	if err != nil {
		return "", fmt.Errorf("resolve local rungvx_bin %q: %w", trimmed, err)
	}
	return resolved, nil
}

func (a *appContext) upgradeLocalWorkspaceRoot(ctx context.Context, paths *store.Paths, wsID, newImageRef, rungvxExplicit string) error {
	if err := store.ValidateWSID(wsID); err != nil {
		return err
	}
	cleanImageRef := strings.TrimSpace(newImageRef)
	if cleanImageRef != "" {
		if err := validateUpgradeImageRef(cleanImageRef); err != nil {
			return err
		}
	}

	lock, err := store.AcquireFileLock(paths.WorkspaceLockPath(wsID))
	if err != nil {
		return fmt.Errorf("acquire workspace lock: %w", err)
	}
	defer func() { _ = lock.Release() }()

	metaPath := paths.WorkspaceMetaPath(wsID)
	meta, err := store.LoadWorkspaceMeta(metaPath)
	if err != nil {
		return fmt.Errorf("load meta.json: %w", err)
	}
	if _, alive := a.probeLocalWorkerStatus(ctx, paths, meta.RuntimeDir, wsID); alive {
		return fmt.Errorf("workspace %s is still running; stop it before upgrade", wsID)
	}

	rootVol, _, _, err := canonicalWorkspaceVolumes(wsID, meta.Volumes)
	if err != nil {
		return err
	}

	rungvxBin, err := a.findRungvx(rungvxExplicit)
	if err != nil {
		return fmt.Errorf("locate rungvx for volume removal: %w", err)
	}
	rmArgs, err := runtime.BuildVolumeRmArgs(paths.VolumesDir, true, rootVol)
	if err != nil {
		return err
	}
	var stderr bytes.Buffer
	if err := a.execLocal(ctx, rungvxBin, rmArgs, nil, nil, &stderr); err != nil {
		detail := strings.TrimSpace(stderr.String())
		if detail != "" {
			return fmt.Errorf("remove root volume %s: %w: %s", rootVol, err, detail)
		}
		return fmt.Errorf("remove root volume %s: %w", rootVol, err)
	}

	if cleanImageRef != "" {
		meta.ImageRef = cleanImageRef
	}
	if _, digest, ok := strings.Cut(meta.ImageRef, "@"); ok && isValidSHA256DigestStr(digest) {
		meta.ImageDigest = digest
	} else {
		meta.ImageDigest = ""
	}
	meta.State = store.StateStopped

	if _, err := store.SaveWorkspaceMetaLocked(lock, metaPath, *meta); err != nil {
		return fmt.Errorf("save updated meta.json: %w", err)
	}
	return nil
}

func (a *appContext) newVolumeCmd() *cobra.Command {
	volCmd := &cobra.Command{
		Use:   "volume",
		Short: "Manage workspace ext4lite volumes",
	}

	compactCmd := &cobra.Command{
		Use:   "compact <name>",
		Short: "Compact all ext4lite volumes of a stopped workspace",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			paths, err := a.resolvePaths()
			if err != nil {
				return err
			}
			entry, tc, isRemote, err := a.resolveWorkspace(paths, args[0])
			if err != nil {
				return err
			}

			targetRungvxBin, err := a.resolveTargetRungvxBin(isRemote, tc.RungvxBin)
			if err != nil {
				return err
			}

			if !isRemote {
				if err := a.compactLocalWorkspaceVolumes(ctx, paths, entry.WSID, targetRungvxBin); err != nil {
					return err
				}
			} else {
				subArgs := []string{"worker", "compact", entry.WSID}
				if targetRungvxBin != "" {
					subArgs = append(subArgs, "--rungvx", targetRungvxBin)
				}
				if _, err := a.ssh.RunRemoteCohotfs(ctx, tc, paths, subArgs...); err != nil {
					return err
				}
			}

			_, _ = fmt.Fprintf(a.stdout, "Compacted volumes for workspace %s (%s)\n", entry.Name, entry.WSID)
			return nil
		},
	}

	volCmd.AddCommand(compactCmd)
	return volCmd
}

func (a *appContext) compactLocalWorkspaceVolumes(ctx context.Context, paths *store.Paths, wsID, rungvxExplicit string) error {
	if err := store.ValidateWSID(wsID); err != nil {
		return err
	}
	lock, err := store.AcquireFileLock(paths.WorkspaceLockPath(wsID))
	if err != nil {
		return fmt.Errorf("acquire workspace lock: %w", err)
	}
	defer func() { _ = lock.Release() }()

	meta, err := store.LoadWorkspaceMeta(paths.WorkspaceMetaPath(wsID))
	if err != nil {
		return fmt.Errorf("load meta.json: %w", err)
	}
	if _, alive := a.probeLocalWorkerStatus(ctx, paths, meta.RuntimeDir, wsID); alive {
		return fmt.Errorf("workspace %s is running; stop it before compacting volumes", wsID)
	}

	rootVol, homeVol, workVol, err := canonicalWorkspaceVolumes(wsID, meta.Volumes)
	if err != nil {
		return err
	}

	// Filter to existing .ext4 volumes so compacting immediately after
	// `upgrade --recreate-root` (before next start) skips the deleted root volume.
	existingVols := make([]string, 0, 3)
	for _, vol := range []string{rootVol, homeVol, workVol} {
		volPath := filepath.Join(paths.VolumesDir, vol+".ext4")
		fi, serr := os.Lstat(volPath)
		if serr != nil {
			if errors.Is(serr, os.ErrNotExist) {
				continue
			}
			return fmt.Errorf("inspect volume %s: %w", vol, serr)
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return fmt.Errorf("refusing non-regular volume file %q", volPath)
		}
		existingVols = append(existingVols, vol)
	}
	if len(existingVols) == 0 {
		return nil
	}

	rungvxBin, err := a.findRungvx(rungvxExplicit)
	if err != nil {
		return fmt.Errorf("locate rungvx for volume compact: %w", err)
	}
	compactArgs, err := runtime.BuildVolumeCompactArgs(paths.VolumesDir, existingVols...)
	if err != nil {
		return err
	}
	var stderr bytes.Buffer
	if err := a.execLocal(ctx, rungvxBin, compactArgs, nil, a.stdout, &stderr); err != nil {
		detail := strings.TrimSpace(stderr.String())
		if detail != "" {
			return fmt.Errorf("compact volumes: %w: %s", err, detail)
		}
		return fmt.Errorf("compact volumes: %w", err)
	}
	return nil
}

func (a *appContext) newRmCmd() *cobra.Command {
	var (
		force       bool
		keepVolumes bool
	)
	cmd := &cobra.Command{
		Use:     "rm <name>",
		Aliases: []string{"remove", "delete"},
		Short:   "Remove a workspace, its runtime state, and optionally its volumes",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			paths, err := a.resolvePaths()
			if err != nil {
				return err
			}
			entry, tc, isRemote, err := a.resolveWorkspace(paths, args[0])
			if err != nil {
				return err
			}

			if !force {
				if keepVolumes {
					_, _ = fmt.Fprintf(a.stderr, "Remove workspace %q (%s) while keeping volumes? [y/N]: ", entry.Name, entry.WSID)
				} else {
					_, _ = fmt.Fprintf(a.stderr, "Remove workspace %q (%s) and permanently delete its volumes? [y/N]: ", entry.Name, entry.WSID)
				}
				reader := bufio.NewReader(a.stdin)
				line, _ := reader.ReadString('\n')
				ans := strings.ToLower(strings.TrimSpace(line))
				if ans != "y" && ans != "yes" {
					_, _ = fmt.Fprintln(a.stdout, "Aborted.")
					return nil
				}
			}

			// Step 1: Inspect execution node and stop workspace if currently running.
			// When !force, abort BEFORE mutating broker state if the node cannot be
			// inspected (for example an unreachable remote SSH target).
			nodeMeta, fetchErr := a.fetchWorkspaceMeta(ctx, paths, isRemote, tc, entry.WSID, true)
			if fetchErr != nil && !force && !errors.Is(fetchErr, os.ErrNotExist) {
				return fmt.Errorf("inspect workspace %s before removal: %w (pass --force to remove local state anyway)", entry.Name, fetchErr)
			}
			if fetchErr == nil && nodeMeta != nil && nodeMeta.WorkerAlive {
				status, body, serr := a.callWorker(
					ctx, paths, isRemote, tc, entry.WSID, nodeMeta.Meta.RuntimeDir,
					http.MethodPost, "/stop",
					worker.ControlRequest{ProtoVersion: worker.ProtoVersion},
					30*time.Second,
				)
				if serr != nil {
					if !force {
						return fmt.Errorf("stop workspace before removal: %w", serr)
					}
					_, _ = fmt.Fprintf(a.stderr, "warning: stop failed (continuing due to --force): %v\n", serr)
				} else if status != http.StatusOK && !force {
					return fmt.Errorf("stop workspace failed (HTTP %d): %s", status, strings.TrimSpace(string(body)))
				} else {
					a.waitForWorkerStopped(ctx, paths, isRemote, tc, entry.WSID, nodeMeta.Meta.RuntimeDir)
				}
			}

			// Step 2: Detach and remove local broker session (if broker workspace or session exists).
			a.removeBrokerSessionBestEffort(ctx, paths, entry.WSID)

			// Step 3: Clean up execution-node volumes, runtime dir, and metadata dir.
			targetRungvxBin, rberr := a.resolveTargetRungvxBin(isRemote, tc.RungvxBin)
			if rberr != nil {
				if !force {
					return rberr
				}
				targetRungvxBin = ""
			}

			if !isRemote {
				rtDir := ""
				if nodeMeta != nil {
					rtDir = nodeMeta.Meta.RuntimeDir
				}
				if err := a.cleanupLocalWorkspace(ctx, paths, entry.WSID, rtDir, targetRungvxBin, keepVolumes); err != nil {
					if !force {
						return err
					}
					_, _ = fmt.Fprintf(a.stderr, "warning: local cleanup error (continuing due to --force): %v\n", err)
				}
			} else {
				subArgs := []string{"worker", "cleanup", entry.WSID}
				if keepVolumes {
					subArgs = append(subArgs, "--keep-volumes")
				}
				if targetRungvxBin != "" {
					subArgs = append(subArgs, "--rungvx", targetRungvxBin)
				}
				if _, err := a.ssh.RunRemoteCohotfs(ctx, tc, paths, subArgs...); err != nil {
					if !force {
						return fmt.Errorf("cleanup remote workspace: %w", err)
					}
					_, _ = fmt.Fprintf(a.stderr, "warning: remote cleanup error (continuing due to --force): %v\n", err)
				}
			}

			// Step 4: Remove from local workspaces.json index.
			if err := a.mutateWorkspaceIndex(paths, func(idx *store.WorkspaceIndex) error {
				idx.DeleteByWSID(entry.WSID)
				return nil
			}); err != nil {
				return fmt.Errorf("remove workspace from index: %w", err)
			}

			_, _ = fmt.Fprintf(a.stdout, "Removed workspace %s (%s)\n", entry.Name, entry.WSID)
			return nil
		},
	}
	cmd.Flags().BoolVarP(&force, "force", "f", false, "Skip confirmation prompt and ignore cleanup errors")
	cmd.Flags().BoolVar(&keepVolumes, "keep-volumes", false, "Preserve ext4lite volumes when removing workspace")
	return cmd
}

func (a *appContext) unattachBrokerSessionBestEffort(ctx context.Context, paths *store.Paths, wsID string) {
	if store.ValidateWSID(wsID) != nil {
		return
	}
	bc := a.brokerFactory(paths)
	defer bc.Close()

	unattachViaHTTP := func() bool {
		probeCtx, cancel := context.WithTimeout(ctx, defaultBrokerHealthTimeout)
		_, err := bc.Health(probeCtx)
		cancel()
		if err != nil {
			return false
		}
		_ = bc.Unattach(ctx, wsID)
		return true
	}

	// Never auto-start an offline broker just to unattach a stopped workspace.
	if unattachViaHTTP() {
		return
	}

	startLock, lerr := store.AcquireFileLock(filepath.Join(paths.StateDir, "broker-start.lock"))
	if lerr != nil {
		return
	}
	defer func() { _ = startLock.Release() }()

	if unattachViaHTTP() {
		return
	}

	brokerLock, blerr := store.TryAcquireFileLock(paths.BrokerLockPath())
	if blerr != nil {
		if errors.Is(blerr, store.ErrLockBusy) {
			// A live broker holds broker.lock; retry IPC unattach instead of editing disk.
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				if unattachViaHTTP() {
					return
				}
				timer := time.NewTimer(50 * time.Millisecond)
				select {
				case <-ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
				}
			}
		}
		return
	}
	defer func() { _ = brokerLock.Release() }()

	sf, serr := store.LoadSessions(paths.SessionsPath())
	if serr != nil {
		return
	}
	if sess, exists := sf.Sessions[wsID]; exists {
		sess.WorkerPubKey = ""
		sess.PlaceholderHashes = nil
		sf.Sessions[wsID] = sess
		_ = store.SaveSessions(paths.SessionsPath(), sf)
	}
}

func (a *appContext) removeBrokerSessionBestEffort(ctx context.Context, paths *store.Paths, wsID string) {
	bc := a.brokerFactory(paths)
	defer bc.Close()

	removeViaHTTP := func() bool {
		probeCtx, cancel := context.WithTimeout(ctx, defaultBrokerHealthTimeout)
		_, err := bc.Health(probeCtx)
		cancel()
		if err != nil {
			return false
		}
		_, _ = bc.Detach(ctx, broker.DetachRequest{
			ProtoVersion: broker.ProtoVersion,
			WSID:         wsID,
		})
		_, _ = bc.Remove(ctx, broker.RemoveRequest{
			ProtoVersion: broker.ProtoVersion,
			WSID:         wsID,
		})
		return true
	}

	if removeViaHTTP() {
		return
	}

	// Broker appears offline: coordinate under broker-start.lock and non-blocking
	// broker.lock so we never clobber sessions.json while a live broker is running.
	startLock, lerr := store.AcquireFileLock(filepath.Join(paths.StateDir, "broker-start.lock"))
	if lerr != nil {
		return
	}
	defer func() { _ = startLock.Release() }()

	if removeViaHTTP() {
		return
	}

	brokerLock, blerr := store.TryAcquireFileLock(paths.BrokerLockPath())
	if blerr != nil {
		if errors.Is(blerr, store.ErrLockBusy) {
			// A live broker owns broker.lock; wait briefly for its HTTP listener
			// and remove via IPC instead of editing sessions.json on disk.
			deadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(deadline) {
				if removeViaHTTP() {
					return
				}
				timer := time.NewTimer(50 * time.Millisecond)
				select {
				case <-ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
				}
			}
		}
		return
	}
	defer func() { _ = brokerLock.Release() }()

	sf, serr := store.LoadSessions(paths.SessionsPath())
	if serr != nil {
		return
	}
	if _, exists := sf.Sessions[wsID]; exists {
		delete(sf.Sessions, wsID)
		_ = store.SaveSessions(paths.SessionsPath(), sf)
	}
}

func (a *appContext) cleanupLocalWorkspace(ctx context.Context, paths *store.Paths, wsID, rtDir, rungvxExplicit string, keepVolumes bool) error {
	if err := store.ValidateWSID(wsID); err != nil {
		return err
	}

	lock, err := store.AcquireFileLock(paths.WorkspaceLockPath(wsID))
	if err != nil {
		return fmt.Errorf("acquire workspace lock for cleanup: %w", err)
	}

	var (
		rootVol = wsID + "-root"
		homeVol = wsID + "-home"
		workVol = wsID + "-work"
	)

	metaPath := paths.WorkspaceMetaPath(wsID)
	if meta, merr := store.LoadWorkspaceMeta(metaPath); merr == nil {
		if strings.TrimSpace(meta.RuntimeDir) != "" {
			rtDir = meta.RuntimeDir
		}
		var verr error
		rootVol, homeVol, workVol, verr = canonicalWorkspaceVolumes(wsID, meta.Volumes)
		if verr != nil {
			_ = lock.Release()
			return verr
		}
	}

	// Refuse to delete runtime files or volumes while the workspace worker is still active.
	probeRT := strings.TrimSpace(rtDir)
	if probeRT == "" && paths.RuntimeBaseDir != "" {
		probeRT = filepath.Join(paths.RuntimeBaseDir, wsID)
	}
	if _, alive := a.probeLocalWorkerStatus(ctx, paths, probeRT, wsID); alive {
		_ = lock.Release()
		return fmt.Errorf("workspace %s is still running; stop it before cleanup", wsID)
	}

	// Verify rtDir is strictly confined to <RuntimeBaseDir>/<wsID> (with
	// EvalSymlinks parity to worker/ctl.go) before any removal.
	var confinedRT string
	if strings.TrimSpace(paths.RuntimeBaseDir) != "" {
		candRT := strings.TrimSpace(rtDir)
		if candRT == "" {
			candRT = filepath.Join(paths.RuntimeBaseDir, wsID)
		}
		var cerr error
		confinedRT, cerr = validateRuntimeDirConfined(paths.RuntimeBaseDir, wsID, candRT)
		if cerr != nil {
			_ = lock.Release()
			return fmt.Errorf("refusing to remove runtime_dir: %w", cerr)
		}
	}

	var rmErr error
	if !keepVolumes {
		if rungvxBin, ferr := a.findRungvx(rungvxExplicit); ferr == nil {
			if rmArgs, aerr := runtime.BuildVolumeRmArgs(paths.VolumesDir, true, rootVol, homeVol, workVol); aerr == nil {
				var stderr bytes.Buffer
				if execErr := a.execLocal(ctx, rungvxBin, rmArgs, nil, nil, &stderr); execErr != nil {
					detail := strings.TrimSpace(stderr.String())
					if detail != "" {
						rmErr = fmt.Errorf("remove workspace volumes: %w: %s", execErr, detail)
					} else {
						rmErr = fmt.Errorf("remove workspace volumes: %w", execErr)
					}
				}
			}
		} else {
			// Best-effort direct removal of .ext4 volume files when rungvx is absent
			// (for instance during rollback or unit tests without rungvx installed).
			for _, vol := range []string{rootVol, homeVol, workVol} {
				_ = os.Remove(filepath.Join(paths.VolumesDir, vol+".ext4"))
			}
		}
	}

	_ = os.Remove(metaPath)
	// Release sidecar lock before removing the workspace directory (required on Windows).
	_ = lock.Release()

	if confinedRT != "" {
		_ = os.RemoveAll(confinedRT)
	}
	_ = os.RemoveAll(paths.WorkspaceDir(wsID))

	return rmErr
}

func resolveCreateQuotas(
	defaults policy.TargetDefaults,
	cpus int,
	memory string,
	pidsLimit int,
	homeSize string,
	workSize string,
	rootMaxBlocks string,
	tmpSize string,
) (store.WorkspaceSizes, store.WorkspaceResources, error) {
	if cpus < 0 {
		return store.WorkspaceSizes{}, store.WorkspaceResources{}, fmt.Errorf("--cpus must be >= 0, got %d", cpus)
	}
	if cpus == 0 {
		cpus = defaults.CPUs
	}
	if cpus == 0 {
		cpus = runtime.DefaultCPUs
	}

	if pidsLimit < 0 {
		return store.WorkspaceSizes{}, store.WorkspaceResources{}, fmt.Errorf("--pids-limit must be >= 0, got %d", pidsLimit)
	}
	if pidsLimit == 0 {
		pidsLimit = defaults.PidsLimit
	}
	if pidsLimit == 0 {
		pidsLimit = runtime.DefaultPIDsLimit
	}

	mem := firstNonEmpty(memory, defaults.Memory, runtime.DefaultMemory)
	memBytes, err := runtime.ParseByteSize(mem)
	if err != nil || memBytes < runtime.MinMemoryBytes {
		return store.WorkspaceSizes{}, store.WorkspaceResources{}, fmt.Errorf("invalid --memory %q (minimum 6m)", mem)
	}

	home := firstNonEmpty(homeSize, defaults.HomeSize, "8g")
	if _, err := runtime.ValidateExt4Size(home); err != nil {
		return store.WorkspaceSizes{}, store.WorkspaceResources{}, fmt.Errorf("invalid --home-size %q: %w", home, err)
	}

	work := firstNonEmpty(workSize, defaults.WorkSize, "32g")
	if _, err := runtime.ValidateExt4Size(work); err != nil {
		return store.WorkspaceSizes{}, store.WorkspaceResources{}, fmt.Errorf("invalid --work-size %q: %w", work, err)
	}

	rootMax := firstNonEmpty(rootMaxBlocks, defaults.RootMaxBlocks, "8g")
	if n, err := runtime.ParseByteSize(rootMax); err != nil || n <= 0 {
		return store.WorkspaceSizes{}, store.WorkspaceResources{}, fmt.Errorf("invalid --root-max-blocks %q", rootMax)
	}

	tmp := firstNonEmpty(tmpSize, defaults.TmpSize, runtime.DefaultTmpSize)
	if n, err := runtime.ParseByteSize(tmp); err != nil || n <= 0 {
		return store.WorkspaceSizes{}, store.WorkspaceResources{}, fmt.Errorf("invalid --tmp-size %q", tmp)
	}

	return store.WorkspaceSizes{
			Home:          home,
			Work:          work,
			RootMaxBlocks: rootMax,
			Tmp:           tmp,
		}, store.WorkspaceResources{
			CPUs:      cpus,
			Memory:    mem,
			PIDsLimit: pidsLimit,
		}, nil
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

func readCustomNATPolicy(filePath string, allowLAN bool) ([]byte, error) {
	lfi, err := os.Lstat(filePath)
	if err != nil {
		return nil, fmt.Errorf("stat --net-policy %q: %w", filePath, err)
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing symlink --net-policy %q", filePath)
	}
	if !lfi.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing non-regular file --net-policy %q", filePath)
	}

	f, err := os.Open(filePath)
	if err != nil {
		return nil, fmt.Errorf("open --net-policy %q: %w", filePath, err)
	}
	defer func() { _ = f.Close() }()

	ffi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("fstat --net-policy %q: %w", filePath, err)
	}
	if !ffi.Mode().IsRegular() || !os.SameFile(lfi, ffi) {
		return nil, fmt.Errorf("refusing modified or non-regular --net-policy %q", filePath)
	}

	data, err := io.ReadAll(io.LimitReader(f, policy.MaxNATPolicyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read --net-policy %q: %w", filePath, err)
	}
	if len(data) > policy.MaxNATPolicyBytes {
		return nil, fmt.Errorf("--net-policy %q exceeds maximum size (%d bytes)", filePath, policy.MaxNATPolicyBytes)
	}

	var base policy.NATPolicy
	if allowLAN {
		base = *policy.AllowLANBaseNATPolicy()
	} else {
		base = policy.DefaultNATPolicy()
	}
	if _, err := policy.MergeNATPolicy(base, data); err != nil {
		return nil, fmt.Errorf("validate --net-policy %q: %w", filePath, err)
	}
	return data, nil
}

func buildBootstrapRequest(
	wsID, name, authMode, profile string,
	imageRef, imageDigest string,
	dnsServers []string,
	rungvxBin string,
	netOpts store.NetOptions,
	customPolicyJSON []byte,
	vols store.WorkspaceVolumes,
	sizes store.WorkspaceSizes,
	res store.WorkspaceResources,
	prep *broker.PrepareResponse,
	detached bool,
	networkCut bool,
	fallbackMITMDomains []string,
	createMode bool,
) worker.BootstrapRequest {
	if networkCut {
		detached = true
	}

	req := worker.BootstrapRequest{
		ProtoVersion:     worker.ProtoVersion,
		WSID:             wsID,
		Name:             name,
		AuthMode:         authMode,
		Profile:          profile,
		ImageRef:         imageRef,
		ImageDigest:      imageDigest,
		DNSServers:       append([]string(nil), dnsServers...),
		MITMDomains:      append([]string(nil), fallbackMITMDomains...),
		Detached:         detached,
		NetworkCut:       networkCut,
		NetOptions:       netOpts,
		CustomPolicyJSON: customPolicyJSON,
		Volumes:          vols,
		Sizes:            sizes,
		Resources:        res,
		BootConfig: store.BootConfig{
			WSID:       wsID,
			AuthMode:   authMode,
			Detached:   detached,
			NetworkCut: networkCut,
			Profile:    profile,
		},
		RungvxBin:  strings.TrimSpace(rungvxBin),
		CreateMode: createMode,
	}

	if authMode == "broker" && prep != nil {
		req.BrokerPubKey = prep.BrokerPubKey
		if len(prep.MITMDomains) > 0 {
			req.MITMDomains = append([]string(nil), prep.MITMDomains...)
		}
		if prep.Detached || prep.NetworkCut {
			req.Detached = true
			req.NetworkCut = req.NetworkCut || prep.NetworkCut
			req.BootConfig.Detached = req.Detached
			req.BootConfig.NetworkCut = req.NetworkCut
		}
		if !req.Detached {
			req.ProfileCACRT = prep.ProfileCACRT
			req.SignCommits = prep.Git.SignCommits
			req.EnvLines = append([]string(nil), prep.EnvLines...)
			req.BootConfig.Git = prep.Git
			req.BootConfig.Hosts = append([]store.BootHostEntry(nil), prep.Hosts...)
		}
	}

	return req
}

func (a *appContext) bootstrapWorkerWithRetry(
	ctx context.Context,
	paths *store.Paths,
	isRemote bool,
	tc policy.TargetConfig,
	wsID string,
	rtDir string,
	req worker.BootstrapRequest,
	respawnFn func(ctx context.Context) error,
) (*worker.BootstrapResponse, error) {
	const maxConflictRetries = 3
	var respawned bool

	for conflictAttempt := 0; conflictAttempt < maxConflictRetries; conflictAttempt++ {
		status, body, err := a.postBootstrapWaitSocket(ctx, paths, isRemote, tc, wsID, rtDir, req)
		if ((err != nil && conflictAttempt > 0) || (err == nil && status == http.StatusServiceUnavailable)) && !respawned && respawnFn != nil {
			// Worker may have exited after 30s awaiting_bootstrap timeout or entered shutdown (503).
			if err == nil && status == http.StatusServiceUnavailable {
				a.waitForWorkerStopped(ctx, paths, isRemote, tc, wsID, rtDir)
			}
			if rerr := respawnFn(ctx); rerr == nil {
				respawned = true
				status, body, err = a.postBootstrapWaitSocket(ctx, paths, isRemote, tc, wsID, rtDir, req)
			}
		}
		if err != nil {
			return nil, fmt.Errorf("bootstrap worker %s: %w", wsID, err)
		}

		var resp worker.BootstrapResponse
		_ = json.Unmarshal(body, &resp)

		if status == http.StatusOK {
			return &resp, nil
		}

		if status == http.StatusConflict && resp.Error == "already_bootstrapped" {
			return nil, fmt.Errorf("worker bootstrap failed (HTTP %d): %w", status, errAlreadyBootstrapped)
		}

		if status == http.StatusConflict && resp.Error == "tombstone_conflict" {
			// Authoritative execution-node tombstones are stricter: ALWAYS sync local
			// broker detach first (discarding freshly minted placeholders) before
			// deciding whether to retry or fail.
			if req.AuthMode == "broker" {
				bc := a.brokerFactory(paths)
				_, detErr := bc.Detach(ctx, broker.DetachRequest{
					ProtoVersion: broker.ProtoVersion,
					WSID:         wsID,
					CutNetwork:   resp.NetworkCut,
				})
				bc.Close()
				if detErr != nil {
					return nil, fmt.Errorf("sync broker detach after worker 409 tombstone conflict: %w", detErr)
				}
			}

			if conflictAttempt+1 < maxConflictRetries {
				req.Detached = resp.Detached || resp.NetworkCut
				req.NetworkCut = resp.NetworkCut
				req.BrokerPubKey = ""
				req.ProfileCACRT = ""
				req.EnvLines = nil
				req.SignCommits = false
				req.BootConfig.Detached = req.Detached
				req.BootConfig.NetworkCut = req.NetworkCut
				req.BootConfig.Hosts = nil
				req.BootConfig.Git.SignCommits = false
				req.BootConfig.Git.SigningPubKey = ""
				continue
			}
		}

		errMsg := strings.TrimSpace(resp.Error)
		if errMsg == "" {
			errMsg = strings.TrimSpace(string(body))
		}
		return nil, fmt.Errorf("worker bootstrap failed (HTTP %d): %s", status, errMsg)
	}

	return nil, errors.New("worker bootstrap failed after tombstone conflict retry")
}

func (a *appContext) postBootstrapWaitSocket(
	ctx context.Context,
	paths *store.Paths,
	isRemote bool,
	tc policy.TargetConfig,
	wsID string,
	rtDir string,
	req worker.BootstrapRequest,
) (int, []byte, error) {
	deadline := time.Now().Add(5 * time.Second)
	backoff := 40 * time.Millisecond
	var lastErr error

	for {
		status, body, err := a.callWorker(
			ctx, paths, isRemote, tc, wsID, rtDir,
			http.MethodPost, "/bootstrap", req, 30*time.Second,
		)
		if err == nil {
			return status, body, nil
		}
		lastErr = err
		if time.Now().After(deadline) {
			return 0, nil, lastErr
		}
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return 0, nil, ctx.Err()
		case <-timer.C:
		}
		if backoff < 200*time.Millisecond {
			backoff += 30 * time.Millisecond
		}
	}
}

func (a *appContext) waitForWorkspaceRunning(
	ctx context.Context,
	paths *store.Paths,
	isRemote bool,
	tc policy.TargetConfig,
	wsID string,
	rtDir string,
) (*worker.StatusResponse, error) {
	pullTimeout := defaultPullWaitTimeout
	bootTimeout := defaultBootWaitTimeout
	if a.waitRunningTimeout > 0 {
		pullTimeout = a.waitRunningTimeout
		if a.waitRunningTimeout < bootTimeout {
			bootTimeout = a.waitRunningTimeout
		}
	}

	overallDeadline := time.Now().Add(pullTimeout)
	var bootDeadline time.Time
	backoff := 50 * time.Millisecond
	consecutiveErrors := 0

	for {
		statusCode, body, err := a.callWorker(
			ctx, paths, isRemote, tc, wsID, rtDir,
			http.MethodGet, "/status", nil, 5*time.Second,
		)
		if err != nil {
			consecutiveErrors++
			if consecutiveErrors >= 3 {
				return nil, fmt.Errorf("worker became unreachable before workspace reached running state: %w", err)
			}
		} else if statusCode != http.StatusOK {
			return nil, fmt.Errorf("worker status check failed (HTTP %d): %s", statusCode, strings.TrimSpace(string(body)))
		} else {
			consecutiveErrors = 0
			var sr worker.StatusResponse
			if jerr := json.Unmarshal(body, &sr); jerr != nil {
				return nil, fmt.Errorf("decode worker status: %w", jerr)
			}

			switch sr.Phase {
			case worker.PhaseRunning:
				return &sr, nil
			case worker.PhaseFailed:
				if sr.Error != "" {
					return nil, fmt.Errorf("workspace failed to start: %s", sr.Error)
				}
				return nil, errors.New("workspace failed to start")
			case worker.PhaseStopped:
				if sr.Error != "" {
					return nil, fmt.Errorf("workspace stopped during startup: %s", sr.Error)
				}
				return nil, errors.New("workspace stopped unexpectedly during startup")
			case worker.PhasePulling:
				// Reset boot timer while cold image pull is active.
				bootDeadline = time.Time{}
			default:
				if bootDeadline.IsZero() {
					bootDeadline = time.Now().Add(bootTimeout)
				}
			}
		}

		now := time.Now()
		if now.After(overallDeadline) {
			return nil, fmt.Errorf("timed out waiting for workspace %s to become running", wsID)
		}
		if !bootDeadline.IsZero() && now.After(bootDeadline) {
			return nil, fmt.Errorf("timed out waiting %s for workspace %s to finish booting", bootTimeout, wsID)
		}

		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
		if backoff < 250*time.Millisecond {
			backoff += 25 * time.Millisecond
		}
	}
}
