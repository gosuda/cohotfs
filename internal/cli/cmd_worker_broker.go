package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os/exec"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/gosuda/cohotfs/internal/broker"
	"github.com/gosuda/cohotfs/internal/runtime"
	"github.com/gosuda/cohotfs/internal/store"
	"github.com/gosuda/cohotfs/internal/worker"
	"github.com/spf13/cobra"
)

func (a *appContext) newBrokerCmd() *cobra.Command {
	brokerCmd := &cobra.Command{
		Use:   "broker",
		Short: "Run and manage the local credential broker",
	}

	serveCmd := &cobra.Command{
		Use:   "serve",
		Short: "Run the local cohotfs credential broker in the foreground",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			paths, err := a.resolvePaths()
			if err != nil {
				return err
			}
			b, err := broker.NewBroker(broker.BrokerConfig{
				Paths: paths,
			})
			if err != nil {
				return err
			}
			defer func() { _ = b.Close() }()
			return b.Serve(cmd.Context())
		},
	}

	reloadCmd := &cobra.Command{
		Use:   "reload",
		Short: "Reload profiles.yaml and targets.yaml in the running local broker",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			paths, err := a.resolvePaths()
			if err != nil {
				return err
			}
			bc := a.brokerFactory(paths)
			defer bc.Close()

			resp, err := bc.Reload(cmd.Context())
			if err != nil {
				return fmt.Errorf("reload local broker: %w", err)
			}
			if !resp.OK {
				return fmt.Errorf("broker reload rejected: %s", resp.Error)
			}
			_, _ = fmt.Fprintln(a.stdout, "Reloaded local broker configuration")
			return nil
		},
	}

	var statusJSON bool
	statusCmd := &cobra.Command{
		Use:   "status",
		Short: "Show local broker health and active sessions",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			paths, err := a.resolvePaths()
			if err != nil {
				return err
			}
			bc := a.brokerFactory(paths)
			defer bc.Close()

			type brokerStatusOut struct {
				Running      bool                  `json:"running"`
				Address      string                `json:"address"`
				BrokerPubKey string                `json:"broker_pubkey,omitempty"`
				Sessions     []store.SessionRecord `json:"sessions,omitempty"`
			}

			out := brokerStatusOut{
				Address: paths.BrokerAddr,
			}
			health, err := bc.Health(cmd.Context())
			if err == nil && health.OK {
				out.Running = true
				out.BrokerPubKey = health.BrokerPubKey
				if sessResp, serr := bc.ListSessions(cmd.Context()); serr == nil {
					out.Sessions = sessResp.Sessions
				}
			}

			if statusJSON {
				return writeIndentedJSON(a.stdout, out)
			}
			if !out.Running {
				_, _ = fmt.Fprintf(a.stdout, "Broker: stopped (%s)\n", out.Address)
				return nil
			}
			_, _ = fmt.Fprintf(a.stdout, "Broker: running (%s)\n", out.Address)
			_, _ = fmt.Fprintf(a.stdout, "PubKey: %s\n", out.BrokerPubKey)
			if len(out.Sessions) == 0 {
				_, _ = fmt.Fprintln(a.stdout, "Sessions: 0")
				return nil
			}
			tw := tabwriter.NewWriter(a.stdout, 0, 0, 2, ' ', 0)
			_, _ = fmt.Fprintln(tw, "WS_ID\tTARGET\tPROFILE\tCA_HASH\tDETACHED\tNET_CUT")
			for _, s := range out.Sessions {
				_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%t\t%t\n",
					s.WSID, fallbackDash(s.Target), fallbackDash(s.Profile), fallbackDash(s.CAGenerationHash), s.Detached, s.NetworkCut,
				)
			}
			return tw.Flush()
		},
	}
	statusCmd.Flags().BoolVar(&statusJSON, "json", false, "Output broker status as JSON")

	brokerCmd.AddCommand(serveCmd, reloadCmd, statusCmd)
	return brokerCmd
}

func (a *appContext) newWorkerCmd() *cobra.Command {
	workerCmd := &cobra.Command{
		Use:   "worker",
		Short: "Per-workspace supervisor and remote control helpers",
	}

	var (
		runWSID       string
		runRuntimeDir string
		runRungvxBin  string
		runAllowDevRT bool
	)
	runCmd := &cobra.Command{
		Use:   "run",
		Short: "Supervise a single workspace's rungvx sandbox and L3 network stack",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if strings.TrimSpace(runWSID) == "" {
				return errors.New("--ws-id is required")
			}
			wsID := strings.TrimSpace(runWSID)
			if err := store.ValidateWSID(wsID); err != nil {
				return err
			}
			paths, err := a.resolvePaths()
			if err != nil {
				return err
			}
			confinedRT := strings.TrimSpace(runRuntimeDir)
			if confinedRT != "" {
				confinedRT, err = validateRuntimeDirConfined(paths.RuntimeBaseDir, wsID, confinedRT)
				if err != nil {
					return fmt.Errorf("invalid --runtime-dir: %w", err)
				}
			}
			resolvedRungvx := strings.TrimSpace(runRungvxBin)
			if resolvedRungvx != "" {
				found, rerr := a.findRungvx(resolvedRungvx)
				if rerr != nil {
					return fmt.Errorf("resolve rungvx binary %q: %w", resolvedRungvx, rerr)
				}
				resolvedRungvx = found
			}
			w, err := worker.NewWorker(worker.WorkerConfig{
				WSID:            wsID,
				RuntimeDir:      confinedRT,
				Paths:           paths,
				RungvxBin:       resolvedRungvx,
				ShimVersion:     Version,
				AllowDevRuntime: runAllowDevRT,
			})
			if err != nil {
				return err
			}
			defer w.Shutdown()
			return w.Run(cmd.Context())
		},
	}
	runCmd.Flags().StringVar(&runWSID, "ws-id", "", "Workspace ID (required)")
	runCmd.Flags().StringVar(&runRuntimeDir, "runtime-dir", "", "Explicit workspace runtime directory")
	runCmd.Flags().StringVar(&runRungvxBin, "rungvx", "", "Explicit path to rungvx binary")
	runCmd.Flags().BoolVar(&runAllowDevRT, "allow-dev-runtime", false, "Allow untagged (devel) rungvx builds")

	bridgeCmd := &cobra.Command{
		Use:           "bridge <ws_id>",
		Short:         "Relay pure binary broker uplink traffic over stdin/stdout",
		Args:          cobra.ExactArgs(1),
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			paths, err := a.resolvePaths()
			if err != nil {
				_, _ = fmt.Fprintln(a.stderr, err.Error())
				return err
			}
			// Never emit anything extra to stdout: RunBridge owns the binary stream.
			return worker.RunBridge(cmd.Context(), paths, args[0], a.stdin, a.stdout, a.stderr)
		},
	}

	var ctlRuntimeDir string
	ctlCmd := &cobra.Command{
		Use:   "ctl <ws_id>",
		Short: "Forward a single JSON worker control envelope from stdin to worker.sock",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			paths, err := a.resolvePaths()
			if err != nil {
				return err
			}
			return worker.RunCtl(cmd.Context(), paths, args[0], strings.TrimSpace(ctlRuntimeDir), a.stdin, a.stdout)
		},
	}
	ctlCmd.Flags().StringVar(&ctlRuntimeDir, "runtime-dir", "", "Explicit workspace runtime directory override")

	preflightCmd := &cobra.Command{
		Use:   "preflight",
		Short: "Inspect host Linux runtime capabilities and print JSON preflight report",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			pf := a.preflight(cmd.Context())
			return writeIndentedJSON(a.stdout, pf)
		},
	}

	// Hidden execution-node helpers invoked identically on local or remote nodes.
	prepareDirCmd := &cobra.Command{
		Use:    "prepare-dir <ws_id>",
		Hidden: true,
		Args:   cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			paths, err := a.resolvePaths()
			if err != nil {
				return err
			}
			rtDir, err := paths.EnsureWorkspaceRuntimeDir(args[0])
			if err != nil {
				return err
			}
			return writeIndentedJSON(a.stdout, map[string]string{
				"runtime_dir": rtDir,
			})
		},
	}

	var metaReconcile bool
	metaGetCmd := &cobra.Command{
		Use:    "meta-get <ws_id>",
		Hidden: true,
		Args:   cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			paths, err := a.resolvePaths()
			if err != nil {
				return err
			}
			res, err := a.reconcileLocalWorkspaceMeta(cmd.Context(), paths, args[0], metaReconcile)
			if err != nil {
				return err
			}
			return writeIndentedJSON(a.stdout, res)
		},
	}
	metaGetCmd.Flags().BoolVar(&metaReconcile, "reconcile", false, "Reconcile stale starting/running state when worker.sock is dead")

	var tombCutNetwork bool
	metaTombstoneCmd := &cobra.Command{
		Use:    "meta-tombstone <ws_id>",
		Hidden: true,
		Args:   cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			paths, err := a.resolvePaths()
			if err != nil {
				return err
			}
			saved, err := a.writeLocalMetaTombstone(cmd.Context(), paths, args[0], tombCutNetwork)
			if err != nil {
				return err
			}
			return writeIndentedJSON(a.stdout, saved)
		},
	}
	metaTombstoneCmd.Flags().BoolVar(&tombCutNetwork, "cut-network", false, "Also set network_cut tombstone")

	var (
		upgradeImage  string
		upgradeRungvx string
	)
	upgradeRootCmd := &cobra.Command{
		Use:    "upgrade-root <ws_id>",
		Hidden: true,
		Args:   cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			paths, err := a.resolvePaths()
			if err != nil {
				return err
			}
			return a.upgradeLocalWorkspaceRoot(cmd.Context(), paths, args[0], strings.TrimSpace(upgradeImage), strings.TrimSpace(upgradeRungvx))
		},
	}
	upgradeRootCmd.Flags().StringVar(&upgradeImage, "image", "", "Optional new container image reference")
	upgradeRootCmd.Flags().StringVar(&upgradeRungvx, "rungvx", "", "Explicit rungvx binary path")

	var compactRungvx string
	compactCmd := &cobra.Command{
		Use:    "compact <ws_id>",
		Hidden: true,
		Args:   cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			paths, err := a.resolvePaths()
			if err != nil {
				return err
			}
			return a.compactLocalWorkspaceVolumes(cmd.Context(), paths, args[0], strings.TrimSpace(compactRungvx))
		},
	}
	compactCmd.Flags().StringVar(&compactRungvx, "rungvx", "", "Explicit rungvx binary path")

	var (
		cleanupKeepVols bool
		cleanupRungvx   string
	)
	cleanupCmd := &cobra.Command{
		Use:    "cleanup <ws_id>",
		Hidden: true,
		Args:   cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			paths, err := a.resolvePaths()
			if err != nil {
				return err
			}
			return a.cleanupLocalWorkspace(cmd.Context(), paths, args[0], "", strings.TrimSpace(cleanupRungvx), cleanupKeepVols)
		},
	}
	cleanupCmd.Flags().BoolVar(&cleanupKeepVols, "keep-volumes", false, "Preserve workspace volumes")
	cleanupCmd.Flags().StringVar(&cleanupRungvx, "rungvx", "", "Explicit rungvx binary path")

	var (
		pfRungvx string
		pfCtrl   string
		pfPorts  []string
	)
	portForwardCmd := &cobra.Command{
		Use:    "port-forward",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.runWorkerPortForward(cmd.Context(), pfRungvx, pfCtrl, pfPorts)
		},
	}
	portForwardCmd.Flags().StringVar(&pfRungvx, "rungvx", "", "Explicit rungvx binary path")
	portForwardCmd.Flags().StringVar(&pfCtrl, "ctrl", "", "Path to workspace ctrl.sock (required)")
	portForwardCmd.Flags().StringArrayVar(&pfPorts, "port", nil, "Loopback port-forward spec (<remotePort>:<guestPort> or 127.0.0.1:<remotePort>:<guestPort>, repeatable)")

	workerCmd.AddCommand(
		runCmd,
		bridgeCmd,
		ctlCmd,
		preflightCmd,
		prepareDirCmd,
		metaGetCmd,
		metaTombstoneCmd,
		upgradeRootCmd,
		compactCmd,
		cleanupCmd,
		portForwardCmd,
	)
	return workerCmd
}

func (a *appContext) runWorkerPortForward(ctx context.Context, explicitRungvx, ctrlSock string, rawPorts []string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	ctrl := strings.TrimSpace(ctrlSock)
	if ctrl == "" {
		return errors.New("worker port-forward: --ctrl is required")
	}
	if len(rawPorts) == 0 {
		return errors.New("worker port-forward: at least one --port is required")
	}

	probePorts := make([]int, 0, len(rawPorts))
	normalizedSpecs := make([]string, 0, len(rawPorts))
	for _, raw := range rawPorts {
		sp, err := ParsePortForwardSpec(raw)
		if err != nil {
			return fmt.Errorf("worker port-forward: %w", err)
		}
		if sp.BindAddr != "" && sp.BindAddr != "127.0.0.1" {
			return fmt.Errorf("worker port-forward: bind address %q must be 127.0.0.1", sp.BindAddr)
		}
		probePorts = append(probePorts, sp.LocalPort)
		normalizedSpecs = append(normalizedSpecs, fmt.Sprintf("127.0.0.1:%d:%d", sp.LocalPort, sp.GuestPort))
	}

	rungvxBin, err := a.findRungvx(strings.TrimSpace(explicitRungvx))
	if err != nil {
		return fmt.Errorf("worker port-forward: locate rungvx: %w", err)
	}
	pfArgs, err := runtime.BuildPortForwardArgs(ctrl, normalizedSpecs)
	if err != nil {
		return fmt.Errorf("worker port-forward: %w", err)
	}

	// New clients request all ephemeral bindings and consume rungvx's
	// complete endpoint array. Older clients expect a single ready flag.
	if probePorts[0] == 0 {
		ctx, cancel := context.WithCancel(ctx)
		defer cancel()
		go func() {
			_, _ = io.Copy(io.Discard, a.stdin)
			cancel()
		}()
		return a.execLocal(ctx, rungvxBin, append([]string{pfArgs[0], "--format=json"}, pfArgs[1:]...), nil, a.stdout, a.stderr)
	}
	proc := exec.Command(rungvxBin, pfArgs...)
	proc.Stdin = nil
	proc.Stdout = io.Discard
	proc.Stderr = a.stderr
	if err := proc.Start(); err != nil {
		return fmt.Errorf("worker port-forward: start rungvx: %w", err)
	}

	exitCh := make(chan error, 1)
	go func() {
		exitCh <- proc.Wait()
	}()

	killAndReap := func() {
		if proc.Process != nil {
			_ = proc.Process.Kill()
		}
		select {
		case <-exitCh:
		case <-time.After(2 * time.Second):
		}
	}

	// Poll TCP connectivity on every forwarded loopback port before emitting readiness.
	readyDeadline := time.Now().Add(5 * time.Second)
	for {
		allReady := true
		for _, port := range probePorts {
			conn, derr := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 150*time.Millisecond)
			if derr != nil {
				allReady = false
				break
			}
			_ = conn.Close()
		}
		if allReady {
			break
		}

		select {
		case err := <-exitCh:
			if err != nil {
				return fmt.Errorf("worker port-forward: rungvx exited before listeners became ready: %w", err)
			}
			return errors.New("worker port-forward: rungvx exited before listeners became ready")
		case <-ctx.Done():
			killAndReap()
			return ctx.Err()
		default:
		}

		if time.Now().After(readyDeadline) {
			killAndReap()
			return errors.New("worker port-forward: timed out waiting for rungvx port-forward listeners")
		}
		timer := time.NewTimer(50 * time.Millisecond)
		select {
		case err := <-exitCh:
			timer.Stop()
			if err != nil {
				return fmt.Errorf("worker port-forward: rungvx exited before listeners became ready: %w", err)
			}
			return errors.New("worker port-forward: rungvx exited before listeners became ready")
		case <-ctx.Done():
			timer.Stop()
			killAndReap()
			return ctx.Err()
		case <-timer.C:
		}
	}

	if _, err := fmt.Fprintln(a.stdout, `{"ready":true}`); err != nil {
		killAndReap()
		return fmt.Errorf("worker port-forward: write readiness: %w", err)
	}

	stdinEOF := make(chan struct{})
	go func() {
		_, _ = io.Copy(io.Discard, a.stdin)
		close(stdinEOF)
	}()

	select {
	case <-stdinEOF:
		killAndReap()
		return nil
	case <-ctx.Done():
		killAndReap()
		return nil
	case err := <-exitCh:
		return err
	}
}
