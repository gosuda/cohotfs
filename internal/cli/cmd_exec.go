package cli

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path"
	"path/filepath"
	"strings"

	"github.com/gosuda/cohotfs/internal/runtime"
	"github.com/gosuda/cohotfs/internal/store"
	"github.com/gosuda/cohotfs/internal/worker"
	"github.com/spf13/cobra"
)

// BuildWorkspaceExecArgs constructs the `rungvx exec` argument list for a
// workspace. It always executes as user "dev" (preserving supplementary groups).
// `rungvx exec` inherits the container's initial ENV configured by `rungvx run
// --env-file <rt>/env`, so `--env-file` is never passed to `rungvx exec`.
func BuildWorkspaceExecArgs(_ store.WorkspaceMeta, rtDir, workdir string, interactive, tty, isRemote bool, cmd []string) ([]string, error) {
	if strings.TrimSpace(rtDir) == "" {
		return nil, errors.New("workspace runtime_dir is empty")
	}
	ctrlSock := joinNodePath(rtDir, "ctrl.sock", isRemote)
	return runtime.BuildExecArgs(ctrlSock, "dev", workdir, interactive, tty, cmd)
}

func joinNodePath(dir, elem string, isRemote bool) string {
	if isRemote {
		return path.Join(dir, elem)
	}
	return filepath.Join(dir, elem)
}

func (a *appContext) newShellCmd() *cobra.Command {
	var workdir string
	cmd := &cobra.Command{
		Use:   "shell <name>",
		Short: "Open an interactive shell inside a running workspace",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return a.runWorkspaceExec(cmd.Context(), args[0], workdir, []string{"/bin/bash", "-l"})
		},
	}
	cmd.Flags().StringVarP(&workdir, "workdir", "w", "/workspace", "Working directory inside the workspace")
	return cmd
}

func (a *appContext) newExecCmd() *cobra.Command {
	var workdir string
	cmd := &cobra.Command{
		Use:   "exec [-w dir] <name> [--] <cmd...>",
		Short: "Execute a command inside a running workspace",
		Args:  cobra.MinimumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			wsRef := args[0]
			rest := args[1:]
			// Because SetInterspersed(false) stops pflag at the first positional
			// arg (<name>), handle an optional post-name "-w <dir>" and/or "--"
			// separator cleanly while still allowing `cohotfs exec ws ls -la`.
			if cmd.ArgsLenAtDash() < 0 {
				if workdir == "" && len(rest) >= 1 && rest[0] != "--" {
					if rest[0] == "-w" || rest[0] == "--workdir" {
						if len(rest) < 3 {
							return errors.New("flag -w/--workdir requires a directory and command")
						}
						workdir = rest[1]
						rest = rest[2:]
					} else if v, ok := strings.CutPrefix(rest[0], "--workdir="); ok {
						workdir = v
						rest = rest[1:]
					} else if v, ok := strings.CutPrefix(rest[0], "-w="); ok {
						workdir = v
						rest = rest[1:]
					}
				}
				if len(rest) >= 1 && rest[0] == "--" {
					rest = rest[1:]
				}
			}
			if len(rest) == 0 {
				return errors.New("exec command is required")
			}
			return a.runWorkspaceExec(cmd.Context(), wsRef, workdir, rest)
		},
	}
	cmd.Flags().SetInterspersed(false)
	cmd.Flags().StringVarP(&workdir, "workdir", "w", "", "Working directory inside the workspace")
	return cmd
}

func (a *appContext) runWorkspaceExec(ctx context.Context, wsRef, workdir string, guestCmd []string) error {
	paths, err := a.resolvePaths()
	if err != nil {
		return err
	}
	entry, tc, isRemote, err := a.resolveWorkspace(paths, wsRef)
	if err != nil {
		return err
	}

	nodeMeta, err := a.fetchWorkspaceMeta(ctx, paths, isRemote, tc, entry.WSID, true)
	if err != nil {
		return fmt.Errorf("inspect workspace %s: %w", entry.Name, err)
	}
	if !nodeMeta.WorkerAlive || nodeMeta.Status == nil || nodeMeta.Status.Phase != worker.PhaseRunning {
		state := nodeMeta.Meta.State
		if nodeMeta.Status != nil && nodeMeta.Status.Phase != "" {
			state = store.WorkspaceState(nodeMeta.Status.Phase)
		}
		return fmt.Errorf("workspace %q is not running (state: %s)", entry.Name, state)
	}

	meta := nodeMeta.Meta
	meta.Detached = meta.Detached || nodeMeta.Status.Detached || meta.NetworkCut || nodeMeta.Status.NetworkCut
	meta.NetworkCut = meta.NetworkCut || nodeMeta.Status.NetworkCut

	isTTY := a.isTTY(a.stdin) && a.isTTY(a.stdout)
	execArgs, err := BuildWorkspaceExecArgs(meta, meta.RuntimeDir, workdir, true, isTTY, isRemote, guestCmd)
	if err != nil {
		return err
	}

	if !isRemote {
		rungvxBin, err := a.findRungvx(tc.RungvxBin)
		if err != nil {
			return fmt.Errorf("locate rungvx: %w", err)
		}
		return a.execLocal(ctx, rungvxBin, execArgs, a.stdin, a.stdout, a.stderr)
	}

	remoteRungvx, err := resolveRemoteRungvxExecBin(tc)
	if err != nil {
		return err
	}
	remoteCmd := append([]string{remoteRungvx}, execArgs...)
	if err := a.ssh.ExecRemoteInteractiveOrPipe(ctx, tc, paths, isTTY, remoteCmd, a.stdin, a.stdout, a.stderr); err != nil {
		return wrapSubprocessExitError(err)
	}
	return nil
}

func (a *appContext) newPortForwardCmd() *cobra.Command {
	var jsonOutput bool
	cmd := &cobra.Command{
		Use:   "port-forward <name> <spec...>",
		Short: "Forward one or more local TCP ports to a running workspace",
		Args:  cobra.MinimumNArgs(2),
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

			rawSpecs := args[1:]
			dynamic := false
			parsedSpecs := make([]PortForwardSpec, 0, len(rawSpecs))
			localSpecs := make([]string, 0, len(rawSpecs))
			for _, raw := range rawSpecs {
				sp, perr := ParsePortForwardSpec(raw)
				if perr != nil {
					return perr
				}
				parsedSpecs = append(parsedSpecs, sp)
				dynamic = dynamic || sp.LocalPort == 0
				localSpecs = append(localSpecs, sp.LocalSpec())
			}

			nodeMeta, err := a.fetchWorkspaceMeta(ctx, paths, isRemote, tc, entry.WSID, true)
			if err != nil {
				return fmt.Errorf("inspect workspace %s: %w", entry.Name, err)
			}
			if !nodeMeta.WorkerAlive || nodeMeta.Status == nil || nodeMeta.Status.Phase != worker.PhaseRunning {
				return fmt.Errorf("workspace %q is not running", entry.Name)
			}

			if !isRemote {
				rungvxBin, err := a.findRungvx(tc.RungvxBin)
				if err != nil {
					return fmt.Errorf("locate rungvx: %w", err)
				}
				ctrlSock := filepath.Join(nodeMeta.Meta.RuntimeDir, "ctrl.sock")
				pfArgs, err := runtime.BuildPortForwardArgs(ctrlSock, localSpecs)
				if err != nil {
					return err
				}
				if jsonOutput {
					return a.forwardBindings(ctx, parsedSpecs, true, nil, func(ctx context.Context) *exec.Cmd {
						return exec.CommandContext(ctx, rungvxBin, append([]string{pfArgs[0], "--format=json"}, pfArgs[1:]...)...)
					})
				}
				return a.execLocal(ctx, rungvxBin, pfArgs, nil, a.stdout, a.stderr)
			}

			if dynamic || jsonOutput {
				mappings := make([]PortForwardMapping, len(parsedSpecs))
				for i, sp := range parsedSpecs {
					mappings[i].Spec = sp
				}
				args, err := BuildRemotePortForwardHelperSSHArgs(tc, path.Join(nodeMeta.Meta.RuntimeDir, "ctrl.sock"), mappings)
				if err != nil {
					return err
				}
				return a.forwardBindings(ctx, parsedSpecs, jsonOutput, &tc, func(ctx context.Context) *exec.Cmd {
					return a.ssh.command(ctx, args)
				})
			}
			return a.ssh.RemotePortForward(ctx, tc, paths, entry.WSID, nodeMeta.Meta.RuntimeDir, parsedSpecs, a.stdout, a.stderr)
		},
	}
	cmd.Flags().BoolVar(&jsonOutput, "json", false, "Print one JSON endpoint per mapping after all listeners bind (use 0:guest for an ephemeral port)")
	return cmd
}
