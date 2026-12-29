package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/gosuda/cohotfs/internal/broker"
	"github.com/gosuda/cohotfs/internal/policy"
	"github.com/gosuda/cohotfs/internal/store"
	"github.com/gosuda/cohotfs/internal/worker"
	"github.com/spf13/cobra"
)

func wrapSubprocessExitError(err error) error {
	if err == nil {
		return nil
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return &ExitError{Code: ee.ExitCode(), Err: err, Silent: true}
	}
	return err
}

func (a *appContext) newAuthCmd() *cobra.Command {
	authCmd := &cobra.Command{
		Use:   "auth",
		Short: "Manage workspace broker authentication state",
	}

	var cutNetwork bool
	detachCmd := &cobra.Command{
		Use:   "detach <name>",
		Short: "Irreversibly detach a broker workspace from the local credential broker",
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

			authMode := strings.TrimSpace(entry.AuthMode)
			if authMode == "" {
				if nodeMeta, ferr := a.fetchWorkspaceMeta(ctx, paths, isRemote, tc, entry.WSID, false); ferr == nil && nodeMeta != nil {
					authMode = strings.TrimSpace(nodeMeta.Meta.AuthMode)
				}
			}
			if authMode != "broker" {
				return fmt.Errorf("auth detach is only supported for broker workspaces (workspace %q uses auth_mode=%q)", entry.Name, authMode)
			}

			// Step 1: Irreversibly detach session on the local broker first.
			if _, err := a.ensureBroker(ctx, paths); err != nil {
				return fmt.Errorf("ensure local broker for detach: %w", err)
			}
			bc := a.brokerFactory(paths)
			defer bc.Close()

			brokerResp, err := bc.Detach(ctx, broker.DetachRequest{
				ProtoVersion: broker.ProtoVersion,
				WSID:         entry.WSID,
				CutNetwork:   cutNetwork,
			})
			if err != nil {
				return fmt.Errorf("detach broker session for %s: %w", entry.Name, err)
			}
			if !brokerResp.OK {
				return fmt.Errorf("broker refused detach for %s: %s", entry.Name, brokerResp.Error)
			}

			// Step 2-3: Propagate detach / cut-network to execution node worker
			// (or persist tombstone directly under .lock if the workspace is stopped).
			endpoint := "/detach"
			if cutNetwork {
				endpoint = "/cut-network"
			}

			if !isRemote {
				if err := a.applyLocalDetachOrCut(ctx, paths, entry.WSID, cutNetwork, endpoint); err != nil {
					return &ExitError{
						Code: 1,
						Err: fmt.Errorf(
							"local broker session detached, but workspace %q worker/metadata confirmation failed: %w; re-run '%s' to retry idempotently",
							entry.Name, err, detachRetryCmd(entry.Name, cutNetwork),
						),
					}
				}
			} else {
				if err := a.applyRemoteDetachOrCut(ctx, paths, tc, entry.WSID, cutNetwork, endpoint); err != nil {
					return &ExitError{
						Code: 1,
						Err: fmt.Errorf(
							"local broker session detached, but remote host %q could not confirm workspace %q: %w; re-run '%s' once connectivity is restored (operation is idempotent)",
							tc.SSHHost, entry.Name, err, detachRetryCmd(entry.Name, cutNetwork),
						),
					}
				}
			}

			if cutNetwork {
				_, _ = fmt.Fprintf(a.stdout, "Detached workspace %s (%s) and permanently cut guest network\n", entry.Name, entry.WSID)
			} else {
				_, _ = fmt.Fprintf(a.stdout, "Detached workspace %s (%s) from local broker\n", entry.Name, entry.WSID)
			}
			return nil
		},
	}

	detachCmd.Flags().BoolVar(&cutNetwork, "cut-network", false, "Also tear down the guest L3 network link permanently while keeping the sandbox inspectable")
	authCmd.AddCommand(detachCmd)
	return authCmd
}

func detachRetryCmd(name string, cutNetwork bool) string {
	if cutNetwork {
		return fmt.Sprintf("cohotfs auth detach %s --cut-network", name)
	}
	return fmt.Sprintf("cohotfs auth detach %s", name)
}

func isWorkerNotBootstrappedResp(status int, body []byte) bool {
	if status != http.StatusConflict {
		return false
	}
	var ctrlResp worker.ControlResponse
	if err := json.Unmarshal(body, &ctrlResp); err != nil {
		return false
	}
	return ctrlResp.Error == "not_bootstrapped"
}

func (a *appContext) applyLocalDetachOrCut(ctx context.Context, paths *store.Paths, wsID string, cutNetwork bool, endpoint string) error {
	metaPath := paths.WorkspaceMetaPath(wsID)
	rtDir := ""
	if meta, err := store.LoadWorkspaceMeta(metaPath); err == nil {
		if meta.AuthMode != "" && meta.AuthMode != "broker" {
			return fmt.Errorf("workspace %s uses auth_mode=%q (broker required)", wsID, meta.AuthMode)
		}
		rtDir = meta.RuntimeDir
	}

	if rtDir != "" {
		status, body, err := a.callWorker(
			ctx, paths, false, policy.TargetConfig{}, wsID, rtDir,
			http.MethodPost, endpoint,
			worker.ControlRequest{ProtoVersion: worker.ProtoVersion},
			15*time.Second,
		)
		if err == nil {
			if status == http.StatusOK {
				return nil
			}
			if isWorkerNotBootstrappedResp(status, body) {
				// Worker is in awaiting_bootstrap: fall through to persist
				// tombstone under .lock so handleBootstrap fails closed with 409.
				_, terr := a.writeLocalMetaTombstone(ctx, paths, wsID, cutNetwork)
				return terr
			}
			var ctrlResp worker.ControlResponse
			_ = json.Unmarshal(body, &ctrlResp)
			if ctrlResp.Error != "" {
				return fmt.Errorf("worker %s failed (HTTP %d): %s", endpoint, status, ctrlResp.Error)
			}
			return fmt.Errorf("worker %s failed (HTTP %d)", endpoint, status)
		}
	}

	// Worker is not running (or exited mid-call): persist tombstone directly under sidecar .lock.
	_, err := a.writeLocalMetaTombstone(ctx, paths, wsID, cutNetwork)
	return err
}

func (a *appContext) writeLocalMetaTombstone(ctx context.Context, paths *store.Paths, wsID string, cutNetwork bool) (*store.WorkspaceMeta, error) {
	if err := store.ValidateWSID(wsID); err != nil {
		return nil, err
	}
	lock, err := store.AcquireFileLock(paths.WorkspaceLockPath(wsID))
	if err != nil {
		return nil, fmt.Errorf("acquire workspace lock: %w", err)
	}
	defer func() { _ = lock.Release() }()

	metaPath := paths.WorkspaceMetaPath(wsID)
	meta, err := store.LoadWorkspaceMeta(metaPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			// Early detach while a newly spawned worker is still awaiting_bootstrap
			// before initial meta.json creation: write authoritative tombstones under .lock.
			tomb := store.WorkspaceMeta{
				WSID:       wsID,
				AuthMode:   "broker",
				State:      store.StateStopped,
				Detached:   true,
				NetworkCut: cutNetwork,
			}
			return store.SaveWorkspaceMetaLocked(lock, metaPath, tomb)
		}
		return nil, fmt.Errorf("load workspace meta.json: %w", err)
	}
	if meta.AuthMode != "broker" {
		return nil, fmt.Errorf("workspace %s uses auth_mode=%q (broker required)", wsID, meta.AuthMode)
	}

	// Re-probe worker under lock. If worker is dead, stopped/failed, or still
	// in awaiting_bootstrap, write tombstone directly under .lock so any racing
	// /bootstrap fails closed with 409 tombstone_conflict.
	st, alive := a.probeLocalWorkerStatus(ctx, paths, meta.RuntimeDir, wsID)
	if alive && st != nil && st.Phase != worker.PhaseAwaitingBootstrap {
		endpoint := "/detach"
		if cutNetwork {
			endpoint = "/cut-network"
		}
		// Release lock while calling worker (worker acquires .lock internally).
		_ = lock.Release()
		status, body, callErr := a.callWorker(
			ctx, paths, false, policy.TargetConfig{}, wsID, meta.RuntimeDir,
			http.MethodPost, endpoint,
			worker.ControlRequest{ProtoVersion: worker.ProtoVersion},
			15*time.Second,
		)
		if callErr == nil && status == http.StatusOK {
			return store.LoadWorkspaceMeta(metaPath)
		}
		if callErr == nil && !isWorkerNotBootstrappedResp(status, body) {
			return nil, fmt.Errorf("worker %s failed (HTTP %d): %s", endpoint, status, strings.TrimSpace(string(body)))
		}

		// Worker exited mid-call or reported 409 not_bootstrapped: re-acquire
		// sidecar .lock and persist tombstones directly.
		lock, err = store.AcquireFileLock(paths.WorkspaceLockPath(wsID))
		if err != nil {
			return nil, fmt.Errorf("re-acquire workspace lock: %w", err)
		}
		meta, err = store.LoadWorkspaceMeta(metaPath)
		if err != nil {
			return nil, fmt.Errorf("reload workspace meta.json: %w", err)
		}
		if meta.AuthMode != "broker" {
			return nil, fmt.Errorf("workspace %s uses auth_mode=%q (broker required)", wsID, meta.AuthMode)
		}
	}

	meta.Detached = true
	meta.SignCommits = false
	if cutNetwork {
		meta.NetworkCut = true
	}
	saved, err := store.SaveWorkspaceMetaLocked(lock, metaPath, *meta)
	if err != nil {
		return nil, fmt.Errorf("save tombstone to meta.json: %w", err)
	}
	if strings.TrimSpace(saved.RuntimeDir) != "" {
		_ = os.Remove(filepath.Join(saved.RuntimeDir, "env"))
	}
	return saved, nil
}

func (a *appContext) applyRemoteDetachOrCut(ctx context.Context, paths *store.Paths, tc policy.TargetConfig, wsID string, cutNetwork bool, endpoint string) error {
	// First attempt live worker detach / cut-network via worker ctl.
	status, body, err := a.callWorker(
		ctx, paths, true, tc, wsID, "",
		http.MethodPost, endpoint,
		worker.ControlRequest{ProtoVersion: worker.ProtoVersion},
		15*time.Second,
	)
	if err == nil {
		if status == http.StatusOK {
			return nil
		}
		if !isWorkerNotBootstrappedResp(status, body) {
			var ctrlResp worker.ControlResponse
			_ = json.Unmarshal(body, &ctrlResp)
			if ctrlResp.Error != "" {
				return fmt.Errorf("remote worker %s failed (HTTP %d): %s", endpoint, status, ctrlResp.Error)
			}
			return fmt.Errorf("remote worker %s failed (HTTP %d)", endpoint, status)
		}
	}

	// Worker may be stopped, exited mid-call, or awaiting_bootstrap on the
	// remote host: ask remote `worker meta-tombstone` to either forward to a
	// bootstrapped live worker or persist tombstones under remote .lock.
	subArgs := []string{"worker", "meta-tombstone", wsID}
	if cutNetwork {
		subArgs = append(subArgs, "--cut-network")
	}
	if _, merr := a.ssh.RunRemoteCohotfs(ctx, tc, paths, subArgs...); merr != nil {
		return merr
	}
	return nil
}
