package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/gosuda/cohotfs/internal/policy"
	"github.com/gosuda/cohotfs/internal/runtime"
	"github.com/gosuda/cohotfs/internal/store"
	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

// TargetDoctorResult holds diagnostics gathered by `cohotfs target doctor <name>`.
type TargetDoctorResult struct {
	Target         string                 `json:"target"`
	SSHHost        string                 `json:"ssh_host,omitempty"`
	Remote         bool                   `json:"remote"`
	CohotfsVersion string                 `json:"cohotfs_version,omitempty"`
	Runtime        RuntimeCheckResult     `json:"runtime"`
	Preflight      runtime.PreflightCheck `json:"preflight"`
	OK             bool                   `json:"ok"`
	Errors         []string               `json:"errors,omitempty"`
}

func (a *appContext) newTargetCmd() *cobra.Command {
	targetCmd := &cobra.Command{
		Use:   "target",
		Short: "Configure and inspect remote SSH execution targets",
	}

	var (
		cohotfsBin string
		rungvxBin  string
		dnsServers []string
		setDefault bool
		initDevRT  bool
	)
	initCmd := &cobra.Command{
		Use:   "init <name> <ssh_host>",
		Short: "Register a remote SSH target, ensure rungvx is installed, and verify readiness",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			name := strings.TrimSpace(args[0])
			if name == "local" {
				return errors.New("target name 'local' is reserved for the built-in local target")
			}
			if err := ValidateWorkspaceName(name); err != nil {
				return fmt.Errorf("invalid target name: %w", err)
			}

			sshHost, err := ValidateSSHHost(args[1])
			if err != nil {
				return err
			}

			cleanCohotfs := strings.TrimSpace(cohotfsBin)
			if cleanCohotfs != "" {
				cleanCohotfs, err = ValidateRemoteBinPath(cleanCohotfs)
				if err != nil {
					return fmt.Errorf("invalid --cohotfs-bin: %w", err)
				}
			}

			cleanRungvx := strings.TrimSpace(rungvxBin)
			if cleanRungvx != "" {
				cleanRungvx, err = ValidateRemoteBinPath(cleanRungvx)
				if err != nil {
					return fmt.Errorf("invalid --rungvx-bin: %w", err)
				}
			}

			normDNS := make([]string, 0, len(dnsServers))
			for _, rawDNS := range dnsServers {
				trimmed := strings.TrimSpace(rawDNS)
				if trimmed == "" {
					continue
				}
				addr, perr := netip.ParseAddr(trimmed)
				if perr != nil || addr.Zone() != "" {
					return fmt.Errorf("invalid --dns IP %q", rawDNS)
				}
				normDNS = append(normDNS, addr.String())
			}

			paths, err := a.resolvePaths()
			if err != nil {
				return err
			}

			tc := policy.TargetConfig{
				SSHHost:    sshHost,
				CohotfsBin: cleanCohotfs,
				RungvxBin:  cleanRungvx,
				DNSServers: normDNS,
			}

			// Step 1: Verify remote cohotfs is installed and reachable.
			verOut, err := a.ssh.RunRemoteCohotfs(ctx, tc, paths, "version")
			if err != nil {
				return fmt.Errorf("verify remote cohotfs on %s: %w", sshHost, err)
			}
			_, _ = fmt.Fprintf(a.stdout, "Remote cohotfs verified on %s: %s\n", sshHost, strings.TrimSpace(string(verOut)))

			// Step 2: Check remote rungvx; install via remote `cohotfs runtime install` if missing or incompatible.
			checkArgs := []string{"runtime", "check", "--json"}
			if cleanRungvx != "" {
				checkArgs = append(checkArgs, "--rungvx", cleanRungvx)
			}
			if initDevRT {
				checkArgs = append(checkArgs, "--allow-dev-runtime")
			}
			if _, checkErr := a.ssh.RunRemoteCohotfs(ctx, tc, paths, checkArgs...); checkErr != nil {
				_, _ = fmt.Fprintf(a.stdout, "Installing rungvx on remote target %s...\n", name)
				installArgs := []string{"runtime", "install"}
				if cleanRungvx != "" {
					installArgs = append(installArgs, "--dest", cleanRungvx)
				}
				instOut, ierr := a.ssh.RunRemoteCohotfs(ctx, tc, paths, installArgs...)
				if ierr != nil {
					return fmt.Errorf("install rungvx on remote target %s: %w", name, ierr)
				}
				if trimmed := strings.TrimSpace(string(instOut)); trimmed != "" {
					_, _ = fmt.Fprintln(a.stdout, trimmed)
				}
			}

			// Step 3: Persist targets.yaml atomically under targets.lock with 0600 permissions inside 0700 ConfigDir.
			targetsLock, err := store.AcquireFileLock(filepath.Join(paths.ConfigDir, "targets.lock"))
			if err != nil {
				return fmt.Errorf("acquire targets.yaml lock: %w", err)
			}
			targetsCfg, err := a.loadTargetsOptional(paths)
			if err != nil {
				_ = targetsLock.Release()
				return err
			}
			if targetsCfg.Targets == nil {
				targetsCfg.Targets = make(map[string]policy.TargetConfig)
			}
			if existing, ok := targetsCfg.Targets[name]; ok {
				tc.Defaults = existing.Defaults
			}
			targetsCfg.Targets[name] = tc
			if setDefault {
				targetsCfg.DefaultTarget = name
			} else if targetsCfg.DefaultTarget == "" {
				targetsCfg.DefaultTarget = "local"
			}

			encoded, err := yaml.Marshal(targetsCfg)
			if err != nil {
				_ = targetsLock.Release()
				return fmt.Errorf("encode targets.yaml: %w", err)
			}
			if _, err := policy.ParseTargets(encoded); err != nil {
				_ = targetsLock.Release()
				return fmt.Errorf("validate targets.yaml: %w", err)
			}
			if err := store.WriteFileAtomic(paths.TargetsPath(), encoded, 0o600); err != nil {
				_ = targetsLock.Release()
				return fmt.Errorf("write %s: %w", paths.TargetsPath(), err)
			}
			_ = targetsLock.Release()

			// Best-effort notify local broker so it immediately loads the new target.
			bc := a.brokerFactory(paths)
			reloadCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			_, _ = bc.Reload(reloadCtx)
			cancel()
			bc.Close()

			_, _ = fmt.Fprintf(a.stdout, "Registered target %q (%s) in %s\n", name, sshHost, paths.TargetsPath())

			// Step 4: Run target doctor to report host readiness.
			return a.runTargetDoctor(ctx, paths, name, initDevRT, false)
		},
	}
	initCmd.Flags().StringVar(&cohotfsBin, "cohotfs-bin", "", "Remote path to cohotfs binary (e.g. ~/.local/bin/cohotfs)")
	initCmd.Flags().StringVar(&rungvxBin, "rungvx-bin", "", "Remote path to rungvx binary (e.g. ~/.local/bin/rungvx)")
	initCmd.Flags().StringArrayVar(&dnsServers, "dns", nil, "Fallback upstream DNS server IP for the remote target (repeatable)")
	initCmd.Flags().BoolVar(&setDefault, "set-default", false, "Set this target as default_target in targets.yaml")
	initCmd.Flags().BoolVar(&initDevRT, "allow-dev-runtime", false, "Allow untagged (devel) rungvx builds during doctor check")

	var (
		doctorDevRT bool
		doctorJSON  bool
	)
	doctorCmd := &cobra.Command{
		Use:   "doctor <name>",
		Short: "Check SSH connectivity, rungvx compatibility, and Linux host preflight on a target",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			paths, err := a.resolvePaths()
			if err != nil {
				return err
			}
			return a.runTargetDoctor(cmd.Context(), paths, args[0], doctorDevRT, doctorJSON)
		},
	}
	doctorCmd.Flags().BoolVar(&doctorDevRT, "allow-dev-runtime", false, "Allow untagged (devel) rungvx builds")
	doctorCmd.Flags().BoolVar(&doctorJSON, "json", false, "Output doctor report as JSON")

	var lsJSON bool
	lsCmd := &cobra.Command{
		Use:     "ls",
		Aliases: []string{"list"},
		Short:   "List configured execution targets",
		Args:    cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			paths, err := a.resolvePaths()
			if err != nil {
				return err
			}
			cfg, err := a.loadTargetsOptional(paths)
			if err != nil {
				return err
			}
			defaultTarget := strings.TrimSpace(cfg.DefaultTarget)
			if defaultTarget == "" {
				defaultTarget = "local"
			}

			type targetRow struct {
				Name       string   `json:"name"`
				Default    bool     `json:"default"`
				SSHHost    string   `json:"ssh_host,omitempty"`
				CohotfsBin string   `json:"cohotfs_bin,omitempty"`
				RungvxBin  string   `json:"rungvx_bin,omitempty"`
				DNSServers []string `json:"dns_servers,omitempty"`
			}

			rows := []targetRow{
				{
					Name:    "local",
					Default: defaultTarget == "local",
				},
			}
			names := make([]string, 0, len(cfg.Targets))
			for k := range cfg.Targets {
				if k == "local" {
					continue
				}
				names = append(names, k)
			}
			slices.Sort(names)
			for _, name := range names {
				tc := cfg.Targets[name]
				rows = append(rows, targetRow{
					Name:       name,
					Default:    defaultTarget == name,
					SSHHost:    tc.SSHHost,
					CohotfsBin: tc.CohotfsBin,
					RungvxBin:  tc.RungvxBin,
					DNSServers: tc.DNSServers,
				})
			}

			if lsJSON {
				return writeIndentedJSON(a.stdout, rows)
			}
			tw := tabwriter.NewWriter(a.stdout, 0, 0, 2, ' ', 0)
			_, _ = fmt.Fprintln(tw, "NAME\tDEFAULT\tSSH_HOST\tCOHOTFS_BIN\tRUNGVX_BIN\tDNS")
			for _, r := range rows {
				defMark := ""
				if r.Default {
					defMark = "*"
				}
				dnsStr := strings.Join(r.DNSServers, ",")
				_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n",
					r.Name, defMark, fallbackDash(r.SSHHost), fallbackDash(r.CohotfsBin), fallbackDash(r.RungvxBin), fallbackDash(dnsStr),
				)
			}
			return tw.Flush()
		},
	}
	lsCmd.Flags().BoolVar(&lsJSON, "json", false, "Output target list as JSON")

	targetCmd.AddCommand(initCmd, doctorCmd, lsCmd)
	return targetCmd
}

func (a *appContext) runTargetDoctor(ctx context.Context, paths *store.Paths, targetRef string, allowDevRT, asJSON bool) error {
	targetName, tc, isRemote, err := a.resolveTargetConfig(paths, targetRef)
	if err != nil {
		return err
	}

	res := TargetDoctorResult{
		Target:  targetName,
		SSHHost: tc.SSHHost,
		Remote:  isRemote,
	}

	if !isRemote {
		res.CohotfsVersion = "cohotfs " + Version
		res.Runtime = a.runLocalRuntimeCheck(ctx, tc.RungvxBin, allowDevRT)
		res.Preflight = res.Runtime.Preflight
		if !res.Runtime.OK && res.Runtime.Error != "" {
			res.Errors = append(res.Errors, res.Runtime.Error)
		}
		res.Errors = append(res.Errors, res.Preflight.Errors...)
		res.OK = len(res.Errors) == 0
	} else {
		verOut, verr := a.ssh.RunRemoteCohotfs(ctx, tc, paths, "version")
		if verr != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("remote cohotfs version failed: %v", verr))
		} else {
			res.CohotfsVersion = strings.TrimSpace(string(verOut))
		}

		pf, perr := a.ssh.ProbeRemotePreflight(ctx, tc, paths)
		if perr != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("remote preflight failed: %v", perr))
		} else {
			res.Preflight = pf
			res.Errors = append(res.Errors, pf.Errors...)
		}

		checkArgs := []string{"runtime", "check", "--json"}
		remoteRungvx, rberr := resolveRemoteRungvxBin(tc.RungvxBin)
		if rberr != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("invalid remote rungvx_bin: %v", rberr))
		} else {
			if remoteRungvx != "" {
				checkArgs = append(checkArgs, "--rungvx", remoteRungvx)
			}
			if allowDevRT {
				checkArgs = append(checkArgs, "--allow-dev-runtime")
			}
			rtOut, rerr := a.ssh.RunRemoteCohotfs(ctx, tc, paths, checkArgs...)
			if len(bytes.TrimSpace(rtOut)) > 0 {
				_ = json.Unmarshal(bytes.TrimSpace(rtOut), &res.Runtime)
			}
			if rerr != nil {
				if res.Runtime.Error != "" {
					res.Errors = append(res.Errors, res.Runtime.Error)
				} else {
					res.Errors = append(res.Errors, fmt.Sprintf("remote runtime check failed: %v", rerr))
				}
			} else if !res.Runtime.OK && res.Runtime.Error != "" {
				res.Errors = append(res.Errors, res.Runtime.Error)
			}
		}

		res.OK = len(res.Errors) == 0
	}

	if asJSON {
		if err := writeIndentedJSON(a.stdout, res); err != nil {
			return err
		}
		if !res.OK {
			return errors.New(strings.Join(res.Errors, "; "))
		}
		return nil
	}

	tw := tabwriter.NewWriter(a.stdout, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintf(tw, "TARGET:\t%s\n", res.Target)
	if res.Remote {
		_, _ = fmt.Fprintf(tw, "SSH_HOST:\t%s\n", res.SSHHost)
	}
	_, _ = fmt.Fprintf(tw, "COHOTFS:\t%s\n", fallbackDash(res.CohotfsVersion))
	_, _ = fmt.Fprintf(tw, "RUNGVX:\t%s (%s)\n", fallbackDash(res.Runtime.RungvxVersion), fallbackDash(res.Runtime.RungvxPath))
	if res.Preflight.SystemdAvailable || res.Preflight.Linger != "" {
		_, _ = fmt.Fprintf(tw, "SYSTEMD_USER:\t%t\n", res.Preflight.SystemdAvailable)
		_, _ = fmt.Fprintf(tw, "LINGER:\t%s\n", fallbackDash(res.Preflight.Linger))
		if res.Preflight.DBUS_SESSION_BUS_ADDRESS != "" {
			_, _ = fmt.Fprintf(tw, "DBUS_SESSION_BUS:\t%s\n", res.Preflight.DBUS_SESSION_BUS_ADDRESS)
		} else if res.Preflight.SuggestedDBUSAddr != "" {
			_, _ = fmt.Fprintf(tw, "DBUS_SESSION_BUS:\tunset (auto: %s)\n", res.Preflight.SuggestedDBUSAddr)
		}
		_, _ = fmt.Fprintf(tw, "LANDLOCK:\t%t\n", res.Preflight.LandlockAvailable)
		_, _ = fmt.Fprintf(tw, "PTRACE_SCOPE:\t%d\n", res.Preflight.PtraceScope)
		_, _ = fmt.Fprintf(tw, "APPARMOR:\t%t\n", res.Preflight.AppArmorEnabled)
	}
	_, _ = fmt.Fprintf(tw, "STATUS:\t%s\n", boolStatus(res.OK))
	_ = tw.Flush()

	for _, w := range res.Preflight.Warnings {
		_, _ = fmt.Fprintf(a.stderr, "WARNING: %s\n", w)
	}
	for _, e := range res.Errors {
		_, _ = fmt.Fprintf(a.stderr, "ERROR: %s\n", e)
	}

	if !res.OK {
		return fmt.Errorf("target doctor failed for %s: %s", targetName, strings.Join(res.Errors, "; "))
	}
	return nil
}
