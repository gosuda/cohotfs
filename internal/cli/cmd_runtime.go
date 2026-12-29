package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"text/tabwriter"

	"github.com/gosuda/cohotfs/internal/runtime"
	"github.com/spf13/cobra"
)

// RuntimeCheckResult captures local or remote rungvx binary compatibility and
// host preflight status.
type RuntimeCheckResult struct {
	RungvxPath      string                 `json:"rungvx_path,omitempty"`
	RungvxVersion   string                 `json:"rungvx_version,omitempty"`
	MinVersion      string                 `json:"min_version"`
	AllowDevRuntime bool                   `json:"allow_dev_runtime"`
	OK              bool                   `json:"ok"`
	Error           string                 `json:"error,omitempty"`
	Preflight       runtime.PreflightCheck `json:"preflight"`
}

func (a *appContext) newRuntimeCmd() *cobra.Command {
	rtCmd := &cobra.Command{
		Use:   "runtime",
		Short: "Install, upgrade, and verify the rungvx sandbox runtime",
	}

	var (
		installVersion string
		installDest    string
	)
	installCmd := &cobra.Command{
		Use:   "install",
		Short: "Download, verify (SHA-256 + SLSA v1), and install rungvx",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			tag, err := a.installRungvx(cmd.Context(), runtime.InstallOptions{
				Version:  strings.TrimSpace(installVersion),
				DestPath: strings.TrimSpace(installDest),
			})
			if err != nil {
				return err
			}
			if strings.TrimSpace(installDest) != "" {
				_, _ = fmt.Fprintf(a.stdout, "Installed rungvx %s to %s\n", tag, strings.TrimSpace(installDest))
			} else {
				_, _ = fmt.Fprintf(a.stdout, "Installed rungvx %s\n", tag)
			}
			return nil
		},
	}
	installCmd.Flags().StringVar(&installVersion, "version", "", "Release tag to install (default: latest compatible release)")
	installCmd.Flags().StringVar(&installDest, "dest", "", "Destination path for rungvx binary (default: ~/.local/bin/rungvx)")

	var upgradeDest string
	upgradeCmd := &cobra.Command{
		Use:   "upgrade",
		Short: "Upgrade rungvx to the latest verified release (blocks downgrades)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			tag, err := a.installRungvx(cmd.Context(), runtime.InstallOptions{
				Version:  "latest",
				DestPath: strings.TrimSpace(upgradeDest),
			})
			if err != nil {
				return err
			}
			if strings.TrimSpace(upgradeDest) != "" {
				_, _ = fmt.Fprintf(a.stdout, "Upgraded rungvx to %s at %s\n", tag, strings.TrimSpace(upgradeDest))
			} else {
				_, _ = fmt.Fprintf(a.stdout, "Upgraded rungvx to %s\n", tag)
			}
			return nil
		},
	}
	upgradeCmd.Flags().StringVar(&upgradeDest, "dest", "", "Destination path for rungvx binary (default: ~/.local/bin/rungvx)")

	var (
		checkRungvx string
		allowDevRT  bool
		checkJSON   bool
	)
	checkCmd := &cobra.Command{
		Use:   "check",
		Short: "Verify installed rungvx version and host runtime preflight status",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			res := a.runLocalRuntimeCheck(cmd.Context(), checkRungvx, allowDevRT)
			if checkJSON {
				if err := writeIndentedJSON(a.stdout, res); err != nil {
					return err
				}
				if !res.OK {
					return errors.New(res.Error)
				}
				return nil
			}

			tw := tabwriter.NewWriter(a.stdout, 0, 0, 2, ' ', 0)
			_, _ = fmt.Fprintf(tw, "RUNGVX_PATH:\t%s\n", fallbackDash(res.RungvxPath))
			_, _ = fmt.Fprintf(tw, "RUNGVX_VERSION:\t%s\n", fallbackDash(res.RungvxVersion))
			_, _ = fmt.Fprintf(tw, "MIN_VERSION:\t%s\n", res.MinVersion)
			_, _ = fmt.Fprintf(tw, "STATUS:\t%s\n", boolStatus(res.OK))
			if res.Preflight.SystemdAvailable || res.Preflight.Linger != "" {
				_, _ = fmt.Fprintf(tw, "SYSTEMD_USER:\t%t\n", res.Preflight.SystemdAvailable)
				_, _ = fmt.Fprintf(tw, "LINGER:\t%s\n", fallbackDash(res.Preflight.Linger))
				_, _ = fmt.Fprintf(tw, "LANDLOCK:\t%t\n", res.Preflight.LandlockAvailable)
				_, _ = fmt.Fprintf(tw, "PTRACE_SCOPE:\t%d\n", res.Preflight.PtraceScope)
				_, _ = fmt.Fprintf(tw, "APPARMOR:\t%t\n", res.Preflight.AppArmorEnabled)
			}
			_ = tw.Flush()

			for _, w := range res.Preflight.Warnings {
				_, _ = fmt.Fprintf(a.stderr, "WARNING: %s\n", w)
			}
			for _, e := range res.Preflight.Errors {
				_, _ = fmt.Fprintf(a.stderr, "PREFLIGHT ERROR: %s\n", e)
			}
			if !res.OK {
				return errors.New(res.Error)
			}
			return nil
		},
	}
	checkCmd.Flags().StringVar(&checkRungvx, "rungvx", "", "Explicit path to rungvx binary")
	checkCmd.Flags().BoolVar(&allowDevRT, "allow-dev-runtime", false, "Allow untagged (devel) rungvx builds")
	checkCmd.Flags().BoolVar(&checkJSON, "json", false, "Output check result as JSON")

	rtCmd.AddCommand(installCmd, upgradeCmd, checkCmd)
	return rtCmd
}

func (a *appContext) runLocalRuntimeCheck(ctx context.Context, explicitBin string, allowDev bool) RuntimeCheckResult {
	res := RuntimeCheckResult{
		MinVersion:      runtime.MinRungvxVersion,
		AllowDevRuntime: allowDev,
		Preflight:       a.preflight(ctx),
	}

	binPath, err := a.findRungvx(explicitBin)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.RungvxPath = binPath

	ver, err := a.probeRungvx(ctx, binPath, allowDev)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.RungvxVersion = ver
	res.OK = true
	return res
}

func fallbackDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func boolStatus(ok bool) string {
	if ok {
		return "ok"
	}
	return "failed"
}
