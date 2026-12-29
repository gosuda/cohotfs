package runtime

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"golang.org/x/mod/semver"
)

// MinRungvxVersion is the minimum compatible rungvx release version required
// by cohotfs v2 (includes Linux MFD_CLOEXEC and L3 packet-link fixes).
const MinRungvxVersion = "v0.44.10022026122600"

// ParseRungvxVersion parses the version token from the first non-empty line of
// `rungvx version` output (expected format: "rungvx <version>").
// It accepts valid semver tags and "(devel)".
func ParseRungvxVersion(output string) (string, error) {
	for _, rawLine := range strings.Split(output, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "rungvx" {
			return "", fmt.Errorf("unexpected rungvx version line %q", line)
		}
		ver := strings.TrimSpace(fields[1])
		if ver == "(devel)" {
			return ver, nil
		}
		if ver == "" || ver == "(unknown)" || !semver.IsValid(ver) {
			return "", fmt.Errorf("invalid rungvx version %q", ver)
		}
		return ver, nil
	}
	return "", errors.New("empty rungvx version output")
}

// CheckVersion verifies that ver satisfies MinRungvxVersion using arbitrary-
// precision semver comparison (required for 14-digit patch numbers).
// Development builds ("(devel)") are accepted only when allowDev is true.
func CheckVersion(ver string, allowDev bool) error {
	v := strings.TrimSpace(ver)
	if v == "(devel)" {
		if allowDev {
			return nil
		}
		return errors.New("rungvx development build (devel) rejected: pass --allow-dev-runtime to allow untagged builds")
	}
	if !semver.IsValid(v) {
		return fmt.Errorf("invalid rungvx version %q", ver)
	}
	if semver.Compare(v, MinRungvxVersion) < 0 {
		return fmt.Errorf("rungvx version %s is older than minimum required %s", v, MinRungvxVersion)
	}
	return nil
}

// ProbeRungvx executes `<bin> version`, parses the reported version, and
// checks it against MinRungvxVersion.
func ProbeRungvx(ctx context.Context, bin string, allowDev bool) (string, error) {
	binPath := strings.TrimSpace(bin)
	if binPath == "" {
		return "", errors.New("rungvx binary path is empty")
	}
	cmd := exec.CommandContext(ctx, binPath, "version")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		errText := strings.TrimSpace(stderr.String())
		if errText != "" {
			return "", fmt.Errorf("probe rungvx version (%s): %w: %s", binPath, err, errText)
		}
		return "", fmt.Errorf("probe rungvx version (%s): %w", binPath, err)
	}
	ver, err := ParseRungvxVersion(stdout.String())
	if err != nil {
		return "", fmt.Errorf("parse rungvx version (%s): %w", binPath, err)
	}
	if err := CheckVersion(ver, allowDev); err != nil {
		return "", err
	}
	return ver, nil
}

// FindRungvx locates the rungvx executable. When explicit is non-empty, it
// validates that explicit path (expanding a leading "~/" if present) or looks
// it up in PATH. When explicit is empty, it checks PATH first and then falls
// back to standard per-user install locations.
func FindRungvx(explicit string) (string, error) {
	if trimmed := strings.TrimSpace(explicit); trimmed != "" {
		expanded, err := expandHomePath(trimmed)
		if err != nil {
			return "", err
		}
		if hasPathSeparator(expanded) || filepath.IsAbs(expanded) {
			if err := verifyExecutableFile(expanded); err != nil {
				return "", fmt.Errorf("rungvx binary %q: %w", expanded, err)
			}
			return expanded, nil
		}
		p, err := exec.LookPath(expanded)
		if err != nil {
			return "", fmt.Errorf("rungvx binary %q not found in PATH: %w", expanded, err)
		}
		return p, nil
	}

	if p, err := exec.LookPath("rungvx"); err == nil {
		return p, nil
	}

	for _, candidate := range defaultRungvxCandidates() {
		if candidate == "" {
			continue
		}
		if err := verifyExecutableFile(candidate); err == nil {
			return candidate, nil
		}
	}

	return "", fmt.Errorf("rungvx binary not found in PATH or default install directories: %w", exec.ErrNotFound)
}

func expandHomePath(p string) (string, error) {
	if p != "~" && !strings.HasPrefix(p, "~/") && !strings.HasPrefix(p, `~\`) {
		return p, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory for %q: %w", p, err)
	}
	if p == "~" {
		return home, nil
	}
	return filepath.Join(home, p[2:]), nil
}

func hasPathSeparator(p string) bool {
	return strings.ContainsRune(p, '/') || strings.ContainsRune(p, os.PathSeparator)
}

func verifyExecutableFile(p string) error {
	info, err := os.Stat(p)
	if err != nil {
		return err
	}
	if info.IsDir() {
		return errors.New("path is a directory")
	}
	if runtime.GOOS != "windows" && info.Mode()&0o111 == 0 {
		return errors.New("file is not executable")
	}
	return nil
}

func defaultRungvxCandidates() []string {
	binName := "rungvx"
	if runtime.GOOS == "windows" {
		binName = "rungvx.exe"
	}
	var candidates []string
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidates = append(candidates, filepath.Join(home, ".local", "bin", binName))
	}
	if runtime.GOOS == "windows" {
		if localAppData := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); localAppData != "" {
			candidates = append(candidates, filepath.Join(localAppData, "cohotfs", "bin", binName))
		}
	}
	return candidates
}
