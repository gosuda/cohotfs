package shim

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
)

const (
	// DefaultProfileCAPath is the read-only bind-mount path for the profile
	// root CA certificate inside a broker-mode container.
	DefaultProfileCAPath = "/run/cohotfs/profile-ca.crt"

	// DefaultSystemCABundlePath is the container image's system CA bundle path.
	DefaultSystemCABundlePath = "/etc/ssl/certs/ca-certificates.crt"

	// DefaultResolvConfPath is the guest DNS resolver configuration path.
	DefaultResolvConfPath = "/etc/resolv.conf"

	// DefaultRuntimeRunDir is the tmpfs runtime directory inside the container.
	DefaultRuntimeRunDir = "/run/cohotfs"

	// DefaultHomeMountPath is the persistent home volume mountpoint.
	DefaultHomeMountPath = "/home/dev"

	// DefaultWorkMountPath is the persistent workspace volume mountpoint.
	DefaultWorkMountPath = "/workspace"

	// DefaultDevUID is the UID of the default container user (dev).
	DefaultDevUID = 1000

	// DefaultDevGID is the GID of the default container user (dev).
	DefaultDevGID = 1000

	// BrokerResolvConfContent is the forced /etc/resolv.conf content pointing
	// at the worker's authoritative synthetic VIP DNS resolver.
	BrokerResolvConfContent = "nameserver 10.0.2.3\n"

	// MaxProfileCABytes bounds /run/cohotfs/profile-ca.crt reads to 1 MiB.
	MaxProfileCABytes int64 = 1 << 20

	// MaxSystemCABundleBytes bounds system CA bundle reads to 16 MiB.
	MaxSystemCABundleBytes int64 = 16 << 20

	// MaxReadyMarkerBytes caps the single-line stdout JSON readiness marker.
	MaxReadyMarkerBytes = 4096
)

// InitOptions configures the PID 1 cohotfs-shim init lifecycle. Zero-valued
// fields fall back to the container runtime defaults.
type InitOptions struct {
	BootJSONPath       string
	ProfileCAPath      string
	SystemCABundlePath string
	ResolvConfPath     string
	RuntimeRunDir      string
	HomeMountPath      string
	WorkMountPath      string
	DevUID             int
	DevGID             int
	Stdout             io.Writer
	SkipChown          bool
	ChownFunc          func(path string, uid, gid int) error
	ExitSignalCh       <-chan os.Signal
}

// DefaultInitOptions returns InitOptions populated with standard guest
// container paths and defaults.
func DefaultInitOptions() InitOptions {
	return InitOptions{
		BootJSONPath:       DefaultBootJSONPath,
		ProfileCAPath:      DefaultProfileCAPath,
		SystemCABundlePath: DefaultSystemCABundlePath,
		ResolvConfPath:     DefaultResolvConfPath,
		RuntimeRunDir:      DefaultRuntimeRunDir,
		HomeMountPath:      DefaultHomeMountPath,
		WorkMountPath:      DefaultWorkMountPath,
		DevUID:             DefaultDevUID,
		DevGID:             DefaultDevGID,
		Stdout:             os.Stdout,
	}
}

func (o InitOptions) withDefaults() (InitOptions, error) {
	if o.BootJSONPath == "" {
		o.BootJSONPath = DefaultBootJSONPath
	}
	if o.ProfileCAPath == "" {
		o.ProfileCAPath = DefaultProfileCAPath
	}
	if o.SystemCABundlePath == "" {
		o.SystemCABundlePath = DefaultSystemCABundlePath
	}
	if o.ResolvConfPath == "" {
		o.ResolvConfPath = DefaultResolvConfPath
	}
	if o.RuntimeRunDir == "" {
		o.RuntimeRunDir = DefaultRuntimeRunDir
	}
	if o.HomeMountPath == "" {
		o.HomeMountPath = DefaultHomeMountPath
	}
	if o.WorkMountPath == "" {
		o.WorkMountPath = DefaultWorkMountPath
	}
	if o.DevUID < 0 || o.DevGID < 0 {
		return o, fmt.Errorf("invalid dev uid/gid (%d:%d)", o.DevUID, o.DevGID)
	}
	if o.DevUID == 0 {
		o.DevUID = DefaultDevUID
	}
	if o.DevGID == 0 {
		o.DevGID = DefaultDevGID
	}
	if o.Stdout == nil {
		o.Stdout = os.Stdout
	}
	return o, nil
}

// ReadyEvent is the single-line JSON readiness marker written to stdout once
// cohotfs-shim init completes container bootstrap.
type ReadyEvent struct {
	Event     string `json:"event"`
	BootNonce string `json:"boot_nonce"`
}

// RunInit executes the cohotfs-shim PID 1 bootstrap sequence, emits the
// single-line readiness JSON marker to opts.Stdout, and blocks until ctx is
// cancelled or a termination signal arrives.
func RunInit(ctx context.Context, opts InitOptions) error {
	opts, err := opts.withDefaults()
	if err != nil {
		return err
	}

	// Step 1: Start SIGCHLD zombie reaping and register shutdown signals early
	// so signals arriving during bootstrap are never missed.
	stopReaper := startReaper(ctx)
	defer stopReaper()

	sigCh := opts.ExitSignalCh
	if sigCh == nil {
		osSigCh := make(chan os.Signal, 2)
		signal.Notify(osSigCh, shutdownSignals()...)
		defer signal.Stop(osSigCh)
		sigCh = osSigCh
	}

	cfg, err := LoadBootConfig(opts.BootJSONPath)
	if err != nil {
		return err
	}
	if err := validateBootConfigForInit(cfg); err != nil {
		return err
	}

	// Step 2: Non-recursive chown on /home/dev and /workspace mountpoints only.
	if !opts.SkipChown {
		chownFn := opts.ChownFunc
		if chownFn == nil {
			chownFn = os.Lchown
		}
		for _, mountPath := range []string{opts.HomeMountPath, opts.WorkMountPath} {
			if err := chownMountpointNonRecursive(mountPath, opts.DevUID, opts.DevGID, chownFn); err != nil {
				return err
			}
		}
	}

	// Step 3: For broker mode with active L3 networking, forcibly overwrite
	// /etc/resolv.conf to point at the worker DNS resolver (10.0.2.3).
	if cfg.AuthMode == "broker" && !cfg.NetworkCut {
		if err := writeFileModeAtomic(opts.ResolvConfPath, []byte(BrokerResolvConfContent), 0o644, true, true); err != nil {
			return fmt.Errorf("write resolv.conf %q: %w", opts.ResolvConfPath, err)
		}
	}

	// Step 4 & 5: Only for active broker mode (broker && !detached), merge the
	// CA bundle and generate runtime client config files under RuntimeRunDir.
	// self, none, and detached:true skip step 4 completely.
	if cfg.AuthMode == "broker" && !cfg.Detached {
		if err := setupBrokerRuntimeFiles(cfg, opts); err != nil {
			return err
		}
	}

	// Step 6: Emit exact 1-line JSON readiness marker to stdout and wait for
	// shutdown.
	if err := emitReadyMarker(opts.Stdout, cfg.BootNonce); err != nil {
		return err
	}

	select {
	case <-ctx.Done():
	case <-sigCh:
	}

	forwardShutdownAndReap()
	return nil
}

func validateBootConfigForInit(cfg *BootConfig) error {
	switch cfg.AuthMode {
	case "broker", "self", "none":
	default:
		return fmt.Errorf("invalid boot config auth_mode %q", cfg.AuthMode)
	}
	if cfg.AuthMode == "broker" && cfg.NetworkCut && !cfg.Detached {
		return errors.New("invalid boot config: network_cut requires detached=true")
	}
	return nil
}

func chownMountpointNonRecursive(path string, uid, gid int, chownFn func(string, int, int) error) error {
	if path == "" {
		return nil
	}
	if err := verifyNoSymlinkParents(path); err != nil {
		return err
	}
	fi, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("lstat mountpoint %q: %w", path, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to chown symlink mountpoint %q", path)
	}
	if !fi.IsDir() {
		return fmt.Errorf("refusing to chown non-directory mountpoint %q", path)
	}
	if err := chownFn(path, uid, gid); err != nil {
		return fmt.Errorf("chown mountpoint %q to %d:%d: %w", path, uid, gid, err)
	}
	return nil
}

func setupBrokerRuntimeFiles(cfg *BootConfig, opts InitOptions) error {
	if err := ensureRealDir(opts.RuntimeRunDir, 0o755); err != nil {
		return fmt.Errorf("ensure runtime dir %q: %w", opts.RuntimeRunDir, err)
	}

	// 4a. Merge system CA bundle (optional) + profile CA (required, non-empty).
	caBundlePath := filepath.Join(opts.RuntimeRunDir, "ca-bundle.crt")
	if err := mergeCABundle(opts.SystemCABundlePath, opts.ProfileCAPath, caBundlePath); err != nil {
		return err
	}

	// 4b. Generate <RuntimeRunDir>/gh/hosts.yml (0644, dir 0755) for hosts with GHHost != "".
	ghYAML, hasGH, err := renderGHHostsYAML(cfg.Hosts)
	if err != nil {
		return err
	}
	if hasGH {
		ghDir := filepath.Join(opts.RuntimeRunDir, "gh")
		if err := ensureRealDir(ghDir, 0o755); err != nil {
			return fmt.Errorf("ensure gh config dir %q: %w", ghDir, err)
		}
		ghHostsPath := filepath.Join(ghDir, "hosts.yml")
		if err := writeFileModeAtomic(ghHostsPath, []byte(ghYAML), 0o644, false, false); err != nil {
			return fmt.Errorf("write gh hosts.yml %q: %w", ghHostsPath, err)
		}
	}

	// 4c. Generate <RuntimeRunDir>/npmrc (0644) for hosts with NPMRCRegistry != "".
	npmrcContent, hasNPM, err := renderNPMRC(cfg.Hosts)
	if err != nil {
		return err
	}
	if hasNPM {
		npmrcPath := filepath.Join(opts.RuntimeRunDir, "npmrc")
		if err := writeFileModeAtomic(npmrcPath, []byte(npmrcContent), 0o644, false, false); err != nil {
			return fmt.Errorf("write npmrc %q: %w", npmrcPath, err)
		}
	}

	// 4d. Generate <RuntimeRunDir>/apt-ca.conf (0644).
	aptContent, err := renderAPTCAConf(filepath.ToSlash(caBundlePath))
	if err != nil {
		return err
	}
	aptConfPath := filepath.Join(opts.RuntimeRunDir, "apt-ca.conf")
	if err := writeFileModeAtomic(aptConfPath, []byte(aptContent), 0o644, false, false); err != nil {
		return fmt.Errorf("write apt-ca.conf %q: %w", aptConfPath, err)
	}

	return nil
}

func mergeCABundle(systemCAPath, profileCAPath, dstPath string) error {
	var systemCA []byte
	if systemCAPath != "" {
		data, err := readFileBoundedAllowSymlink(systemCAPath, MaxSystemCABundleBytes)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("read system CA bundle %q: %w", systemCAPath, err)
			}
		} else {
			systemCA = data
		}
	}

	profileCA, err := readRegularFileBounded(profileCAPath, MaxProfileCABytes)
	if err != nil {
		return fmt.Errorf("read profile CA %q: %w", profileCAPath, err)
	}
	if len(bytes.TrimSpace(profileCA)) == 0 {
		return fmt.Errorf("profile CA %q is empty", profileCAPath)
	}

	var merged bytes.Buffer
	merged.Grow(len(systemCA) + len(profileCA) + 2)
	if len(systemCA) > 0 {
		merged.Write(systemCA)
		if systemCA[len(systemCA)-1] != '\n' {
			merged.WriteByte('\n')
		}
	}
	merged.Write(profileCA)
	if profileCA[len(profileCA)-1] != '\n' {
		merged.WriteByte('\n')
	}

	if err := writeFileModeAtomic(dstPath, merged.Bytes(), 0o644, false, false); err != nil {
		return fmt.Errorf("write merged CA bundle %q: %w", dstPath, err)
	}
	return nil
}

func renderGHHostsYAML(hosts []BootHostEntry) (string, bool, error) {
	var b strings.Builder
	seen := make(map[string]struct{})
	count := 0

	for _, h := range hosts {
		ghHost := strings.TrimSpace(h.GHHost)
		if ghHost == "" {
			continue
		}
		if err := validateGHHostKey(ghHost); err != nil {
			return "", false, err
		}
		if h.Placeholder == "" {
			return "", false, fmt.Errorf("host %q has gh_host %q without placeholder", h.Host, ghHost)
		}
		if hasLineControlChars(h.Placeholder) {
			return "", false, fmt.Errorf("host %q placeholder contains disallowed control characters", h.Host)
		}
		if hasLineControlChars(h.GHUser) {
			return "", false, fmt.Errorf("host %q gh_user contains disallowed control characters", h.Host)
		}
		if _, dup := seen[ghHost]; dup {
			continue
		}
		seen[ghHost] = struct{}{}

		// JSON double-quoted strings are valid YAML 1.2 keys and scalars,
		// preventing injection or type coercion for values such as "true",
		// "null", numeric strings, ": ", "#", or YAML aliases/anchors.
		quotedHost, err := marshalYAMLString(ghHost)
		if err != nil {
			return "", false, fmt.Errorf("marshal gh_host %q: %w", ghHost, err)
		}
		quotedToken, err := marshalYAMLString(h.Placeholder)
		if err != nil {
			return "", false, fmt.Errorf("marshal oauth_token for %q: %w", ghHost, err)
		}
		quotedProto, err := marshalYAMLString("https")
		if err != nil {
			return "", false, err
		}

		b.WriteString(quotedHost)
		b.WriteString(":\n")
		b.WriteString("    oauth_token: ")
		b.WriteString(quotedToken)
		b.WriteByte('\n')
		if h.GHUser != "" {
			quotedUser, err := marshalYAMLString(h.GHUser)
			if err != nil {
				return "", false, fmt.Errorf("marshal gh_user for %q: %w", ghHost, err)
			}
			b.WriteString("    user: ")
			b.WriteString(quotedUser)
			b.WriteByte('\n')
		}
		b.WriteString("    git_protocol: ")
		b.WriteString(quotedProto)
		b.WriteByte('\n')
		count++
	}

	return b.String(), count > 0, nil
}

func marshalYAMLString(s string) (string, error) {
	raw, err := json.Marshal(s)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

func validateGHHostKey(host string) error {
	if host == "" {
		return errors.New("gh_host must not be empty")
	}
	for i := 0; i < len(host); i++ {
		c := host[i]
		if c <= 0x20 || c == 0x7f || c == ':' || c == '/' || c == '\\' || c == '#' || c == '"' || c == '\'' {
			return fmt.Errorf("invalid gh_host %q", host)
		}
	}
	return nil
}

func renderNPMRC(hosts []BootHostEntry) (string, bool, error) {
	var b strings.Builder
	count := 0

	for _, h := range hosts {
		raw := strings.TrimSpace(h.NPMRCRegistry)
		if raw == "" {
			continue
		}
		if hasLineControlChars(raw) || strings.ContainsAny(raw, " \t") {
			return "", false, fmt.Errorf("invalid npmrc_registry %q for host %q", raw, h.Host)
		}
		if h.Placeholder == "" {
			return "", false, fmt.Errorf("host %q has npmrc_registry without placeholder", h.Host)
		}
		if hasLineControlChars(h.Placeholder) {
			return "", false, fmt.Errorf("host %q placeholder contains disallowed control characters", h.Host)
		}

		u, err := url.Parse(raw)
		if err != nil {
			return "", false, fmt.Errorf("parse npmrc_registry %q: %w", raw, err)
		}
		if !strings.EqualFold(u.Scheme, "https") {
			return "", false, fmt.Errorf("npmrc_registry %q must use https scheme", raw)
		}
		if u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return "", false, fmt.Errorf("invalid npmrc_registry URL %q", raw)
		}

		hostPart := strings.ToLower(u.Host)
		pathPart := strings.TrimRight(u.EscapedPath(), "/")
		// Emit ONLY scoped auth token line; never emit global registry=.
		b.WriteString("//")
		b.WriteString(hostPart)
		b.WriteString(pathPart)
		b.WriteString("/:_authToken=")
		b.WriteString(h.Placeholder)
		b.WriteByte('\n')
		count++
	}

	return b.String(), count > 0, nil
}

func renderAPTCAConf(caBundlePath string) (string, error) {
	if caBundlePath == "" {
		return "", errors.New("ca bundle path must not be empty")
	}
	if hasLineControlChars(caBundlePath) || strings.ContainsAny(caBundlePath, "\"\\;") {
		return "", fmt.Errorf("invalid ca bundle path for apt-ca.conf: %q", caBundlePath)
	}
	return fmt.Sprintf("Acquire::https::CaInfo \"%s\";\n", caBundlePath), nil
}

func emitReadyMarker(w io.Writer, bootNonce string) error {
	raw, err := json.Marshal(ReadyEvent{
		Event:     "ready",
		BootNonce: bootNonce,
	})
	if err != nil {
		return fmt.Errorf("marshal ready marker: %w", err)
	}
	raw = append(raw, '\n')
	if len(raw) > MaxReadyMarkerBytes {
		return fmt.Errorf("ready marker exceeds maximum size (%d > %d bytes)", len(raw), MaxReadyMarkerBytes)
	}
	if _, err := w.Write(raw); err != nil {
		return fmt.Errorf("write ready marker: %w", err)
	}
	if flusher, ok := w.(interface{ Flush() error }); ok {
		if err := flusher.Flush(); err != nil {
			return fmt.Errorf("flush ready marker: %w", err)
		}
	}
	return nil
}

// verifyNoSymlinkParents walks ancestor components from root down to
// filepath.Dir(targetPath) via os.Lstat and rejects any symlink or
// non-directory parent component.
func verifyNoSymlinkParents(targetPath string) error {
	if targetPath == "" {
		return errors.New("path must not be empty")
	}
	absPath, err := filepath.Abs(filepath.Clean(targetPath))
	if err != nil {
		return fmt.Errorf("resolve path %q: %w", targetPath, err)
	}
	parent := filepath.Dir(absPath)

	var chain []string
	cur := parent
	for {
		chain = append(chain, cur)
		next := filepath.Dir(cur)
		if next == cur {
			break
		}
		cur = next
	}

	for i := len(chain) - 1; i >= 0; i-- {
		p := chain[i]
		fi, err := os.Lstat(p)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return fmt.Errorf("lstat parent directory %q: %w", p, err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			if isAllowedSystemRootSymlink(p, fi) {
				continue
			}
			return fmt.Errorf("refusing symlink parent directory %q for %q", p, targetPath)
		}
		if !fi.IsDir() {
			return fmt.Errorf("parent path %q for %q is not a directory", p, targetPath)
		}
	}
	return nil
}

// ensureDirChainNoSymlinks walks from root down to dir, verifying every
// existing component is a real non-symlink directory and creating missing
// components one by one without traversing symlinks.
func ensureDirChainNoSymlinks(dir string, perm os.FileMode) error {
	if dir == "" {
		return errors.New("directory path must not be empty")
	}
	absDir, err := filepath.Abs(filepath.Clean(dir))
	if err != nil {
		return fmt.Errorf("resolve directory path %q: %w", dir, err)
	}

	var chain []string
	cur := absDir
	for {
		chain = append(chain, cur)
		next := filepath.Dir(cur)
		if next == cur {
			break
		}
		cur = next
	}

	for i := len(chain) - 1; i >= 0; i-- {
		p := chain[i]
		fi, err := os.Lstat(p)
		if err == nil {
			if fi.Mode()&os.ModeSymlink != 0 {
				if isAllowedSystemRootSymlink(p, fi) {
					continue
				}
				return fmt.Errorf("refusing symlink directory %q", p)
			}
			if !fi.IsDir() {
				return fmt.Errorf("path %q exists and is not a directory", p)
			}
			continue
		}
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("lstat directory %q: %w", p, err)
		}
		if mkErr := os.Mkdir(p, perm); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
			return fmt.Errorf("create directory %q: %w", p, mkErr)
		}
		if err := chmodRealDir(p, perm); err != nil {
			return err
		}
	}
	return nil
}

func ensureRealDir(dir string, perm os.FileMode) error {
	if err := ensureDirChainNoSymlinks(dir, perm); err != nil {
		return err
	}
	return chmodRealDir(filepath.Clean(dir), perm)
}

func writeFileModeAtomic(path string, data []byte, perm os.FileMode, allowDirectFallback bool, allowReplaceSymlink bool) error {
	if path == "" {
		return errors.New("write path must not be empty")
	}
	path = filepath.Clean(path)
	dir := filepath.Dir(path)
	if err := ensureDirChainNoSymlinks(dir, 0o755); err != nil {
		return err
	}

	if lfi, err := os.Lstat(path); err == nil {
		if lfi.Mode()&os.ModeSymlink != 0 {
			if !allowReplaceSymlink {
				return fmt.Errorf("refusing to write symlink target %q", path)
			}
			if err := os.Remove(path); err != nil {
				return fmt.Errorf("remove symlink %q: %w", path, err)
			}
		} else if lfi.IsDir() {
			return fmt.Errorf("refusing to overwrite directory %q", path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		if allowDirectFallback {
			return writeFileDirectNoFollow(path, data, perm)
		}
		return err
	}
	tmpName := tmp.Name()
	closed := false
	defer func() {
		if !closed {
			_ = tmp.Close()
		}
		if tmpName != "" {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		closed = true
		return err
	}
	closed = true

	if err := os.Rename(tmpName, path); err != nil {
		if allowDirectFallback {
			_ = os.Remove(tmpName)
			tmpName = ""
			return writeFileDirectNoFollow(path, data, perm)
		}
		return err
	}
	tmpName = ""
	return nil
}

func hasLineControlChars(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\n' || c == '\r' || c == 0 {
			return true
		}
	}
	return false
}
