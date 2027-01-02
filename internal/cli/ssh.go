package cli

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	goruntime "runtime"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/gosuda/cohotfs/internal/policy"
	"github.com/gosuda/cohotfs/internal/runtime"
	"github.com/gosuda/cohotfs/internal/store"
	"github.com/gosuda/cohotfs/internal/worker"
)

const (
	maxSSHOutputBytes        = worker.MaxCtlResponseBytes + 8192
	openSSHMuxTempSuffixLen  = 17 // "." + 16 random chars in OpenSSH muxserver_listen()
	remotePFReadyTimeout     = 10 * time.Second
	maxRemotePortAllocTries  = 8
	maxRemotePFReadyLineSize = 4096
)

// SSHControlOptions configures OpenSSH ControlMaster flags for CLI operations.
// These options are strictly separate from broker's non-ControlMaster SSH bridge.
type SSHControlOptions struct {
	BatchMode   bool
	AllocateTTY bool
}

// PortForwardSpec represents a parsed local-to-guest TCP port forwarding mapping.
type PortForwardSpec struct {
	BindAddr  string
	LocalPort int
	GuestPort int
}

// LocalSpec returns the normalized rungvx port-forward spec string.
func (s PortForwardSpec) LocalSpec() string {
	bind := s.BindAddr
	if bind == "" {
		bind = "127.0.0.1"
	}
	if strings.ContainsRune(bind, ':') && !strings.HasPrefix(bind, "[") {
		bind = "[" + bind + "]"
	}
	return fmt.Sprintf("%s:%d:%d", bind, s.LocalPort, s.GuestPort)
}

// PortForwardMapping pairs a user PortForwardSpec with an allocated remote
// ephemeral loopback port on the target host.
type PortForwardMapping struct {
	Spec            PortForwardSpec
	RemoteEphemeral int
}

// SSHTransport invokes hardened OpenSSH commands against remote targets.
type SSHTransport struct {
	SSHBin      string
	ExecCommand func(ctx context.Context, name string, args ...string) *exec.Cmd
}

// NewSSHTransport returns a default SSHTransport backed by os/exec.
func NewSSHTransport() *SSHTransport {
	return &SSHTransport{
		SSHBin:      "ssh",
		ExecCommand: exec.CommandContext,
	}
}

func (t *SSHTransport) sshBin() string {
	if t != nil && strings.TrimSpace(t.SSHBin) != "" {
		return strings.TrimSpace(t.SSHBin)
	}
	return "ssh"
}

func (t *SSHTransport) command(ctx context.Context, args []string) *exec.Cmd {
	if t != nil && t.ExecCommand != nil {
		return t.ExecCommand(ctx, t.sshBin(), args...)
	}
	return exec.CommandContext(ctx, t.sshBin(), args...)
}

// ValidateSSHHost strictly validates a remote target ssh_host value by
// delegating directly to policy.ValidateSSHHost.
func ValidateSSHHost(host string) (string, error) {
	if err := policy.ValidateSSHHost(host); err != nil {
		return "", err
	}
	return host, nil
}

// ValidateRemoteBinPath validates a remote binary path by delegating directly
// to policy.ValidateRemoteBinPath.
func ValidateRemoteBinPath(bin string) (string, error) {
	if err := policy.ValidateRemoteBinPath(bin); err != nil {
		return "", err
	}
	return bin, nil
}

func resolveRemoteCohotfsBin(tc policy.TargetConfig) (string, error) {
	bin := strings.TrimSpace(tc.CohotfsBin)
	if bin == "" {
		bin = "cohotfs"
	}
	return ValidateRemoteBinPath(bin)
}

func resolveRemoteRungvxBin(raw string) (string, error) {
	bin := strings.TrimSpace(raw)
	if bin == "" {
		return "", nil
	}
	return ValidateRemoteBinPath(bin)
}

func resolveRemoteRungvxExecBin(tc policy.TargetConfig) (string, error) {
	bin, err := resolveRemoteRungvxBin(tc.RungvxBin)
	if err != nil {
		return "", err
	}
	if bin == "" {
		return "rungvx", nil
	}
	return bin, nil
}

func validateRemoteAbsPath(field, p string) (string, error) {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" {
		return "", fmt.Errorf("%s must not be empty", field)
	}
	if !strings.HasPrefix(trimmed, "/") {
		return "", fmt.Errorf("%s %q must be an absolute remote POSIX path", field, p)
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] < 0x20 || trimmed[i] == 0x7f {
			return "", fmt.Errorf("%s contains control character", field)
		}
	}
	clean := path.Clean(trimmed)
	for _, seg := range strings.Split(clean, "/") {
		if seg == ".." {
			return "", fmt.Errorf("%s %q must not contain '..'", field, p)
		}
	}
	return clean, nil
}

// ShellQuotePOSIX wraps s in POSIX single quotes, escaping embedded single quotes.
func ShellQuotePOSIX(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func formatRemoteShellArg(s string) string {
	if isPlainShellLiteral(s) {
		return s
	}
	return ShellQuotePOSIX(s)
}

func isPlainShellLiteral(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		ok := (b >= 'a' && b <= 'z') ||
			(b >= 'A' && b <= 'Z') ||
			(b >= '0' && b <= '9') ||
			b == '_' || b == '.' || b == '/' || b == ':' || b == '+' || b == '-'
		if !ok {
			return false
		}
	}
	return true
}

// BuildControlSSHArgs constructs hardened OpenSSH ControlMaster arguments for
// CLI control and exec commands. It always disables agent/X11/port forwardings
// and terminates option parsing with "--" before sshHost. On Windows, OpenSSH
// ControlMaster options are omitted because Win32-OpenSSH does not support Unix
// socket multiplexing.
func BuildControlSSHArgs(sshHost, runtimeBase string, opts SSHControlOptions) ([]string, error) {
	return buildControlSSHArgsForOS(goruntime.GOOS, sshHost, runtimeBase, opts)
}

func buildControlSSHArgsForOS(goos, sshHost, runtimeBase string, opts SSHControlOptions) ([]string, error) {
	host, err := ValidateSSHHost(sshHost)
	if err != nil {
		return nil, err
	}

	controlPath := ""
	if goos != "windows" && runtimeBase != "" {
		for _, r := range runtimeBase {
			if r <= 0x20 || r == 0x7f || unicode.IsSpace(r) || r == '"' || r == '\'' || r == '%' {
				return nil, fmt.Errorf("ssh control runtime base %q contains disallowed character", runtimeBase)
			}
		}
		sum := sha256.Sum256([]byte(host))
		sockName := "cm-" + hex.EncodeToString(sum[:8])
		controlPath = filepath.Join(filepath.Clean(runtimeBase), sockName)
		if len(controlPath)+openSSHMuxTempSuffixLen > store.MaxUnixSocketPath {
			return nil, fmt.Errorf(
				"ssh control path %q exceeds unix socket budget (%d + %d > %d)",
				controlPath, len(controlPath), openSSHMuxTempSuffixLen, store.MaxUnixSocketPath,
			)
		}
	}

	args := make([]string, 0, 20)
	if opts.AllocateTTY {
		args = append(args, "-t")
	} else {
		args = append(args, "-T")
	}

	if controlPath != "" {
		args = append(args,
			"-o", "ControlMaster=auto",
			"-o", "ControlPersist=60s",
			"-o", "ControlPath="+controlPath,
		)
	}
	if opts.BatchMode {
		args = append(args, "-o", "BatchMode=yes")
	}
	args = append(args,
		"-o", "ForwardAgent=no",
		"-o", "ForwardX11=no",
		"-o", "ClearAllForwardings=yes",
		"-o", "ConnectTimeout=10",
		"--",
		host,
	)
	return args, nil
}

// BuildRemoteCtlSSHArgs constructs the OpenSSH argv for invoking
// `<remoteCohotfs> worker ctl <wsID> [--runtime-dir <rtDir>]` over ControlMaster.
// Request payloads (including placeholders and env lines) are NEVER passed on
// CLI args; callers stream worker.CtlEnvelope strictly over stdin.
func BuildRemoteCtlSSHArgs(tc policy.TargetConfig, runtimeBase, wsID, runtimeDirOverride string) ([]string, error) {
	if err := store.ValidateWSID(wsID); err != nil {
		return nil, err
	}
	remoteBin, err := resolveRemoteCohotfsBin(tc)
	if err != nil {
		return nil, err
	}
	base, err := BuildControlSSHArgs(tc.SSHHost, runtimeBase, SSHControlOptions{
		BatchMode:   true,
		AllocateTTY: false,
	})
	if err != nil {
		return nil, err
	}

	args := append(base, remoteBin, "worker", "ctl", wsID)
	if strings.TrimSpace(runtimeDirOverride) != "" {
		cleanRT, err := validateRemoteAbsPath("runtime_dir", runtimeDirOverride)
		if err != nil {
			return nil, err
		}
		args = append(args, "--runtime-dir", formatRemoteShellArg(cleanRT))
	}
	return args, nil
}

// BuildRemoteInteractiveSSHArgs builds the OpenSSH argv for interactive PTY
// (`ssh -t`) or non-TTY pipe (`ssh -T`) remote execution.
func BuildRemoteInteractiveSSHArgs(tc policy.TargetConfig, runtimeBase string, isTTY bool, remoteCmd []string) ([]string, error) {
	if len(remoteCmd) == 0 {
		return nil, errors.New("remote command must not be empty")
	}
	firstBin, err := ValidateRemoteBinPath(remoteCmd[0])
	if err != nil {
		return nil, fmt.Errorf("remote command binary: %w", err)
	}
	base, err := BuildControlSSHArgs(tc.SSHHost, runtimeBase, SSHControlOptions{
		BatchMode:   !isTTY,
		AllocateTTY: isTTY,
	})
	if err != nil {
		return nil, err
	}

	quoted := make([]string, 0, len(remoteCmd))
	quoted = append(quoted, firstBin)
	for _, arg := range remoteCmd[1:] {
		if strings.IndexByte(arg, 0x00) >= 0 {
			return nil, errors.New("remote command argument contains NUL byte")
		}
		quoted = append(quoted, formatRemoteShellArg(arg))
	}
	return append(base, quoted...), nil
}

// BuildRemotePortForwardTunnelSSHArgs constructs the dedicated `ssh -N -L`
// tunnel arguments used by RemotePortForward. It intentionally disables
// ControlMaster and ClearAllForwardings so -L listeners remain active and
// terminate cleanly on context cancellation.
func BuildRemotePortForwardTunnelSSHArgs(tc policy.TargetConfig, mappings []PortForwardMapping) ([]string, error) {
	host, err := ValidateSSHHost(tc.SSHHost)
	if err != nil {
		return nil, err
	}
	if len(mappings) == 0 {
		return nil, errors.New("at least one port-forward mapping is required")
	}

	args := []string{
		"-N",
		"-o", "ControlMaster=no",
		"-o", "ControlPath=none",
		"-o", "BatchMode=yes",
		"-o", "ForwardAgent=no",
		"-o", "ForwardX11=no",
		"-o", "ExitOnForwardFailure=yes",
		"-o", "ServerAliveInterval=5",
		"-o", "ServerAliveCountMax=2",
		"-o", "ConnectTimeout=10",
	}
	for _, m := range mappings {
		if m.Spec.LocalPort < 1 || m.Spec.LocalPort > 65535 {
			return nil, fmt.Errorf("invalid local port %d", m.Spec.LocalPort)
		}
		if m.RemoteEphemeral < 1 || m.RemoteEphemeral > 65535 {
			return nil, fmt.Errorf("invalid remote ephemeral port %d", m.RemoteEphemeral)
		}
		bind := m.Spec.BindAddr
		if bind == "" {
			bind = "127.0.0.1"
		}
		if strings.ContainsRune(bind, ':') && !strings.HasPrefix(bind, "[") {
			bind = "[" + bind + "]"
		}
		args = append(args, "-L", fmt.Sprintf("%s:%d:127.0.0.1:%d", bind, m.Spec.LocalPort, m.RemoteEphemeral))
	}
	args = append(args, "--", host)
	return args, nil
}

// BuildRemotePortForwardHelperSSHArgs constructs dedicated non-ControlMaster
// SSH arguments to launch `<remoteCohotfs> worker port-forward` on the remote
// host with keepalives so remote rungvx port-forward terminates cleanly on EOF.
func BuildRemotePortForwardHelperSSHArgs(tc policy.TargetConfig, ctrlSock string, mappings []PortForwardMapping) ([]string, error) {
	host, err := ValidateSSHHost(tc.SSHHost)
	if err != nil {
		return nil, err
	}
	remoteCohotfs, err := resolveRemoteCohotfsBin(tc)
	if err != nil {
		return nil, err
	}
	remoteRungvx, err := resolveRemoteRungvxBin(tc.RungvxBin)
	if err != nil {
		return nil, fmt.Errorf("remote rungvx_bin: %w", err)
	}
	cleanCtrl, err := validateRemoteAbsPath("ctrl_sock", ctrlSock)
	if err != nil {
		return nil, err
	}
	if len(mappings) == 0 {
		return nil, errors.New("at least one port-forward mapping is required")
	}

	args := []string{
		"-T",
		"-o", "ControlMaster=no",
		"-o", "ControlPath=none",
		"-o", "BatchMode=yes",
		"-o", "ForwardAgent=no",
		"-o", "ForwardX11=no",
		"-o", "ClearAllForwardings=yes",
		"-o", "ServerAliveInterval=5",
		"-o", "ServerAliveCountMax=2",
		"-o", "ConnectTimeout=10",
		"--",
		host,
		remoteCohotfs,
		"worker",
		"port-forward",
		"--ctrl", formatRemoteShellArg(cleanCtrl),
	}
	if remoteRungvx != "" {
		args = append(args, "--rungvx", formatRemoteShellArg(remoteRungvx))
	}
	for _, m := range mappings {
		if m.RemoteEphemeral < 0 || m.RemoteEphemeral > 65535 {
			return nil, fmt.Errorf("invalid remote ephemeral port %d", m.RemoteEphemeral)
		}
		if m.Spec.GuestPort < 1 || m.Spec.GuestPort > 65535 {
			return nil, fmt.Errorf("invalid guest port %d", m.Spec.GuestPort)
		}
		args = append(args, "--port", fmt.Sprintf("127.0.0.1:%d:%d", m.RemoteEphemeral, m.Spec.GuestPort))
	}
	return args, nil
}

// BuildRemoteSpawnCommand constructs the remote shell command line for launching
// `cohotfs worker run` either via `systemd-run --user` (with DBUS_SESSION_BUS_ADDRESS
// completion) or via `setsid` background fallback.
func BuildRemoteSpawnCommand(remoteCohotfs, wsID, rtDir, rungvxBin string, useSystemd, allowDevRuntime bool, dbusAddr string) (string, error) {
	if err := store.ValidateWSID(wsID); err != nil {
		return "", err
	}
	cohotfsBin, err := ValidateRemoteBinPath(remoteCohotfs)
	if err != nil {
		return "", err
	}
	cleanRT, err := validateRemoteAbsPath("runtime_dir", rtDir)
	if err != nil {
		return "", err
	}

	workerParts := []string{
		cohotfsBin,
		"worker",
		"run",
		"--ws-id", wsID,
		"--runtime-dir", formatRemoteShellArg(cleanRT),
	}
	if strings.TrimSpace(rungvxBin) != "" {
		cleanRungvx, err := ValidateRemoteBinPath(rungvxBin)
		if err != nil {
			return "", fmt.Errorf("remote rungvx_bin: %w", err)
		}
		workerParts = append(workerParts, "--rungvx", cleanRungvx)
	}
	if allowDevRuntime {
		workerParts = append(workerParts, "--allow-dev-runtime")
	}

	workerCmd := strings.Join(workerParts, " ")
	if !useSystemd {
		return fmt.Sprintf("setsid %s </dev/null >/dev/null 2>&1 &", workerCmd), nil
	}

	var prefix string
	trimmedDBUS := strings.TrimSpace(dbusAddr)
	if trimmedDBUS != "" {
		if strings.ContainsAny(trimmedDBUS, "\r\n\x00") {
			return "", errors.New("dbus_session_bus_address contains control characters")
		}
		prefix = fmt.Sprintf("DBUS_SESSION_BUS_ADDRESS=%s ", ShellQuotePOSIX(trimmedDBUS))
	} else {
		prefix = `DBUS_SESSION_BUS_ADDRESS="${DBUS_SESSION_BUS_ADDRESS:-unix:path=/run/user/$(id -u)/bus}" `
	}

	return fmt.Sprintf(
		"%ssystemd-run --user --unit=cohotfs-%s --service-type=simple --property=CollectMode=inactive-or-failed %s",
		prefix,
		wsID,
		workerCmd,
	), nil
}

// ParsePortForwardSpec parses "<port>", "<localPort>:<guestPort>", or
// "<bindAddr>:<localPort>:<guestPort>" (including bracketed IPv6 bind addresses).
func ParsePortForwardSpec(raw string) (PortForwardSpec, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return PortForwardSpec{}, errors.New("port-forward spec must not be empty")
	}
	if strings.HasPrefix(trimmed, "-") {
		return PortForwardSpec{}, fmt.Errorf("port-forward spec %q must not start with '-'", raw)
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] <= 0x20 || trimmed[i] >= 0x7f {
			return PortForwardSpec{}, fmt.Errorf("port-forward spec %q contains whitespace or invalid byte", raw)
		}
	}

	var bindAddr, localStr, guestStr string
	if strings.HasPrefix(trimmed, "[") {
		endBracket := strings.IndexByte(trimmed, ']')
		if endBracket <= 1 || endBracket+1 >= len(trimmed) || trimmed[endBracket+1] != ':' {
			return PortForwardSpec{}, fmt.Errorf("invalid IPv6 bind address in port-forward spec %q", raw)
		}
		bindAddr = trimmed[1:endBracket]
		addr, err := netip.ParseAddr(bindAddr)
		if err != nil || addr.Zone() != "" {
			return PortForwardSpec{}, fmt.Errorf("invalid bind IP %q in port-forward spec %q", bindAddr, raw)
		}
		rest := trimmed[endBracket+2:]
		parts := strings.Split(rest, ":")
		if len(parts) != 2 {
			return PortForwardSpec{}, fmt.Errorf("invalid port-forward spec %q: expected [bind]:local:guest", raw)
		}
		localStr, guestStr = parts[0], parts[1]
	} else {
		parts := strings.Split(trimmed, ":")
		switch len(parts) {
		case 1:
			bindAddr = "127.0.0.1"
			localStr, guestStr = parts[0], parts[0]
		case 2:
			bindAddr = "127.0.0.1"
			localStr, guestStr = parts[0], parts[1]
		case 3:
			bindAddr = parts[0]
			if bindAddr == "" {
				bindAddr = "127.0.0.1"
			} else if addr, err := netip.ParseAddr(bindAddr); err != nil || addr.Zone() != "" {
				return PortForwardSpec{}, fmt.Errorf("invalid bind IP %q in port-forward spec %q", bindAddr, raw)
			}
			localStr, guestStr = parts[1], parts[2]
		default:
			return PortForwardSpec{}, fmt.Errorf("invalid port-forward spec %q: expected [bind:]local:guest", raw)
		}
	}

	var localPort int
	if localStr != "0" {
		var err error
		localPort, err = parseTCPPort(localStr)
		if err != nil {
			return PortForwardSpec{}, fmt.Errorf("invalid local port in %q: %w", raw, err)
		}
	}
	guestPort, err := parseTCPPort(guestStr)
	if err != nil {
		return PortForwardSpec{}, fmt.Errorf("invalid guest port in %q: %w", raw, err)
	}
	return PortForwardSpec{
		BindAddr:  bindAddr,
		LocalPort: localPort,
		GuestPort: guestPort,
	}, nil
}

func parseTCPPort(s string) (int, error) {
	p, err := strconv.Atoi(s)
	if err != nil || p < 1 || p > 65535 {
		return 0, fmt.Errorf("port %q must be between 1 and 65535", s)
	}
	return p, nil
}

func ensureControlBaseDir(paths *store.Paths) (string, error) {
	if paths == nil || strings.TrimSpace(paths.RuntimeBaseDir) == "" {
		if goruntime.GOOS == "windows" {
			return "", nil
		}
		return "", errors.New("ssh control runtime base directory is empty")
	}
	if err := store.EnsurePrivateDir(paths.RuntimeBaseDir); err != nil {
		return "", fmt.Errorf("ensure ssh control runtime dir %q: %w", paths.RuntimeBaseDir, err)
	}
	if goruntime.GOOS == "windows" {
		return "", nil
	}
	return paths.RuntimeBaseDir, nil
}

// ExecRemoteCtl sends a worker control HTTP/JSON request over OpenSSH
// ControlMaster to `<remoteCohotfs> worker ctl <wsID>`, passing the JSON
// worker.CtlEnvelope strictly on stdin and decoding worker.CtlResponse from
// stdout.
func (t *SSHTransport) ExecRemoteCtl(
	ctx context.Context,
	tc policy.TargetConfig,
	paths *store.Paths,
	wsID string,
	runtimeDirOverride string,
	method string,
	reqPath string,
	body any,
) (*worker.CtlResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	rtBase, err := ensureControlBaseDir(paths)
	if err != nil {
		return nil, err
	}
	args, err := BuildRemoteCtlSSHArgs(tc, rtBase, wsID, runtimeDirOverride)
	if err != nil {
		return nil, err
	}

	var rawBody json.RawMessage
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("encode worker ctl request body: %w", err)
		}
		rawBody = json.RawMessage(b)
	}
	envBytes, err := json.Marshal(worker.CtlEnvelope{
		Method: method,
		Path:   reqPath,
		Body:   rawBody,
	})
	if err != nil {
		return nil, fmt.Errorf("encode worker ctl envelope: %w", err)
	}
	envBytes = append(envBytes, '\n')

	cmd := t.command(ctx, args)
	cmd.Stdin = bytes.NewReader(envBytes)
	var stdout, stderr limitedBuffer
	stdout.limit = maxSSHOutputBytes
	stderr.limit = 64 << 10
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	runErr := cmd.Run()
	trimmedOut := bytes.TrimSpace(stdout.Bytes())
	if len(trimmedOut) > 0 {
		var resp worker.CtlResponse
		if jerr := json.Unmarshal(trimmedOut, &resp); jerr == nil && resp.Status > 0 {
			return &resp, nil
		}
	}
	if runErr != nil {
		errText := strings.TrimSpace(stderr.String())
		if errText != "" {
			return nil, fmt.Errorf("remote worker ctl %s %s on %s: %w: %s", method, reqPath, tc.SSHHost, runErr, errText)
		}
		return nil, fmt.Errorf("remote worker ctl %s %s on %s: %w", method, reqPath, tc.SSHHost, runErr)
	}
	return nil, fmt.Errorf("remote worker ctl %s %s on %s returned invalid response", method, reqPath, tc.SSHHost)
}

// RunRemoteCohotfs executes a non-interactive `<remoteCohotfs> <subArgs...>`
// command over ControlMaster SSH and returns bounded stdout bytes.
func (t *SSHTransport) RunRemoteCohotfs(
	ctx context.Context,
	tc policy.TargetConfig,
	paths *store.Paths,
	subArgs ...string,
) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	remoteBin, err := resolveRemoteCohotfsBin(tc)
	if err != nil {
		return nil, err
	}
	rtBase, err := ensureControlBaseDir(paths)
	if err != nil {
		return nil, err
	}
	base, err := BuildControlSSHArgs(tc.SSHHost, rtBase, SSHControlOptions{
		BatchMode:   true,
		AllocateTTY: false,
	})
	if err != nil {
		return nil, err
	}
	args := append(base, remoteBin)
	for _, a := range subArgs {
		if strings.IndexByte(a, 0x00) >= 0 {
			return nil, errors.New("remote argument contains NUL byte")
		}
		args = append(args, formatRemoteShellArg(a))
	}

	cmd := t.command(ctx, args)
	var stdout, stderr limitedBuffer
	stdout.limit = maxSSHOutputBytes
	stderr.limit = 64 << 10
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		detail := strings.TrimSpace(stderr.String())
		if detail != "" {
			return stdout.Bytes(), fmt.Errorf("remote cohotfs %s on %s: %w: %s", strings.Join(subArgs, " "), tc.SSHHost, err, detail)
		}
		return stdout.Bytes(), fmt.Errorf("remote cohotfs %s on %s: %w", strings.Join(subArgs, " "), tc.SSHHost, err)
	}
	return stdout.Bytes(), nil
}

// ProbeRemotePreflight invokes `<remoteCohotfs> worker preflight` on the remote
// host and parses the returned runtime.PreflightCheck JSON.
func (t *SSHTransport) ProbeRemotePreflight(ctx context.Context, tc policy.TargetConfig, paths *store.Paths) (runtime.PreflightCheck, error) {
	out, err := t.RunRemoteCohotfs(ctx, tc, paths, "worker", "preflight")
	if err != nil {
		return runtime.PreflightCheck{}, err
	}
	var pf runtime.PreflightCheck
	if err := json.Unmarshal(bytes.TrimSpace(out), &pf); err != nil {
		return runtime.PreflightCheck{}, fmt.Errorf("parse remote preflight JSON from %s: %w", tc.SSHHost, err)
	}
	return pf, nil
}

// PrepareRemoteRuntimeDir invokes `<remoteCohotfs> worker prepare-dir <wsID>`
// on the remote target to ensure and return the validated workspace runtime dir.
func (t *SSHTransport) PrepareRemoteRuntimeDir(ctx context.Context, tc policy.TargetConfig, paths *store.Paths, wsID string) (string, error) {
	if err := store.ValidateWSID(wsID); err != nil {
		return "", err
	}
	out, err := t.RunRemoteCohotfs(ctx, tc, paths, "worker", "prepare-dir", wsID)
	if err != nil {
		return "", err
	}
	var resp struct {
		RuntimeDir string `json:"runtime_dir"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(out), &resp); err != nil {
		return "", fmt.Errorf("parse remote prepare-dir response: %w", err)
	}
	return validateRemoteAbsPath("remote runtime_dir", resp.RuntimeDir)
}

// SpawnRemoteWorker runs the remote Linux preflight check (verifying Linger=yes,
// auto-completing DBUS_SESSION_BUS_ADDRESS when empty, reporting Landlock,
// ptrace_scope, and AppArmor status), refuses Linger=no unless allowEphemeral
// is true (falling back to setsid with a warning), resolves rtDir when empty,
// and starts `cohotfs worker run` detached on the remote host.
func (t *SSHTransport) SpawnRemoteWorker(
	ctx context.Context,
	tc policy.TargetConfig,
	paths *store.Paths,
	wsID string,
	rtDir string,
	allowEphemeral bool,
	allowDevRuntime bool,
) (string, []string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := store.ValidateWSID(wsID); err != nil {
		return "", nil, err
	}
	remoteBin, err := resolveRemoteCohotfsBin(tc)
	if err != nil {
		return "", nil, err
	}

	pf, err := t.ProbeRemotePreflight(ctx, tc, paths)
	if err != nil {
		return "", nil, fmt.Errorf("remote host preflight failed: %w", err)
	}

	warnings := append([]string(nil), pf.Warnings...)
	useSystemd := pf.SystemdAvailable
	if pf.SystemdAvailable && pf.Linger == "no" {
		if !allowEphemeral {
			return "", warnings, fmt.Errorf(
				"remote host %q has systemd linger disabled (Linger=no): run 'loginctl enable-linger' on the remote host, or pass --allow-ephemeral-session to fall back to setsid",
				tc.SSHHost,
			)
		}
		useSystemd = false
		warnings = append(warnings, fmt.Sprintf("WARNING: remote host %q has Linger=no; falling back to setsid background worker because --allow-ephemeral-session was specified", tc.SSHHost))
	}

	resolvedRT := strings.TrimSpace(rtDir)
	if resolvedRT == "" {
		resolvedRT, err = t.PrepareRemoteRuntimeDir(ctx, tc, paths, wsID)
		if err != nil {
			return "", warnings, fmt.Errorf("prepare remote runtime dir: %w", err)
		}
	} else {
		resolvedRT, err = validateRemoteAbsPath("runtime_dir", resolvedRT)
		if err != nil {
			return "", warnings, err
		}
	}

	dbusAddr := strings.TrimSpace(pf.DBUS_SESSION_BUS_ADDRESS)
	if dbusAddr == "" {
		dbusAddr = strings.TrimSpace(pf.SuggestedDBUSAddr)
	}

	remoteRungvx, err := resolveRemoteRungvxBin(tc.RungvxBin)
	if err != nil {
		return "", warnings, fmt.Errorf("remote rungvx_bin: %w", err)
	}

	remoteShellCmd, err := BuildRemoteSpawnCommand(
		remoteBin,
		wsID,
		resolvedRT,
		remoteRungvx,
		useSystemd,
		allowDevRuntime,
		dbusAddr,
	)
	if err != nil {
		return "", warnings, err
	}

	rtBase, err := ensureControlBaseDir(paths)
	if err != nil {
		return "", warnings, err
	}
	base, err := BuildControlSSHArgs(tc.SSHHost, rtBase, SSHControlOptions{
		BatchMode:   true,
		AllocateTTY: false,
	})
	if err != nil {
		return "", warnings, err
	}
	sshArgs := append(base, remoteShellCmd)

	cmd := t.command(ctx, sshArgs)
	var stderr limitedBuffer
	stderr.limit = 64 << 10
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		detail := strings.TrimSpace(stderr.String())
		if detail != "" {
			return "", warnings, fmt.Errorf("spawn remote worker on %s: %w: %s", tc.SSHHost, err, detail)
		}
		return "", warnings, fmt.Errorf("spawn remote worker on %s: %w", tc.SSHHost, err)
	}
	return resolvedRT, warnings, nil
}

// ExecRemoteInteractiveOrPipe executes remoteCmd on tc using `ssh -t` when
// isTTY is true (forwarding PTY and SIGWINCH) and `ssh -T` when isTTY is false
// (preserving binary stdout/stderr separation).
func (t *SSHTransport) ExecRemoteInteractiveOrPipe(
	ctx context.Context,
	tc policy.TargetConfig,
	paths *store.Paths,
	isTTY bool,
	remoteCmd []string,
	stdin io.Reader,
	stdout io.Writer,
	stderr io.Writer,
) error {
	if ctx == nil {
		ctx = context.Background()
	}
	rtBase, err := ensureControlBaseDir(paths)
	if err != nil {
		return err
	}
	args, err := BuildRemoteInteractiveSSHArgs(tc, rtBase, isTTY, remoteCmd)
	if err != nil {
		return err
	}
	cmd := t.command(ctx, args)
	cmd.Stdin = stdin
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	return cmd.Run()
}

// RemotePortForward reserves ephemeral loopback ports via remote worker
// POST /allocate-port, launches remote `rungvx port-forward -S <rt>/ctrl.sock`,
// and bridges them locally with `ssh -N -L 127.0.0.1:<local>:127.0.0.1:<ephemeral>`.
func (t *SSHTransport) RemotePortForward(
	ctx context.Context,
	tc policy.TargetConfig,
	paths *store.Paths,
	wsID string,
	rtDir string,
	specs []PortForwardSpec,
	stdout io.Writer,
	stderr io.Writer,
) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := store.ValidateWSID(wsID); err != nil {
		return err
	}
	cleanRT, err := validateRemoteAbsPath("runtime_dir", rtDir)
	if err != nil {
		return err
	}
	if len(specs) == 0 {
		return errors.New("at least one port-forward spec is required")
	}

	mappings := make([]PortForwardMapping, 0, len(specs))
	usedPorts := make(map[int]struct{}, len(specs))
	for _, spec := range specs {
		var allocated int
		for attempt := 0; attempt < maxRemotePortAllocTries; attempt++ {
			ctlResp, err := t.ExecRemoteCtl(
				ctx,
				tc,
				paths,
				wsID,
				cleanRT,
				"POST",
				"/allocate-port",
				worker.AllocatePortRequest{ProtoVersion: worker.ProtoVersion},
			)
			if err != nil {
				return fmt.Errorf("allocate remote port for guest %d: %w", spec.GuestPort, err)
			}
			if ctlResp.Status != 200 {
				return fmt.Errorf("allocate remote port failed (HTTP %d): %s", ctlResp.Status, strings.TrimSpace(string(ctlResp.Body)))
			}
			var alloc worker.AllocatePortResponse
			if err := json.Unmarshal(ctlResp.Body, &alloc); err != nil {
				return fmt.Errorf("decode allocate-port response: %w", err)
			}
			if alloc.Port < 1 || alloc.Port > 65535 {
				return fmt.Errorf("worker returned invalid ephemeral port %d", alloc.Port)
			}
			if _, dup := usedPorts[alloc.Port]; dup {
				continue
			}
			usedPorts[alloc.Port] = struct{}{}
			allocated = alloc.Port
			break
		}
		if allocated == 0 {
			return fmt.Errorf("failed to allocate unique remote ephemeral port for guest %d after %d attempts", spec.GuestPort, maxRemotePortAllocTries)
		}
		mappings = append(mappings, PortForwardMapping{
			Spec:            spec,
			RemoteEphemeral: allocated,
		})
	}

	remoteCtrlSock := path.Join(cleanRT, "ctrl.sock")
	helperSSHArgs, err := BuildRemotePortForwardHelperSSHArgs(tc, remoteCtrlSock, mappings)
	if err != nil {
		return err
	}
	tunnelSSHArgs, err := BuildRemotePortForwardTunnelSSHArgs(tc, mappings)
	if err != nil {
		return err
	}

	pfCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	remoteProc := t.command(pfCtx, helperSSHArgs)
	remoteStdin, err := remoteProc.StdinPipe()
	if err != nil {
		return fmt.Errorf("attach stdin pipe for remote worker port-forward: %w", err)
	}
	stdoutR, stdoutW, err := os.Pipe()
	if err != nil {
		_ = remoteStdin.Close()
		return fmt.Errorf("create stdout pipe for remote worker port-forward: %w", err)
	}
	remoteProc.Stdout = stdoutW
	remoteProc.Stderr = stderr
	if err := remoteProc.Start(); err != nil {
		_ = remoteStdin.Close()
		_ = stdoutW.Close()
		_ = stdoutR.Close()
		return fmt.Errorf("start remote worker port-forward: %w", err)
	}
	// Close parent write end immediately so EOF propagates when the child exits
	// and stdoutR is owned solely by the reader goroutine (no StdoutPipe/Wait race).
	_ = stdoutW.Close()

	var closeStdinOnce sync.Once
	closeRemoteStdin := func() {
		closeStdinOnce.Do(func() {
			_ = remoteStdin.Close()
		})
	}
	defer closeRemoteStdin()

	// Closing remote stdin on cancellation delivers clean EOF to remote
	// `worker port-forward`, which kills and reaps `rungvx port-forward`.
	stopWatcherDone := make(chan struct{})
	go func() {
		defer close(stopWatcherDone)
		<-pfCtx.Done()
		closeRemoteStdin()
	}()

	readyCh := make(chan error, 1)
	stdoutDone := make(chan struct{})
	go func() {
		defer close(stdoutDone)
		lr := io.LimitReader(stdoutR, maxRemotePFReadyLineSize+1)
		br := bufio.NewReaderSize(lr, maxRemotePFReadyLineSize+1)
		line, rerr := br.ReadBytes('\n')
		if len(line) > maxRemotePFReadyLineSize {
			readyCh <- fmt.Errorf("remote port-forward readiness line exceeds maximum size (%d bytes)", maxRemotePFReadyLineSize)
			_, _ = io.Copy(io.Discard, stdoutR)
			return
		}
		if rerr != nil && len(bytes.TrimSpace(line)) == 0 {
			readyCh <- fmt.Errorf("read remote port-forward readiness: %w", rerr)
			return
		}
		var readyMsg struct {
			Ready bool   `json:"ready"`
			Error string `json:"error,omitempty"`
		}
		if jerr := json.Unmarshal(bytes.TrimSpace(line), &readyMsg); jerr != nil {
			readyCh <- fmt.Errorf("invalid remote port-forward readiness JSON %q: %w", strings.TrimSpace(string(line)), jerr)
			_, _ = io.Copy(io.Discard, stdoutR)
			return
		}
		if !readyMsg.Ready {
			if readyMsg.Error != "" {
				readyCh <- errors.New(readyMsg.Error)
			} else {
				readyCh <- errors.New("remote port-forward reported ready=false")
			}
			_, _ = io.Copy(io.Discard, stdoutR)
			return
		}
		readyCh <- nil
		_, _ = io.Copy(io.Discard, br)
		_, _ = io.Copy(io.Discard, stdoutR)
	}()

	var remoteExitErr error
	remoteExitDone := make(chan struct{})
	go func() {
		defer close(remoteExitDone)
		remoteExitErr = remoteProc.Wait()
	}()

	finishRemote := func() {
		cancel()
		closeRemoteStdin()
		<-remoteExitDone
		select {
		case <-stdoutDone:
		case <-time.After(1 * time.Second):
			_ = stdoutR.Close()
			<-stdoutDone
		}
		_ = stdoutR.Close()
		<-stopWatcherDone
	}

	readyTimer := time.NewTimer(remotePFReadyTimeout)
	select {
	case rerr := <-readyCh:
		readyTimer.Stop()
		if rerr != nil {
			finishRemote()
			return fmt.Errorf("remote worker port-forward readiness failed: %w", rerr)
		}
	case <-remoteExitDone:
		readyTimer.Stop()
		finishRemote()
		if remoteExitErr != nil {
			return fmt.Errorf("remote worker port-forward exited early: %w", remoteExitErr)
		}
		return errors.New("remote worker port-forward exited unexpectedly")
	case <-readyTimer.C:
		finishRemote()
		return fmt.Errorf("timed out waiting %s for remote worker port-forward readiness", remotePFReadyTimeout)
	case <-pfCtx.Done():
		readyTimer.Stop()
		finishRemote()
		return ctx.Err()
	}

	tunnelProc := t.command(pfCtx, tunnelSSHArgs)
	tunnelProc.Stderr = stderr
	if err := tunnelProc.Start(); err != nil {
		finishRemote()
		return fmt.Errorf("start local SSH port-forward tunnel: %w", err)
	}

	if stdout != nil {
		for _, m := range mappings {
			bind := m.Spec.BindAddr
			if bind == "" {
				bind = "127.0.0.1"
			}
			_, _ = fmt.Fprintf(stdout, "Forwarding %s:%d -> remote 127.0.0.1:%d -> guest :%d\n", bind, m.Spec.LocalPort, m.RemoteEphemeral, m.Spec.GuestPort)
		}
	}

	tunnelErrCh := make(chan error, 1)
	go func() {
		tunnelErrCh <- tunnelProc.Wait()
	}()

	var firstErr error
	select {
	case <-remoteExitDone:
		firstErr = remoteExitErr
		cancel()
		closeRemoteStdin()
		<-tunnelErrCh
		finishRemote()
	case err := <-tunnelErrCh:
		firstErr = err
		finishRemote()
	case <-ctx.Done():
		cancel()
		closeRemoteStdin()
		<-tunnelErrCh
		finishRemote()
		return nil
	}

	if ctx.Err() != nil {
		return nil
	}
	return firstErr
}

type limitedBuffer struct {
	buf   bytes.Buffer
	limit int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.limit <= 0 {
		return len(p), nil
	}
	remain := b.limit - b.buf.Len()
	if remain > 0 {
		if len(p) > remain {
			_, _ = b.buf.Write(p[:remain])
		} else {
			_, _ = b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (b *limitedBuffer) Bytes() []byte  { return b.buf.Bytes() }
func (b *limitedBuffer) String() string { return b.buf.String() }
