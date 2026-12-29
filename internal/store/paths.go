package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// ErrLockBusy is returned by TryAcquireFileLock when the exclusive file lock
// is currently held by another process or file descriptor.
var ErrLockBusy = errors.New("file lock is held by another process")

const (
	// MaxUnixSocketPath keeps Unix domain socket paths safely within macOS's
	// 104-byte sun_path limit (leaving margin for the NUL terminator).
	MaxUnixSocketPath = 100

	// MaxWindowsAFUnixPath is the maximum path length allowed for Windows
	// AF_UNIX sockets (ctrl.sock and l3.sock).
	MaxWindowsAFUnixPath = 107
)

// Paths holds all resolved filesystem directories and local IPC endpoints for
// cohotfs configuration, state, data, cache, and runtime files.
type Paths struct {
	ConfigDir      string
	StateDir       string
	DataDir        string
	CacheDir       string
	RuntimeBaseDir string
	ShimsDir       string
	WorkspacesDir  string
	VolumesDir     string
	LayersDir      string
	BrokerAddr     string

	winSIDHash string
}

// ResolvePaths resolves all cohotfs directories and IPC endpoints using the
// current user's home directory and platform-appropriate runtime directory.
func ResolvePaths() (*Paths, error) {
	homeDir, err := os.UserHomeDir()
	if err != nil {
		return nil, fmt.Errorf("resolve user home dir: %w", err)
	}
	rtBase, err := defaultRuntimeBaseDir(homeDir)
	if err != nil {
		return nil, err
	}
	return ResolvePathsWithBase(homeDir, rtBase)
}

// ResolvePathsWithBase resolves all cohotfs paths anchored under homeDir and
// runtimeBase. If runtimeBase is empty, the platform default runtime base is
// selected automatically.
func ResolvePathsWithBase(homeDir, runtimeBase string) (*Paths, error) {
	if homeDir == "" {
		return nil, fmt.Errorf("home directory must not be empty")
	}
	homeDir = filepath.Clean(homeDir)

	if runtimeBase == "" {
		var err error
		runtimeBase, err = defaultRuntimeBaseDir(homeDir)
		if err != nil {
			return nil, err
		}
	} else {
		runtimeBase = filepath.Clean(runtimeBase)
	}

	sidHash, err := resolvePlatformSIDHash()
	if err != nil {
		return nil, err
	}
	pipeNS := pipeNamespaceForBase(runtimeBase, sidHash)

	configDir, stateDir, dataDir, cacheDir := resolvePlatformDirs(homeDir)
	brokerAddr, err := brokerAddrForBase(runtimeBase, pipeNS)
	if err != nil {
		return nil, err
	}

	return &Paths{
		ConfigDir:      configDir,
		StateDir:       stateDir,
		DataDir:        dataDir,
		CacheDir:       cacheDir,
		RuntimeBaseDir: runtimeBase,
		ShimsDir:       filepath.Join(dataDir, "shims"),
		WorkspacesDir:  filepath.Join(dataDir, "workspaces"),
		VolumesDir:     filepath.Join(dataDir, "volumes"),
		LayersDir:      filepath.Join(cacheDir, "gvx-layers"),
		BrokerAddr:     brokerAddr,
		winSIDHash:     pipeNS,
	}, nil
}

// ProfilesPath returns the path to profiles.yaml.
func (p *Paths) ProfilesPath() string {
	return filepath.Join(p.ConfigDir, "profiles.yaml")
}

// TargetsPath returns the path to targets.yaml.
func (p *Paths) TargetsPath() string {
	return filepath.Join(p.ConfigDir, "targets.yaml")
}

// WorkspacesIndexPath returns the path to workspaces.json.
func (p *Paths) WorkspacesIndexPath() string {
	return filepath.Join(p.StateDir, "workspaces.json")
}

// SessionsPath returns the path to sessions.json.
func (p *Paths) SessionsPath() string {
	return filepath.Join(p.StateDir, "sessions.json")
}

// BrokerLockPath returns the path to broker.lock.
func (p *Paths) BrokerLockPath() string {
	return filepath.Join(p.StateDir, "broker.lock")
}

// UsagePath returns the path to usage.json.
func (p *Paths) UsagePath() string {
	return filepath.Join(p.StateDir, "usage.json")
}

// AuditLogPath returns the path to audit.jsonl.
func (p *Paths) AuditLogPath() string {
	return filepath.Join(p.StateDir, "audit.jsonl")
}

// UplinkBrokerKeyPath returns the path to uplink_broker.key.
func (p *Paths) UplinkBrokerKeyPath() string {
	return filepath.Join(p.StateDir, "uplink_broker.key")
}

// UplinkBrokerPubPath returns the path to uplink_broker.pub.
func (p *Paths) UplinkBrokerPubPath() string {
	return filepath.Join(p.StateDir, "uplink_broker.pub")
}

// CADir returns the PKI directory for a profile and CA generation hash.
func (p *Paths) CADir(profile, caHash string) string {
	return filepath.Join(p.StateDir, "ca", profile, caHash)
}

// WorkspaceDir returns the persistent state directory for a workspace.
func (p *Paths) WorkspaceDir(wsID string) string {
	return filepath.Join(p.WorkspacesDir, wsID)
}

// WorkspaceMetaPath returns the path to a workspace's meta.json file.
func (p *Paths) WorkspaceMetaPath(wsID string) string {
	return filepath.Join(p.WorkspacesDir, wsID, "meta.json")
}

// WorkspaceLockPath returns the path to a workspace's sidecar .lock file.
func (p *Paths) WorkspaceLockPath(wsID string) string {
	return filepath.Join(p.WorkspacesDir, wsID, ".lock")
}

// ShimBinaryName returns the canonical immutable filename for cohotfs-shim.
// When digestPrefix is non-empty, it returns
// "cohotfs-shim-<version>-<goarch>-<digestPrefix>"; otherwise it omits the
// digest suffix.
func ShimBinaryName(version, goarch, digestPrefix string) string {
	if digestPrefix != "" {
		return fmt.Sprintf("cohotfs-shim-%s-%s-%s", version, goarch, digestPrefix)
	}
	return fmt.Sprintf("cohotfs-shim-%s-%s", version, goarch)
}

// ShimBinaryPath returns the versioned, architecture- and digest-scoped
// immutable path for cohotfs-shim.
func (p *Paths) ShimBinaryPath(version, goarch, digestPrefix string) string {
	return filepath.Join(p.ShimsDir, ShimBinaryName(version, goarch, digestPrefix))
}

// WorkerIPCAddr returns the platform IPC address for a workspace worker.
func (p *Paths) WorkerIPCAddr(rtDir, wsID string) string {
	return workerIPCAddrPlatform(rtDir, p.winSIDHash, wsID)
}

// UplinkIPCAddr returns the platform IPC address for a workspace uplink.
func (p *Paths) UplinkIPCAddr(rtDir, wsID string) string {
	return uplinkIPCAddrPlatform(rtDir, p.winSIDHash, wsID)
}

// L3SocketPath returns the L3 link socket path inside a workspace runtime dir.
func (p *Paths) L3SocketPath(rtDir string) string {
	return filepath.Join(rtDir, "l3.sock")
}

// CtrlSocketPath returns the rungvx control socket path inside a workspace runtime dir.
func (p *Paths) CtrlSocketPath(rtDir string) string {
	return filepath.Join(rtDir, "ctrl.sock")
}

// EnsureWorkspaceRuntimeDir validates wsID, checks that all workspace socket
// paths fit within the platform length limit, creates the runtime base and
// workspace runtime directory with private owner-only permissions, and verifies
// that neither directory is a symlink or owned by another user.
func (p *Paths) EnsureWorkspaceRuntimeDir(wsID string) (string, error) {
	if err := ValidateWSID(wsID); err != nil {
		return "", err
	}
	if p.RuntimeBaseDir == "" {
		return "", fmt.Errorf("runtime base directory is empty")
	}

	rtDir := filepath.Join(p.RuntimeBaseDir, wsID)
	limit := maxSocketPathLen()
	candidates := []struct {
		name string
		path string
	}{
		{name: "ctrl.sock", path: p.CtrlSocketPath(rtDir)},
		{name: "worker.sock", path: p.WorkerIPCAddr(rtDir, wsID)},
		{name: "uplink.sock", path: p.UplinkIPCAddr(rtDir, wsID)},
		{name: "l3.sock", path: p.L3SocketPath(rtDir)},
	}
	for _, c := range candidates {
		if c.path == "" {
			return "", fmt.Errorf("empty IPC address for %s (Paths must be created via ResolvePaths)", c.name)
		}
		if len(c.path) > limit {
			return "", fmt.Errorf("socket path for %s exceeds platform limit (%d > %d): %q", c.name, len(c.path), limit, c.path)
		}
	}

	if err := verifyRuntimeParentPlatform(p.RuntimeBaseDir); err != nil {
		return "", err
	}
	if err := EnsurePrivateDir(p.RuntimeBaseDir); err != nil {
		return "", fmt.Errorf("ensure runtime base dir: %w", err)
	}
	if err := EnsurePrivateDir(rtDir); err != nil {
		return "", fmt.Errorf("ensure workspace runtime dir: %w", err)
	}
	return rtDir, nil
}
