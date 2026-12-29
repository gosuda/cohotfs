package store

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/gosuda/cohotfs/internal/policy"
)

// WorkspaceState represents the persistent lifecycle state of a workspace.
type WorkspaceState string

const (
	StateCreating WorkspaceState = "creating"
	StateStarting WorkspaceState = "starting"
	StateRunning  WorkspaceState = "running"
	StateStopping WorkspaceState = "stopping"
	StateStopped  WorkspaceState = "stopped"
	StateRemoved  WorkspaceState = "removed"
)

// WorkspaceEntry maps a local human-friendly workspace name to its ws_id and
// execution target in workspaces.json.
type WorkspaceEntry struct {
	WSID             string    `json:"ws_id"`
	Name             string    `json:"name"`
	Target           string    `json:"target"`
	AuthMode         string    `json:"auth_mode,omitempty"`
	Profile          string    `json:"profile,omitempty"`
	CustomPolicyPath string    `json:"custom_policy_path,omitempty"`
	CreatedAt        time.Time `json:"created_at,omitempty"`
}

// WorkspaceIndex is the root schema for ~/.local/state/cohotfs/workspaces.json.
type WorkspaceIndex struct {
	Workspaces map[string]WorkspaceEntry `json:"workspaces"`
}

// FindByNameOrID looks up a workspace entry by exact name or ws_id.
func (idx *WorkspaceIndex) FindByNameOrID(ref string) (WorkspaceEntry, bool) {
	if idx == nil || len(idx.Workspaces) == 0 || ref == "" {
		return WorkspaceEntry{}, false
	}
	if entry, ok := idx.Workspaces[ref]; ok {
		return entry, true
	}
	for _, entry := range idx.Workspaces {
		if entry.Name == ref || entry.WSID == ref {
			return entry, true
		}
	}
	return WorkspaceEntry{}, false
}

// Upsert inserts or updates a workspace entry keyed by Name (falling back to
// WSID if Name is empty) and removes any stale key with the same WSID.
func (idx *WorkspaceIndex) Upsert(entry WorkspaceEntry) {
	if idx.Workspaces == nil {
		idx.Workspaces = make(map[string]WorkspaceEntry)
	}
	for k, existing := range idx.Workspaces {
		if existing.WSID == entry.WSID {
			delete(idx.Workspaces, k)
		}
	}
	key := entry.Name
	if key == "" {
		key = entry.WSID
	}
	idx.Workspaces[key] = entry
}

// DeleteByWSID removes any workspace entry matching wsID.
func (idx *WorkspaceIndex) DeleteByWSID(wsID string) {
	if idx == nil || idx.Workspaces == nil {
		return
	}
	for k, existing := range idx.Workspaces {
		if existing.WSID == wsID {
			delete(idx.Workspaces, k)
		}
	}
}

// LoadWorkspaceIndex loads workspaces.json, returning an empty index when the
// file does not yet exist.
func LoadWorkspaceIndex(path string) (*WorkspaceIndex, error) {
	idx, err := ReadJSON[WorkspaceIndex](path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &WorkspaceIndex{Workspaces: make(map[string]WorkspaceEntry)}, nil
		}
		return nil, err
	}
	if idx.Workspaces == nil {
		idx.Workspaces = make(map[string]WorkspaceEntry)
	}
	return &idx, nil
}

// SaveWorkspaceIndex atomically persists workspaces.json with mode 0600.
func SaveWorkspaceIndex(path string, idx *WorkspaceIndex) error {
	if idx == nil {
		idx = &WorkspaceIndex{Workspaces: make(map[string]WorkspaceEntry)}
	}
	if idx.Workspaces == nil {
		idx.Workspaces = make(map[string]WorkspaceEntry)
	}
	return WriteJSONAtomic(path, idx, 0o600)
}

// NetOptions stores optional network policy overrides for self/none modes.
type NetOptions struct {
	AllowLAN         bool   `json:"allow_lan"`
	AllowNet         bool   `json:"allow_net"`
	CustomPolicyPath string `json:"custom_policy_path"`
}

// WorkspaceVolumes names the three separated ext4lite volumes for a workspace.
type WorkspaceVolumes struct {
	Root string `json:"root"`
	Home string `json:"home"`
	Work string `json:"work"`
}

// WorkspaceSizes stores configured storage quotas for a workspace.
type WorkspaceSizes struct {
	Home          string `json:"home"`
	Work          string `json:"work"`
	RootMaxBlocks string `json:"root_max_blocks"`
	Tmp           string `json:"tmp"`
}

// WorkspaceResources stores configured compute quotas for a workspace.
type WorkspaceResources struct {
	CPUs      int    `json:"cpus"`
	Memory    string `json:"memory"`
	PIDsLimit int    `json:"pids_limit"`
}

// WorkspaceMeta is the execution-node persistent schema stored at
// workspaces/<ws_id>/meta.json.
type WorkspaceMeta struct {
	WSID         string             `json:"ws_id"`
	Name         string             `json:"name"`
	AuthMode     string             `json:"auth_mode"`
	Profile      string             `json:"profile"`
	ImageRef     string             `json:"image_ref"`
	ImageDigest  string             `json:"image_digest"`
	RuntimeDir   string             `json:"runtime_dir"`
	State        WorkspaceState     `json:"state"`
	Detached     bool               `json:"detached"`
	NetworkCut   bool               `json:"network_cut"`
	BrokerPubKey string             `json:"broker_pubkey"`
	DNSServers   []string           `json:"dns_servers"`
	MITMDomains  []string           `json:"mitm_domains"`
	SignCommits  bool               `json:"sign_commits"`
	NetOptions   NetOptions         `json:"net_options"`
	Volumes      WorkspaceVolumes   `json:"volumes"`
	Sizes        WorkspaceSizes     `json:"sizes"`
	Resources    WorkspaceResources `json:"resources"`
}

// MergeMetaTombstones merges irreversible detach and network_cut tombstones
// using monotonic logical OR so an existing stricter state can never be
// cleared by a concurrent or stale write.
func MergeMetaTombstones(existing, incoming WorkspaceMeta) WorkspaceMeta {
	merged := incoming
	merged.Detached = existing.Detached || incoming.Detached
	merged.NetworkCut = existing.NetworkCut || incoming.NetworkCut
	if merged.NetworkCut {
		merged.Detached = true
	}
	return merged
}

// LoadWorkspaceMeta reads and decodes workspaces/<ws_id>/meta.json.
func LoadWorkspaceMeta(path string) (*WorkspaceMeta, error) {
	meta, err := ReadJSON[WorkspaceMeta](path)
	if err != nil {
		return nil, err
	}
	return &meta, nil
}

func sameWorkspaceDir(lockPath, metaPath string) bool {
	lockDir := filepath.Clean(filepath.Dir(lockPath))
	metaDir := filepath.Clean(filepath.Dir(metaPath))
	if lockDir == metaDir {
		return true
	}
	absLock, err1 := filepath.Abs(lockDir)
	absMeta, err2 := filepath.Abs(metaDir)
	return err1 == nil && err2 == nil && filepath.Clean(absLock) == filepath.Clean(absMeta)
}

// SaveWorkspaceMetaLocked verifies lock is currently held for the same
// workspace directory as metaPath, reads any existing meta.json without
// following symlinks, applies monotonic OR tombstone merging for Detached and
// NetworkCut, and atomically writes the merged metadata with mode 0600.
func SaveWorkspaceMetaLocked(lock *FileLock, metaPath string, incoming WorkspaceMeta) (*WorkspaceMeta, error) {
	if !lock.isHeld() {
		return nil, errors.New("workspace file lock must be held before saving meta.json")
	}
	if !sameWorkspaceDir(lock.path, metaPath) {
		return nil, fmt.Errorf("workspace lock %q does not match metadata path %q", lock.path, metaPath)
	}

	var existing WorkspaceMeta
	loaded, err := ReadJSON[WorkspaceMeta](metaPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	} else {
		existing = loaded
	}

	merged := MergeMetaTombstones(existing, incoming)
	if err := WriteJSONAtomic(metaPath, merged, 0o600); err != nil {
		return nil, err
	}
	return &merged, nil
}

// SessionRecord stores persistent local broker state for a single workspace.
type SessionRecord struct {
	WSID              string                 `json:"ws_id"`
	Target            string                 `json:"target"`
	Profile           string                 `json:"profile"`
	CAGenerationHash  string                 `json:"ca_generation_hash"`
	WorkerPubKey      string                 `json:"worker_pubkey"`
	PlaceholderHashes map[string]string      `json:"placeholder_hashes"`
	EffectivePolicy   policy.EffectivePolicy `json:"effective_policy"`
	Detached          bool                   `json:"detached"`
	NetworkCut        bool                   `json:"network_cut"`
}

// SessionsFile is the root schema for ~/.local/state/cohotfs/sessions.json.
type SessionsFile struct {
	Sessions map[string]SessionRecord `json:"sessions"`
}

// LoadSessions loads sessions.json, returning an empty SessionsFile if absent.
func LoadSessions(path string) (*SessionsFile, error) {
	sf, err := ReadJSON[SessionsFile](path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &SessionsFile{Sessions: make(map[string]SessionRecord)}, nil
		}
		return nil, err
	}
	if sf.Sessions == nil {
		sf.Sessions = make(map[string]SessionRecord)
	}
	return &sf, nil
}

// SaveSessions atomically persists sessions.json with mode 0600.
func SaveSessions(path string, sf *SessionsFile) error {
	if sf == nil {
		sf = &SessionsFile{Sessions: make(map[string]SessionRecord)}
	}
	if sf.Sessions == nil {
		sf.Sessions = make(map[string]SessionRecord)
	}
	return WriteJSONAtomic(path, sf, 0o600)
}

// BootHostEntry describes one placeholder host mapping inside boot.json.
type BootHostEntry struct {
	Host          string `json:"host"`
	Slot          string `json:"slot"`
	BasicUsername string `json:"basic_username,omitempty"`
	GHHost        string `json:"gh_host,omitempty"`
	GHUser        string `json:"gh_user,omitempty"`
	NPMRCRegistry string `json:"npmrc_registry,omitempty"`
	Placeholder   string `json:"placeholder,omitempty"`
}

// BootGitInfo carries non-secret Git author and signing configuration into the
// container via boot.json.
type BootGitInfo struct {
	Name          string `json:"name,omitempty"`
	Email         string `json:"email,omitempty"`
	SignCommits   bool   `json:"sign_commits"`
	SigningPubKey string `json:"signing_pubkey,omitempty"`
}

// BootConfig is the read-only initialization payload mounted at
// /run/cohotfs/boot.json for cohotfs-shim.
type BootConfig struct {
	WSID       string          `json:"ws_id"`
	BootNonce  string          `json:"boot_nonce"`
	AuthMode   string          `json:"auth_mode"`
	Detached   bool            `json:"detached"`
	NetworkCut bool            `json:"network_cut"`
	Profile    string          `json:"profile,omitempty"`
	Git        BootGitInfo     `json:"git"`
	Hosts      []BootHostEntry `json:"hosts,omitempty"`
}

// UsageCounter records UTC daily request counts for one (profile, host) pair.
type UsageCounter struct {
	DateUTC  string `json:"date_utc"`
	Requests int64  `json:"requests"`
}

// UsageFile is the root schema for ~/.local/state/cohotfs/usage.json.
type UsageFile struct {
	Counters map[string]UsageCounter `json:"counters"`
}

// LoadUsage loads usage.json, returning an empty UsageFile if absent.
func LoadUsage(path string) (*UsageFile, error) {
	uf, err := ReadJSON[UsageFile](path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &UsageFile{Counters: make(map[string]UsageCounter)}, nil
		}
		return nil, err
	}
	if uf.Counters == nil {
		uf.Counters = make(map[string]UsageCounter)
	}
	return &uf, nil
}

// SaveUsage atomically persists usage.json with mode 0600.
func SaveUsage(path string, u *UsageFile) error {
	if u == nil {
		u = &UsageFile{Counters: make(map[string]UsageCounter)}
	}
	if u.Counters == nil {
		u.Counters = make(map[string]UsageCounter)
	}
	return WriteJSONAtomic(path, u, 0o600)
}

// HTTPClientForIPC returns an http.Client configured to dial addr via
// DialLocalIPC with proxy resolution disabled so host HTTP_PROXY variables do
// not interfere with local Unix socket or Windows Named Pipe IPC.
func HTTPClientForIPC(addr string, timeout time.Duration) *http.Client {
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return DialLocalIPC(ctx, addr)
		},
		DisableCompression: true,
		DisableKeepAlives:  runtime.GOOS == "windows",
		ForceAttemptHTTP2:  false,
		MaxIdleConns:       4,
		IdleConnTimeout:    30 * time.Second,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
	}
}
