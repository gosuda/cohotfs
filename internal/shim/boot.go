package shim

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const (
	// DefaultBootJSONPath is the default read-only mount path for boot.json
	// inside the guest container.
	DefaultBootJSONPath = "/run/cohotfs/boot.json"

	// MaxBootConfigBytes bounds boot.json reads to 1 MiB.
	MaxBootConfigBytes int64 = 1 << 20
)

// BootHostEntry describes one placeholder host mapping inside boot.json.
// Its JSON tags match internal/store.BootHostEntry verbatim.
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
// container via boot.json. Its JSON tags match internal/store.BootGitInfo
// verbatim.
type BootGitInfo struct {
	Name          string `json:"name,omitempty"`
	Email         string `json:"email,omitempty"`
	SignCommits   bool   `json:"sign_commits"`
	SigningPubKey string `json:"signing_pubkey,omitempty"`
}

// BootConfig is the read-only initialization payload mounted at
// /run/cohotfs/boot.json for cohotfs-shim. Its JSON tags match
// internal/store.BootConfig verbatim.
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

// LoadBootConfig reads and decodes boot.json from path with a strict 1 MiB
// size bound and refuses symlinks or non-regular files.
func LoadBootConfig(path string) (*BootConfig, error) {
	if path == "" {
		return nil, errors.New("boot config path must not be empty")
	}
	data, err := readRegularFileBounded(path, MaxBootConfigBytes)
	if err != nil {
		return nil, fmt.Errorf("read boot config %q: %w", path, err)
	}
	var cfg BootConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("decode boot config %q: %w", path, err)
	}
	return &cfg, nil
}

// readRegularFileBounded reads path after verifying via Lstat and fstat that
// the target is a regular non-symlink file and does not exceed maxBytes.
func readRegularFileBounded(path string, maxBytes int64) ([]byte, error) {
	if path == "" {
		return nil, errors.New("file path must not be empty")
	}
	path = filepath.Clean(path)
	if err := verifyNoSymlinkParents(path); err != nil {
		return nil, err
	}

	lfi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing symlink %q", path)
	}
	if !lfi.Mode().IsRegular() {
		return nil, fmt.Errorf("path %q is not a regular file", path)
	}
	if maxBytes > 0 && lfi.Size() > maxBytes {
		return nil, fmt.Errorf("file %q exceeds maximum size (%d > %d bytes)", path, lfi.Size(), maxBytes)
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || !os.SameFile(lfi, fi) {
		return nil, fmt.Errorf("file %q changed during open", path)
	}
	if maxBytes > 0 && fi.Size() > maxBytes {
		return nil, fmt.Errorf("file %q exceeds maximum size (%d > %d bytes)", path, fi.Size(), maxBytes)
	}

	return readAllBounded(f, path, maxBytes)
}

// readFileBoundedAllowSymlink opens path (following symlinks, e.g. system CA
// bundle symlinks across Linux distributions), verifies the resolved target is
// a regular file, and reads at most maxBytes.
func readFileBoundedAllowSymlink(path string, maxBytes int64) ([]byte, error) {
	if path == "" {
		return nil, errors.New("file path must not be empty")
	}
	path = filepath.Clean(path)

	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("path %q is not a regular file", path)
	}
	if maxBytes > 0 && fi.Size() > maxBytes {
		return nil, fmt.Errorf("file %q exceeds maximum size (%d > %d bytes)", path, fi.Size(), maxBytes)
	}

	return readAllBounded(f, path, maxBytes)
}

func readAllBounded(r io.Reader, label string, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		return io.ReadAll(r)
	}
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file %q exceeds maximum size (%d bytes)", label, maxBytes)
	}
	return data, nil
}
