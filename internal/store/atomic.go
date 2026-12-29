package store

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const (
	wsidAlphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
	wsidLength   = 12

	// DefaultMaxJSONBytes caps JSON state file reads in ReadJSON.
	DefaultMaxJSONBytes int64 = 16 * 1024 * 1024
)

// WriteFileAtomic ensures the parent directory is a private non-symlink
// directory owned by the current user, writes data to a temporary file in that
// directory, sets perm, fsyncs the file, and atomically renames it onto path.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	if path == "" {
		return fmt.Errorf("atomic write path must not be empty")
	}
	path = filepath.Clean(path)
	dir := filepath.Dir(path)
	if err := EnsurePrivateDir(dir); err != nil {
		return fmt.Errorf("ensure parent dir for %q: %w", path, err)
	}

	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file for %q: %w", path, err)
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
		return fmt.Errorf("write temp file for %q: %w", path, err)
	}
	if err := tmp.Chmod(perm); err != nil {
		return fmt.Errorf("chmod temp file for %q: %w", path, err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("sync temp file for %q: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		closed = true
		return fmt.Errorf("close temp file for %q: %w", path, err)
	}
	closed = true

	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("rename temp file onto %q: %w", path, err)
	}
	tmpName = ""
	syncDirPlatform(dir)
	return nil
}

// ReadFileNoFollow opens path without following symlinks/reparse points,
// verifies it is a regular file owned by the current user, and reads at most
// maxBytes (if maxBytes > 0). A dangling symlink returns a refusal error that
// does NOT satisfy errors.Is(err, os.ErrNotExist).
func ReadFileNoFollow(path string, maxBytes int64) ([]byte, error) {
	if path == "" {
		return nil, fmt.Errorf("read path must not be empty")
	}
	path = filepath.Clean(path)

	f, err := openNoFollowFile(path, os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	fi, err := verifyPrivateRegularFile(f, path)
	if err != nil {
		return nil, err
	}
	if maxBytes > 0 && fi.Size() > maxBytes {
		return nil, fmt.Errorf("file %q exceeds maximum size (%d > %d bytes)", path, fi.Size(), maxBytes)
	}

	var r io.Reader = f
	if maxBytes > 0 {
		r = io.LimitReader(f, maxBytes+1)
	}
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", path, err)
	}
	if maxBytes > 0 && int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file %q exceeds maximum size (%d bytes)", path, maxBytes)
	}
	return data, nil
}

// ReadJSON reads (without following symlinks) and decodes a JSON file into a
// value of type T.
func ReadJSON[T any](path string) (T, error) {
	var zero T
	data, err := ReadFileNoFollow(path, DefaultMaxJSONBytes)
	if err != nil {
		return zero, err
	}
	var out T
	if err := json.Unmarshal(data, &out); err != nil {
		return zero, fmt.Errorf("decode JSON %q: %w", path, err)
	}
	return out, nil
}

// WriteJSONAtomic encodes v as indented JSON with a trailing newline and
// writes it atomically to path with permissions perm.
func WriteJSONAtomic(path string, v any, perm os.FileMode) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("encode JSON for %q: %w", path, err)
	}
	data = append(data, '\n')
	return WriteFileAtomic(path, data, perm)
}

// GenerateWSID generates a cryptographically random 12-character workspace ID
// from [a-z0-9] using rejection sampling to avoid modulo bias.
func GenerateWSID() (string, error) {
	const maxUnbiased = 256 - (256 % len(wsidAlphabet)) // 252
	var out [wsidLength]byte
	var buf [32]byte
	n := 0
	for n < wsidLength {
		if _, err := rand.Read(buf[:]); err != nil {
			return "", fmt.Errorf("generate workspace id: %w", err)
		}
		for _, b := range buf {
			if int(b) >= maxUnbiased {
				continue
			}
			out[n] = wsidAlphabet[int(b)%len(wsidAlphabet)]
			n++
			if n == wsidLength {
				break
			}
		}
	}
	return string(out[:]), nil
}

// ValidateWSID verifies that wsID is exactly 12 lowercase ASCII alphanumeric
// characters matching [a-z0-9]{12}.
func ValidateWSID(wsID string) error {
	if len(wsID) != wsidLength {
		return fmt.Errorf("invalid workspace id %q: length %d, want %d", wsID, len(wsID), wsidLength)
	}
	for i := 0; i < len(wsID); i++ {
		c := wsID[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
			return fmt.Errorf("invalid workspace id %q: disallowed character at index %d", wsID, i)
		}
	}
	return nil
}

// EnsurePrivateDir ensures dir exists as a real (non-symlink) directory owned
// by the current user with private permissions (0700 on Unix, protected owner
// SDDL on Windows).
func EnsurePrivateDir(dir string) error {
	return ensurePrivateDirPlatform(dir)
}
