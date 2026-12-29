package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	// DefaultAuditMaxBytes is the default 10 MiB rotation threshold for audit.jsonl.
	DefaultAuditMaxBytes int64 = 10 * 1024 * 1024

	// DefaultAuditMaxBackups is the default number of rotated backup files retained.
	DefaultAuditMaxBackups = 5
)

// AuditEntry contains strictly the allowed non-secret keys written to audit.jsonl.
// Secret headers, raw placeholders, and HTTP payloads must never be added here.
type AuditEntry struct {
	TS              string `json:"ts"`
	WSID            string `json:"ws_id,omitempty"`
	Event           string `json:"event"`
	Profile         string `json:"profile,omitempty"`
	Host            string `json:"host,omitempty"`
	Method          string `json:"method,omitempty"`
	Path            string `json:"path,omitempty"`
	Decision        string `json:"decision,omitempty"`
	Status          int    `json:"status,omitempty"`
	Detail          string `json:"detail,omitempty"`
	SuppressedCount int64  `json:"suppressed_count,omitempty"`
}

// AuditLogger appends JSONL audit records to a private 0600 file with size-based
// rotation and bounded backup retention.
type AuditLogger struct {
	mu         sync.Mutex
	path       string
	maxBytes   int64
	maxBackups int
	file       *os.File
	size       int64
	closed     bool
}

// NewAuditLogger opens (or creates with mode 0600) an append-only JSONL audit
// logger at path. Non-positive maxBytes or maxBackups fall back to 10 MiB and
// 5 backups respectively.
func NewAuditLogger(path string, maxBytes int64, maxBackups int) (*AuditLogger, error) {
	if path == "" {
		return nil, errors.New("audit log path must not be empty")
	}
	path = filepath.Clean(path)
	if maxBytes <= 0 {
		maxBytes = DefaultAuditMaxBytes
	}
	if maxBackups <= 0 {
		maxBackups = DefaultAuditMaxBackups
	}

	if err := EnsurePrivateDir(filepath.Dir(path)); err != nil {
		return nil, fmt.Errorf("ensure audit log dir: %w", err)
	}

	f, size, err := openAuditFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY)
	if err != nil {
		return nil, err
	}

	return &AuditLogger{
		path:       path,
		maxBytes:   maxBytes,
		maxBackups: maxBackups,
		file:       f,
		size:       size,
	}, nil
}

func openAuditFile(path string, flags int) (*os.File, int64, error) {
	f, err := openNoFollowFile(path, flags, 0o600)
	if err != nil {
		return nil, 0, fmt.Errorf("open audit log %q: %w", path, err)
	}
	fi, err := verifyPrivateRegularFile(f, path)
	if err != nil {
		_ = f.Close()
		return nil, 0, err
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return nil, 0, fmt.Errorf("chmod 0600 audit log %q: %w", path, err)
	}
	return f, fi.Size(), nil
}

// Log writes entry as a single JSONL line, rotating when the active file would
// exceed maxBytes. If a previous rotation left the file handle closed, Log
// lazily reopens the active log file.
func (l *AuditLogger) Log(entry AuditEntry) error {
	if l == nil {
		return errors.New("audit logger is nil")
	}
	if entry.TS == "" {
		entry.TS = time.Now().UTC().Format(time.RFC3339Nano)
	}
	line, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("marshal audit entry: %w", err)
	}
	line = append(line, '\n')

	l.mu.Lock()
	defer l.mu.Unlock()

	if l.closed {
		return errors.New("audit logger is closed")
	}
	if l.file == nil {
		f, size, err := openAuditFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY)
		if err != nil {
			return fmt.Errorf("reopen audit log %q: %w", l.path, err)
		}
		l.file = f
		l.size = size
	}

	if l.size > 0 && l.size+int64(len(line)) > l.maxBytes {
		if err := l.rotateLocked(); err != nil {
			return err
		}
	}

	n, err := l.file.Write(line)
	l.size += int64(n)
	if err != nil {
		return fmt.Errorf("write audit log %q: %w", l.path, err)
	}
	return nil
}

func (l *AuditLogger) rotateLocked() error {
	if l.file != nil {
		if err := l.file.Close(); err != nil {
			l.file = nil
			l.size = 0
			return fmt.Errorf("close audit log before rotation: %w", err)
		}
		l.file = nil
		l.size = 0
	}

	oldest := fmt.Sprintf("%s.%d", l.path, l.maxBackups)
	if err := os.Remove(oldest); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove oldest audit backup %q: %w", oldest, err)
	}

	for i := l.maxBackups - 1; i >= 1; i-- {
		src := fmt.Sprintf("%s.%d", l.path, i)
		dst := fmt.Sprintf("%s.%d", l.path, i+1)
		if err := os.Rename(src, dst); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("rotate audit backup %q -> %q: %w", src, dst, err)
		}
	}

	firstBackup := fmt.Sprintf("%s.1", l.path)
	if err := os.Rename(l.path, firstBackup); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("rotate active audit log %q -> %q: %w", l.path, firstBackup, err)
	}

	f, size, err := openAuditFile(l.path, os.O_CREATE|os.O_EXCL|os.O_APPEND|os.O_WRONLY)
	if err != nil {
		return err
	}
	l.file = f
	l.size = size
	return nil
}

// Close closes the underlying audit log file. Calling Close multiple times is safe.
func (l *AuditLogger) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.closed {
		return nil
	}
	l.closed = true
	if l.file == nil {
		return nil
	}
	err := l.file.Close()
	l.file = nil
	return err
}
