package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gosuda/cohotfs/internal/store"
)

const (
	// MaxCtlEnvelopeBytes bounds the stdin JSON CtlEnvelope read by RunCtl (1 MiB).
	MaxCtlEnvelopeBytes = 1 << 20

	// MaxCtlResponseBytes bounds the HTTP response body forwarded to stdout by RunCtl (1 MiB).
	MaxCtlResponseBytes = 1 << 20

	defaultCtlHTTPTimeout = 60 * time.Second
)

// RunCtl reads a single bounded JSON CtlEnvelope (<= 1 MiB) from stdin,
// validates the method and path against the worker control allowlist, forwards
// the HTTP request to worker.sock via store.HTTPClientForIPC, and writes a JSON
// CtlResponse to stdout.
func RunCtl(ctx context.Context, paths *store.Paths, wsID, runtimeDirOverride string, stdin io.Reader, stdout io.Writer) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if paths == nil {
		return errors.New("worker ctl: paths must not be nil")
	}
	if err := store.ValidateWSID(wsID); err != nil {
		return err
	}
	if stdin == nil || stdout == nil {
		return errors.New("worker ctl: stdin and stdout must not be nil")
	}

	var env CtlEnvelope
	if err := decodeStrictJSONBody(stdin, MaxCtlEnvelopeBytes, &env); err != nil {
		return fmt.Errorf("worker ctl: invalid envelope: %w", err)
	}
	if !isAllowedCtlRoute(env.Method, env.Path) {
		return fmt.Errorf("worker ctl: disallowed route %s %q", env.Method, env.Path)
	}

	rtDir, err := resolveCtlRuntimeDir(paths, wsID, runtimeDirOverride)
	if err != nil {
		return err
	}

	workerAddr := paths.WorkerIPCAddr(rtDir, wsID)
	client := store.HTTPClientForIPC(workerAddr, defaultCtlHTTPTimeout)
	defer client.CloseIdleConnections()

	var bodyReader io.Reader
	if env.Method == http.MethodPost {
		trimmed := bytes.TrimSpace(env.Body)
		if len(trimmed) > 0 {
			bodyReader = bytes.NewReader(trimmed)
		} else {
			bodyReader = bytes.NewReader([]byte("{}"))
		}
	}

	httpReq, err := http.NewRequestWithContext(ctx, env.Method, "http://worker.local"+env.Path, bodyReader)
	if err != nil {
		return fmt.Errorf("worker ctl: build request: %w", err)
	}
	if env.Method == http.MethodPost {
		httpReq.Header.Set("Content-Type", "application/json")
	}

	resp, err := client.Do(httpReq)
	if err != nil {
		return fmt.Errorf("worker ctl: forward %s %s: %w", env.Method, env.Path, err)
	}
	defer func() { _ = resp.Body.Close() }()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, MaxCtlResponseBytes+1))
	if err != nil {
		return fmt.Errorf("worker ctl: read response: %w", err)
	}
	if len(respBody) > MaxCtlResponseBytes {
		return fmt.Errorf("worker ctl: response body exceeds maximum size (%d bytes)", MaxCtlResponseBytes)
	}

	ctlResp := CtlResponse{
		Status: resp.StatusCode,
	}
	trimmedBody := bytes.TrimSpace(respBody)
	if len(trimmedBody) > 0 {
		if json.Valid(trimmedBody) {
			ctlResp.Body = json.RawMessage(trimmedBody)
		} else {
			ctlResp.Error = string(trimmedBody)
		}
	}

	encoded, err := json.Marshal(ctlResp)
	if err != nil {
		return fmt.Errorf("worker ctl: encode response: %w", err)
	}
	encoded = append(encoded, '\n')
	if _, err := stdout.Write(encoded); err != nil {
		return fmt.Errorf("worker ctl: write stdout: %w", err)
	}
	return nil
}

func isAllowedCtlRoute(method, path string) bool {
	switch method {
	case http.MethodGet:
		return path == "/status"
	case http.MethodPost:
		switch path {
		case "/bootstrap", "/allocate-port", "/detach", "/cut-network", "/stop":
			return true
		}
	}
	return false
}

func resolveCtlRuntimeDir(paths *store.Paths, wsID, runtimeDirOverride string) (string, error) {
	override := strings.TrimSpace(runtimeDirOverride)
	if override != "" {
		return validateRuntimeDirUnderBase(paths.RuntimeBaseDir, wsID, override)
	}

	meta, err := store.LoadWorkspaceMeta(paths.WorkspaceMetaPath(wsID))
	if err != nil {
		return "", fmt.Errorf("worker ctl: load workspace meta: %w", err)
	}
	if meta.WSID != "" && meta.WSID != wsID {
		return "", fmt.Errorf("worker ctl: meta.json ws_id mismatch (%q != %q)", meta.WSID, wsID)
	}
	rtDir := strings.TrimSpace(meta.RuntimeDir)
	if rtDir == "" || !filepath.IsAbs(rtDir) {
		return "", fmt.Errorf("worker ctl: invalid runtime_dir %q in meta.json", meta.RuntimeDir)
	}
	return filepath.Clean(rtDir), nil
}

// validateRuntimeDirUnderBase enforces exact per-workspace confinement:
// candidate must resolve to <baseDir>/<wsID> (never another workspace or
// arbitrary subpath), fails closed on any EvalSymlinks error, and verifies
// non-symlink ownership when the directory already exists.
func validateRuntimeDirUnderBase(baseDir, wsID, candidate string) (string, error) {
	if strings.TrimSpace(baseDir) == "" {
		return "", errors.New("worker ctl: runtime base directory is empty")
	}
	if err := store.ValidateWSID(wsID); err != nil {
		return "", fmt.Errorf("worker ctl: %w", err)
	}
	if !filepath.IsAbs(candidate) {
		return "", fmt.Errorf("worker ctl: runtime dir override %q must be an absolute path", candidate)
	}

	absBase, err := filepath.Abs(filepath.Clean(baseDir))
	if err != nil {
		return "", fmt.Errorf("worker ctl: resolve runtime base: %w", err)
	}
	absCand, err := filepath.Abs(filepath.Clean(candidate))
	if err != nil {
		return "", fmt.Errorf("worker ctl: resolve runtime dir override: %w", err)
	}

	expectedCand := filepath.Join(absBase, wsID)
	if absCand != expectedCand {
		return "", fmt.Errorf("worker ctl: runtime dir override %q does not match expected workspace dir %q", candidate, expectedCand)
	}

	evalBase, err := evalSymlinksWithAncestor(absBase)
	if err != nil {
		return "", fmt.Errorf("worker ctl: resolve runtime base symlinks: %w", err)
	}
	expectedEval := filepath.Join(evalBase, wsID)

	fi, err := os.Lstat(absCand)
	if err != nil {
		if !os.IsNotExist(err) {
			return "", fmt.Errorf("worker ctl: lstat runtime dir override %q: %w", absCand, err)
		}
		evalCand, aerr := evalSymlinksWithAncestor(absCand)
		if aerr != nil {
			return "", fmt.Errorf("worker ctl: resolve runtime dir override symlinks: %w", aerr)
		}
		if evalCand != expectedEval {
			return "", fmt.Errorf("worker ctl: resolved runtime dir override %q escapes expected workspace dir %q", evalCand, expectedEval)
		}
		return absCand, nil
	}

	if fi.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("worker ctl: refusing symlink runtime dir override %q", absCand)
	}
	if !fi.IsDir() {
		return "", fmt.Errorf("worker ctl: runtime dir override %q is not a directory", absCand)
	}

	evalCand, err := filepath.EvalSymlinks(absCand)
	if err != nil {
		return "", fmt.Errorf("worker ctl: eval symlinks on runtime dir override %q: %w", absCand, err)
	}
	if filepath.Clean(evalCand) != expectedEval {
		return "", fmt.Errorf("worker ctl: resolved runtime dir override %q escapes expected workspace dir %q", evalCand, expectedEval)
	}

	if err := store.EnsurePrivateDir(absCand); err != nil {
		return "", fmt.Errorf("worker ctl: verify private runtime dir %q: %w", absCand, err)
	}
	return absCand, nil
}

// evalSymlinksWithAncestor resolves symlinks for path; if path does not yet
// exist, it walks up to the nearest existing ancestor, resolves symlinks on
// that ancestor (failing closed on any error), and reattaches the missing tail.
func evalSymlinksWithAncestor(path string) (string, error) {
	cur := filepath.Clean(path)
	var tail []string

	for {
		if _, err := os.Lstat(cur); err == nil {
			resolved, rerr := filepath.EvalSymlinks(cur)
			if rerr != nil {
				return "", rerr
			}
			out := filepath.Clean(resolved)
			for i := len(tail) - 1; i >= 0; i-- {
				out = filepath.Join(out, tail[i])
			}
			return filepath.Clean(out), nil
		} else if !os.IsNotExist(err) {
			return "", err
		}

		parent := filepath.Dir(cur)
		if parent == cur {
			return "", fmt.Errorf("no existing ancestor for %q", path)
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}
