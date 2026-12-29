package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/gosuda/cohotfs/internal/broker"
	"github.com/gosuda/cohotfs/internal/store"
)

const (
	defaultBrokerClientTimeout = 30 * time.Second
	defaultBrokerHealthTimeout = 1 * time.Second
	defaultBrokerStartTimeout  = 5 * time.Second
	maxBrokerRespBytes         = 4 << 20
)

// APIError represents a non-2xx HTTP control response from the local broker
// or a workspace worker.
type APIError struct {
	StatusCode int
	Message    string
	RawBody    []byte
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("HTTP %d: %s", e.StatusCode, e.Message)
	}
	return fmt.Sprintf("HTTP %d", e.StatusCode)
}

// BrokerClient communicates with the local cohotfs broker over its private
// Unix socket or Windows Named Pipe IPC endpoint.
type BrokerClient struct {
	paths        *store.Paths
	httpClient   *http.Client
	execPathFn   func() (string, error)
	startTimeout time.Duration
}

// NewBrokerClient constructs a BrokerClient targeting paths.BrokerAddr.
func NewBrokerClient(paths *store.Paths) *BrokerClient {
	return &BrokerClient{
		paths:        paths,
		httpClient:   store.HTTPClientForIPC(paths.BrokerAddr, defaultBrokerClientTimeout),
		execPathFn:   os.Executable,
		startTimeout: defaultBrokerStartTimeout,
	}
}

// Close releases any idle IPC connections held by the client.
func (c *BrokerClient) Close() {
	if c != nil && c.httpClient != nil {
		c.httpClient.CloseIdleConnections()
	}
}

// EnsureLocalBroker checks GET /health on paths.BrokerAddr; if absent, it
// acquires broker-start.lock, re-checks GET /health, spawns detached
// `<exe> broker serve`, and polls GET /health for up to 5 seconds.
func EnsureLocalBroker(ctx context.Context, paths *store.Paths) (*broker.HealthResponse, error) {
	if paths == nil {
		return nil, errors.New("broker client: paths must not be nil")
	}
	c := NewBrokerClient(paths)
	defer c.Close()
	return c.EnsureRunning(ctx)
}

// EnsureRunning guarantees the local broker is reachable on paths.BrokerAddr.
func (c *BrokerClient) EnsureRunning(ctx context.Context) (*broker.HealthResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if c == nil || c.paths == nil {
		return nil, errors.New("broker client: paths must not be nil")
	}

	if health, err := c.probeHealthShort(ctx); err == nil && health.OK {
		return health, nil
	}

	lockPath := filepath.Join(c.paths.StateDir, "broker-start.lock")
	lock, err := store.AcquireFileLock(lockPath)
	if err != nil {
		return nil, fmt.Errorf("acquire broker start lock: %w", err)
	}
	defer func() { _ = lock.Release() }()

	// Re-check under the startup lock in case a sibling CLI just started it.
	if health, err := c.probeHealthShort(ctx); err == nil && health.OK {
		return health, nil
	}

	exeFn := c.execPathFn
	if exeFn == nil {
		exeFn = os.Executable
	}
	exePath, err := exeFn()
	if err != nil {
		return nil, fmt.Errorf("resolve cohotfs executable path: %w", err)
	}

	cmd := exec.Command(exePath, "broker", "serve")
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil
	configureDetachedCmd(cmd)

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("spawn local broker: %w", err)
	}

	exitCh := make(chan error, 1)
	go func() {
		exitCh <- cmd.Wait()
	}()

	killAndReap := func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		select {
		case <-exitCh:
		case <-time.After(2 * time.Second):
		}
	}

	timeout := c.startTimeout
	if timeout <= 0 {
		timeout = defaultBrokerStartTimeout
	}
	deadline := time.Now().Add(timeout)
	backoff := 40 * time.Millisecond

	for {
		if health, err := c.probeHealthShort(ctx); err == nil && health.OK {
			return health, nil
		}

		select {
		case exitErr := <-exitCh:
			// Broker exited early; check one final time in case another instance
			// won the bind race cleanly.
			if health, err := c.probeHealthShort(ctx); err == nil && health.OK {
				return health, nil
			}
			if exitErr != nil {
				return nil, fmt.Errorf("local broker exited during startup: %w", exitErr)
			}
			return nil, errors.New("local broker exited unexpectedly during startup")
		default:
		}

		if time.Now().After(deadline) {
			killAndReap()
			return nil, fmt.Errorf("timed out waiting %s for local broker to become healthy on %s", timeout, c.paths.BrokerAddr)
		}

		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			killAndReap()
			return nil, ctx.Err()
		case <-timer.C:
		}
		if backoff < 150*time.Millisecond {
			backoff += 20 * time.Millisecond
		}
	}
}

func (c *BrokerClient) probeHealthShort(ctx context.Context) (*broker.HealthResponse, error) {
	probeCtx, cancel := context.WithTimeout(ctx, defaultBrokerHealthTimeout)
	defer cancel()
	return c.Health(probeCtx)
}

// Health calls GET /health on the local broker.
func (c *BrokerClient) Health(ctx context.Context) (*broker.HealthResponse, error) {
	var resp broker.HealthResponse
	if err := c.doJSON(ctx, http.MethodGet, "/health", nil, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// Prepare calls POST /sessions/prepare on the local broker.
func (c *BrokerClient) Prepare(ctx context.Context, req broker.PrepareRequest) (*broker.PrepareResponse, error) {
	if req.ProtoVersion == 0 {
		req.ProtoVersion = broker.ProtoVersion
	}
	var resp broker.PrepareResponse
	if err := c.doJSON(ctx, http.MethodPost, "/sessions/prepare", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// Attach calls POST /sessions/attach on the local broker.
func (c *BrokerClient) Attach(ctx context.Context, req broker.AttachRequest) (*broker.AttachResponse, error) {
	if req.ProtoVersion == 0 {
		req.ProtoVersion = broker.ProtoVersion
	}
	var resp broker.AttachResponse
	if err := c.doJSON(ctx, http.MethodPost, "/sessions/attach", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// Detach calls POST /sessions/detach on the local broker.
func (c *BrokerClient) Detach(ctx context.Context, req broker.DetachRequest) (*broker.DetachResponse, error) {
	if req.ProtoVersion == 0 {
		req.ProtoVersion = broker.ProtoVersion
	}
	var resp broker.DetachResponse
	if err := c.doJSON(ctx, http.MethodPost, "/sessions/detach", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// Remove calls POST /sessions/remove on the local broker.
func (c *BrokerClient) Remove(ctx context.Context, req broker.RemoveRequest) (*broker.StatusResponse, error) {
	if req.ProtoVersion == 0 {
		req.ProtoVersion = broker.ProtoVersion
	}
	var resp broker.StatusResponse
	if err := c.doJSON(ctx, http.MethodPost, "/sessions/remove", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// Unattach calls POST /sessions/unattach on the local broker to stop the uplink
// watchdog and clear active placeholders/worker_pubkey without tombstoning
// Detached or NetworkCut. HTTP 404 is treated as an idempotent success.
func (c *BrokerClient) Unattach(ctx context.Context, wsID string) error {
	if err := store.ValidateWSID(wsID); err != nil {
		return err
	}
	err := c.doJSON(ctx, http.MethodPost, "/sessions/unattach", broker.UnattachRequest{
		ProtoVersion: broker.ProtoVersion,
		WSID:         wsID,
	}, nil)
	if err == nil {
		return nil
	}
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
		return nil
	}
	return err
}

// ListSessions calls GET /sessions on the local broker.
func (c *BrokerClient) ListSessions(ctx context.Context) (*broker.SessionsResponse, error) {
	var resp broker.SessionsResponse
	if err := c.doJSON(ctx, http.MethodGet, "/sessions", nil, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// Reload calls POST /reload on the local broker.
func (c *BrokerClient) Reload(ctx context.Context) (*broker.StatusResponse, error) {
	payload := struct {
		ProtoVersion int `json:"proto_version"`
	}{ProtoVersion: broker.ProtoVersion}
	var resp broker.StatusResponse
	if err := c.doJSON(ctx, http.MethodPost, "/reload", payload, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (c *BrokerClient) doJSON(ctx context.Context, method, endpoint string, reqBody any, dst any) error {
	if ctx == nil {
		ctx = context.Background()
	}
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("encode broker request %s %s: %w", method, endpoint, err)
		}
		bodyReader = bytes.NewReader(raw)
	}

	req, err := http.NewRequestWithContext(ctx, method, "http://broker.local"+endpoint, bodyReader)
	if err != nil {
		return fmt.Errorf("build broker request %s %s: %w", method, endpoint, err)
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBrokerRespBytes+1))
	if err != nil {
		return fmt.Errorf("read broker response %s %s: %w", method, endpoint, err)
	}
	if len(data) > maxBrokerRespBytes {
		return fmt.Errorf("broker response %s %s exceeds size limit", method, endpoint)
	}

	if resp.StatusCode >= 400 {
		var errBody struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(data, &errBody)
		msg := strings.TrimSpace(errBody.Error)
		if msg == "" {
			msg = strings.TrimSpace(string(data))
		}
		return &APIError{
			StatusCode: resp.StatusCode,
			Message:    msg,
			RawBody:    data,
		}
	}

	if dst != nil && len(bytes.TrimSpace(data)) > 0 {
		if err := json.Unmarshal(data, dst); err != nil {
			return fmt.Errorf("decode broker response %s %s: %w", method, endpoint, err)
		}
	}
	return nil
}
