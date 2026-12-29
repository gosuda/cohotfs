package worker

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gosuda/cohotfs/internal/l3net"
	"github.com/gosuda/cohotfs/internal/policy"
	"github.com/gosuda/cohotfs/internal/store"
)

const (
	testWSID       = "k7m2p9q4r8x1"
	testImageRef   = "ghcr.io/gosuda/cohotfs-baseimages/dev-cli:stable"
	testBootNonce  = "nonce-9f8e7d6c5b403210"
	testProfileCA  = "-----BEGIN CERTIFICATE-----\nMIIBTESTCERTDATA\n-----END CERTIFICATE-----\n"
)

func testPinnedDigest() string {
	return "sha256:" + strings.Repeat("b2", 32)
}

func testCanonicalRef() string {
	return "ghcr.io/gosuda/cohotfs-baseimages/dev-cli@" + testPinnedDigest()
}

func shortRuntimeBase(t *testing.T) string {
	t.Helper()
	base := "/tmp"
	if goruntime.GOOS == "windows" {
		base = ""
	}
	dir, err := os.MkdirTemp(base, "ch-")
	if err != nil {
		t.Fatalf("create short runtime temp dir: %v", err)
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(dir)
	})
	return dir
}

func newTestPaths(t *testing.T) *store.Paths {
	t.Helper()
	paths, err := store.ResolvePathsWithBase(t.TempDir(), shortRuntimeBase(t))
	if err != nil {
		t.Fatalf("ResolvePathsWithBase: %v", err)
	}
	return paths
}

func newTestBrokerKeys(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	return pub, priv
}

type fakeSandbox struct {
	pid      int
	outR     *io.PipeReader
	outW     *io.PipeWriter
	errR     *io.PipeReader
	errW     *io.PipeWriter
	exitCh   chan error
	exitOnce sync.Once

	ignoreTerminate atomic.Bool
	terminated      atomic.Bool
	killed          atomic.Bool
	exited          atomic.Bool
}

func newFakeSandbox(pid int) *fakeSandbox {
	outR, outW := io.Pipe()
	errR, errW := io.Pipe()
	return &fakeSandbox{
		pid:    pid,
		outR:   outR,
		outW:   outW,
		errR:   errR,
		errW:   errW,
		exitCh: make(chan error, 1),
	}
}

func (f *fakeSandbox) PID() int              { return f.pid }
func (f *fakeSandbox) Stdout() io.ReadCloser { return f.outR }
func (f *fakeSandbox) Stderr() io.ReadCloser { return f.errR }

func (f *fakeSandbox) Wait() error {
	err := <-f.exitCh
	_ = f.outW.Close()
	_ = f.errW.Close()
	f.exited.Store(true)
	return err
}

func (f *fakeSandbox) Terminate() error {
	f.terminated.Store(true)
	if !f.ignoreTerminate.Load() {
		f.Exit(nil)
	}
	return nil
}

func (f *fakeSandbox) Kill() error {
	f.killed.Store(true)
	f.Exit(errors.New("signal: killed"))
	return nil
}

func (f *fakeSandbox) Exit(err error) {
	f.exitOnce.Do(func() {
		f.exitCh <- err
	})
}

func (f *fakeSandbox) EmitReady(nonce string) {
	go func() {
		_, _ = fmt.Fprintf(f.outW, "{\"event\":\"ready\",\"boot_nonce\":%q}\n", nonce)
	}()
}

func stubExtractShim(t *testing.T) func(shimsDir, version, goarch string) (string, error) {
	t.Helper()
	return func(shimsDir, version, goarch string) (string, error) {
		if err := store.EnsurePrivateDir(shimsDir); err != nil {
			return "", err
		}
		p := filepath.Join(shimsDir, fmt.Sprintf("cohotfs-shim-%s-%s", version, goarch))
		if err := os.WriteFile(p, []byte("stub-shim"), 0o755); err != nil {
			return "", err
		}
		return p, nil
	}
}

func stubEnsureImageCached(_ context.Context, _, _, _ string, _ []string, _ func()) (string, error) {
	return testCanonicalRef(), nil
}

func newBaseBrokerBootstrapReq(brokerPub ed25519.PublicKey) BootstrapRequest {
	return BootstrapRequest{
		ProtoVersion: ProtoVersion,
		WSID:         testWSID,
		Name:         "backend",
		AuthMode:     "broker",
		Profile:      "work",
		ImageRef:     testImageRef,
		BrokerPubKey: l3net.FormatEd25519PubKey(brokerPub),
		ProfileCACRT: testProfileCA,
		DNSServers:   []string{"1.1.1.1"},
		MITMDomains:  []string{"github.com", "api.github.com"},
		SignCommits:  true,
		Volumes: store.WorkspaceVolumes{
			Root: testWSID + "-root",
			Home: testWSID + "-home",
			Work: testWSID + "-work",
		},
		Sizes: store.WorkspaceSizes{
			Home:          "1g",
			Work:          "2g",
			RootMaxBlocks: "8g",
			Tmp:           "1g",
		},
		Resources: store.WorkspaceResources{
			CPUs:      2,
			Memory:    "2g",
			PIDsLimit: 1024,
		},
		BootConfig: store.BootConfig{
			WSID:      testWSID,
			BootNonce: testBootNonce,
			AuthMode:  "broker",
			Profile:   "work",
		},
		EnvLines: []string{
			"SSL_CERT_FILE=/run/cohotfs/ca-bundle.crt",
			"GH_TOKEN=cohotfs_ph_" + testWSID + "_gh_000000",
		},
		RungvxBin:   "rungvx",
		ShimVersion: "v2-test",
	}
}

func doWorkerJSON(t *testing.T, client *http.Client, method, path string, reqBody any, respOut any) int {
	t.Helper()
	var body io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			t.Fatalf("marshal request %s %s: %v", method, path, err)
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, "http://worker.local"+path, body)
	if err != nil {
		t.Fatalf("build request %s %s: %v", method, path, err)
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("do request %s %s: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response %s %s: %v", method, path, err)
	}
	if respOut != nil {
		if err := json.Unmarshal(data, respOut); err != nil {
			t.Fatalf("decode response %s %s (%d, %q): %v", method, path, resp.StatusCode, string(data), err)
		}
	}
	return resp.StatusCode
}

func waitForPhase(t *testing.T, w *Worker, want string, timeout time.Duration) StatusResponse {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		st := w.Status()
		if st.Phase == want {
			return st
		}
		time.Sleep(10 * time.Millisecond)
	}
	st := w.Status()
	t.Fatalf("timed out waiting for phase %q; last status = %+v", want, st)
	return st
}

func waitWorkerExit(t *testing.T, runDone <-chan error, timeout time.Duration) error {
	t.Helper()
	select {
	case err := <-runDone:
		return err
	case <-time.After(timeout):
		t.Fatalf("timed out waiting for worker Run to exit")
		return nil
	}
}

func startTestWorker(t *testing.T, cfg WorkerConfig) (*Worker, *http.Client, <-chan error) {
	t.Helper()
	w, err := NewWorker(cfg)
	if err != nil {
		t.Fatalf("NewWorker: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	exited := make(chan struct{})
	runDone := make(chan error, 1)
	go func() {
		defer close(exited)
		runDone <- w.Run(ctx)
	}()
	client := store.HTTPClientForIPC(w.WorkerIPCAddr(), 5*time.Second)
	t.Cleanup(func() {
		client.CloseIdleConnections()
		cancel()
		w.Shutdown()
		select {
		case <-exited:
		case <-time.After(5 * time.Second):
			t.Errorf("worker Run did not exit during cleanup")
		}
	})
	return w, client, runDone
}

func TestRingBuffer(t *testing.T) {
	def := NewRingBuffer(0)
	if def.Cap() != DefaultRingBufferCapacity {
		t.Fatalf("default cap = %d, want %d", def.Cap(), DefaultRingBufferCapacity)
	}

	rb := NewRingBuffer(6)
	if n, err := rb.Write([]byte("abcd")); err != nil || n != 4 {
		t.Fatalf("Write(abcd) = %d, %v", n, err)
	}
	if got := string(rb.Bytes()); got != "abcd" {
		t.Fatalf("Bytes() = %q, want %q", got, "abcd")
	}

	// Wrap across boundary.
	if n, err := rb.Write([]byte("efgh")); err != nil || n != 4 {
		t.Fatalf("Write(efgh) = %d, %v", n, err)
	}
	if got := string(rb.Bytes()); got != "cdefgh" {
		t.Fatalf("Bytes() = %q, want %q", got, "cdefgh")
	}

	// Single write larger than capacity keeps trailing cap bytes.
	if n, err := rb.Write([]byte("0123456789")); err != nil || n != 10 {
		t.Fatalf("Write(0123456789) = %d, %v", n, err)
	}
	snap := rb.Bytes()
	if string(snap) != "456789" {
		t.Fatalf("Bytes() = %q, want %q", string(snap), "456789")
	}

	// Mutating returned snapshot must not mutate internal state.
	snap[0] = 'X'
	if got := string(rb.Bytes()); got != "456789" {
		t.Fatalf("snapshot mutation leaked: got %q", got)
	}

	// Concurrent writers and readers.
	var wg sync.WaitGroup
	conc := NewRingBuffer(128)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			payload := bytes.Repeat([]byte{byte('b' + id)}, 37)
			for j := 0; j < 200; j++ {
				_, _ = conc.Write(payload)
				_ = conc.Bytes()
			}
		}(i)
	}
	wg.Wait()
	if conc.Len() != 128 {
		t.Fatalf("Len() = %d, want 128", conc.Len())
	}
}

func TestAwaitingBootstrapTimeoutAutoExit(t *testing.T) {
	paths := newTestPaths(t)
	w, client, runDone := startTestWorker(t, WorkerConfig{
		WSID:             testWSID,
		Paths:            paths,
		BootstrapTimeout: 100 * time.Millisecond,
	})

	var st StatusResponse
	code := doWorkerJSON(t, client, http.MethodGet, "/status", nil, &st)
	if code != http.StatusOK {
		t.Fatalf("GET /status = %d, want 200", code)
	}
	if st.Phase != PhaseAwaitingBootstrap || st.WSID != testWSID || st.ProtoVersion != ProtoVersion {
		t.Fatalf("unexpected initial status: %+v", st)
	}

	if err := waitWorkerExit(t, runDone, 3*time.Second); err != nil {
		t.Fatalf("worker Run returned error on bootstrap timeout: %v", err)
	}

	// RAM-only awaiting_bootstrap must not have written meta.json.
	if _, err := os.Lstat(paths.WorkspaceMetaPath(testWSID)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("meta.json should not exist when never bootstrapped, stat err = %v", err)
	}
	if w.Status().Phase != PhaseStopped {
		t.Fatalf("final phase = %q, want %q", w.Status().Phase, PhaseStopped)
	}
}

func TestBootstrapValidationAndCreateDiskGate(t *testing.T) {
	paths := newTestPaths(t)
	brokerPub, _ := newTestBrokerKeys(t)

	var freePct atomic.Int64
	freePct.Store(5) // 5% < 10% create minimum

	_, client, _ := startTestWorker(t, WorkerConfig{
		WSID:                testWSID,
		Paths:               paths,
		BootstrapTimeout:    5 * time.Second,
		ExtractShimFunc:     stubExtractShim(t),
		EnsureImageFunc:     stubEnsureImageCached,
		DiskFreePercentFunc: func(string) (float64, error) { return float64(freePct.Load()), nil },
	})

	// 1. network_cut && !detached -> 400 Bad Request
	badCut := newBaseBrokerBootstrapReq(brokerPub)
	badCut.Detached = false
	badCut.NetworkCut = true
	var resp BootstrapResponse
	if code := doWorkerJSON(t, client, http.MethodPost, "/bootstrap", badCut, &resp); code != http.StatusBadRequest {
		t.Fatalf("network_cut && !detached status = %d, want 400 (resp=%+v)", code, resp)
	}

	// 2. Wrong proto_version -> 400
	badProto := newBaseBrokerBootstrapReq(brokerPub)
	badProto.ProtoVersion = 99
	if code := doWorkerJSON(t, client, http.MethodPost, "/bootstrap", badProto, &resp); code != http.StatusBadRequest {
		t.Fatalf("wrong proto_version status = %d, want 400", code)
	}

	// 3. Wrong ws_id -> 400
	badWS := newBaseBrokerBootstrapReq(brokerPub)
	badWS.WSID = "zzzzzzzzzzzz"
	if code := doWorkerJSON(t, client, http.MethodPost, "/bootstrap", badWS, &resp); code != http.StatusBadRequest {
		t.Fatalf("wrong ws_id status = %d, want 400", code)
	}

	// 4. Invalid auth_mode -> 400
	badAuth := newBaseBrokerBootstrapReq(brokerPub)
	badAuth.AuthMode = "invalid"
	if code := doWorkerJSON(t, client, http.MethodPost, "/bootstrap", badAuth, &resp); code != http.StatusBadRequest {
		t.Fatalf("invalid auth_mode status = %d, want 400", code)
	}

	// 5. Env line injection -> 400
	badEnv := newBaseBrokerBootstrapReq(brokerPub)
	badEnv.EnvLines = []string{"FOO=bar\nINJECTED=1"}
	if code := doWorkerJSON(t, client, http.MethodPost, "/bootstrap", badEnv, &resp); code != http.StatusBadRequest {
		t.Fatalf("env newline injection status = %d, want 400", code)
	}

	// 6. CreateMode with < 10% free disk -> 507 Insufficient Storage
	lowDisk := newBaseBrokerBootstrapReq(brokerPub)
	lowDisk.CreateMode = true
	if code := doWorkerJSON(t, client, http.MethodPost, "/bootstrap", lowDisk, &resp); code != http.StatusInsufficientStorage {
		t.Fatalf("low disk create status = %d, want 507 (resp=%+v)", code, resp)
	}

	// 7. Corrupt meta.json must fail closed without locking /bootstrap.
	if err := store.EnsurePrivateDir(paths.WorkspaceDir(testWSID)); err != nil {
		t.Fatalf("EnsurePrivateDir workspace dir: %v", err)
	}
	if err := os.WriteFile(paths.WorkspaceMetaPath(testWSID), []byte("{corrupt"), 0o600); err != nil {
		t.Fatalf("write corrupt meta.json: %v", err)
	}
	validReq := newBaseBrokerBootstrapReq(brokerPub)
	if code := doWorkerJSON(t, client, http.MethodPost, "/bootstrap", validReq, &resp); code != http.StatusInternalServerError {
		t.Fatalf("corrupt meta.json status = %d, want 500 (resp=%+v)", code, resp)
	}
	_ = os.Remove(paths.WorkspaceMetaPath(testWSID))
}

func TestBootstrapTombstoneConflictWithoutLockingThenDetachedRetry(t *testing.T) {
	paths := newTestPaths(t)
	brokerPub, _ := newTestBrokerKeys(t)

	// Pre-seed meta.json with detached=true, network_cut=false tombstone.
	lock, err := store.AcquireFileLock(paths.WorkspaceLockPath(testWSID))
	if err != nil {
		t.Fatalf("AcquireFileLock: %v", err)
	}
	if _, err := store.SaveWorkspaceMetaLocked(lock, paths.WorkspaceMetaPath(testWSID), store.WorkspaceMeta{
		WSID:       testWSID,
		Name:       "backend",
		AuthMode:   "broker",
		Profile:    "work",
		ImageRef:   testImageRef,
		State:      store.StateStopped,
		Detached:   true,
		NetworkCut: false,
	}); err != nil {
		_ = lock.Release()
		t.Fatalf("SaveWorkspaceMetaLocked: %v", err)
	}
	_ = lock.Release()

	var startCount atomic.Int32
	var l3ClientConn net.Conn
	var l3ConnMu sync.Mutex

	w, client, _ := startTestWorker(t, WorkerConfig{
		WSID:             testWSID,
		Paths:            paths,
		BootstrapTimeout: 5 * time.Second,
		L3AcceptTimeout:  2 * time.Second,
		BootReadyTimeout: 2 * time.Second,
		MonitorInterval:  50 * time.Millisecond,
		ExtractShimFunc:  stubExtractShim(t),
		EnsureImageFunc:  stubEnsureImageCached,
		FileAllocatedFunc: func(string) (int64, error) { return 1024, nil },
		DiskFreePercentFunc: func(string) (float64, error) { return 50.0, nil },
		StartSandboxFunc: func(_ context.Context, _ string, args []string) (SandboxProcess, error) {
			startCount.Add(1)
			sb := newFakeSandbox(5001)
			sb.EmitReady(testBootNonce)
			go func() {
				c, err := net.DialTimeout("unix", paths.L3SocketPath(filepath.Join(paths.RuntimeBaseDir, testWSID)), 2*time.Second)
				if err == nil {
					l3ConnMu.Lock()
					l3ClientConn = c
					l3ConnMu.Unlock()
				}
			}()
			return sb, nil
		},
	})
	defer func() {
		l3ConnMu.Lock()
		if l3ClientConn != nil {
			_ = l3ClientConn.Close()
		}
		l3ConnMu.Unlock()
	}()

	// Attempt non-detached bootstrap: must return 409 Conflict with authoritative
	// tombstones and NOT lock /bootstrap and NOT launch sandbox.
	req := newBaseBrokerBootstrapReq(brokerPub)
	req.Detached = false
	req.NetworkCut = false
	var conflictResp BootstrapResponse
	code := doWorkerJSON(t, client, http.MethodPost, "/bootstrap", req, &conflictResp)
	if code != http.StatusConflict {
		t.Fatalf("tombstone conflict status = %d, want 409 (resp=%+v)", code, conflictResp)
	}
	if !conflictResp.Detached || conflictResp.NetworkCut || conflictResp.Error != "tombstone_conflict" {
		t.Fatalf("unexpected conflict response: %+v", conflictResp)
	}
	if startCount.Load() != 0 {
		t.Fatalf("sandbox must not start on tombstone conflict")
	}

	// Clean retry on the SAME worker with detached=true (and no broker secrets/env/CA).
	retryReq := newBaseBrokerBootstrapReq(brokerPub)
	retryReq.Detached = true
	retryReq.NetworkCut = false
	retryReq.BrokerPubKey = ""
	retryReq.ProfileCACRT = ""
	retryReq.EnvLines = nil
	var okResp BootstrapResponse
	code = doWorkerJSON(t, client, http.MethodPost, "/bootstrap", retryReq, &okResp)
	if code != http.StatusOK {
		t.Fatalf("detached retry status = %d, want 200 (resp=%+v)", code, okResp)
	}
	if !okResp.Detached || okResp.NetworkCut || okResp.WorkerPubKey == "" {
		t.Fatalf("unexpected detached retry response: %+v", okResp)
	}

	waitForPhase(t, w, PhaseRunning, 3*time.Second)

	// Verify detached mode did NOT create env, profile-ca.crt, or uplink.sock.
	if _, err := os.Lstat(filepath.Join(w.RuntimeDir(), "env")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("detached workspace must not create env file, err=%v", err)
	}
	if _, err := os.Lstat(filepath.Join(w.RuntimeDir(), "profile-ca.crt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("detached workspace must not create profile-ca.crt, err=%v", err)
	}
	if goruntime.GOOS != "windows" {
		if _, err := os.Lstat(paths.UplinkIPCAddr(w.RuntimeDir(), testWSID)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("detached workspace must not bind uplink.sock, err=%v", err)
		}
	}

	// Second /bootstrap after commitment must fail with 409 already_bootstrapped.
	var secondResp BootstrapResponse
	code = doWorkerJSON(t, client, http.MethodPost, "/bootstrap", retryReq, &secondResp)
	if code != http.StatusConflict || secondResp.Error != "already_bootstrapped" {
		t.Fatalf("second bootstrap = (%d, %+v), want 409 already_bootstrapped", code, secondResp)
	}
}

func TestPullingBootingRunningAndSlowPullDoesNotTripBootTimers(t *testing.T) {
	paths := newTestPaths(t)
	brokerPub, _ := newTestBrokerKeys(t)

	pullStarted := make(chan struct{})
	releasePull := make(chan struct{})
	sb := newFakeSandbox(5010)
	var l3Client net.Conn
	var l3Mu sync.Mutex

	w, client, _ := startTestWorker(t, WorkerConfig{
		WSID:             testWSID,
		Paths:            paths,
		BootstrapTimeout: 5 * time.Second,
		// Both timers (150ms) are intentionally SHORTER than the 280ms cold pull!
		L3AcceptTimeout:  150 * time.Millisecond,
		BootReadyTimeout: 150 * time.Millisecond,
		MonitorInterval:  50 * time.Millisecond,
		ExtractShimFunc:  stubExtractShim(t),
		EnsureImageFunc: func(ctx context.Context, _, _, _ string, _ []string, onPullStart func()) (string, error) {
			if onPullStart != nil {
				onPullStart()
			}
			close(pullStarted)
			select {
			case <-releasePull:
			case <-ctx.Done():
				return "", ctx.Err()
			}
			return testCanonicalRef(), nil
		},
		FileAllocatedFunc:   func(string) (int64, error) { return 4096, nil },
		DiskFreePercentFunc: func(string) (float64, error) { return 60.0, nil },
		StartSandboxFunc: func(_ context.Context, _ string, _ []string) (SandboxProcess, error) {
			go func() {
				c, err := net.DialTimeout("unix", paths.L3SocketPath(filepath.Join(paths.RuntimeBaseDir, testWSID)), time.Second)
				if err == nil {
					l3Mu.Lock()
					l3Client = c
					l3Mu.Unlock()
				}
			}()
			sb.EmitReady(testBootNonce)
			return sb, nil
		},
	})
	defer func() {
		l3Mu.Lock()
		if l3Client != nil {
			_ = l3Client.Close()
		}
		l3Mu.Unlock()
	}()

	req := newBaseBrokerBootstrapReq(brokerPub)
	var bResp BootstrapResponse
	if code := doWorkerJSON(t, client, http.MethodPost, "/bootstrap", req, &bResp); code != http.StatusOK {
		t.Fatalf("POST /bootstrap = %d (%+v)", code, bResp)
	}

	<-pullStarted
	// Wait longer than L3AcceptTimeout and BootReadyTimeout while still pulling.
	time.Sleep(260 * time.Millisecond)

	var st StatusResponse
	if code := doWorkerJSON(t, client, http.MethodGet, "/status", nil, &st); code != http.StatusOK {
		t.Fatalf("GET /status = %d", code)
	}
	if st.Phase != PhasePulling {
		t.Fatalf("phase during pull = %q, want %q", st.Phase, PhasePulling)
	}

	close(releasePull)
	st = waitForPhase(t, w, PhaseRunning, 3*time.Second)
	if st.State != store.StateRunning || st.PID != 5010 {
		t.Fatalf("unexpected running status: %+v", st)
	}

	// Verify meta.json updated with resolved digest and running state.
	meta, err := store.LoadWorkspaceMeta(paths.WorkspaceMetaPath(testWSID))
	if err != nil {
		t.Fatalf("LoadWorkspaceMeta: %v", err)
	}
	if meta.ImageDigest != testPinnedDigest() || meta.State != store.StateRunning {
		t.Fatalf("meta after boot = %+v", meta)
	}

	// Verify post-ready PID 1 stdout/stderr drain into bounded ring buffers without blocking.
	doneDrain := make(chan struct{})
	go func() {
		bigOut := bytes.Repeat([]byte("O"), DefaultRingBufferCapacity+2048)
		bigErr := bytes.Repeat([]byte("E"), DefaultRingBufferCapacity+2048)
		_, _ = sb.outW.Write(bigOut)
		_, _ = sb.errW.Write(bigErr)
		close(doneDrain)
	}()
	select {
	case <-doneDrain:
	case <-time.After(2 * time.Second):
		t.Fatalf("PID 1 stdout/stderr writes blocked after ready")
	}

	// Confirm ring buffers bounded and drained post-ready output.
	drainDeadline := time.Now().Add(time.Second)
	for time.Now().Before(drainDeadline) {
		if len(w.StdoutLogs()) == DefaultRingBufferCapacity && len(w.StderrLogs()) == DefaultRingBufferCapacity {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := len(w.StdoutLogs()); got != DefaultRingBufferCapacity {
		t.Fatalf("StdoutLogs len = %d, want %d", got, DefaultRingBufferCapacity)
	}
	if got := len(w.StderrLogs()); got != DefaultRingBufferCapacity {
		t.Fatalf("StderrLogs len = %d, want %d", got, DefaultRingBufferCapacity)
	}

	// Verify host-only env file permissions on Unix.
	if goruntime.GOOS != "windows" {
		fi, err := os.Stat(filepath.Join(w.RuntimeDir(), "env"))
		if err != nil {
			t.Fatalf("stat env: %v", err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("env mode = %04o, want 0600", fi.Mode().Perm())
		}
	}
}

func TestBootNonceMismatchFailsBoot(t *testing.T) {
	paths := newTestPaths(t)
	sb := newFakeSandbox(5020)

	w, client, runDone := startTestWorker(t, WorkerConfig{
		WSID:                testWSID,
		Paths:               paths,
		BootstrapTimeout:    5 * time.Second,
		BootReadyTimeout:    3 * time.Second,
		ExtractShimFunc:     stubExtractShim(t),
		EnsureImageFunc:     stubEnsureImageCached,
		FileAllocatedFunc:   func(string) (int64, error) { return 0, nil },
		DiskFreePercentFunc: func(string) (float64, error) { return 50.0, nil },
		StartSandboxFunc: func(_ context.Context, _ string, _ []string) (SandboxProcess, error) {
			sb.EmitReady("wrong-boot-nonce")
			return sb, nil
		},
	})

	req := BootstrapRequest{
		ProtoVersion: ProtoVersion,
		WSID:         testWSID,
		Name:         "audit",
		AuthMode:     "none",
		ImageRef:     testImageRef,
		BootConfig:   store.BootConfig{WSID: testWSID, BootNonce: testBootNonce, AuthMode: "none"},
		RungvxBin:    "rungvx",
		ShimVersion:  "v2-test",
	}
	var resp BootstrapResponse
	if code := doWorkerJSON(t, client, http.MethodPost, "/bootstrap", req, &resp); code != http.StatusOK {
		t.Fatalf("POST /bootstrap = %d (%+v)", code, resp)
	}

	if err := waitWorkerExit(t, runDone, 3*time.Second); err != nil {
		t.Fatalf("worker Run error: %v", err)
	}

	st := w.Status()
	if st.Phase != PhaseFailed || !strings.Contains(st.Error, "boot_nonce mismatch") {
		t.Fatalf("status = %+v, want PhaseFailed with boot_nonce mismatch", st)
	}
	if !sb.killed.Load() {
		t.Fatalf("sandbox must be killed on boot_nonce mismatch")
	}
	meta, err := store.LoadWorkspaceMeta(paths.WorkspaceMetaPath(testWSID))
	if err != nil || meta.State != store.StateStopped {
		t.Fatalf("meta after boot_nonce failure = %+v, err=%v", meta, err)
	}
}

func TestL3SocketUnauthorizedPeerRejectionValidAcceptAndTimeout(t *testing.T) {
	t.Run("reject_unauthorized_then_accept_valid", func(t *testing.T) {
		paths := newTestPaths(t)
		brokerPub, _ := newTestBrokerKeys(t)

		var verifyCalls atomic.Int32
		sb := newFakeSandbox(5030)
		startedCh := make(chan struct{})

		w, client, _ := startTestWorker(t, WorkerConfig{
			WSID:                testWSID,
			Paths:               paths,
			BootstrapTimeout:    5 * time.Second,
			L3AcceptTimeout:     3 * time.Second,
			BootReadyTimeout:    3 * time.Second,
			MonitorInterval:     50 * time.Millisecond,
			ExtractShimFunc:     stubExtractShim(t),
			EnsureImageFunc:     stubEnsureImageCached,
			FileAllocatedFunc:   func(string) (int64, error) { return 0, nil },
			DiskFreePercentFunc: func(string) (float64, error) { return 50.0, nil },
			VerifyL3PeerFunc: func(conn net.Conn) error {
				if verifyCalls.Add(1) == 1 {
					return errors.New("unauthorized peer uid")
				}
				return store.VerifyUnixPeerUID(conn)
			},
			StartSandboxFunc: func(_ context.Context, _ string, _ []string) (SandboxProcess, error) {
				close(startedCh)
				sb.EmitReady(testBootNonce)
				return sb, nil
			},
		})

		req := newBaseBrokerBootstrapReq(brokerPub)
		var resp BootstrapResponse
		if code := doWorkerJSON(t, client, http.MethodPost, "/bootstrap", req, &resp); code != http.StatusOK {
			t.Fatalf("POST /bootstrap = %d (%+v)", code, resp)
		}

		<-startedCh
		l3Path := paths.L3SocketPath(w.RuntimeDir())

		if goruntime.GOOS != "windows" {
			fi, err := os.Stat(l3Path)
			if err != nil {
				t.Fatalf("stat l3.sock: %v", err)
			}
			if fi.Mode().Perm() != 0o600 {
				t.Fatalf("l3.sock mode = %04o, want 0600", fi.Mode().Perm())
			}
		}

		// Connection 1 (unauthorized): worker must close conn WITHOUT closing listener.
		rogue, err := net.DialTimeout("unix", l3Path, time.Second)
		if err != nil {
			t.Fatalf("dial rogue l3.sock: %v", err)
		}
		_ = rogue.SetReadDeadline(time.Now().Add(time.Second))
		var one [1]byte
		if _, rerr := rogue.Read(one[:]); rerr == nil {
			t.Fatalf("expected rogue l3 connection to be closed")
		}
		_ = rogue.Close()

		// Connection 2 (authorized rungvx): must be accepted and listener must then close.
		valid, err := net.DialTimeout("unix", l3Path, time.Second)
		if err != nil {
			t.Fatalf("dial valid l3.sock after rogue rejection: %v", err)
		}
		defer func() { _ = valid.Close() }()

		waitForPhase(t, w, PhaseRunning, 3*time.Second)
		if verifyCalls.Load() != 2 {
			t.Fatalf("verifyCalls = %d, want 2", verifyCalls.Load())
		}

		// Connection 3: listener must now be closed.
		if extra, err := net.DialTimeout("unix", l3Path, 200*time.Millisecond); err == nil {
			_ = extra.Close()
			t.Fatalf("l3.sock listener should be closed after accepting 1 valid connection")
		}
	})

	t.Run("accept_timeout_aborts_boot", func(t *testing.T) {
		paths := newTestPaths(t)
		brokerPub, _ := newTestBrokerKeys(t)
		sb := newFakeSandbox(5031)

		w, client, runDone := startTestWorker(t, WorkerConfig{
			WSID:                testWSID,
			Paths:               paths,
			BootstrapTimeout:    5 * time.Second,
			L3AcceptTimeout:     120 * time.Millisecond,
			BootReadyTimeout:    3 * time.Second,
			ExtractShimFunc:     stubExtractShim(t),
			EnsureImageFunc:     stubEnsureImageCached,
			FileAllocatedFunc:   func(string) (int64, error) { return 0, nil },
			DiskFreePercentFunc: func(string) (float64, error) { return 50.0, nil },
			StartSandboxFunc: func(_ context.Context, _ string, _ []string) (SandboxProcess, error) {
				// Emit ready, but never dial l3.sock.
				sb.EmitReady(testBootNonce)
				return sb, nil
			},
		})

		req := newBaseBrokerBootstrapReq(brokerPub)
		var resp BootstrapResponse
		if code := doWorkerJSON(t, client, http.MethodPost, "/bootstrap", req, &resp); code != http.StatusOK {
			t.Fatalf("POST /bootstrap = %d (%+v)", code, resp)
		}

		if err := waitWorkerExit(t, runDone, 3*time.Second); err != nil {
			t.Fatalf("worker Run error: %v", err)
		}
		st := w.Status()
		if st.Phase != PhaseFailed || !strings.Contains(st.Error, "l3.sock") {
			t.Fatalf("status = %+v, want PhaseFailed with l3.sock timeout", st)
		}
		if !sb.killed.Load() {
			t.Fatalf("sandbox must be killed when l3.sock accept times out")
		}
	})
}

func TestStorageMonitorEmergencyKills(t *testing.T) {
	t.Run("root_ext4_allocation_exceeded", func(t *testing.T) {
		paths := newTestPaths(t)
		sb := newFakeSandbox(5040)
		var allocBytes atomic.Int64
		allocBytes.Store(4 << 20) // 4 MiB (< 10 MiB limit)

		w, client, runDone := startTestWorker(t, WorkerConfig{
			WSID:                testWSID,
			Paths:               paths,
			BootstrapTimeout:    5 * time.Second,
			BootReadyTimeout:    2 * time.Second,
			MonitorInterval:     20 * time.Millisecond,
			ExtractShimFunc:     stubExtractShim(t),
			EnsureImageFunc:     stubEnsureImageCached,
			FileAllocatedFunc:   func(string) (int64, error) { return allocBytes.Load(), nil },
			DiskFreePercentFunc: func(string) (float64, error) { return 50.0, nil },
			StartSandboxFunc: func(_ context.Context, _ string, _ []string) (SandboxProcess, error) {
				sb.EmitReady(testBootNonce)
				return sb, nil
			},
		})

		req := BootstrapRequest{
			ProtoVersion: ProtoVersion,
			WSID:         testWSID,
			AuthMode:     "none",
			ImageRef:     testImageRef,
			Sizes: store.WorkspaceSizes{
				Home:          "1g",
				Work:          "2g",
				RootMaxBlocks: "10m",
				Tmp:           "1g",
			},
			BootConfig:  store.BootConfig{WSID: testWSID, BootNonce: testBootNonce, AuthMode: "none"},
			RungvxBin:   "rungvx",
			ShimVersion: "v2-test",
		}
		var resp BootstrapResponse
		if code := doWorkerJSON(t, client, http.MethodPost, "/bootstrap", req, &resp); code != http.StatusOK {
			t.Fatalf("POST /bootstrap = %d (%+v)", code, resp)
		}

		waitForPhase(t, w, PhaseRunning, 2*time.Second)
		// Wait for at least one monitor tick and confirm RootAllocatedBytes reported.
		time.Sleep(50 * time.Millisecond)
		if got := w.Status().RootAllocatedBytes; got != 4<<20 {
			t.Fatalf("RootAllocatedBytes = %d, want %d", got, int64(4<<20))
		}

		// Exceed 10 MiB limit -> immediate Kill.
		allocBytes.Store(12 << 20)
		if err := waitWorkerExit(t, runDone, 3*time.Second); err != nil {
			t.Fatalf("worker Run error: %v", err)
		}
		if !sb.killed.Load() {
			t.Fatalf("expected sandbox Kill on root.ext4 overflow")
		}
		st := w.Status()
		if st.Phase != PhaseFailed || !strings.Contains(st.Error, "root volume allocation") {
			t.Fatalf("unexpected final status: %+v", st)
		}
	})

	t.Run("emergency_host_disk_below_3_percent", func(t *testing.T) {
		paths := newTestPaths(t)
		sb := newFakeSandbox(5041)
		var freeTenths atomic.Int64
		freeTenths.Store(400) // 40.0%

		w, client, runDone := startTestWorker(t, WorkerConfig{
			WSID:                testWSID,
			Paths:               paths,
			BootstrapTimeout:    5 * time.Second,
			BootReadyTimeout:    2 * time.Second,
			MonitorInterval:     20 * time.Millisecond,
			ExtractShimFunc:     stubExtractShim(t),
			EnsureImageFunc:     stubEnsureImageCached,
			FileAllocatedFunc:   func(string) (int64, error) { return 1024, nil },
			DiskFreePercentFunc: func(string) (float64, error) { return float64(freeTenths.Load()) / 10.0, nil },
			StartSandboxFunc: func(_ context.Context, _ string, _ []string) (SandboxProcess, error) {
				sb.EmitReady(testBootNonce)
				return sb, nil
			},
		})

		req := BootstrapRequest{
			ProtoVersion: ProtoVersion,
			WSID:         testWSID,
			AuthMode:     "none",
			ImageRef:     testImageRef,
			BootConfig:   store.BootConfig{WSID: testWSID, BootNonce: testBootNonce, AuthMode: "none"},
			RungvxBin:    "rungvx",
			ShimVersion:  "v2-test",
		}
		var resp BootstrapResponse
		if code := doWorkerJSON(t, client, http.MethodPost, "/bootstrap", req, &resp); code != http.StatusOK {
			t.Fatalf("POST /bootstrap = %d (%+v)", code, resp)
		}

		waitForPhase(t, w, PhaseRunning, 2*time.Second)

		// Drop host free disk to 2.5% (< 3.0% emergency threshold) -> immediate Kill.
		freeTenths.Store(25)
		if err := waitWorkerExit(t, runDone, 3*time.Second); err != nil {
			t.Fatalf("worker Run error: %v", err)
		}
		if !sb.killed.Load() {
			t.Fatalf("expected sandbox Kill on emergency disk threshold")
		}
		st := w.Status()
		if st.Phase != PhaseFailed || !strings.Contains(st.Error, "below emergency threshold") {
			t.Fatalf("unexpected final status: %+v", st)
		}
	})
}

func TestDetachAndCutNetworkKeepSandboxAliveAfterL3EOF(t *testing.T) {
	paths := newTestPaths(t)
	brokerPub, brokerPriv := newTestBrokerKeys(t)
	sb := newFakeSandbox(5050)
	l3ReadyCh := make(chan net.Conn, 1)

	w, client, runDone := startTestWorker(t, WorkerConfig{
		WSID:                testWSID,
		Paths:               paths,
		BootstrapTimeout:    5 * time.Second,
		L3AcceptTimeout:     3 * time.Second,
		BootReadyTimeout:    3 * time.Second,
		MonitorInterval:     50 * time.Millisecond,
		StopGraceTimeout:    200 * time.Millisecond,
		ExtractShimFunc:     stubExtractShim(t),
		EnsureImageFunc:     stubEnsureImageCached,
		FileAllocatedFunc:   func(string) (int64, error) { return 0, nil },
		DiskFreePercentFunc: func(string) (float64, error) { return 50.0, nil },
		StartSandboxFunc: func(_ context.Context, _ string, _ []string) (SandboxProcess, error) {
			go func() {
				c, err := net.DialTimeout("unix", paths.L3SocketPath(filepath.Join(paths.RuntimeBaseDir, testWSID)), 2*time.Second)
				if err == nil {
					l3ReadyCh <- c
				}
			}()
			sb.EmitReady(testBootNonce)
			return sb, nil
		},
		StopSandboxFunc: func(_ context.Context, _, _ string, _ int) error {
			sb.Exit(nil)
			return nil
		},
	})

	req := newBaseBrokerBootstrapReq(brokerPub)
	var bResp BootstrapResponse
	if code := doWorkerJSON(t, client, http.MethodPost, "/bootstrap", req, &bResp); code != http.StatusOK {
		t.Fatalf("POST /bootstrap = %d (%+v)", code, bResp)
	}
	workerPub, err := l3net.ParseEd25519PubKey(bResp.WorkerPubKey)
	if err != nil {
		t.Fatalf("ParseEd25519PubKey: %v", err)
	}

	waitForPhase(t, w, PhaseRunning, 3*time.Second)
	l3Conn := <-l3ReadyCh
	defer func() { _ = l3Conn.Close() }()

	// Connect a real authenticated broker session over uplink.sock.
	uplinkConn, err := store.DialLocalIPC(context.Background(), paths.UplinkIPCAddr(w.RuntimeDir(), testWSID))
	if err != nil {
		t.Fatalf("DialLocalIPC uplink: %v", err)
	}
	if _, err := l3net.BrokerUplinkHandshake(uplinkConn, testWSID, workerPub, brokerPriv); err != nil {
		_ = uplinkConn.Close()
		t.Fatalf("BrokerUplinkHandshake: %v", err)
	}
	brokerSess, err := l3net.OpenUplinkYamuxServer(uplinkConn)
	if err != nil {
		_ = uplinkConn.Close()
		t.Fatalf("OpenUplinkYamuxServer: %v", err)
	}
	defer func() { _ = brokerSess.Close() }()

	// Wait until worker reports UplinkOnline == true.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !w.Status().UplinkOnline {
		time.Sleep(10 * time.Millisecond)
	}
	if !w.Status().UplinkOnline {
		t.Fatalf("expected UplinkOnline=true after handshake")
	}

	// Step 1: POST /detach -> removes env, closes uplink, persists Detached=true, keeps sandbox alive.
	var detResp ControlResponse
	if code := doWorkerJSON(t, client, http.MethodPost, "/detach", ControlRequest{ProtoVersion: ProtoVersion}, &detResp); code != http.StatusOK {
		t.Fatalf("POST /detach = %d (%+v)", code, detResp)
	}
	if !detResp.OK || !detResp.Detached || detResp.NetworkCut {
		t.Fatalf("unexpected detach response: %+v", detResp)
	}
	if _, err := os.Lstat(filepath.Join(w.RuntimeDir(), "env")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("<rt>/env must be removed after detach, err=%v", err)
	}
	if w.Status().UplinkOnline {
		t.Fatalf("UplinkOnline must be false after detach")
	}
	if sb.exited.Load() || sb.killed.Load() {
		t.Fatalf("sandbox must stay alive after detach")
	}

	// Step 2: POST /cut-network -> closes l3.sock (EOF to rungvx), persists NetworkCut=true,
	// and MUST NOT kill rungvx so forensic exec remains possible!
	var cutResp ControlResponse
	if code := doWorkerJSON(t, client, http.MethodPost, "/cut-network", ControlRequest{ProtoVersion: ProtoVersion}, &cutResp); code != http.StatusOK {
		t.Fatalf("POST /cut-network = %d (%+v)", code, cutResp)
	}
	if !cutResp.OK || !cutResp.Detached || !cutResp.NetworkCut {
		t.Fatalf("unexpected cut-network response: %+v", cutResp)
	}

	// Verify simulated rungvx l3.sock immediately observes EOF / closure.
	_ = l3Conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var buf [16]byte
	if _, rerr := l3Conn.Read(buf[:]); rerr == nil {
		t.Fatalf("expected l3.sock peer EOF after POST /cut-network")
	}

	// Confirm rungvx stays alive after l3.sock EOF!
	time.Sleep(80 * time.Millisecond)
	if sb.exited.Load() || sb.killed.Load() {
		t.Fatalf("l3.sock EOF from cut-network MUST NOT kill rungvx")
	}
	var st StatusResponse
	if code := doWorkerJSON(t, client, http.MethodGet, "/status", nil, &st); code != http.StatusOK {
		t.Fatalf("GET /status after cut-network = %d", code)
	}
	if st.Phase != PhaseRunning || !st.Detached || !st.NetworkCut || st.PID != 5050 {
		t.Fatalf("status after cut-network = %+v, want running with detached+network_cut", st)
	}

	// Step 3: POST /stop cleanly shuts down sandbox and worker while preserving tombstones.
	var stopResp ControlResponse
	if code := doWorkerJSON(t, client, http.MethodPost, "/stop", ControlRequest{ProtoVersion: ProtoVersion}, &stopResp); code != http.StatusOK {
		t.Fatalf("POST /stop = %d (%+v)", code, stopResp)
	}
	if !stopResp.OK || !stopResp.Detached || !stopResp.NetworkCut {
		t.Fatalf("unexpected stop response: %+v", stopResp)
	}

	if err := waitWorkerExit(t, runDone, 3*time.Second); err != nil {
		t.Fatalf("worker Run error after stop: %v", err)
	}
	meta, err := store.LoadWorkspaceMeta(paths.WorkspaceMetaPath(testWSID))
	if err != nil {
		t.Fatalf("LoadWorkspaceMeta: %v", err)
	}
	if meta.State != store.StateStopped || !meta.Detached || !meta.NetworkCut {
		t.Fatalf("final meta.json = %+v, want stopped with tombstones preserved", meta)
	}
}

func TestAllocatePortEndpoint(t *testing.T) {
	paths := newTestPaths(t)
	_, client, _ := startTestWorker(t, WorkerConfig{
		WSID:             testWSID,
		Paths:            paths,
		BootstrapTimeout: 5 * time.Second,
	})

	var resp AllocatePortResponse
	code := doWorkerJSON(t, client, http.MethodPost, "/allocate-port", AllocatePortRequest{ProtoVersion: ProtoVersion}, &resp)
	if code != http.StatusOK {
		t.Fatalf("POST /allocate-port = %d (%+v)", code, resp)
	}
	if resp.ProtoVersion != ProtoVersion || resp.Port <= 0 || resp.Port > 65535 {
		t.Fatalf("unexpected allocate-port response: %+v", resp)
	}

	// Verify listener was closed so the allocated port is actually available.
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", resp.Port))
	if err != nil {
		t.Fatalf("rebind allocated port %d: %v", resp.Port, err)
	}
	_ = ln.Close()

	// Invalid proto_version must fail with 400.
	code = doWorkerJSON(t, client, http.MethodPost, "/allocate-port", AllocatePortRequest{ProtoVersion: 2}, &resp)
	if code != http.StatusBadRequest {
		t.Fatalf("bad proto_version allocate-port = %d, want 400", code)
	}
}

func TestStopFallbackEscalatesToTerminateAndKill(t *testing.T) {
	paths := newTestPaths(t)
	sb := newFakeSandbox(5060)
	sb.ignoreTerminate.Store(true) // Simulate hung process ignoring SIGTERM.

	var stopCalled atomic.Bool
	w, client, runDone := startTestWorker(t, WorkerConfig{
		WSID:                testWSID,
		Paths:               paths,
		BootstrapTimeout:    5 * time.Second,
		BootReadyTimeout:    2 * time.Second,
		StopGraceTimeout:    60 * time.Millisecond,
		MonitorInterval:     50 * time.Millisecond,
		ExtractShimFunc:     stubExtractShim(t),
		EnsureImageFunc:     stubEnsureImageCached,
		FileAllocatedFunc:   func(string) (int64, error) { return 0, nil },
		DiskFreePercentFunc: func(string) (float64, error) { return 50.0, nil },
		StartSandboxFunc: func(_ context.Context, _ string, _ []string) (SandboxProcess, error) {
			sb.EmitReady(testBootNonce)
			return sb, nil
		},
		StopSandboxFunc: func(_ context.Context, _, ctrlSock string, _ int) error {
			stopCalled.Store(true)
			if !strings.HasSuffix(ctrlSock, "ctrl.sock") {
				t.Errorf("unexpected ctrlSock %q", ctrlSock)
			}
			return errors.New("ctrl.sock unresponsive")
		},
	})

	req := BootstrapRequest{
		ProtoVersion: ProtoVersion,
		WSID:         testWSID,
		AuthMode:     "none",
		ImageRef:     testImageRef,
		BootConfig:   store.BootConfig{WSID: testWSID, BootNonce: testBootNonce, AuthMode: "none"},
		RungvxBin:    "rungvx",
		ShimVersion:  "v2-test",
	}
	var bResp BootstrapResponse
	if code := doWorkerJSON(t, client, http.MethodPost, "/bootstrap", req, &bResp); code != http.StatusOK {
		t.Fatalf("POST /bootstrap = %d (%+v)", code, bResp)
	}
	waitForPhase(t, w, PhaseRunning, 2*time.Second)

	var stopResp ControlResponse
	if code := doWorkerJSON(t, client, http.MethodPost, "/stop", ControlRequest{ProtoVersion: ProtoVersion}, &stopResp); code != http.StatusOK {
		t.Fatalf("POST /stop = %d (%+v)", code, stopResp)
	}
	if !stopResp.OK {
		t.Fatalf("stop response not OK: %+v", stopResp)
	}
	if err := waitWorkerExit(t, runDone, 3*time.Second); err != nil {
		t.Fatalf("worker Run error: %v", err)
	}
	if !stopCalled.Load() || !sb.terminated.Load() || !sb.killed.Load() {
		t.Fatalf("expected stopSandbox(%v) -> Terminate(%v) -> Kill(%v)", stopCalled.Load(), sb.terminated.Load(), sb.killed.Load())
	}
}

func TestSelfModeNATPolicyMergeAndHostDNSSelection(t *testing.T) {
	paths := newTestPaths(t)
	sb := newFakeSandbox(5070)
	var capturedArgs []string
	var argsMu sync.Mutex

	w, client, _ := startTestWorker(t, WorkerConfig{
		WSID:                testWSID,
		Paths:               paths,
		BootstrapTimeout:    5 * time.Second,
		BootReadyTimeout:    2 * time.Second,
		MonitorInterval:     50 * time.Millisecond,
		ExtractShimFunc:     stubExtractShim(t),
		EnsureImageFunc:     stubEnsureImageCached,
		FileAllocatedFunc:   func(string) (int64, error) { return 0, nil },
		DiskFreePercentFunc: func(string) (float64, error) { return 50.0, nil },
		HostResolversFunc: func() []netip.Addr {
			// Simulate MagicDNS inside blocked CGNAT range so --host-dns fallback triggers.
			return []netip.Addr{netip.MustParseAddr("100.100.100.100")}
		},
		StartSandboxFunc: func(_ context.Context, _ string, args []string) (SandboxProcess, error) {
			argsMu.Lock()
			capturedArgs = append([]string(nil), args...)
			argsMu.Unlock()
			sb.EmitReady(testBootNonce)
			return sb, nil
		},
	})

	customPolicy := []byte(`{"egress":{"rules":[{"action":"deny","cidr":"203.0.113.0/24"}]}}`)
	req := BootstrapRequest{
		ProtoVersion:     ProtoVersion,
		WSID:             testWSID,
		Name:             "selfbox",
		AuthMode:         "self",
		ImageRef:         testImageRef,
		DNSServers:       []string{"9.9.9.9"},
		CustomPolicyJSON: customPolicy,
		BootConfig:       store.BootConfig{WSID: testWSID, BootNonce: testBootNonce, AuthMode: "self"},
		RungvxBin:        "rungvx",
		ShimVersion:      "v2-test",
	}
	var bResp BootstrapResponse
	if code := doWorkerJSON(t, client, http.MethodPost, "/bootstrap", req, &bResp); code != http.StatusOK {
		t.Fatalf("POST /bootstrap = %d (%+v)", code, bResp)
	}
	waitForPhase(t, w, PhaseRunning, 2*time.Second)

	// Verify nat-policy.json contains baseline CGNAT deny rules ahead of custom rule.
	natBytes, err := os.ReadFile(filepath.Join(w.RuntimeDir(), "nat-policy.json"))
	if err != nil {
		t.Fatalf("read nat-policy.json: %v", err)
	}
	var natPol policy.NATPolicy
	if err := json.Unmarshal(natBytes, &natPol); err != nil {
		t.Fatalf("unmarshal nat-policy.json: %v", err)
	}
	if len(natPol.Egress.Rules) < 2 || natPol.Egress.Rules[len(natPol.Egress.Rules)-1].CIDR != "203.0.113.0/24" {
		t.Fatalf("unexpected merged NAT egress rules: %+v", natPol.Egress.Rules)
	}

	argsMu.Lock()
	joined := strings.Join(capturedArgs, " ")
	argsMu.Unlock()
	if !strings.Contains(joined, "-net=nat,isolate-lan,policy=") {
		t.Fatalf("expected isolate-lan NAT policy flag, got args: %s", joined)
	}
	if !strings.Contains(joined, "--host-dns 9.9.9.9") {
		t.Fatalf("expected --host-dns 9.9.9.9 fallback, got args: %s", joined)
	}

	// Detach on self workspace must return 400 Bad Request.
	var detResp ControlResponse
	if code := doWorkerJSON(t, client, http.MethodPost, "/detach", ControlRequest{ProtoVersion: ProtoVersion}, &detResp); code != http.StatusBadRequest {
		t.Fatalf("POST /detach on self workspace = %d, want 400", code)
	}
}

func TestRunBridgeBinaryRelay(t *testing.T) {
	paths := newTestPaths(t)
	rtDir, err := paths.EnsureWorkspaceRuntimeDir(testWSID)
	if err != nil {
		t.Fatalf("EnsureWorkspaceRuntimeDir: %v", err)
	}

	lock, err := store.AcquireFileLock(paths.WorkspaceLockPath(testWSID))
	if err != nil {
		t.Fatalf("AcquireFileLock: %v", err)
	}
	if _, err := store.SaveWorkspaceMetaLocked(lock, paths.WorkspaceMetaPath(testWSID), store.WorkspaceMeta{
		WSID:       testWSID,
		AuthMode:   "broker",
		RuntimeDir: rtDir,
		State:      store.StateRunning,
	}); err != nil {
		_ = lock.Release()
		t.Fatalf("SaveWorkspaceMetaLocked: %v", err)
	}
	_ = lock.Release()

	ln, err := store.ListenLocalIPC(paths.UplinkIPCAddr(rtDir, testWSID))
	if err != nil {
		t.Fatalf("ListenLocalIPC uplink: %v", err)
	}
	defer func() { _ = ln.Close() }()

	// Build raw binary payloads containing NULs, control bytes, and high bytes.
	clientToServer := make([]byte, 256)
	serverToClient := make([]byte, 256)
	for i := 0; i < 256; i++ {
		clientToServer[i] = byte(i)
		serverToClient[i] = byte(255 - i)
	}

	srvReadCh := make(chan []byte, 1)
	srvErrCh := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			srvErrCh <- err
			return
		}
		defer func() { _ = c.Close() }()
		got := make([]byte, len(clientToServer))
		if _, err := io.ReadFull(c, got); err != nil {
			srvErrCh <- err
			return
		}
		srvReadCh <- got
		if _, err := c.Write(serverToClient); err != nil {
			srvErrCh <- err
			return
		}
		srvErrCh <- nil
	}()

	var stdout, stderr bytes.Buffer
	err = RunBridge(context.Background(), paths, testWSID, bytes.NewReader(clientToServer), &stdout, &stderr)
	if err != nil {
		t.Fatalf("RunBridge: %v (stderr=%q)", err, stderr.String())
	}
	if serr := <-srvErrCh; serr != nil {
		t.Fatalf("uplink server error: %v", serr)
	}
	if !bytes.Equal(<-srvReadCh, clientToServer) {
		t.Fatalf("server received corrupted binary payload")
	}
	if !bytes.Equal(stdout.Bytes(), serverToClient) {
		t.Fatalf("stdout received corrupted or banner-polluted payload (len=%d)", stdout.Len())
	}
	if stderr.Len() != 0 {
		t.Fatalf("expected empty stderr on clean relay, got %q", stderr.String())
	}

	// Error cases must emit zero bytes to stdout and write diagnostics to stderr only.
	var errOut, errDiag bytes.Buffer
	if err := RunBridge(context.Background(), paths, "bad-id!", bytes.NewReader(nil), &errOut, &errDiag); err == nil {
		t.Fatalf("expected RunBridge to reject invalid ws_id")
	}
	if errOut.Len() != 0 {
		t.Fatalf("RunBridge wrote %d bytes to stdout on error", errOut.Len())
	}
	if errDiag.Len() == 0 {
		t.Fatalf("expected diagnostic output on stderr")
	}
}

func TestRunCtlForwardingAndSecurityBoundaries(t *testing.T) {
	paths := newTestPaths(t)
	sb := newFakeSandbox(5080)

	w, _, _ := startTestWorker(t, WorkerConfig{
		WSID:                testWSID,
		Paths:               paths,
		BootstrapTimeout:    5 * time.Second,
		BootReadyTimeout:    2 * time.Second,
		MonitorInterval:     50 * time.Millisecond,
		ExtractShimFunc:     stubExtractShim(t),
		EnsureImageFunc:     stubEnsureImageCached,
		FileAllocatedFunc:   func(string) (int64, error) { return 0, nil },
		DiskFreePercentFunc: func(string) (float64, error) { return 50.0, nil },
		StartSandboxFunc: func(_ context.Context, _ string, _ []string) (SandboxProcess, error) {
			sb.EmitReady(testBootNonce)
			return sb, nil
		},
	})

	// 1. Forward GET /status using runtimeDirOverride (before meta.json exists).
	envJSON, _ := json.Marshal(CtlEnvelope{Method: http.MethodGet, Path: "/status"})
	var out bytes.Buffer
	if err := RunCtl(context.Background(), paths, testWSID, w.RuntimeDir(), bytes.NewReader(envJSON), &out); err != nil {
		t.Fatalf("RunCtl GET /status: %v", err)
	}
	var ctlResp CtlResponse
	if err := json.Unmarshal(out.Bytes(), &ctlResp); err != nil {
		t.Fatalf("decode CtlResponse: %v", err)
	}
	if ctlResp.Status != http.StatusOK {
		t.Fatalf("CtlResponse status = %d, want 200", ctlResp.Status)
	}
	var st StatusResponse
	if err := json.Unmarshal(ctlResp.Body, &st); err != nil {
		t.Fatalf("decode StatusResponse from CtlResponse: %v", err)
	}
	if st.Phase != PhaseAwaitingBootstrap {
		t.Fatalf("status phase = %q, want %q", st.Phase, PhaseAwaitingBootstrap)
	}

	// 2. Forward POST /bootstrap via RunCtl stdin JSON pipe (avoiding CLI args).
	bootBody, _ := json.Marshal(BootstrapRequest{
		ProtoVersion: ProtoVersion,
		WSID:         testWSID,
		AuthMode:     "none",
		ImageRef:     testImageRef,
		BootConfig:   store.BootConfig{WSID: testWSID, BootNonce: testBootNonce, AuthMode: "none"},
		RungvxBin:    "rungvx",
		ShimVersion:  "v2-test",
	})
	bootEnv, _ := json.Marshal(CtlEnvelope{
		Method: http.MethodPost,
		Path:   "/bootstrap",
		Body:   bootBody,
	})
	out.Reset()
	if err := RunCtl(context.Background(), paths, testWSID, w.RuntimeDir(), bytes.NewReader(bootEnv), &out); err != nil {
		t.Fatalf("RunCtl POST /bootstrap: %v", err)
	}
	ctlResp = CtlResponse{}
	if err := json.Unmarshal(out.Bytes(), &ctlResp); err != nil {
		t.Fatalf("decode bootstrap CtlResponse: %v", err)
	}
	if ctlResp.Status != http.StatusOK {
		t.Fatalf("bootstrap CtlResponse status = %d, body=%s", ctlResp.Status, string(ctlResp.Body))
	}

	waitForPhase(t, w, PhaseRunning, 2*time.Second)

	// 3. Forward GET /status WITHOUT runtimeDirOverride (resolves from meta.json).
	out.Reset()
	if err := RunCtl(context.Background(), paths, testWSID, "", bytes.NewReader(envJSON), &out); err != nil {
		t.Fatalf("RunCtl GET /status via meta.json: %v", err)
	}
	ctlResp = CtlResponse{}
	if err := json.Unmarshal(out.Bytes(), &ctlResp); err != nil {
		t.Fatalf("decode CtlResponse: %v", err)
	}
	st = StatusResponse{}
	if err := json.Unmarshal(ctlResp.Body, &st); err != nil {
		t.Fatalf("decode StatusResponse: %v", err)
	}
	if st.Phase != PhaseRunning {
		t.Fatalf("status via meta.json = %q, want running", st.Phase)
	}

	// 4. Reject disallowed methods/paths, oversized input, and path traversal override.
	disallowed := []CtlEnvelope{
		{Method: http.MethodDelete, Path: "/status"},
		{Method: http.MethodGet, Path: "/bootstrap"},
		{Method: http.MethodPost, Path: "/status"},
		{Method: http.MethodPost, Path: "/unknown"},
		{Method: http.MethodGet, Path: "/status?x=1"},
	}
	for _, bad := range disallowed {
		raw, _ := json.Marshal(bad)
		out.Reset()
		if err := RunCtl(context.Background(), paths, testWSID, w.RuntimeDir(), bytes.NewReader(raw), &out); err == nil {
			t.Fatalf("expected RunCtl to reject disallowed route %+v", bad)
		}
	}

	// Oversized envelope (> 1 MiB) rejected.
	oversized := bytes.Repeat([]byte(" "), MaxCtlEnvelopeBytes+16)
	out.Reset()
	if err := RunCtl(context.Background(), paths, testWSID, w.RuntimeDir(), bytes.NewReader(oversized), &out); err == nil {
		t.Fatalf("expected RunCtl to reject > 1 MiB envelope")
	}

	// runtimeDirOverride escaping paths.RuntimeBaseDir rejected.
	escapeDir := filepath.Clean(filepath.Join(paths.RuntimeBaseDir, "..", "escaped-dir"))
	out.Reset()
	if err := RunCtl(context.Background(), paths, testWSID, escapeDir, bytes.NewReader(envJSON), &out); err == nil {
		t.Fatalf("expected RunCtl to reject runtimeDirOverride outside RuntimeBaseDir")
	}
}

func TestBootstrapImmutabilityAndDetachedMITMDomainsPreserved(t *testing.T) {
	paths := newTestPaths(t)
	brokerPub, _ := newTestBrokerKeys(t)

	// Reject relative RuntimeDir in NewWorker.
	if _, err := NewWorker(WorkerConfig{
		WSID:       testWSID,
		RuntimeDir: "relative/runtime/dir",
		Paths:      paths,
	}); err == nil {
		t.Fatalf("expected NewWorker to reject relative RuntimeDir")
	}

	// Pre-seed meta.json with broker/work, detached=true, and MITMDomains.
	lock, err := store.AcquireFileLock(paths.WorkspaceLockPath(testWSID))
	if err != nil {
		t.Fatalf("AcquireFileLock: %v", err)
	}
	if _, err := store.SaveWorkspaceMetaLocked(lock, paths.WorkspaceMetaPath(testWSID), store.WorkspaceMeta{
		WSID:        testWSID,
		Name:        "backend",
		AuthMode:    "broker",
		Profile:     "work",
		ImageRef:    testImageRef,
		State:       store.StateStopped,
		Detached:    true,
		NetworkCut:  false,
		MITMDomains: []string{"github.com", "api.github.com"},
	}); err != nil {
		_ = lock.Release()
		t.Fatalf("SaveWorkspaceMetaLocked: %v", err)
	}
	_ = lock.Release()

	var l3Client net.Conn
	var l3Mu sync.Mutex

	w, client, _ := startTestWorker(t, WorkerConfig{
		WSID:                testWSID,
		Paths:               paths,
		BootstrapTimeout:    5 * time.Second,
		L3AcceptTimeout:     2 * time.Second,
		BootReadyTimeout:    2 * time.Second,
		MonitorInterval:     50 * time.Millisecond,
		ExtractShimFunc:     stubExtractShim(t),
		EnsureImageFunc:     stubEnsureImageCached,
		FileAllocatedFunc:   func(string) (int64, error) { return 1024, nil },
		DiskFreePercentFunc: func(string) (float64, error) { return 50.0, nil },
		StartSandboxFunc: func(_ context.Context, _ string, _ []string) (SandboxProcess, error) {
			sb := newFakeSandbox(6001)
			sb.EmitReady(testBootNonce)
			go func() {
				c, err := net.DialTimeout("unix", paths.L3SocketPath(filepath.Join(paths.RuntimeBaseDir, testWSID)), 2*time.Second)
				if err == nil {
					l3Mu.Lock()
					l3Client = c
					l3Mu.Unlock()
				}
			}()
			return sb, nil
		},
	})
	defer func() {
		l3Mu.Lock()
		if l3Client != nil {
			_ = l3Client.Close()
		}
		l3Mu.Unlock()
	}()

	// 1. detached/network_cut on non-broker auth_mode -> 400 Bad Request.
	var resp BootstrapResponse
	badDet := BootstrapRequest{
		ProtoVersion: ProtoVersion,
		WSID:         testWSID,
		AuthMode:     "self",
		ImageRef:     testImageRef,
		Detached:     true,
		BootConfig:   store.BootConfig{WSID: testWSID, BootNonce: testBootNonce, AuthMode: "self"},
	}
	if code := doWorkerJSON(t, client, http.MethodPost, "/bootstrap", badDet, &resp); code != http.StatusBadRequest {
		t.Fatalf("detached on self status = %d, want 400 (resp=%+v)", code, resp)
	}

	// 2. Short caller-supplied boot_nonce (< 16 chars) -> 400 Bad Request.
	shortNonce := newBaseBrokerBootstrapReq(brokerPub)
	shortNonce.Detached = true
	shortNonce.BootConfig.BootNonce = "short-nonce"
	if code := doWorkerJSON(t, client, http.MethodPost, "/bootstrap", shortNonce, &resp); code != http.StatusBadRequest {
		t.Fatalf("short boot_nonce status = %d, want 400 (resp=%+v)", code, resp)
	}

	// 3. broker -> self auth_mode change -> 409 Conflict without locking /bootstrap.
	changeMode := BootstrapRequest{
		ProtoVersion: ProtoVersion,
		WSID:         testWSID,
		AuthMode:     "self",
		ImageRef:     testImageRef,
		BootConfig:   store.BootConfig{WSID: testWSID, BootNonce: testBootNonce, AuthMode: "self"},
	}
	if code := doWorkerJSON(t, client, http.MethodPost, "/bootstrap", changeMode, &resp); code != http.StatusConflict {
		t.Fatalf("broker -> self status = %d, want 409 (resp=%+v)", code, resp)
	}

	// 4. broker profile work -> personal change -> 409 Conflict without locking /bootstrap.
	changeProfile := newBaseBrokerBootstrapReq(brokerPub)
	changeProfile.Profile = "personal"
	changeProfile.Detached = true
	if code := doWorkerJSON(t, client, http.MethodPost, "/bootstrap", changeProfile, &resp); code != http.StatusConflict {
		t.Fatalf("profile change status = %d, want 409 (resp=%+v)", code, resp)
	}

	// 5. Detached retry with empty MITMDomains must succeed AND preserve
	// existing MITMDomains in both meta.json and the live L3 stack VIPMap.
	retryReq := newBaseBrokerBootstrapReq(brokerPub)
	retryReq.Detached = true
	retryReq.NetworkCut = false
	retryReq.BrokerPubKey = ""
	retryReq.ProfileCACRT = ""
	retryReq.EnvLines = nil
	retryReq.MITMDomains = nil
	if code := doWorkerJSON(t, client, http.MethodPost, "/bootstrap", retryReq, &resp); code != http.StatusOK {
		t.Fatalf("detached retry status = %d, want 200 (resp=%+v)", code, resp)
	}

	waitForPhase(t, w, PhaseRunning, 3*time.Second)

	meta, err := store.LoadWorkspaceMeta(paths.WorkspaceMetaPath(testWSID))
	if err != nil {
		t.Fatalf("LoadWorkspaceMeta: %v", err)
	}
	if len(meta.MITMDomains) != 2 || meta.MITMDomains[0] != "github.com" || meta.MITMDomains[1] != "api.github.com" {
		t.Fatalf("expected existing MITMDomains preserved, got %v", meta.MITMDomains)
	}
	w.mu.Lock()
	stackObj := w.l3Stack
	w.mu.Unlock()
	if stackObj == nil || !stackObj.IsDetached() || !stackObj.VIPMap().IsMITMDomain("github.com") {
		t.Fatalf("expected detached L3 stack to enforce preserved MITMDomains")
	}
}

func TestLayerRepairOneTimePullRetryOnEarlyRunFailure(t *testing.T) {
	t.Run("cache_hit_early_failure_triggers_single_repair_pull_and_rebinds_l3", func(t *testing.T) {
		paths := newTestPaths(t)
		brokerPub, _ := newTestBrokerKeys(t)

		var startAttempts atomic.Int32
		var forcePullCalls atomic.Int32
		var sawPullingDuringRepair atomic.Bool
		var l3Client net.Conn
		var l3Mu sync.Mutex

		var workerRef *Worker
		w, client, _ := startTestWorker(t, WorkerConfig{
			WSID:                testWSID,
			Paths:               paths,
			BootstrapTimeout:    5 * time.Second,
			L3AcceptTimeout:     2 * time.Second,
			BootReadyTimeout:    2 * time.Second,
			MonitorInterval:     50 * time.Millisecond,
			ExtractShimFunc:     stubExtractShim(t),
			EnsureImageFunc:     stubEnsureImageCached, // Cache hit (does NOT invoke onPullStart).
			FileAllocatedFunc:   func(string) (int64, error) { return 1024, nil },
			DiskFreePercentFunc: func(string) (float64, error) { return 50.0, nil },
			ForcePullFunc: func(_ context.Context, _, _, imageRef string, _ []string) error {
				forcePullCalls.Add(1)
				if workerRef != nil && workerRef.Status().Phase == PhasePulling {
					sawPullingDuringRepair.Store(true)
				}
				if imageRef != testCanonicalRef() {
					t.Errorf("ForcePull imageRef = %q, want %q", imageRef, testCanonicalRef())
				}
				return nil
			},
			StartSandboxFunc: func(_ context.Context, _ string, _ []string) (SandboxProcess, error) {
				attempt := startAttempts.Add(1)
				sb := newFakeSandbox(6010 + int(attempt))
				if attempt == 1 {
					go func() {
						_, _ = sb.errW.Write([]byte("erofs layer file missing in cache\n"))
						sb.Exit(errors.New("exit status 1"))
					}()
					return sb, nil
				}
				go func() {
					c, err := net.DialTimeout("unix", paths.L3SocketPath(filepath.Join(paths.RuntimeBaseDir, testWSID)), 2*time.Second)
					if err == nil {
						l3Mu.Lock()
						l3Client = c
						l3Mu.Unlock()
					}
				}()
				sb.EmitReady(testBootNonce)
				return sb, nil
			},
		})
		workerRef = w
		defer func() {
			l3Mu.Lock()
			if l3Client != nil {
				_ = l3Client.Close()
			}
			l3Mu.Unlock()
		}()

		req := newBaseBrokerBootstrapReq(brokerPub)
		var bResp BootstrapResponse
		if code := doWorkerJSON(t, client, http.MethodPost, "/bootstrap", req, &bResp); code != http.StatusOK {
			t.Fatalf("POST /bootstrap = %d (%+v)", code, bResp)
		}

		waitForPhase(t, w, PhaseRunning, 3*time.Second)
		if startAttempts.Load() != 2 {
			t.Fatalf("startAttempts = %d, want 2", startAttempts.Load())
		}
		if forcePullCalls.Load() != 1 {
			t.Fatalf("forcePullCalls = %d, want 1", forcePullCalls.Load())
		}
		if !sawPullingDuringRepair.Load() {
			t.Fatalf("expected worker phase to transition to %q during repair pull", PhasePulling)
		}
	})

	t.Run("cold_pull_already_ran_skips_redundant_repair", func(t *testing.T) {
		paths := newTestPaths(t)
		var startAttempts atomic.Int32
		var forcePullCalls atomic.Int32

		w, client, runDone := startTestWorker(t, WorkerConfig{
			WSID:                testWSID,
			Paths:               paths,
			BootstrapTimeout:    5 * time.Second,
			BootReadyTimeout:    2 * time.Second,
			MonitorInterval:     50 * time.Millisecond,
			ExtractShimFunc:     stubExtractShim(t),
			FileAllocatedFunc:   func(string) (int64, error) { return 1024, nil },
			DiskFreePercentFunc: func(string) (float64, error) { return 50.0, nil },
			EnsureImageFunc: func(_ context.Context, _, _, _ string, _ []string, onPullStart func()) (string, error) {
				if onPullStart != nil {
					onPullStart()
				}
				return testCanonicalRef(), nil
			},
			ForcePullFunc: func(_ context.Context, _, _, _ string, _ []string) error {
				forcePullCalls.Add(1)
				return nil
			},
			StartSandboxFunc: func(_ context.Context, _ string, _ []string) (SandboxProcess, error) {
				startAttempts.Add(1)
				sb := newFakeSandbox(6015)
				go func() {
					_, _ = sb.errW.Write([]byte("missing layer\n"))
					sb.Exit(errors.New("exit status 1"))
				}()
				return sb, nil
			},
		})

		req := BootstrapRequest{
			ProtoVersion: ProtoVersion,
			WSID:         testWSID,
			AuthMode:     "none",
			ImageRef:     testImageRef,
			BootConfig:   store.BootConfig{WSID: testWSID, BootNonce: testBootNonce, AuthMode: "none"},
			RungvxBin:    "rungvx",
			ShimVersion:  "v2-test",
		}
		var bResp BootstrapResponse
		if code := doWorkerJSON(t, client, http.MethodPost, "/bootstrap", req, &bResp); code != http.StatusOK {
			t.Fatalf("POST /bootstrap = %d (%+v)", code, bResp)
		}

		if err := waitWorkerExit(t, runDone, 3*time.Second); err != nil {
			t.Fatalf("worker Run error: %v", err)
		}
		if startAttempts.Load() != 1 || forcePullCalls.Load() != 0 {
			t.Fatalf("got startAttempts=%d forcePullCalls=%d, want 1 and 0", startAttempts.Load(), forcePullCalls.Load())
		}
		if w.Status().Phase != PhaseFailed {
			t.Fatalf("phase = %q, want %q", w.Status().Phase, PhaseFailed)
		}
	})
}

func TestAllowLANAndPullDNSBehavior(t *testing.T) {
	t.Run("allow_lan_does_not_override_host_dns_and_pull_preserves_private_dns", func(t *testing.T) {
		paths := newTestPaths(t)
		var capturedRunArgs []string
		var capturedPullDNS []string
		var mu sync.Mutex

		w, client, _ := startTestWorker(t, WorkerConfig{
			WSID:                testWSID,
			Paths:               paths,
			BootstrapTimeout:    5 * time.Second,
			BootReadyTimeout:    2 * time.Second,
			MonitorInterval:     50 * time.Millisecond,
			ExtractShimFunc:     stubExtractShim(t),
			FileAllocatedFunc:   func(string) (int64, error) { return 0, nil },
			DiskFreePercentFunc: func(string) (float64, error) { return 50.0, nil },
			HostResolversFunc: func() []netip.Addr {
				return []netip.Addr{netip.MustParseAddr("100.100.100.100"), netip.MustParseAddr("10.0.0.53")}
			},
			EnsureImageFunc: func(_ context.Context, _, _, _ string, hostDNS []string, _ func()) (string, error) {
				mu.Lock()
				capturedPullDNS = append([]string(nil), hostDNS...)
				mu.Unlock()
				return testCanonicalRef(), nil
			},
			StartSandboxFunc: func(_ context.Context, _ string, args []string) (SandboxProcess, error) {
				mu.Lock()
				capturedRunArgs = append([]string(nil), args...)
				mu.Unlock()
				sb := newFakeSandbox(6020)
				sb.EmitReady(testBootNonce)
				return sb, nil
			},
		})

		req := BootstrapRequest{
			ProtoVersion: ProtoVersion,
			WSID:         testWSID,
			AuthMode:     "self",
			ImageRef:     testImageRef,
			DNSServers:   []string{"9.9.9.9"},
			NetOptions:   store.NetOptions{AllowLAN: true},
			BootConfig:   store.BootConfig{WSID: testWSID, BootNonce: testBootNonce, AuthMode: "self"},
			RungvxBin:    "rungvx",
			ShimVersion:  "v2-test",
		}
		var bResp BootstrapResponse
		if code := doWorkerJSON(t, client, http.MethodPost, "/bootstrap", req, &bResp); code != http.StatusOK {
			t.Fatalf("POST /bootstrap = %d (%+v)", code, bResp)
		}
		waitForPhase(t, w, PhaseRunning, 2*time.Second)

		mu.Lock()
		pullDNS := capturedPullDNS
		runJoined := strings.Join(capturedRunArgs, " ")
		mu.Unlock()

		if len(pullDNS) != 0 {
			t.Fatalf("rungvx pull must not override private host DNS, got %v", pullDNS)
		}
		if strings.Contains(runJoined, "--host-dns") {
			t.Fatalf("--allow-lan must not force --host-dns override, got args: %s", runJoined)
		}
	})

	t.Run("isolated_nat_overrides_guest_dns_but_pull_keeps_corporate_dns", func(t *testing.T) {
		paths := newTestPaths(t)
		var capturedRunArgs []string
		var capturedPullDNS []string
		var mu sync.Mutex

		w, client, _ := startTestWorker(t, WorkerConfig{
			WSID:                testWSID,
			Paths:               paths,
			BootstrapTimeout:    5 * time.Second,
			BootReadyTimeout:    2 * time.Second,
			MonitorInterval:     50 * time.Millisecond,
			ExtractShimFunc:     stubExtractShim(t),
			FileAllocatedFunc:   func(string) (int64, error) { return 0, nil },
			DiskFreePercentFunc: func(string) (float64, error) { return 50.0, nil },
			HostResolversFunc: func() []netip.Addr {
				return []netip.Addr{netip.MustParseAddr("10.0.0.53")}
			},
			EnsureImageFunc: func(_ context.Context, _, _, _ string, hostDNS []string, _ func()) (string, error) {
				mu.Lock()
				capturedPullDNS = append([]string(nil), hostDNS...)
				mu.Unlock()
				return testCanonicalRef(), nil
			},
			StartSandboxFunc: func(_ context.Context, _ string, args []string) (SandboxProcess, error) {
				mu.Lock()
				capturedRunArgs = append([]string(nil), args...)
				mu.Unlock()
				sb := newFakeSandbox(6021)
				sb.EmitReady(testBootNonce)
				return sb, nil
			},
		})

		req := BootstrapRequest{
			ProtoVersion: ProtoVersion,
			WSID:         testWSID,
			AuthMode:     "self",
			ImageRef:     testImageRef,
			DNSServers:   []string{"9.9.9.9"},
			BootConfig:   store.BootConfig{WSID: testWSID, BootNonce: testBootNonce, AuthMode: "self"},
			RungvxBin:    "rungvx",
			ShimVersion:  "v2-test",
		}
		var bResp BootstrapResponse
		if code := doWorkerJSON(t, client, http.MethodPost, "/bootstrap", req, &bResp); code != http.StatusOK {
			t.Fatalf("POST /bootstrap = %d (%+v)", code, bResp)
		}
		waitForPhase(t, w, PhaseRunning, 2*time.Second)

		mu.Lock()
		pullDNS := capturedPullDNS
		runJoined := strings.Join(capturedRunArgs, " ")
		mu.Unlock()

		if len(pullDNS) != 0 {
			t.Fatalf("rungvx pull must keep corporate host DNS when host resolvers exist, got %v", pullDNS)
		}
		if !strings.Contains(runJoined, "--host-dns 9.9.9.9") {
			t.Fatalf("isolated NAT must pass --host-dns 9.9.9.9, got args: %s", runJoined)
		}
	})
}

func TestRunCtlRejectsCrossWorkspaceAndSymlinkOverride(t *testing.T) {
	paths := newTestPaths(t)
	otherWSID := "m3n4p5q6r7s8"
	if _, err := paths.EnsureWorkspaceRuntimeDir(otherWSID); err != nil {
		t.Fatalf("EnsureWorkspaceRuntimeDir other: %v", err)
	}

	envJSON, _ := json.Marshal(CtlEnvelope{Method: http.MethodGet, Path: "/status"})
	var out bytes.Buffer

	// 1. Cross-workspace runtimeDirOverride targeting <otherWSID> must be rejected.
	otherDir := filepath.Join(paths.RuntimeBaseDir, otherWSID)
	if err := RunCtl(context.Background(), paths, testWSID, otherDir, bytes.NewReader(envJSON), &out); err == nil {
		t.Fatalf("expected RunCtl to reject cross-workspace override %q", otherDir)
	}

	// 2. Nested subpath under <testWSID> must be rejected.
	nestedDir := filepath.Join(paths.RuntimeBaseDir, testWSID, "sub")
	if err := RunCtl(context.Background(), paths, testWSID, nestedDir, bytes.NewReader(envJSON), &out); err == nil {
		t.Fatalf("expected RunCtl to reject nested subpath override %q", nestedDir)
	}

	// 3. Relative runtimeDirOverride must be rejected.
	if err := RunCtl(context.Background(), paths, testWSID, testWSID, bytes.NewReader(envJSON), &out); err == nil {
		t.Fatalf("expected RunCtl to reject relative override")
	}

	// 4. Symlink planted at <RuntimeBaseDir>/<testWSID> pointing elsewhere must be rejected.
	if goruntime.GOOS != "windows" {
		symDir := filepath.Join(paths.RuntimeBaseDir, testWSID)
		if err := os.Symlink(otherDir, symDir); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		if err := RunCtl(context.Background(), paths, testWSID, symDir, bytes.NewReader(envJSON), &out); err == nil {
			t.Fatalf("expected RunCtl to reject symlink override %q", symDir)
		}
	}
}

func TestStorageMonitorFailClosedOnStatErrorAndMissingRoot(t *testing.T) {
	t.Run("non_notexist_symlink_error_kills_immediately", func(t *testing.T) {
		paths := newTestPaths(t)
		sb := newFakeSandbox(6030)

		w, client, runDone := startTestWorker(t, WorkerConfig{
			WSID:                testWSID,
			Paths:               paths,
			BootstrapTimeout:    5 * time.Second,
			BootReadyTimeout:    2 * time.Second,
			MonitorInterval:     20 * time.Millisecond,
			ExtractShimFunc:     stubExtractShim(t),
			EnsureImageFunc:     stubEnsureImageCached,
			FileAllocatedFunc:   func(string) (int64, error) { return 0, errors.New("path is not a regular file") },
			DiskFreePercentFunc: func(string) (float64, error) { return 50.0, nil },
			StartSandboxFunc: func(_ context.Context, _ string, _ []string) (SandboxProcess, error) {
				sb.EmitReady(testBootNonce)
				return sb, nil
			},
		})

		req := BootstrapRequest{
			ProtoVersion: ProtoVersion,
			WSID:         testWSID,
			AuthMode:     "none",
			ImageRef:     testImageRef,
			BootConfig:   store.BootConfig{WSID: testWSID, BootNonce: testBootNonce, AuthMode: "none"},
			RungvxBin:    "rungvx",
			ShimVersion:  "v2-test",
		}
		var bResp BootstrapResponse
		if code := doWorkerJSON(t, client, http.MethodPost, "/bootstrap", req, &bResp); code != http.StatusOK {
			t.Fatalf("POST /bootstrap = %d (%+v)", code, bResp)
		}

		if err := waitWorkerExit(t, runDone, 3*time.Second); err != nil {
			t.Fatalf("worker Run error: %v", err)
		}
		if !sb.killed.Load() {
			t.Fatalf("expected immediate Kill on non-ErrNotExist root volume stat error")
		}
		st := w.Status()
		if st.Phase != PhaseFailed || !strings.Contains(st.Error, "root volume check failed") {
			t.Fatalf("unexpected status = %+v", st)
		}
	})

	t.Run("three_consecutive_missing_root_volume_checks_fail_closed", func(t *testing.T) {
		paths := newTestPaths(t)
		sb := newFakeSandbox(6031)
		var missing atomic.Bool

		w, client, runDone := startTestWorker(t, WorkerConfig{
			WSID:             testWSID,
			Paths:            paths,
			BootstrapTimeout: 5 * time.Second,
			BootReadyTimeout: 2 * time.Second,
			MonitorInterval:  15 * time.Millisecond,
			ExtractShimFunc:  stubExtractShim(t),
			EnsureImageFunc:  stubEnsureImageCached,
			FileAllocatedFunc: func(string) (int64, error) {
				if missing.Load() {
					return 0, os.ErrNotExist
				}
				return 4096, nil
			},
			DiskFreePercentFunc: func(string) (float64, error) { return 50.0, nil },
			StartSandboxFunc: func(_ context.Context, _ string, _ []string) (SandboxProcess, error) {
				sb.EmitReady(testBootNonce)
				return sb, nil
			},
		})

		req := BootstrapRequest{
			ProtoVersion: ProtoVersion,
			WSID:         testWSID,
			AuthMode:     "none",
			ImageRef:     testImageRef,
			BootConfig:   store.BootConfig{WSID: testWSID, BootNonce: testBootNonce, AuthMode: "none"},
			RungvxBin:    "rungvx",
			ShimVersion:  "v2-test",
		}
		var bResp BootstrapResponse
		if code := doWorkerJSON(t, client, http.MethodPost, "/bootstrap", req, &bResp); code != http.StatusOK {
			t.Fatalf("POST /bootstrap = %d (%+v)", code, bResp)
		}

		waitForPhase(t, w, PhaseRunning, 2*time.Second)
		missing.Store(true)

		if err := waitWorkerExit(t, runDone, 3*time.Second); err != nil {
			t.Fatalf("worker Run error: %v", err)
		}
		if !sb.killed.Load() {
			t.Fatalf("expected Kill after 3 consecutive ErrNotExist checks in PhaseRunning")
		}
		st := w.Status()
		if st.Phase != PhaseFailed || !strings.Contains(st.Error, "missing for 3 consecutive checks") {
			t.Fatalf("unexpected status = %+v", st)
		}
	})
}

func TestDetachAndCutNetworkRaceBeforeSandboxLaunch(t *testing.T) {
	t.Run("detach_during_ensure_strips_env_ca_and_boot_hosts_before_launch", func(t *testing.T) {
		paths := newTestPaths(t)
		brokerPub, _ := newTestBrokerKeys(t)

		inEnsure := make(chan struct{})
		releaseEnsure := make(chan struct{})
		var capturedArgs []string
		var bootJSONSnap []byte
		var mu sync.Mutex
		var l3Client net.Conn

		w, client, _ := startTestWorker(t, WorkerConfig{
			WSID:                testWSID,
			Paths:               paths,
			BootstrapTimeout:    5 * time.Second,
			L3AcceptTimeout:     2 * time.Second,
			BootReadyTimeout:    2 * time.Second,
			MonitorInterval:     50 * time.Millisecond,
			ExtractShimFunc:     stubExtractShim(t),
			FileAllocatedFunc:   func(string) (int64, error) { return 1024, nil },
			DiskFreePercentFunc: func(string) (float64, error) { return 50.0, nil },
			EnsureImageFunc: func(_ context.Context, _, _, _ string, _ []string, _ func()) (string, error) {
				close(inEnsure)
				<-releaseEnsure
				return testCanonicalRef(), nil
			},
			StartSandboxFunc: func(_ context.Context, _ string, args []string) (SandboxProcess, error) {
				mu.Lock()
				capturedArgs = append([]string(nil), args...)
				bootJSONSnap, _ = os.ReadFile(filepath.Join(paths.RuntimeBaseDir, testWSID, "boot.json"))
				mu.Unlock()
				sb := newFakeSandbox(6040)
				sb.EmitReady(testBootNonce)
				go func() {
					c, err := net.DialTimeout("unix", paths.L3SocketPath(filepath.Join(paths.RuntimeBaseDir, testWSID)), 2*time.Second)
					if err == nil {
						mu.Lock()
						l3Client = c
						mu.Unlock()
					}
				}()
				return sb, nil
			},
		})
		defer func() {
			mu.Lock()
			if l3Client != nil {
				_ = l3Client.Close()
			}
			mu.Unlock()
		}()

		req := newBaseBrokerBootstrapReq(brokerPub)
		req.BootConfig.Hosts = []store.BootHostEntry{{Host: "github.com", Slot: "gh_git", Placeholder: "cohotfs_ph_x"}}
		var bResp BootstrapResponse
		if code := doWorkerJSON(t, client, http.MethodPost, "/bootstrap", req, &bResp); code != http.StatusOK {
			t.Fatalf("POST /bootstrap = %d (%+v)", code, bResp)
		}

		<-inEnsure
		var detResp ControlResponse
		if code := doWorkerJSON(t, client, http.MethodPost, "/detach", ControlRequest{ProtoVersion: ProtoVersion}, &detResp); code != http.StatusOK {
			t.Fatalf("POST /detach = %d (%+v)", code, detResp)
		}
		close(releaseEnsure)

		waitForPhase(t, w, PhaseRunning, 3*time.Second)

		mu.Lock()
		joined := strings.Join(capturedArgs, " ")
		rawBoot := bootJSONSnap
		mu.Unlock()

		if strings.Contains(joined, "--env-file") || strings.Contains(joined, "profile-ca.crt") {
			t.Fatalf("detached launch must not pass --env-file or profile-ca.crt, got: %s", joined)
		}
		var bootCfg store.BootConfig
		if err := json.Unmarshal(rawBoot, &bootCfg); err != nil {
			t.Fatalf("unmarshal boot.json: %v", err)
		}
		if !bootCfg.Detached || len(bootCfg.Hosts) != 0 {
			t.Fatalf("boot.json after pre-launch detach = %+v, want detached=true and empty hosts", bootCfg)
		}
	})

	t.Run("cut_network_before_launch_boots_with_net_none", func(t *testing.T) {
		paths := newTestPaths(t)
		brokerPub, _ := newTestBrokerKeys(t)

		inEnsure := make(chan struct{})
		releaseEnsure := make(chan struct{})
		sb := newFakeSandbox(6041)
		var capturedArgs []string
		var mu sync.Mutex

		w, client, runDone := startTestWorker(t, WorkerConfig{
			WSID:                testWSID,
			Paths:               paths,
			BootstrapTimeout:    5 * time.Second,
			L3AcceptTimeout:     2 * time.Second,
			BootReadyTimeout:    2 * time.Second,
			StopGraceTimeout:    100 * time.Millisecond,
			MonitorInterval:     50 * time.Millisecond,
			ExtractShimFunc:     stubExtractShim(t),
			FileAllocatedFunc:   func(string) (int64, error) { return 1024, nil },
			DiskFreePercentFunc: func(string) (float64, error) { return 50.0, nil },
			EnsureImageFunc: func(_ context.Context, _, _, _ string, _ []string, _ func()) (string, error) {
				// Simulate cache hit finishing concurrently with /cut-network right before launch.
				close(inEnsure)
				<-releaseEnsure
				return testCanonicalRef(), nil
			},
			StartSandboxFunc: func(_ context.Context, _ string, args []string) (SandboxProcess, error) {
				mu.Lock()
				capturedArgs = append([]string(nil), args...)
				mu.Unlock()
				sb.EmitReady(testBootNonce)
				return sb, nil
			},
			StopSandboxFunc: func(_ context.Context, _, _ string, _ int) error {
				sb.Exit(nil)
				return nil
			},
		})

		req := newBaseBrokerBootstrapReq(brokerPub)
		var bResp BootstrapResponse
		if code := doWorkerJSON(t, client, http.MethodPost, "/bootstrap", req, &bResp); code != http.StatusOK {
			t.Fatalf("POST /bootstrap = %d (%+v)", code, bResp)
		}

		<-inEnsure
		var cutResp ControlResponse
		if code := doWorkerJSON(t, client, http.MethodPost, "/cut-network", ControlRequest{ProtoVersion: ProtoVersion}, &cutResp); code != http.StatusOK {
			t.Fatalf("POST /cut-network = %d (%+v)", code, cutResp)
		}
		close(releaseEnsure)

		waitForPhase(t, w, PhaseRunning, 3*time.Second)

		mu.Lock()
		joined := strings.Join(capturedArgs, " ")
		mu.Unlock()

		if !strings.Contains(joined, "-net=none") || strings.Contains(joined, "-net=link") {
			t.Fatalf("launch after cut-network must use -net=none, got: %s", joined)
		}

		// Stop and confirm runtime files (<rt>/boot.json, env, profile-ca.crt) are cleaned up on exit.
		var stopResp ControlResponse
		if code := doWorkerJSON(t, client, http.MethodPost, "/stop", ControlRequest{ProtoVersion: ProtoVersion}, &stopResp); code != http.StatusOK {
			t.Fatalf("POST /stop = %d (%+v)", code, stopResp)
		}
		if err := waitWorkerExit(t, runDone, 3*time.Second); err != nil {
			t.Fatalf("worker Run error: %v", err)
		}
		for _, name := range []string{"env", "boot.json", "profile-ca.crt"} {
			if _, err := os.Lstat(filepath.Join(w.RuntimeDir(), name)); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("runtime file %q should be removed on exit, stat err=%v", name, err)
			}
		}
	})

	t.Run("stop_during_booting_cancels_immediately_without_calling_ctrl_sock", func(t *testing.T) {
		paths := newTestPaths(t)
		sb := newFakeSandbox(6042)
		startedCh := make(chan struct{})
		var stopSandboxCalled atomic.Bool

		_, client, runDone := startTestWorker(t, WorkerConfig{
			WSID:                testWSID,
			Paths:               paths,
			BootstrapTimeout:    5 * time.Second,
			BootReadyTimeout:    5 * time.Second,
			StopGraceTimeout:    200 * time.Millisecond,
			MonitorInterval:     50 * time.Millisecond,
			ExtractShimFunc:     stubExtractShim(t),
			EnsureImageFunc:     stubEnsureImageCached,
			FileAllocatedFunc:   func(string) (int64, error) { return 1024, nil },
			DiskFreePercentFunc: func(string) (float64, error) { return 50.0, nil },
			StartSandboxFunc: func(_ context.Context, _ string, _ []string) (SandboxProcess, error) {
				close(startedCh)
				// Never emit ready so workspace stays in PhaseBooting.
				return sb, nil
			},
			StopSandboxFunc: func(_ context.Context, _, _ string, _ int) error {
				stopSandboxCalled.Store(true)
				return nil
			},
		})

		req := BootstrapRequest{
			ProtoVersion: ProtoVersion,
			WSID:         testWSID,
			AuthMode:     "none",
			ImageRef:     testImageRef,
			BootConfig:   store.BootConfig{WSID: testWSID, BootNonce: testBootNonce, AuthMode: "none"},
			RungvxBin:    "rungvx",
			ShimVersion:  "v2-test",
		}
		var bResp BootstrapResponse
		if code := doWorkerJSON(t, client, http.MethodPost, "/bootstrap", req, &bResp); code != http.StatusOK {
			t.Fatalf("POST /bootstrap = %d (%+v)", code, bResp)
		}

		<-startedCh
		var stopResp ControlResponse
		if code := doWorkerJSON(t, client, http.MethodPost, "/stop", ControlRequest{ProtoVersion: ProtoVersion}, &stopResp); code != http.StatusOK {
			t.Fatalf("POST /stop during booting = %d (%+v)", code, stopResp)
		}
		if err := waitWorkerExit(t, runDone, 3*time.Second); err != nil {
			t.Fatalf("worker Run error: %v", err)
		}
		if stopSandboxCalled.Load() {
			t.Fatalf("StopSandboxFunc should not be called on unready ctrl.sock during PhaseBooting")
		}
		if !sb.terminated.Load() && !sb.killed.Load() {
			t.Fatalf("expected sandbox termination during PhaseBooting stop")
		}
	})
}

func TestRungvxBinExpansionAndPrecedenceAndShimVersion(t *testing.T) {
	homeDir, err := os.UserHomeDir()
	if err != nil {
		t.Fatalf("UserHomeDir: %v", err)
	}
	wantExpandedLocal := filepath.Join(homeDir, ".local", "bin", "rungvx")

	t.Run("req_rungvx_tilde_expansion_and_shim_version_precedence", func(t *testing.T) {
		paths := newTestPaths(t)
		baseExtract := stubExtractShim(t)

		var (
			mu              sync.Mutex
			capturedShimVer string
			capturedPullBin string
			capturedRunBin  string
		)
		w, client, _ := startTestWorker(t, WorkerConfig{
			WSID:                testWSID,
			Paths:               paths,
			ShimVersion:         "v2.9.0-worker",
			BootstrapTimeout:    5 * time.Second,
			BootReadyTimeout:    2 * time.Second,
			MonitorInterval:     50 * time.Millisecond,
			FileAllocatedFunc:   func(string) (int64, error) { return 0, nil },
			DiskFreePercentFunc: func(string) (float64, error) { return 50.0, nil },
			ExtractShimFunc: func(shimsDir, version, goarch string) (string, error) {
				mu.Lock()
				capturedShimVer = version
				mu.Unlock()
				return baseExtract(shimsDir, version, goarch)
			},
			EnsureImageFunc: func(_ context.Context, rungvxBin, _, _ string, _ []string, _ func()) (string, error) {
				mu.Lock()
				capturedPullBin = rungvxBin
				mu.Unlock()
				return testCanonicalRef(), nil
			},
			StartSandboxFunc: func(_ context.Context, rungvxBin string, _ []string) (SandboxProcess, error) {
				mu.Lock()
				capturedRunBin = rungvxBin
				mu.Unlock()
				sb := newFakeSandbox(6050)
				sb.EmitReady(testBootNonce)
				return sb, nil
			},
		})

		req := BootstrapRequest{
			ProtoVersion: ProtoVersion,
			WSID:         testWSID,
			AuthMode:     "none",
			ImageRef:     testImageRef,
			BootConfig:   store.BootConfig{WSID: testWSID, BootNonce: testBootNonce, AuthMode: "none"},
			RungvxBin:    "~/.local/bin/rungvx",
			ShimVersion:  "v0.0.1-cli-skew",
		}
		var bResp BootstrapResponse
		if code := doWorkerJSON(t, client, http.MethodPost, "/bootstrap", req, &bResp); code != http.StatusOK {
			t.Fatalf("POST /bootstrap = %d (%+v)", code, bResp)
		}
		waitForPhase(t, w, PhaseRunning, 2*time.Second)

		mu.Lock()
		gotShim := capturedShimVer
		gotPull := capturedPullBin
		gotRun := capturedRunBin
		mu.Unlock()

		if gotShim != "v2.9.0-worker" {
			t.Fatalf("ExtractShimFunc version = %q, want worker cfg ShimVersion %q", gotShim, "v2.9.0-worker")
		}
		if gotPull != wantExpandedLocal || gotRun != wantExpandedLocal {
			t.Fatalf("rungvx bin not expanded: ensure=%q start=%q, want %q", gotPull, gotRun, wantExpandedLocal)
		}
	})

	t.Run("cfg_rungvx_precedence_over_req_and_tilde_expansion", func(t *testing.T) {
		paths := newTestPaths(t)

		var (
			mu              sync.Mutex
			capturedPullBin string
			capturedRunBin  string
		)
		w, client, _ := startTestWorker(t, WorkerConfig{
			WSID:                testWSID,
			Paths:               paths,
			RungvxBin:           "~/.local/bin/rungvx",
			BootstrapTimeout:    5 * time.Second,
			BootReadyTimeout:    2 * time.Second,
			MonitorInterval:     50 * time.Millisecond,
			ExtractShimFunc:     stubExtractShim(t),
			FileAllocatedFunc:   func(string) (int64, error) { return 0, nil },
			DiskFreePercentFunc: func(string) (float64, error) { return 50.0, nil },
			EnsureImageFunc: func(_ context.Context, rungvxBin, _, _ string, _ []string, _ func()) (string, error) {
				mu.Lock()
				capturedPullBin = rungvxBin
				mu.Unlock()
				return testCanonicalRef(), nil
			},
			StartSandboxFunc: func(_ context.Context, rungvxBin string, _ []string) (SandboxProcess, error) {
				mu.Lock()
				capturedRunBin = rungvxBin
				mu.Unlock()
				sb := newFakeSandbox(6051)
				sb.EmitReady(testBootNonce)
				return sb, nil
			},
		})

		req := BootstrapRequest{
			ProtoVersion: ProtoVersion,
			WSID:         testWSID,
			AuthMode:     "none",
			ImageRef:     testImageRef,
			BootConfig:   store.BootConfig{WSID: testWSID, BootNonce: testBootNonce, AuthMode: "none"},
			RungvxBin:    "/opt/override/rungvx",
			ShimVersion:  "v2-test",
		}
		var bResp BootstrapResponse
		if code := doWorkerJSON(t, client, http.MethodPost, "/bootstrap", req, &bResp); code != http.StatusOK {
			t.Fatalf("POST /bootstrap = %d (%+v)", code, bResp)
		}
		waitForPhase(t, w, PhaseRunning, 2*time.Second)

		mu.Lock()
		gotPull := capturedPullBin
		gotRun := capturedRunBin
		mu.Unlock()

		if gotPull != wantExpandedLocal || gotRun != wantExpandedLocal {
			t.Fatalf("w.cfg.RungvxBin must override req.RungvxBin and expand ~/: ensure=%q start=%q, want %q", gotPull, gotRun, wantExpandedLocal)
		}
	})

	t.Run("invalid_req_rungvx_bin_rejected_with_400_and_local_windows_path_accepted", func(t *testing.T) {
		paths := newTestPaths(t)
		var capturedBin string
		var mu sync.Mutex
		w, client, _ := startTestWorker(t, WorkerConfig{
			WSID:                testWSID,
			Paths:               paths,
			BootstrapTimeout:    5 * time.Second,
			BootReadyTimeout:    2 * time.Second,
			MonitorInterval:     50 * time.Millisecond,
			ExtractShimFunc:     stubExtractShim(t),
			FileAllocatedFunc:   func(string) (int64, error) { return 0, nil },
			DiskFreePercentFunc: func(string) (float64, error) { return 50.0, nil },
			EnsureImageFunc: func(_ context.Context, rungvxBin, _, _ string, _ []string, _ func()) (string, error) {
				mu.Lock()
				capturedBin = rungvxBin
				mu.Unlock()
				return testCanonicalRef(), nil
			},
			StartSandboxFunc: func(_ context.Context, _ string, _ []string) (SandboxProcess, error) {
				sb := newFakeSandbox(6052)
				sb.EmitReady(testBootNonce)
				return sb, nil
			},
		})

		for _, badBin := range []string{"../evil/rungvx", "~/../rungvx", "-rungvx", `C:\tools\..\evil.exe`, "rungvx\x00bad", "~other/rungvx"} {
			req := BootstrapRequest{
				ProtoVersion: ProtoVersion,
				WSID:         testWSID,
				AuthMode:     "none",
				ImageRef:     testImageRef,
				BootConfig:   store.BootConfig{WSID: testWSID, BootNonce: testBootNonce, AuthMode: "none"},
				RungvxBin:    badBin,
				ShimVersion:  "v2-test",
			}
			var resp BootstrapResponse
			if code := doWorkerJSON(t, client, http.MethodPost, "/bootstrap", req, &resp); code != http.StatusBadRequest {
				t.Fatalf("bad rungvx_bin %q status = %d, want 400 (resp=%+v)", badBin, code, resp)
			}
		}

		// Local Windows-style path with drive letter and embedded space must pass validation.
		winPath := `C:\Program Files\Cohotfs\rungvx.exe`
		okReq := BootstrapRequest{
			ProtoVersion: ProtoVersion,
			WSID:         testWSID,
			AuthMode:     "none",
			ImageRef:     testImageRef,
			BootConfig:   store.BootConfig{WSID: testWSID, BootNonce: testBootNonce, AuthMode: "none"},
			RungvxBin:    winPath,
			ShimVersion:  "v2-test",
		}
		var okResp BootstrapResponse
		if code := doWorkerJSON(t, client, http.MethodPost, "/bootstrap", okReq, &okResp); code != http.StatusOK {
			t.Fatalf("local windows rungvx_bin status = %d, want 200 (resp=%+v)", code, okResp)
		}
		waitForPhase(t, w, PhaseRunning, 2*time.Second)

		mu.Lock()
		gotBin := capturedBin
		mu.Unlock()
		if gotBin != winPath {
			t.Fatalf("captured rungvxBin = %q, want %q", gotBin, winPath)
		}
	})
}

func TestBootstrapRejectsNonCanonicalVolumes(t *testing.T) {
	paths := newTestPaths(t)
	_, client, _ := startTestWorker(t, WorkerConfig{
		WSID:                testWSID,
		Paths:               paths,
		BootstrapTimeout:    5 * time.Second,
		ExtractShimFunc:     stubExtractShim(t),
		EnsureImageFunc:     stubEnsureImageCached,
		DiskFreePercentFunc: func(string) (float64, error) { return 50.0, nil },
	})

	badVolumeCases := []struct {
		name string
		vols store.WorkspaceVolumes
	}{
		{
			name: "root_traversal",
			vols: store.WorkspaceVolumes{Root: "../evil"},
		},
		{
			name: "root_other_workspace",
			vols: store.WorkspaceVolumes{Root: "otherws00001-root"},
		},
		{
			name: "home_other_name",
			vols: store.WorkspaceVolumes{Home: "other-home"},
		},
		{
			name: "work_traversal",
			vols: store.WorkspaceVolumes{Work: "../../escape"},
		},
		{
			name: "work_with_ext4_suffix",
			vols: store.WorkspaceVolumes{Work: testWSID + "-work.ext4"},
		},
		{
			name: "root_swapped_with_home",
			vols: store.WorkspaceVolumes{Root: testWSID + "-home"},
		},
		{
			name: "home_whitespace_only",
			vols: store.WorkspaceVolumes{Home: "   "},
		},
	}

	for _, tc := range badVolumeCases {
		t.Run(tc.name, func(t *testing.T) {
			req := BootstrapRequest{
				ProtoVersion: ProtoVersion,
				WSID:         testWSID,
				AuthMode:     "none",
				ImageRef:     testImageRef,
				Volumes:      tc.vols,
				BootConfig:   store.BootConfig{WSID: testWSID, BootNonce: testBootNonce, AuthMode: "none"},
				RungvxBin:    "rungvx",
				ShimVersion:  "v2-test",
			}
			var resp BootstrapResponse
			if code := doWorkerJSON(t, client, http.MethodPost, "/bootstrap", req, &resp); code != http.StatusBadRequest {
				t.Fatalf("case %s status = %d, want 400 (resp=%+v)", tc.name, code, resp)
			}
		})
	}

	// Defense-in-depth: normalizeWorkspaceMeta always enforces canonical volume names.
	meta := normalizeWorkspaceMeta(testWSID, "/tmp/rt", BootstrapRequest{
		WSID:     testWSID,
		AuthMode: "none",
		ImageRef: testImageRef,
		Volumes: store.WorkspaceVolumes{
			Root: "../evil",
			Home: "other-home",
			Work: "other-work",
		},
	}, nil)
	if meta.Volumes.Root != testWSID+"-root" || meta.Volumes.Home != testWSID+"-home" || meta.Volumes.Work != testWSID+"-work" {
		t.Fatalf("normalizeWorkspaceMeta volumes = %+v, want canonical %s-{root,home,work}", meta.Volumes, testWSID)
	}
}

func TestDetachedBootstrapUnlinksStaleUplinkSocket(t *testing.T) {
	if goruntime.GOOS == "windows" {
		t.Skip("uplink IPC uses Named Pipes on Windows")
	}

	paths := newTestPaths(t)
	var l3Client net.Conn
	var l3Mu sync.Mutex

	w, client, _ := startTestWorker(t, WorkerConfig{
		WSID:                testWSID,
		Paths:               paths,
		BootstrapTimeout:    5 * time.Second,
		L3AcceptTimeout:     2 * time.Second,
		BootReadyTimeout:    2 * time.Second,
		MonitorInterval:     50 * time.Millisecond,
		ExtractShimFunc:     stubExtractShim(t),
		EnsureImageFunc:     stubEnsureImageCached,
		FileAllocatedFunc:   func(string) (int64, error) { return 0, nil },
		DiskFreePercentFunc: func(string) (float64, error) { return 50.0, nil },
		StartSandboxFunc: func(_ context.Context, _ string, _ []string) (SandboxProcess, error) {
			sb := newFakeSandbox(6060)
			sb.EmitReady(testBootNonce)
			go func() {
				c, err := net.DialTimeout("unix", paths.L3SocketPath(filepath.Join(paths.RuntimeBaseDir, testWSID)), 2*time.Second)
				if err == nil {
					l3Mu.Lock()
					l3Client = c
					l3Mu.Unlock()
				}
			}()
			return sb, nil
		},
	})
	defer func() {
		l3Mu.Lock()
		if l3Client != nil {
			_ = l3Client.Close()
		}
		l3Mu.Unlock()
	}()

	// Simulate a crashed broker worker leaving a dead stale uplink.sock on disk.
	staleUplink := paths.UplinkIPCAddr(w.RuntimeDir(), testWSID)
	ln, err := net.Listen("unix", staleUplink)
	if err != nil {
		t.Fatalf("create stale uplink.sock: %v", err)
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = ln.Close()

	fi, err := os.Lstat(staleUplink)
	if err != nil || fi.Mode()&os.ModeSocket == 0 {
		t.Fatalf("expected stale uplink.sock socket before detached bootstrap, err=%v", err)
	}

	req := BootstrapRequest{
		ProtoVersion: ProtoVersion,
		WSID:         testWSID,
		Name:         "backend",
		AuthMode:     "broker",
		Profile:      "work",
		ImageRef:     testImageRef,
		Detached:     true,
		NetworkCut:   false,
		MITMDomains:  []string{"github.com"},
		BootConfig:   store.BootConfig{WSID: testWSID, BootNonce: testBootNonce, AuthMode: "broker", Profile: "work"},
		RungvxBin:    "rungvx",
		ShimVersion:  "v2-test",
	}
	var resp BootstrapResponse
	if code := doWorkerJSON(t, client, http.MethodPost, "/bootstrap", req, &resp); code != http.StatusOK {
		t.Fatalf("detached POST /bootstrap = %d (%+v)", code, resp)
	}
	waitForPhase(t, w, PhaseRunning, 3*time.Second)

	if _, err := os.Lstat(staleUplink); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stale uplink.sock should have been unlinked on detached bootstrap, stat err=%v", err)
	}
}
