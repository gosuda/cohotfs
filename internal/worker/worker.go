package worker

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gosuda/cohotfs/internal/l3net"
	"github.com/gosuda/cohotfs/internal/policy"
	"github.com/gosuda/cohotfs/internal/runtime"
	"github.com/gosuda/cohotfs/internal/shim/embed"
	"github.com/gosuda/cohotfs/internal/store"
)

const (
	// DefaultBootstrapTimeout bounds how long a worker waits in awaiting_bootstrap
	// before exiting automatically.
	DefaultBootstrapTimeout = 30 * time.Second

	// DefaultL3AcceptTimeout bounds waiting for rungvx to connect to l3.sock
	// after rungvx run --pull=never has started.
	DefaultL3AcceptTimeout = 10 * time.Second

	// DefaultBootReadyTimeout bounds waiting for cohotfs-shim PID 1 to emit its
	// JSON readiness marker after rungvx run --pull=never has started.
	DefaultBootReadyTimeout = 15 * time.Second

	// DefaultMonitorInterval is the storage and disk free polling interval.
	DefaultMonitorInterval = 1 * time.Second

	// DefaultStopGraceTimeout is the grace period for rungvx stop / SIGTERM
	// before escalating to SIGKILL.
	DefaultStopGraceTimeout = 5 * time.Second

	// DefaultRootMaxBytes is the default 8 GiB allocation ceiling for <ws_id>-root.ext4.
	DefaultRootMaxBytes int64 = 8 << 30

	// DefaultCreateMinDiskFreePct rejects new workspace creation below 10% free disk.
	DefaultCreateMinDiskFreePct = 10.0

	// DefaultEmergencyMinDiskFreePct kills running workspaces below 3% free disk.
	DefaultEmergencyMinDiskFreePct = 3.0

	minBootNonceLen               = 16
	maxConsecutiveMissingRootVol  = 3
	maxControlBodyBytes           = 1 << 20
	maxReadyLineBytes             = 4096
	maxConcurrentUplinkHandshakes = 8
)

var (
	errStdoutClosedBeforeReady = errors.New("sandbox stdout closed before ready marker")
	errL3AcceptTimeout         = errors.New("l3.sock accept timed out")
)

// SandboxProcess abstracts a running rungvx process for supervision and tests.
type SandboxProcess interface {
	PID() int
	Stdout() io.ReadCloser
	Stderr() io.ReadCloser
	Wait() error
	Terminate() error
	Kill() error
}

type execSandboxProcess struct {
	cmd    *exec.Cmd
	handle *platformSandboxHandle
	stdout io.ReadCloser
	stderr io.ReadCloser
}

func (p *execSandboxProcess) PID() int {
	if p.cmd == nil || p.cmd.Process == nil {
		return 0
	}
	return p.cmd.Process.Pid
}

func (p *execSandboxProcess) Stdout() io.ReadCloser { return p.stdout }
func (p *execSandboxProcess) Stderr() io.ReadCloser { return p.stderr }

func (p *execSandboxProcess) Wait() error {
	err := p.cmd.Wait()
	if p.handle != nil {
		p.handle.Close()
	}
	return err
}

func (p *execSandboxProcess) Terminate() error {
	if p.handle != nil {
		var proc *os.Process
		if p.cmd != nil {
			proc = p.cmd.Process
		}
		return p.handle.Terminate(proc)
	}
	if p.cmd == nil || p.cmd.Process == nil {
		return nil
	}
	return p.cmd.Process.Kill()
}

func (p *execSandboxProcess) Kill() error {
	if p.handle != nil {
		var proc *os.Process
		if p.cmd != nil {
			proc = p.cmd.Process
		}
		return p.handle.Kill(proc)
	}
	if p.cmd == nil || p.cmd.Process == nil {
		return nil
	}
	return p.cmd.Process.Kill()
}

func defaultStartSandbox(_ context.Context, rungvxBin string, args []string) (SandboxProcess, error) {
	outR, outW, err := os.Pipe()
	if err != nil {
		return nil, fmt.Errorf("create stdout pipe: %w", err)
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		_ = outR.Close()
		_ = outW.Close()
		return nil, fmt.Errorf("create stderr pipe: %w", err)
	}

	cmd := exec.Command(rungvxBin, args...)
	cmd.Stdin = nil
	cmd.Stdout = outW
	cmd.Stderr = errW
	configureSandboxCmd(cmd)

	if err := cmd.Start(); err != nil {
		_ = outR.Close()
		_ = outW.Close()
		_ = errR.Close()
		_ = errW.Close()
		return nil, fmt.Errorf("start rungvx: %w", err)
	}

	// Close parent write ends immediately so EOF is delivered cleanly when the
	// child exits, avoiding any race between cmd.Wait and reading outR/errR.
	_ = outW.Close()
	_ = errW.Close()

	handle, _ := newPlatformSandboxHandle(cmd)
	return &execSandboxProcess{
		cmd:    cmd,
		handle: handle,
		stdout: outR,
		stderr: errR,
	}, nil
}

func defaultStopSandbox(ctx context.Context, rungvxBin, ctrlSock string, timeoutSec int) error {
	args, err := runtime.BuildStopArgs(ctrlSock, timeoutSec)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, rungvxBin, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		detail := strings.TrimSpace(stderr.String())
		if detail != "" {
			return fmt.Errorf("rungvx stop: %w: %s", err, detail)
		}
		return fmt.Errorf("rungvx stop: %w", err)
	}
	return nil
}

func defaultForcePull(ctx context.Context, rungvxBin, cacheDir, imageRef string, hostDNS []string) error {
	args, err := runtime.BuildPullArgs(cacheDir, imageRef, hostDNS)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, rungvxBin, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		detail := strings.TrimSpace(stderr.String())
		if detail != "" {
			return fmt.Errorf("rungvx pull %s: %w: %s", imageRef, err, detail)
		}
		return fmt.Errorf("rungvx pull %s: %w", imageRef, err)
	}
	return nil
}

// WorkerConfig configures a per-workspace supervisor instance.
type WorkerConfig struct {
	WSID            string
	RuntimeDir      string
	Paths           *store.Paths
	RungvxBin       string
	ShimVersion     string
	AllowDevRuntime bool

	// Testable seams (all default to production implementations when nil or zero).
	EnsureImageFunc     func(ctx context.Context, rungvxBin, cacheDir, imageRef string, hostDNS []string, onPullStart func()) (string, error)
	ForcePullFunc       func(ctx context.Context, rungvxBin, cacheDir, imageRef string, hostDNS []string) error
	ExtractShimFunc     func(shimsDir, version, goarch string) (string, error)
	StartSandboxFunc    func(ctx context.Context, rungvxBin string, args []string) (SandboxProcess, error)
	StopSandboxFunc     func(ctx context.Context, rungvxBin, ctrlSock string, timeoutSec int) error
	FileAllocatedFunc   func(path string) (int64, error)
	DiskFreePercentFunc func(dir string) (float64, error)
	VerifyL3PeerFunc    func(conn net.Conn) error
	HostResolversFunc   func() []netip.Addr
	L3DialContextFunc   func(ctx context.Context, network, addr string) (net.Conn, error)
	DNSExchangeFunc     l3net.DNSExchangeFunc

	BootstrapTimeout        time.Duration
	L3AcceptTimeout         time.Duration
	BootReadyTimeout        time.Duration
	MonitorInterval         time.Duration
	StopGraceTimeout        time.Duration
	DefaultRootMaxBytes     int64
	CreateMinDiskFreePct    float64
	EmergencyMinDiskFreePct float64
	HostCPUs                int
	ShimArch                string
}

// Worker supervises a single workspace's rungvx lifecycle, control HTTP API,
// optional broker uplink hub, L3 gVisor netstack, and active storage monitor.
type Worker struct {
	wsID          string
	rtDir         string
	workerIPCAddr string
	paths         *store.Paths
	cfg           WorkerConfig

	ensureImage     func(ctx context.Context, rungvxBin, cacheDir, imageRef string, hostDNS []string, onPullStart func()) (string, error)
	forcePull       func(ctx context.Context, rungvxBin, cacheDir, imageRef string, hostDNS []string) error
	extractShim     func(shimsDir, version, goarch string) (string, error)
	startSandbox    func(ctx context.Context, rungvxBin string, args []string) (SandboxProcess, error)
	stopSandbox     func(ctx context.Context, rungvxBin, ctrlSock string, timeoutSec int) error
	fileAllocated   func(path string) (int64, error)
	diskFreePercent func(dir string) (float64, error)
	verifyL3Peer    func(conn net.Conn) error
	hostResolvers   func() []netip.Addr

	bootstrapTimeout        time.Duration
	l3AcceptTimeout         time.Duration
	bootReadyTimeout        time.Duration
	monitorInterval         time.Duration
	stopGraceTimeout        time.Duration
	defaultRootMaxBytes     int64
	createMinDiskFreePct    float64
	emergencyMinDiskFreePct float64
	hostCPUs                int
	shimArch                string

	workerListener net.Listener
	httpServer     *http.Server

	stdoutRing *RingBuffer
	stderrRing *RingBuffer

	rootAllocatedBytes atomic.Int64

	bootstrapMu sync.Mutex
	controlMu   sync.Mutex
	stopMu      sync.Mutex
	envFileMu   sync.Mutex

	mu               sync.Mutex
	phase            string
	state            store.WorkspaceState
	lastErr          string
	bootstrapped     bool
	shuttingDown     bool
	stopRequested    bool
	detached         bool
	networkCut       bool
	pid              int
	meta             store.WorkspaceMeta
	rungvxBin        string
	workerPub        ed25519.PublicKey
	workerPriv       ed25519.PrivateKey
	uplinkHub        *l3net.UplinkHub
	uplinkListener   net.Listener
	uplinkHandshakes map[net.Conn]struct{}
	l3Stack          *l3net.Stack
	l3Listener       net.Listener
	proc             SandboxProcess
	procDoneCh       chan struct{}
	netCtx           context.Context
	netCancel        context.CancelFunc
	bootCtx          context.Context
	bootCancel       context.CancelFunc
	bootDoneCh       chan struct{}

	bootstrappedCh chan struct{}
	bootstrapOnce  sync.Once
	shutdownCh     chan struct{}
	shutdownOnce   sync.Once
	runStarted     atomic.Bool
	wg             sync.WaitGroup
}

// NewWorker validates cfg, ensures the private workspace runtime directory,
// and binds worker.sock in initial RAM-only awaiting_bootstrap state.
func NewWorker(cfg WorkerConfig) (*Worker, error) {
	if err := store.ValidateWSID(cfg.WSID); err != nil {
		return nil, err
	}
	if cfg.Paths == nil {
		return nil, errors.New("worker paths must not be nil")
	}

	rtDir := strings.TrimSpace(cfg.RuntimeDir)
	if rtDir == "" {
		var err error
		rtDir, err = cfg.Paths.EnsureWorkspaceRuntimeDir(cfg.WSID)
		if err != nil {
			return nil, err
		}
	} else {
		if !filepath.IsAbs(rtDir) {
			return nil, fmt.Errorf("runtime dir %q must be an absolute path", cfg.RuntimeDir)
		}
		rtDir = filepath.Clean(rtDir)
		if err := validateRuntimeSocketLengths(cfg.Paths, rtDir, cfg.WSID); err != nil {
			return nil, err
		}
		if err := store.EnsurePrivateDir(rtDir); err != nil {
			return nil, fmt.Errorf("ensure runtime dir %q: %w", rtDir, err)
		}
	}

	workerAddr := cfg.Paths.WorkerIPCAddr(rtDir, cfg.WSID)
	workerLn, err := store.ListenLocalIPC(workerAddr)
	if err != nil {
		return nil, fmt.Errorf("listen worker IPC %q: %w", workerAddr, err)
	}

	w := &Worker{
		wsID:                    cfg.WSID,
		rtDir:                   rtDir,
		workerIPCAddr:           workerAddr,
		paths:                   cfg.Paths,
		cfg:                     cfg,
		ensureImage:             cfg.EnsureImageFunc,
		forcePull:               cfg.ForcePullFunc,
		extractShim:             cfg.ExtractShimFunc,
		startSandbox:            cfg.StartSandboxFunc,
		stopSandbox:             cfg.StopSandboxFunc,
		fileAllocated:           cfg.FileAllocatedFunc,
		diskFreePercent:         cfg.DiskFreePercentFunc,
		verifyL3Peer:            cfg.VerifyL3PeerFunc,
		hostResolvers:           cfg.HostResolversFunc,
		bootstrapTimeout:        cfg.BootstrapTimeout,
		l3AcceptTimeout:         cfg.L3AcceptTimeout,
		bootReadyTimeout:        cfg.BootReadyTimeout,
		monitorInterval:         cfg.MonitorInterval,
		stopGraceTimeout:        cfg.StopGraceTimeout,
		defaultRootMaxBytes:     cfg.DefaultRootMaxBytes,
		createMinDiskFreePct:    cfg.CreateMinDiskFreePct,
		emergencyMinDiskFreePct: cfg.EmergencyMinDiskFreePct,
		hostCPUs:                cfg.HostCPUs,
		shimArch:                cfg.ShimArch,
		workerListener:          workerLn,
		stdoutRing:              NewRingBuffer(DefaultRingBufferCapacity),
		stderrRing:              NewRingBuffer(DefaultRingBufferCapacity),
		phase:                   PhaseAwaitingBootstrap,
		uplinkHandshakes:        make(map[net.Conn]struct{}),
		bootstrappedCh:          make(chan struct{}),
		shutdownCh:              make(chan struct{}),
	}

	if w.ensureImage == nil {
		w.ensureImage = runtime.EnsureImageCached
	}
	if w.forcePull == nil {
		w.forcePull = defaultForcePull
	}
	if w.extractShim == nil {
		w.extractShim = embed.ExtractShim
	}
	if w.startSandbox == nil {
		w.startSandbox = defaultStartSandbox
	}
	if w.stopSandbox == nil {
		w.stopSandbox = defaultStopSandbox
	}
	if w.fileAllocated == nil {
		w.fileAllocated = runtime.FileAllocatedBytes
	}
	if w.diskFreePercent == nil {
		w.diskFreePercent = runtime.DiskFreePercent
	}
	if w.verifyL3Peer == nil {
		w.verifyL3Peer = store.VerifyUnixPeerUID
	}
	if w.hostResolvers == nil {
		w.hostResolvers = runtime.ReadHostResolvers
	}
	if w.bootstrapTimeout <= 0 {
		w.bootstrapTimeout = DefaultBootstrapTimeout
	}
	if w.l3AcceptTimeout <= 0 {
		w.l3AcceptTimeout = DefaultL3AcceptTimeout
	}
	if w.bootReadyTimeout <= 0 {
		w.bootReadyTimeout = DefaultBootReadyTimeout
	}
	if w.monitorInterval <= 0 {
		w.monitorInterval = DefaultMonitorInterval
	}
	if w.stopGraceTimeout <= 0 {
		w.stopGraceTimeout = DefaultStopGraceTimeout
	}
	if w.defaultRootMaxBytes <= 0 {
		w.defaultRootMaxBytes = DefaultRootMaxBytes
	}
	if w.createMinDiskFreePct <= 0 {
		w.createMinDiskFreePct = DefaultCreateMinDiskFreePct
	}
	if w.emergencyMinDiskFreePct <= 0 {
		w.emergencyMinDiskFreePct = DefaultEmergencyMinDiskFreePct
	}
	if w.hostCPUs <= 0 {
		w.hostCPUs = goruntime.NumCPU()
		if w.hostCPUs <= 0 {
			w.hostCPUs = 1
		}
	}
	if w.shimArch == "" {
		w.shimArch = goruntime.GOARCH
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/bootstrap", w.handleBootstrap)
	mux.HandleFunc("/status", w.handleStatus)
	mux.HandleFunc("/allocate-port", w.handleAllocatePort)
	mux.HandleFunc("/detach", w.handleDetach)
	mux.HandleFunc("/cut-network", w.handleCutNetwork)
	mux.HandleFunc("/stop", w.handleStop)

	w.httpServer = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}

	return w, nil
}

func validateRuntimeSocketLengths(paths *store.Paths, rtDir, wsID string) error {
	limit := maxSocketPathLen()
	candidates := []struct {
		name string
		path string
	}{
		{name: "ctrl.sock", path: paths.CtrlSocketPath(rtDir)},
		{name: "worker.sock", path: paths.WorkerIPCAddr(rtDir, wsID)},
		{name: "uplink.sock", path: paths.UplinkIPCAddr(rtDir, wsID)},
		{name: "l3.sock", path: paths.L3SocketPath(rtDir)},
	}
	for _, c := range candidates {
		if c.path == "" {
			return fmt.Errorf("empty IPC address for %s", c.name)
		}
		if isNamedPipeAddr(c.path) {
			continue
		}
		if len(c.path) > limit {
			return fmt.Errorf("socket path for %s exceeds platform limit (%d > %d): %q", c.name, len(c.path), limit, c.path)
		}
	}
	return nil
}

// RuntimeDir returns the resolved workspace runtime directory.
func (w *Worker) RuntimeDir() string {
	return w.rtDir
}

// WorkerIPCAddr returns the bound worker.sock / Named Pipe IPC address.
func (w *Worker) WorkerIPCAddr() string {
	return w.workerIPCAddr
}

// StdoutLogs returns a snapshot of the post-ready PID 1 stdout ring buffer.
func (w *Worker) StdoutLogs() []byte {
	return w.stdoutRing.Bytes()
}

// StderrLogs returns a snapshot of the PID 1 stderr ring buffer.
func (w *Worker) StderrLogs() []byte {
	return w.stderrRing.Bytes()
}

// Status returns a consistent point-in-time StatusResponse snapshot.
func (w *Worker) Status() StatusResponse {
	w.mu.Lock()
	hub := w.uplinkHub
	resp := StatusResponse{
		ProtoVersion:       ProtoVersion,
		WSID:               w.wsID,
		State:              w.state,
		Phase:              w.phase,
		Error:              w.lastErr,
		Detached:           w.detached,
		NetworkCut:         w.networkCut,
		PID:                w.pid,
		RootAllocatedBytes: w.rootAllocatedBytes.Load(),
	}
	w.mu.Unlock()

	if hub != nil {
		resp.UplinkOnline = hub.IsOnline()
	}
	return resp
}

// Run serves the worker HTTP control API on worker.sock, enforces the initial
// awaiting_bootstrap timeout, supervises any bootstrapped sandbox until exit,
// and cleanly tears down all resources before returning.
func (w *Worker) Run(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if !w.runStarted.CompareAndSwap(false, true) {
		return errors.New("worker Run already started")
	}

	serveErrCh := make(chan error, 1)
	go func() {
		err := w.httpServer.Serve(w.workerListener)
		if err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			serveErrCh <- err
			w.requestShutdown()
			return
		}
		serveErrCh <- nil
	}()

	bootstrapTimer := time.NewTimer(w.bootstrapTimeout)
	defer bootstrapTimer.Stop()

	// Phase 1: wait for /bootstrap, timeout, ctx cancel, or explicit shutdown.
	bootstrapped := false
	select {
	case <-w.bootstrappedCh:
		bootstrapped = true
		bootstrapTimer.Stop()
	case <-bootstrapTimer.C:
		w.mu.Lock()
		if !w.bootstrapped {
			w.shuttingDown = true
			if w.phase == PhaseAwaitingBootstrap {
				w.phase = PhaseStopped
			}
			w.mu.Unlock()
			w.requestShutdown()
		} else {
			bootstrapped = true
			w.mu.Unlock()
		}
	case <-ctx.Done():
		w.requestShutdown()
	case <-w.shutdownCh:
	}

	// Phase 2: once bootstrapped, keep running until shutdownCh or ctx.Done.
	if bootstrapped {
		select {
		case <-ctx.Done():
			w.requestShutdown()
		case <-w.shutdownCh:
		}
	}

	// Teardown any still-running sandbox if shutdown was initiated externally.
	w.teardownRuntimeForShutdown()

	// Allow in-flight control responses (such as POST /stop) to finish cleanly.
	shutdownTimeout := w.stopGraceTimeout
	if shutdownTimeout < 2*time.Second {
		shutdownTimeout = 2 * time.Second
	}
	httpShutdownCtx, httpCancel := context.WithTimeout(context.Background(), shutdownTimeout)
	_ = w.httpServer.Shutdown(httpShutdownCtx)
	httpCancel()

	w.wg.Wait()
	_ = w.workerListener.Close()

	return <-serveErrCh
}

// Shutdown signals the worker to stop serving and terminate cleanly. It is
// safe to call multiple times, including before Run.
func (w *Worker) Shutdown() {
	w.mu.Lock()
	w.shuttingDown = true
	w.mu.Unlock()
	w.requestShutdown()

	if !w.runStarted.Load() {
		_ = w.workerListener.Close()
	}
}

func (w *Worker) requestShutdown() {
	w.shutdownOnce.Do(func() {
		close(w.shutdownCh)
	})
}

func (w *Worker) teardownRuntimeForShutdown() {
	w.mu.Lock()
	w.shuttingDown = true
	booted := w.bootstrapped
	bootDoneCh := w.bootDoneCh
	bootCancel := w.bootCancel
	netCancel := w.netCancel
	proc := w.proc
	procDoneCh := w.procDoneCh
	if booted {
		w.stopRequested = true
	}
	w.mu.Unlock()

	if !booted {
		return
	}

	// If bootAndSupervise has already finished, nothing left to kill.
	select {
	case <-bootDoneCh:
		return
	default:
	}

	if bootCancel != nil {
		bootCancel()
	}
	if netCancel != nil {
		netCancel()
	}
	w.closeUplinkAndHandshakes()
	w.closeL3Listener()

	if proc != nil {
		_ = proc.Terminate()
		grace := w.stopGraceTimeout
		if grace > 2*time.Second {
			grace = 2 * time.Second
		}
		if procDoneCh != nil {
			select {
			case <-procDoneCh:
			case <-time.After(grace):
				_ = proc.Kill()
				<-procDoneCh
			}
		} else {
			_ = proc.Kill()
		}
	}

	<-bootDoneCh
}

func (w *Worker) handleStatus(rw http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodGet {
		writeJSON(rw, http.StatusMethodNotAllowed, StatusResponse{
			ProtoVersion: ProtoVersion,
			WSID:         w.wsID,
			Error:        "method not allowed",
		})
		return
	}
	writeJSON(rw, http.StatusOK, w.Status())
}

func (w *Worker) handleAllocatePort(rw http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodPost {
		writeJSON(rw, http.StatusMethodNotAllowed, AllocatePortResponse{
			ProtoVersion: ProtoVersion,
			Error:        "method not allowed",
		})
		return
	}

	var ar AllocatePortRequest
	if err := decodeStrictJSONBody(req.Body, maxControlBodyBytes, &ar); err != nil {
		writeJSON(rw, http.StatusBadRequest, AllocatePortResponse{
			ProtoVersion: ProtoVersion,
			Error:        err.Error(),
		})
		return
	}
	if ar.ProtoVersion != ProtoVersion {
		writeJSON(rw, http.StatusBadRequest, AllocatePortResponse{
			ProtoVersion: ProtoVersion,
			Error:        fmt.Sprintf("unsupported proto_version %d", ar.ProtoVersion),
		})
		return
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		writeJSON(rw, http.StatusInternalServerError, AllocatePortResponse{
			ProtoVersion: ProtoVersion,
			Error:        fmt.Sprintf("allocate ephemeral port: %v", err),
		})
		return
	}
	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	_ = ln.Close()
	if !ok || tcpAddr.Port <= 0 {
		writeJSON(rw, http.StatusInternalServerError, AllocatePortResponse{
			ProtoVersion: ProtoVersion,
			Error:        "allocated address has no valid TCP port",
		})
		return
	}

	writeJSON(rw, http.StatusOK, AllocatePortResponse{
		ProtoVersion: ProtoVersion,
		Port:         tcpAddr.Port,
	})
}

func (w *Worker) handleBootstrap(rw http.ResponseWriter, httpReq *http.Request) {
	if httpReq.Method != http.MethodPost {
		writeJSON(rw, http.StatusMethodNotAllowed, BootstrapResponse{
			ProtoVersion: ProtoVersion,
			Error:        "method not allowed",
		})
		return
	}

	var req BootstrapRequest
	if err := decodeStrictJSONBody(httpReq.Body, maxControlBodyBytes, &req); err != nil {
		writeJSON(rw, http.StatusBadRequest, BootstrapResponse{
			ProtoVersion: ProtoVersion,
			Error:        err.Error(),
		})
		return
	}

	if err := w.validateBootstrapRequest(&req); err != nil {
		writeJSON(rw, http.StatusBadRequest, BootstrapResponse{
			ProtoVersion: ProtoVersion,
			Error:        err.Error(),
		})
		return
	}

	w.bootstrapMu.Lock()
	defer w.bootstrapMu.Unlock()

	w.mu.Lock()
	if w.bootstrapped {
		resp := BootstrapResponse{
			ProtoVersion: ProtoVersion,
			Detached:     w.detached,
			NetworkCut:   w.networkCut,
			Phase:        w.phase,
			Error:        "already_bootstrapped",
		}
		w.mu.Unlock()
		writeJSON(rw, http.StatusConflict, resp)
		return
	}
	if w.shuttingDown {
		w.mu.Unlock()
		writeJSON(rw, http.StatusServiceUnavailable, BootstrapResponse{
			ProtoVersion: ProtoVersion,
			Error:        "worker shutting down",
		})
		return
	}
	w.mu.Unlock()

	// Acquire sidecar lock before reading existing meta.json tombstones and
	// immutable workspace configuration.
	lock, err := store.AcquireFileLock(w.paths.WorkspaceLockPath(w.wsID))
	if err != nil {
		writeJSON(rw, http.StatusInternalServerError, BootstrapResponse{
			ProtoVersion: ProtoVersion,
			Error:        fmt.Sprintf("acquire workspace lock: %v", err),
		})
		return
	}
	defer func() { _ = lock.Release() }()

	metaPath := w.paths.WorkspaceMetaPath(w.wsID)
	var existingMeta *store.WorkspaceMeta
	loaded, err := store.LoadWorkspaceMeta(metaPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			// Fail closed on symlink, wrong owner, or corrupt meta.json.
			writeJSON(rw, http.StatusInternalServerError, BootstrapResponse{
				ProtoVersion: ProtoVersion,
				Error:        fmt.Sprintf("load existing meta.json: %v", err),
			})
			return
		}
	} else {
		existingMeta = loaded
		existDetached := existingMeta.Detached || existingMeta.NetworkCut
		existNetworkCut := existingMeta.NetworkCut

		// Enforce auth_mode and broker profile immutability across restarts
		// without locking /bootstrap.
		if (existingMeta.AuthMode != "" && existingMeta.AuthMode != req.AuthMode) ||
			(existingMeta.AuthMode == "broker" && existingMeta.Profile != "" && existingMeta.Profile != req.Profile) {
			writeJSON(rw, http.StatusConflict, BootstrapResponse{
				ProtoVersion: ProtoVersion,
				Detached:     existDetached,
				NetworkCut:   existNetworkCut,
				Phase:        PhaseAwaitingBootstrap,
				Error:        "immutable_workspace_config",
			})
			return
		}

		if (existDetached && !req.Detached) || (existNetworkCut && !req.NetworkCut) {
			// Do NOT lock /bootstrap and do NOT start boot: return authoritative
			// tombstones so the CLI can sync broker detach and retry within 30s.
			writeJSON(rw, http.StatusConflict, BootstrapResponse{
				ProtoVersion: ProtoVersion,
				Detached:     existDetached,
				NetworkCut:   existNetworkCut,
				Phase:        PhaseAwaitingBootstrap,
				Error:        "tombstone_conflict",
			})
			return
		}
	}

	if req.CreateMode {
		if err := store.EnsurePrivateDir(w.paths.VolumesDir); err != nil {
			writeJSON(rw, http.StatusInternalServerError, BootstrapResponse{
				ProtoVersion: ProtoVersion,
				Error:        fmt.Sprintf("ensure volumes dir: %v", err),
			})
			return
		}
		freePct, err := w.diskFreePercent(w.paths.VolumesDir)
		if err != nil {
			writeJSON(rw, http.StatusInternalServerError, BootstrapResponse{
				ProtoVersion: ProtoVersion,
				Error:        fmt.Sprintf("check host disk space: %v", err),
			})
			return
		}
		if freePct < w.createMinDiskFreePct {
			writeJSON(rw, http.StatusInsufficientStorage, BootstrapResponse{
				ProtoVersion: ProtoVersion,
				Error:        fmt.Sprintf("insufficient host disk space: %.1f%% free (minimum %.1f%% required)", freePct, w.createMinDiskFreePct),
			})
			return
		}
	}

	// Validate broker-active credentials and optional NAT custom policy before
	// creating sockets or persisting meta.json.
	var brokerPub ed25519.PublicKey
	brokerActive := req.AuthMode == "broker" && !req.Detached
	if brokerActive {
		brokerPub, err = l3net.ParseEd25519PubKey(req.BrokerPubKey)
		if err != nil {
			writeJSON(rw, http.StatusBadRequest, BootstrapResponse{
				ProtoVersion: ProtoVersion,
				Error:        fmt.Sprintf("invalid broker_pubkey: %v", err),
			})
			return
		}
		if strings.TrimSpace(req.ProfileCACRT) == "" {
			writeJSON(rw, http.StatusBadRequest, BootstrapResponse{
				ProtoVersion: ProtoVersion,
				Error:        "profile_ca_crt is required for active broker workspace",
			})
			return
		}
	}

	natPolicy, hasNATPolicy, err := buildWorkspaceNATPolicy(req)
	if err != nil {
		writeJSON(rw, http.StatusBadRequest, BootstrapResponse{
			ProtoVersion: ProtoVersion,
			Error:        err.Error(),
		})
		return
	}

	// Check shuttingDown before mutating runtime sockets or meta.json.
	if w.isShuttingDown() {
		writeJSON(rw, http.StatusServiceUnavailable, BootstrapResponse{
			ProtoVersion: ProtoVersion,
			Error:        "worker shutting down",
		})
		return
	}

	// Normalize metadata before stack creation so detached restarts preserve
	// existing MITMDomains for both meta.json and L3 SNI RST lock enforcement.
	incomingMeta := normalizeWorkspaceMeta(w.wsID, w.rtDir, req, existingMeta)

	// Generate ephemeral in-RAM Ed25519 keypair for this worker incarnation.
	workerPub, workerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		writeJSON(rw, http.StatusInternalServerError, BootstrapResponse{
			ProtoVersion: ProtoVersion,
			Error:        fmt.Sprintf("generate ephemeral worker key: %v", err),
		})
		return
	}

	l3SockPath := w.paths.L3SocketPath(w.rtDir)
	uplinkAddr := w.paths.UplinkIPCAddr(w.rtDir, w.wsID)

	// Clean stale l3.sock and uplink.sock (with live-listener probes) so
	// restarting a crashed workspace in detached or network_cut mode never
	// leaves dead sockets on disk.
	if err := removeStaleSocket(l3SockPath); err != nil {
		writeJSON(rw, http.StatusInternalServerError, BootstrapResponse{
			ProtoVersion: ProtoVersion,
			Error:        fmt.Sprintf("clean stale l3.sock: %v", err),
		})
		return
	}
	if err := removeStaleSocket(uplinkAddr); err != nil {
		writeJSON(rw, http.StatusInternalServerError, BootstrapResponse{
			ProtoVersion: ProtoVersion,
			Error:        fmt.Sprintf("clean stale uplink.sock: %v", err),
		})
		return
	}

	var (
		uplinkHub *l3net.UplinkHub
		uplinkLn  net.Listener
		l3Stack   *l3net.Stack
		l3Ln      net.Listener
	)
	committed := false
	defer func() {
		if committed {
			return
		}
		if uplinkLn != nil {
			_ = uplinkLn.Close()
		}
		if l3Ln != nil {
			_ = l3Ln.Close()
		}
		if l3Stack != nil {
			l3Stack.CutNetwork()
		}
		if uplinkHub != nil {
			uplinkHub.Detach()
		}
	}()

	if brokerActive {
		uplinkHub = l3net.NewUplinkHub(w.wsID, brokerPub, workerPriv)
		uplinkLn, err = store.ListenLocalIPC(uplinkAddr)
		if err != nil {
			writeJSON(rw, http.StatusInternalServerError, BootstrapResponse{
				ProtoVersion: ProtoVersion,
				Error:        fmt.Sprintf("listen uplink IPC: %v", err),
			})
			return
		}
	}

	if req.AuthMode == "broker" && !req.NetworkCut {
		upstreamDNS := runtime.ResolveWorkerUpstreamDNS(req.DNSServers, w.hostResolvers())
		l3Stack, err = l3net.NewStack(l3net.StackConfig{
			WSID:        w.wsID,
			MITMDomains: incomingMeta.MITMDomains,
			UpstreamDNS: upstreamDNS,
			SignCommits: req.SignCommits && !req.Detached,
			Detached:    req.Detached,
			Uplink:      uplinkHub,
			DialContext: w.cfg.L3DialContextFunc,
			DNSExchange: w.cfg.DNSExchangeFunc,
		})
		if err != nil {
			writeJSON(rw, http.StatusInternalServerError, BootstrapResponse{
				ProtoVersion: ProtoVersion,
				Error:        fmt.Sprintf("initialize L3 netstack: %v", err),
			})
			return
		}
		l3Ln, err = listenL3SocketPlatform(l3SockPath)
		if err != nil {
			writeJSON(rw, http.StatusInternalServerError, BootstrapResponse{
				ProtoVersion: ProtoVersion,
				Error:        fmt.Sprintf("listen l3.sock: %v", err),
			})
			return
		}
	}

	bootNonce := strings.TrimSpace(req.BootConfig.BootNonce)
	if bootNonce == "" {
		bootNonce, err = generateBootNonce()
		if err != nil {
			writeJSON(rw, http.StatusInternalServerError, BootstrapResponse{
				ProtoVersion: ProtoVersion,
				Error:        fmt.Sprintf("generate boot nonce: %v", err),
			})
			return
		}
	}
	req.BootConfig.BootNonce = bootNonce

	// Re-check shuttingDown right before persisting StateStarting to meta.json.
	if w.isShuttingDown() {
		writeJSON(rw, http.StatusServiceUnavailable, BootstrapResponse{
			ProtoVersion: ProtoVersion,
			Error:        "worker shutting down",
		})
		return
	}

	savedMeta, err := store.SaveWorkspaceMetaLocked(lock, metaPath, incomingMeta)
	if err != nil {
		writeJSON(rw, http.StatusInternalServerError, BootstrapResponse{
			ProtoVersion: ProtoVersion,
			Error:        fmt.Sprintf("save meta.json: %v", err),
		})
		return
	}

	netCtx, netCancel := context.WithCancel(context.Background())
	bootCtx, bootCancel := context.WithCancel(context.Background())
	bootDoneCh := make(chan struct{})

	w.mu.Lock()
	if w.shuttingDown {
		w.mu.Unlock()
		netCancel()
		bootCancel()
		// Roll back meta.json under the still-held sidecar lock so we never
		// leave stale StateStarting behind on 503.
		if existingMeta != nil {
			_, _ = store.SaveWorkspaceMetaLocked(lock, metaPath, *existingMeta)
		} else {
			_ = os.Remove(metaPath)
		}
		writeJSON(rw, http.StatusServiceUnavailable, BootstrapResponse{
			ProtoVersion: ProtoVersion,
			Error:        "worker shutting down",
		})
		return
	}
	w.bootstrapped = true
	w.phase = PhaseBooting
	w.state = store.StateStarting
	w.lastErr = ""
	w.meta = *savedMeta
	w.detached = savedMeta.Detached
	w.networkCut = savedMeta.NetworkCut
	w.workerPub = workerPub
	w.workerPriv = workerPriv
	w.uplinkHub = uplinkHub
	w.uplinkListener = uplinkLn
	w.l3Stack = l3Stack
	w.l3Listener = l3Ln
	w.netCtx = netCtx
	w.netCancel = netCancel
	w.bootCtx = bootCtx
	w.bootCancel = bootCancel
	w.bootDoneCh = bootDoneCh
	w.mu.Unlock()

	committed = true
	w.bootstrapOnce.Do(func() {
		close(w.bootstrappedCh)
	})

	if uplinkLn != nil {
		w.startUplinkAcceptLoop(uplinkLn, uplinkHub)
	}

	w.wg.Add(1)
	go func() {
		defer w.wg.Done()
		w.bootAndSupervise(req, *savedMeta, natPolicy, hasNATPolicy, l3Ln, l3Stack, bootDoneCh)
	}()

	writeJSON(rw, http.StatusOK, BootstrapResponse{
		ProtoVersion: ProtoVersion,
		WorkerPubKey: l3net.FormatEd25519PubKey(workerPub),
		Detached:     savedMeta.Detached,
		NetworkCut:   savedMeta.NetworkCut,
		Phase:        PhaseBooting,
	})
}

func (w *Worker) validateBootstrapRequest(req *BootstrapRequest) error {
	if req.ProtoVersion != ProtoVersion {
		return fmt.Errorf("unsupported proto_version %d", req.ProtoVersion)
	}
	if req.WSID != w.wsID {
		return fmt.Errorf("ws_id mismatch: got %q, expected %q", req.WSID, w.wsID)
	}
	switch req.AuthMode {
	case "broker", "self", "none":
	default:
		return fmt.Errorf("invalid auth_mode %q", req.AuthMode)
	}
	if req.AuthMode != "broker" && (req.Detached || req.NetworkCut) {
		return errors.New("detached and network_cut are only valid for broker workspaces")
	}
	if req.NetworkCut && !req.Detached {
		return errors.New("network_cut requires detached=true")
	}
	if strings.TrimSpace(req.ImageRef) == "" {
		return errors.New("image_ref is required")
	}
	if req.BootConfig.WSID != "" && req.BootConfig.WSID != w.wsID {
		return fmt.Errorf("boot_config.ws_id mismatch: got %q, expected %q", req.BootConfig.WSID, w.wsID)
	}
	if req.BootConfig.AuthMode != "" && req.BootConfig.AuthMode != req.AuthMode {
		return fmt.Errorf("boot_config.auth_mode mismatch: got %q, expected %q", req.BootConfig.AuthMode, req.AuthMode)
	}
	if nonce := strings.TrimSpace(req.BootConfig.BootNonce); nonce != "" && len(nonce) < minBootNonceLen {
		return fmt.Errorf("boot_config.boot_nonce length %d is below minimum %d", len(nonce), minBootNonceLen)
	}
	for i, line := range req.EnvLines {
		if strings.ContainsAny(line, "\r\n\x00") {
			return fmt.Errorf("env_lines[%d] contains disallowed newline or NUL character", i)
		}
	}
	if strings.TrimSpace(req.Sizes.RootMaxBlocks) != "" {
		n, err := runtime.ParseByteSize(req.Sizes.RootMaxBlocks)
		if err != nil || n <= 0 {
			return fmt.Errorf("invalid sizes.root_max_blocks %q", req.Sizes.RootMaxBlocks)
		}
	}
	if err := validateCanonicalVolumes(w.wsID, req.Volumes); err != nil {
		return err
	}
	if strings.TrimSpace(w.cfg.RungvxBin) == "" && req.RungvxBin != "" {
		if err := policy.ValidateLocalBinPath(req.RungvxBin); err != nil {
			return fmt.Errorf("invalid rungvx_bin: %w", err)
		}
	}
	return nil
}

func validateCanonicalVolumes(wsID string, vols store.WorkspaceVolumes) error {
	checks := []struct {
		field string
		got   string
		want  string
	}{
		{field: "volumes.root", got: vols.Root, want: wsID + "-root"},
		{field: "volumes.home", got: vols.Home, want: wsID + "-home"},
		{field: "volumes.work", got: vols.Work, want: wsID + "-work"},
	}
	for _, c := range checks {
		if c.got != "" && c.got != c.want {
			return fmt.Errorf("invalid %s %q: must be empty or %q", c.field, c.got, c.want)
		}
	}
	return nil
}

func buildWorkspaceNATPolicy(req BootstrapRequest) (policy.NATPolicy, bool, error) {
	usesNAT := req.AuthMode == "self" || (req.AuthMode == "none" && req.NetOptions.AllowNet)
	if !usesNAT {
		return policy.NATPolicy{}, false, nil
	}
	if !req.NetOptions.AllowLAN {
		base := policy.DefaultNATPolicy()
		if len(req.CustomPolicyJSON) == 0 {
			return base, true, nil
		}
		merged, err := policy.MergeNATPolicy(base, req.CustomPolicyJSON)
		if err != nil {
			return policy.NATPolicy{}, false, fmt.Errorf("merge custom NAT policy: %w", err)
		}
		return merged, true, nil
	}
	if len(req.CustomPolicyJSON) == 0 {
		return policy.NATPolicy{}, false, nil
	}
	merged, err := policy.MergeNATPolicy(*policy.AllowLANBaseNATPolicy(), req.CustomPolicyJSON)
	if err != nil {
		return policy.NATPolicy{}, false, fmt.Errorf("merge custom allow-lan NAT policy: %w", err)
	}
	return merged, true, nil
}

func normalizeWorkspaceMeta(wsID, rtDir string, req BootstrapRequest, existing *store.WorkspaceMeta) store.WorkspaceMeta {
	vols := store.WorkspaceVolumes{
		Root: wsID + "-root",
		Home: wsID + "-home",
		Work: wsID + "-work",
	}

	sizes := req.Sizes
	if strings.TrimSpace(sizes.Home) == "" {
		sizes.Home = "8g"
	}
	if strings.TrimSpace(sizes.Work) == "" {
		sizes.Work = "32g"
	}
	if strings.TrimSpace(sizes.RootMaxBlocks) == "" {
		sizes.RootMaxBlocks = "8g"
	}
	if strings.TrimSpace(sizes.Tmp) == "" {
		sizes.Tmp = runtime.DefaultTmpSize
	}

	res := req.Resources
	if res.CPUs <= 0 {
		res.CPUs = runtime.DefaultCPUs
	}
	if strings.TrimSpace(res.Memory) == "" {
		res.Memory = runtime.DefaultMemory
	}
	if res.PIDsLimit <= 0 {
		res.PIDsLimit = runtime.DefaultPIDsLimit
	}

	digest := strings.TrimSpace(req.ImageDigest)
	if digest == "" && existing != nil && existing.ImageRef == req.ImageRef {
		digest = existing.ImageDigest
	}

	mitmDomains := append([]string(nil), req.MITMDomains...)
	if req.Detached && len(mitmDomains) == 0 && existing != nil && len(existing.MITMDomains) > 0 {
		mitmDomains = append([]string(nil), existing.MITMDomains...)
	}

	profile := req.Profile
	if profile == "" && existing != nil && existing.AuthMode == "broker" {
		profile = existing.Profile
	}

	return store.WorkspaceMeta{
		WSID:         wsID,
		Name:         req.Name,
		AuthMode:     req.AuthMode,
		Profile:      profile,
		ImageRef:     req.ImageRef,
		ImageDigest:  digest,
		RuntimeDir:   rtDir,
		State:        store.StateStarting,
		Detached:     req.Detached,
		NetworkCut:   req.NetworkCut,
		BrokerPubKey: req.BrokerPubKey,
		DNSServers:   append([]string(nil), req.DNSServers...),
		MITMDomains:  mitmDomains,
		SignCommits:  req.SignCommits && !req.Detached,
		NetOptions:   req.NetOptions,
		Volumes:      vols,
		Sizes:        sizes,
		Resources:    res,
	}
}

func (w *Worker) startUplinkAcceptLoop(uplinkLn net.Listener, hub *l3net.UplinkHub) {
	w.wg.Add(1)
	go func() {
		defer w.wg.Done()
		sem := make(chan struct{}, maxConcurrentUplinkHandshakes)
		for {
			conn, err := uplinkLn.Accept()
			if err != nil {
				return
			}
			select {
			case sem <- struct{}{}:
				w.trackUplinkHandshake(conn)
				w.wg.Add(1)
				go func(c net.Conn) {
					defer w.wg.Done()
					defer func() {
						w.untrackUplinkHandshake(c)
						<-sem
					}()
					_ = hub.AcceptConn(c)
				}(conn)
			default:
				_ = conn.Close()
			}
		}
	}()
}

func (w *Worker) trackUplinkHandshake(c net.Conn) {
	w.mu.Lock()
	w.uplinkHandshakes[c] = struct{}{}
	w.mu.Unlock()
}

func (w *Worker) untrackUplinkHandshake(c net.Conn) {
	w.mu.Lock()
	delete(w.uplinkHandshakes, c)
	w.mu.Unlock()
}

func (w *Worker) closeUplinkAndHandshakes() {
	w.mu.Lock()
	ln := w.uplinkListener
	w.uplinkListener = nil
	conns := make([]net.Conn, 0, len(w.uplinkHandshakes))
	for c := range w.uplinkHandshakes {
		conns = append(conns, c)
	}
	clear(w.uplinkHandshakes)
	w.mu.Unlock()

	if ln != nil {
		_ = ln.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
}

func (w *Worker) closeL3Listener() {
	w.mu.Lock()
	ln := w.l3Listener
	w.l3Listener = nil
	w.mu.Unlock()

	if ln != nil {
		_ = ln.Close()
	}
}

func (w *Worker) bootAndSupervise(
	req BootstrapRequest,
	meta store.WorkspaceMeta,
	natPolicy policy.NATPolicy,
	hasNATPolicy bool,
	l3Ln net.Listener,
	l3Stack *l3net.Stack,
	bootDoneCh chan struct{},
) {
	defer close(bootDoneCh)

	var (
		proc       SandboxProcess
		procDoneCh chan struct{}
		stdoutPipe io.ReadCloser
		stderrPipe io.ReadCloser
		monitorErr atomic.Value
	)

	finish := func(finalErr error) {
		// Stop networking listeners and destroy in-memory netstack/uplink
		// without setting persistent detach/network_cut tombstones.
		w.mu.Lock()
		netCancel := w.netCancel
		hub := w.uplinkHub
		stackObj := w.l3Stack
		stopReq := w.stopRequested
		w.mu.Unlock()

		if netCancel != nil {
			netCancel()
		}
		w.closeUplinkAndHandshakes()
		w.closeL3Listener()
		if stackObj != nil {
			stackObj.CutNetwork()
		}
		if hub != nil {
			hub.Detach()
		}

		// Ensure sandbox process has exited, then unconditionally close both
		// stdout and stderr pipes so reader goroutines never hang on leaked FDs.
		if proc != nil {
			if procDoneCh != nil {
				select {
				case <-procDoneCh:
				default:
					_ = proc.Kill()
					if stdoutPipe != nil {
						_ = stdoutPipe.Close()
					}
					if stderrPipe != nil {
						_ = stderrPipe.Close()
					}
					<-procDoneCh
				}
			} else {
				_ = proc.Kill()
			}
		}
		if stdoutPipe != nil {
			_ = stdoutPipe.Close()
		}
		if stderrPipe != nil {
			_ = stderrPipe.Close()
		}

		// Clean up runtime files (<rt>/env, <rt>/boot.json, <rt>/profile-ca.crt).
		w.removeRuntimeExitFiles()

		_, _ = w.updateMetaLocked(func(m *store.WorkspaceMeta) {
			m.State = store.StateStopped
		})

		if monMsg, ok := monitorErr.Load().(string); ok && monMsg != "" {
			finalErr = errors.New(monMsg)
		}

		w.mu.Lock()
		w.state = store.StateStopped
		w.pid = 0
		w.proc = nil
		w.procDoneCh = nil
		if finalErr != nil && !stopReq {
			w.phase = PhaseFailed
			w.lastErr = finalErr.Error()
		} else {
			w.phase = PhaseStopped
			if stopReq {
				w.lastErr = ""
			}
		}
		w.mu.Unlock()

		w.requestShutdown()
	}

	// Step 1: Extract immutable versioned cohotfs-shim binary and ensure store dirs.
	// Prefer the worker binary's own ShimVersion over req.ShimVersion so CLI/worker
	// version skew never poisons the remote host's immutable versioned shim file.
	shimVer := strings.TrimSpace(w.cfg.ShimVersion)
	if shimVer == "" {
		shimVer = strings.TrimSpace(req.ShimVersion)
	}
	if shimVer == "" {
		shimVer = "dev"
	}
	shimPath, err := w.extractShim(w.paths.ShimsDir, shimVer, w.shimArch)
	if err != nil {
		finish(fmt.Errorf("extract cohotfs-shim: %w", err))
		return
	}
	if err := store.EnsurePrivateDir(w.paths.LayersDir); err != nil {
		finish(fmt.Errorf("ensure layers dir: %w", err))
		return
	}
	if err := store.EnsurePrivateDir(w.paths.VolumesDir); err != nil {
		finish(fmt.Errorf("ensure volumes dir: %w", err))
		return
	}

	// Step 2: Write NAT policy if applicable (independent of broker detach/cut).
	natPolicyPath := filepath.Join(w.rtDir, "nat-policy.json")
	if hasNATPolicy {
		if err := store.WriteJSONAtomic(natPolicyPath, natPolicy, 0o644); err != nil {
			finish(fmt.Errorf("write nat-policy.json: %w", err))
			return
		}
	} else {
		_ = os.Remove(natPolicyPath)
		natPolicyPath = ""
	}

	// Step 3: Select --host-dns ONLY for NAT modes without --allow-lan (where
	// nat-policy.json blocks private/CGNAT DNS). Never override private/corporate
	// host resolvers for rungvx pull unless the host has no resolvers at all.
	hostResolvers := w.hostResolvers()
	var hostDNS []string
	usesNAT := meta.AuthMode == "self" || (meta.AuthMode == "none" && meta.NetOptions.AllowNet)
	if usesNAT && !meta.NetOptions.AllowLAN {
		hostDNS = runtime.SelectHostDNSForNAT(hostResolvers, meta.DNSServers)
	}
	var pullDNS []string
	if len(hostResolvers) == 0 {
		pullDNS = runtime.SelectHostDNSForNAT(nil, meta.DNSServers)
	}

	// Resolve rungvx binary path. Worker config (w.cfg.RungvxBin) takes
	// precedence over bootstrap request (req.RungvxBin).
	rungvxBin := strings.TrimSpace(w.cfg.RungvxBin)
	if rungvxBin == "" && req.RungvxBin != "" {
		if err := policy.ValidateLocalBinPath(req.RungvxBin); err != nil {
			finish(fmt.Errorf("invalid rungvx_bin: %w", err))
			return
		}
		rungvxBin = req.RungvxBin
	}
	if w.cfg.StartSandboxFunc == nil || w.cfg.EnsureImageFunc == nil {
		findArg := rungvxBin
		if findArg == "rungvx" || (goruntime.GOOS == "windows" && strings.EqualFold(findArg, "rungvx.exe")) {
			findArg = ""
		}
		found, err := runtime.FindRungvx(findArg)
		if err != nil {
			finish(fmt.Errorf("locate rungvx: %w", err))
			return
		}
		rungvxBin = found
	} else {
		if rungvxBin == "" {
			rungvxBin = "rungvx"
		} else {
			expanded, err := expandLeadingHomePath(rungvxBin)
			if err != nil {
				finish(fmt.Errorf("expand rungvx_bin %q: %w", rungvxBin, err))
				return
			}
			rungvxBin = expanded
		}
	}
	w.mu.Lock()
	w.rungvxBin = rungvxBin
	w.mu.Unlock()

	// Probe minimum rungvx version when invoking the real rungvx executable.
	if w.cfg.StartSandboxFunc == nil {
		if _, err := runtime.ProbeRungvx(w.bootCtx, rungvxBin, w.cfg.AllowDevRuntime); err != nil {
			finish(fmt.Errorf("verify rungvx version: %w", err))
			return
		}
	}

	// Step 4: Ensure image is cached before launching rungvx run --pull=never.
	var didPull atomic.Bool
	pullRef := buildPullImageRef(meta.ImageRef, meta.ImageDigest)
	canonicalRef, err := w.ensureImage(w.netCtx, rungvxBin, w.paths.LayersDir, pullRef, pullDNS, func() {
		didPull.Store(true)
		w.mu.Lock()
		if !w.stopRequested {
			w.phase = PhasePulling
		}
		w.mu.Unlock()
	})
	if err != nil {
		if w.isStopRequested() {
			finish(nil)
			return
		}
		if w.isNetworkCut() {
			finish(errors.New("network cut during image pull"))
			return
		}
		finish(fmt.Errorf("ensure image cached: %w", err))
		return
	}
	if canonicalRef == "" {
		canonicalRef = pullRef
	}

	if w.isStopRequested() {
		finish(nil)
		return
	}

	// Persist resolved sha256 image digest when newly discovered.
	if _, digest, ok := strings.Cut(canonicalRef, "@"); ok && strings.HasPrefix(digest, "sha256:") && digest != meta.ImageDigest {
		if updated, uerr := w.updateMetaLocked(func(m *store.WorkspaceMeta) {
			m.ImageDigest = digest
		}); uerr == nil && updated != nil {
			meta = *updated
		}
	}

	rootMaxBytes := w.defaultRootMaxBytes
	if strings.TrimSpace(meta.Sizes.RootMaxBlocks) != "" {
		if parsed, perr := runtime.ParseByteSize(meta.Sizes.RootMaxBlocks); perr == nil && parsed > 0 {
			rootMaxBytes = parsed
		}
	}
	rootExt4Path := ""
	if strings.TrimSpace(meta.Volumes.Root) != "" {
		rootExt4Path = filepath.Join(w.paths.VolumesDir, meta.Volumes.Root+".ext4")
	}

	bootJSONPath := filepath.Join(w.rtDir, "boot.json")
	profileCAPathBase := filepath.Join(w.rtDir, "profile-ca.crt")
	envPathBase := filepath.Join(w.rtDir, "env")

	// Step 5 & 6: Launch rungvx run --pull=never with 1-time rungvx pull repair
	// retry if cache-hit run fails early due to missing/corrupt cached layers.
	var (
		procExitErr   error
		monitorStopCh chan struct{}
		monitorDoneCh chan struct{}
	)

	for attempt := 0; attempt < 2; attempt++ {
		w.mu.Lock()
		if !w.stopRequested {
			w.phase = PhaseBooting
		}
		w.mu.Unlock()

		// Critical launch section serialized with handleDetach / handleCutNetwork:
		// observe authoritative (detached, network_cut), write matching runtime
		// files, build final runArgs, and spawn rungvx atomically.
		w.controlMu.Lock()
		if w.isStopRequested() {
			w.controlMu.Unlock()
			finish(nil)
			return
		}

		detachedNow := w.isDetached()
		networkCutNow := w.isNetworkCut()
		brokerActive := meta.AuthMode == "broker" && !detachedNow

		bootCfg := req.BootConfig
		bootCfg.WSID = w.wsID
		bootCfg.AuthMode = meta.AuthMode
		bootCfg.Detached = detachedNow
		bootCfg.NetworkCut = networkCutNow
		bootCfg.Profile = meta.Profile
		if !brokerActive {
			bootCfg.Hosts = nil
			bootCfg.Git.SignCommits = false
		}

		var profileCAPath, envPath string
		w.envFileMu.Lock()
		writeErr := store.WriteJSONAtomic(bootJSONPath, bootCfg, 0o644)
		if writeErr == nil {
			if brokerActive {
				profileCAPath = profileCAPathBase
				envPath = envPathBase
				if err := store.WriteFileAtomic(profileCAPath, []byte(req.ProfileCACRT), 0o644); err != nil {
					writeErr = fmt.Errorf("write profile-ca.crt: %w", err)
				} else if err := store.WriteFileAtomic(envPath, formatEnvLines(req.EnvLines), 0o600); err != nil {
					writeErr = fmt.Errorf("write host env file: %w", err)
				}
			} else {
				_ = os.Remove(envPathBase)
				_ = os.Remove(profileCAPathBase)
			}
		} else {
			writeErr = fmt.Errorf("write boot.json: %w", writeErr)
		}
		w.envFileMu.Unlock()
		if writeErr != nil {
			w.controlMu.Unlock()
			finish(writeErr)
			return
		}

		l3SockPath := ""
		needL3 := false
		if meta.AuthMode == "broker" && !networkCutNow {
			if l3Ln == nil && l3Stack != nil {
				freshLn, lerr := listenL3SocketPlatform(w.paths.L3SocketPath(w.rtDir))
				if lerr != nil {
					w.controlMu.Unlock()
					finish(fmt.Errorf("rebind l3.sock for retry: %w", lerr))
					return
				}
				l3Ln = freshLn
				w.mu.Lock()
				w.l3Listener = l3Ln
				w.mu.Unlock()
			}
			l3SockPath = w.paths.L3SocketPath(w.rtDir)
			needL3 = (l3Ln != nil && l3Stack != nil)
		} else {
			w.closeL3Listener()
			l3Ln = nil
		}

		spec := runtime.RunSpec{
			RungvxBin:     rungvxBin,
			ImageRef:      canonicalRef,
			CacheDir:      w.paths.LayersDir,
			VolumeDir:     w.paths.VolumesDir,
			ControlSock:   w.paths.CtrlSocketPath(w.rtDir),
			WSID:          w.wsID,
			RootVolume:    meta.Volumes.Root,
			HomeVolume:    meta.Volumes.Home,
			HomeSize:      meta.Sizes.Home,
			WorkVolume:    meta.Volumes.Work,
			WorkSize:      meta.Sizes.Work,
			TmpSize:       meta.Sizes.Tmp,
			CPUs:          meta.Resources.CPUs,
			Memory:        meta.Resources.Memory,
			PIDsLimit:     meta.Resources.PIDsLimit,
			AuthMode:      meta.AuthMode,
			Detached:      detachedNow,
			NetworkCut:    networkCutNow,
			AllowLAN:      meta.NetOptions.AllowLAN,
			AllowNet:      meta.NetOptions.AllowNet,
			L3SockPath:    l3SockPath,
			NATPolicyPath: natPolicyPath,
			HostDNS:       hostDNS,
			EnvFile:       envPath,
			ShimHostPath:  shimPath,
			BootJSONPath:  bootJSONPath,
			ProfileCAPath: profileCAPath,
			Hostname:      sanitizeHostname(meta.Name),
		}

		runArgs, err := runtime.BuildRunArgs(spec, w.hostCPUs)
		if err != nil {
			w.controlMu.Unlock()
			finish(fmt.Errorf("build rungvx run args: %w", err))
			return
		}

		if w.isStopRequested() {
			w.controlMu.Unlock()
			finish(nil)
			return
		}

		proc, err = w.startSandbox(w.bootCtx, rungvxBin, runArgs)
		if err != nil {
			w.controlMu.Unlock()
			finish(fmt.Errorf("start rungvx sandbox: %w", err))
			return
		}

		procDoneCh = make(chan struct{})
		procExitErr = nil
		startedProc := proc
		startedDone := procDoneCh
		go func() {
			procExitErr = startedProc.Wait()
			close(startedDone)
		}()

		stdoutPipe = proc.Stdout()
		stderrPipe = proc.Stderr()

		w.mu.Lock()
		if w.stopRequested {
			w.mu.Unlock()
			w.controlMu.Unlock()
			finish(nil)
			return
		}
		w.proc = proc
		w.pid = proc.PID()
		w.procDoneCh = procDoneCh
		w.mu.Unlock()
		w.controlMu.Unlock()

		// Drain stderr continuously into the bounded ring buffer.
		stderrDoneCh := make(chan struct{})
		if stderrPipe != nil {
			w.wg.Add(1)
			go func(r io.ReadCloser) {
				defer w.wg.Done()
				defer close(stderrDoneCh)
				defer r.Close()
				_, _ = io.Copy(w.stderrRing, r)
			}(stderrPipe)
		} else {
			close(stderrDoneCh)
		}

		// Start active storage monitor immediately upon sandbox launch (with an
		// immediate check before the first ticker interval).
		monitorStopCh = make(chan struct{})
		monitorDoneCh = make(chan struct{})
		w.startStorageMonitor(startedProc, startedDone, rootExt4Path, rootMaxBytes, &monitorErr, monitorStopCh, monitorDoneCh)

		// Arm L3 accept loop (10s) and PID 1 stdout ready-marker reader (15s)
		// ONLY AFTER EnsureImageCached finishes and rungvx run starts.
		var (
			l3AcceptCh   chan error
			l3AcceptDone <-chan struct{}
		)
		if needL3 {
			l3AcceptCh, l3AcceptDone = w.startL3Accept(l3Ln, l3Stack, procDoneCh)
		}

		readyCh := make(chan error, 1)
		if stdoutPipe == nil {
			readyCh <- errors.New("sandbox stdout pipe is nil")
		} else {
			w.wg.Add(1)
			go func(r io.ReadCloser, expectedNonce string) {
				defer w.wg.Done()
				defer r.Close()
				br := bufio.NewReaderSize(r, maxReadyLineBytes+1)
				rerr := w.waitForReadyMarker(br, expectedNonce)
				readyCh <- rerr
				if rerr == nil {
					_, _ = io.Copy(w.stdoutRing, br)
				}
			}(stdoutPipe, bootCfg.BootNonce)
		}

		bootTimer := time.NewTimer(w.bootReadyTimeout)
		readyOK := false
		l3OK := !needL3
		earlyProcExit := false
		var fatalBootErr error

		for (!readyOK || !l3OK) && !earlyProcExit && fatalBootErr == nil {
			select {
			case rerr := <-readyCh:
				readyCh = nil
				if rerr == nil {
					readyOK = true
					continue
				}
				if errors.Is(rerr, errStdoutClosedBeforeReady) && waitChanClosed(procDoneCh, 300*time.Millisecond) {
					earlyProcExit = true
					continue
				}
				fatalBootErr = fmt.Errorf("sandbox readiness failed: %w", rerr)

			case lerr := <-l3AcceptCh:
				l3AcceptCh = nil
				if lerr == nil {
					l3OK = true
					continue
				}
				if !errors.Is(lerr, errL3AcceptTimeout) && !errors.Is(lerr, l3net.ErrNetworkCut) && waitChanClosed(procDoneCh, 300*time.Millisecond) {
					earlyProcExit = true
					continue
				}
				fatalBootErr = fmt.Errorf("l3.sock setup failed: %w", lerr)

			case <-bootTimer.C:
				fatalBootErr = fmt.Errorf("sandbox boot readiness timed out after %s", w.bootReadyTimeout)

			case <-procDoneCh:
				earlyProcExit = true

			case <-w.bootCtx.Done():
				bootTimer.Stop()
				close(monitorStopCh)
				<-monitorDoneCh
				finish(nil)
				return
			}
		}
		bootTimer.Stop()

		if !earlyProcExit && fatalBootErr == nil {
			// Boot readiness and L3 link setup succeeded.
			break
		}

		// Clean up current attempt's monitor and L3 accept loop.
		close(monitorStopCh)
		<-monitorDoneCh

		if earlyProcExit {
			// Wait briefly for stderr drain to capture rungvx failure output.
			if !waitChanClosed(stderrDoneCh, 200*time.Millisecond) && stderrPipe != nil {
				_ = stderrPipe.Close()
				<-stderrDoneCh
			}
			if stdoutPipe != nil {
				_ = stdoutPipe.Close()
			}
			w.closeL3Listener()
			if l3AcceptDone != nil {
				<-l3AcceptDone
			}
			l3Ln = nil

			w.mu.Lock()
			w.proc = nil
			w.pid = 0
			w.procDoneCh = nil
			w.mu.Unlock()
			proc = nil
			procDoneCh = nil
			stdoutPipe = nil
			stderrPipe = nil

			// 1-time rungvx pull repair retry when cache-hit run failed early
			// before readiness (not due to stop, network cut, or storage kill).
			monKilled := monitorErr.Load() != nil
			if attempt == 0 && !didPull.Load() && !w.isStopRequested() && !w.isNetworkCut() && !monKilled &&
				shouldRetryLayerRepair(procExitErr, string(w.stderrRing.Bytes())) {
				didPull.Store(true)
				w.mu.Lock()
				if !w.stopRequested {
					w.phase = PhasePulling
				}
				w.mu.Unlock()

				if perr := w.forcePull(w.netCtx, rungvxBin, w.paths.LayersDir, canonicalRef, pullDNS); perr != nil {
					if w.isStopRequested() {
						finish(nil)
						return
					}
					if w.isNetworkCut() {
						finish(errors.New("network cut during layer-repair pull"))
						return
					}
					if procExitErr != nil {
						finish(fmt.Errorf("layer-repair rungvx pull failed (%v) after initial run failure: %w", perr, procExitErr))
					} else {
						finish(fmt.Errorf("layer-repair rungvx pull failed: %w", perr))
					}
					return
				}
				if w.isStopRequested() {
					finish(nil)
					return
				}
				continue
			}

			if procExitErr != nil {
				finish(fmt.Errorf("sandbox exited before ready: %w", procExitErr))
			} else {
				finish(errors.New("sandbox exited before ready"))
			}
			return
		}

		finish(fatalBootErr)
		return
	}

	// Persist running state under sidecar .lock.
	if _, err := w.updateMetaLocked(func(m *store.WorkspaceMeta) {
		if m.State != store.StateStopping {
			m.State = store.StateRunning
		}
	}); err != nil {
		close(monitorStopCh)
		<-monitorDoneCh
		finish(fmt.Errorf("persist running state: %w", err))
		return
	}

	w.mu.Lock()
	if w.stopRequested {
		w.mu.Unlock()
		close(monitorStopCh)
		<-monitorDoneCh
		finish(nil)
		return
	}
	w.phase = PhaseRunning
	w.state = store.StateRunning
	w.mu.Unlock()

	// Step 8: Wait for rungvx exit (l3.sock EOF from cut-network NEVER kills rungvx).
	<-procDoneCh
	close(monitorStopCh)
	<-monitorDoneCh

	finish(procExitErr)
}

func (w *Worker) startStorageMonitor(
	proc SandboxProcess,
	procDoneCh <-chan struct{},
	rootExt4Path string,
	rootMaxBytes int64,
	monitorErr *atomic.Value,
	stopCh <-chan struct{},
	doneCh chan<- struct{},
) {
	go func() {
		defer close(doneCh)
		consecutiveMissing := 0

		checkOnce := func() bool {
			if rootExt4Path != "" {
				allocBytes, aerr := w.fileAllocated(rootExt4Path)
				if aerr == nil {
					consecutiveMissing = 0
					w.rootAllocatedBytes.Store(allocBytes)
					if allocBytes > rootMaxBytes {
						monitorErr.Store(fmt.Sprintf("root volume allocation %d exceeds limit %d bytes", allocBytes, rootMaxBytes))
						_ = proc.Kill()
						return true
					}
				} else if errors.Is(aerr, os.ErrNotExist) {
					if w.isRunning() {
						consecutiveMissing++
						if consecutiveMissing >= maxConsecutiveMissingRootVol {
							monitorErr.Store(fmt.Sprintf("root volume %q missing for %d consecutive checks", rootExt4Path, consecutiveMissing))
							_ = proc.Kill()
							return true
						}
					}
				} else {
					// Fail closed on symlink, non-regular file, or stat errors.
					monitorErr.Store(fmt.Sprintf("root volume check failed: %v", aerr))
					_ = proc.Kill()
					return true
				}
			}

			freePct, derr := w.diskFreePercent(w.paths.VolumesDir)
			if derr != nil {
				monitorErr.Store(fmt.Sprintf("host disk free check failed: %v", derr))
				_ = proc.Kill()
				return true
			}
			if freePct < w.emergencyMinDiskFreePct {
				monitorErr.Store(fmt.Sprintf("host disk free %.2f%% below emergency threshold %.1f%%", freePct, w.emergencyMinDiskFreePct))
				_ = proc.Kill()
				return true
			}
			return false
		}

		// Run an immediate check upon sandbox launch before waiting on ticker.
		if checkOnce() {
			return
		}

		ticker := time.NewTicker(w.monitorInterval)
		defer ticker.Stop()

		for {
			select {
			case <-stopCh:
				return
			case <-procDoneCh:
				return
			case <-ticker.C:
				if checkOnce() {
					return
				}
			}
		}
	}()
}

func (w *Worker) startL3Accept(l3Ln net.Listener, l3Stack *l3net.Stack, procDoneCh <-chan struct{}) (chan error, <-chan struct{}) {
	l3AcceptCh := make(chan error, 1)
	l3AcceptDone := make(chan struct{})
	var l3TimedOut atomic.Bool

	// Timer and cancellation watcher unblocks l3Ln.Accept() immediately on
	// timeout, premature rungvx exit, cut-network, or stop.
	w.wg.Add(1)
	go func() {
		defer w.wg.Done()
		timer := time.NewTimer(w.l3AcceptTimeout)
		defer timer.Stop()
		select {
		case <-l3AcceptDone:
			return
		case <-timer.C:
			l3TimedOut.Store(true)
			w.closeL3Listener()
		case <-procDoneCh:
			w.closeL3Listener()
		case <-w.netCtx.Done():
			w.closeL3Listener()
		case <-w.bootCtx.Done():
			w.closeL3Listener()
		}
	}()

	w.wg.Add(1)
	go func() {
		defer w.wg.Done()
		defer close(l3AcceptDone)
		for {
			conn, err := l3Ln.Accept()
			if err != nil {
				switch {
				case l3TimedOut.Load():
					l3AcceptCh <- fmt.Errorf("%w after %s", errL3AcceptTimeout, w.l3AcceptTimeout)
				case w.isNetworkCut() || w.netCtx.Err() != nil:
					l3AcceptCh <- l3net.ErrNetworkCut
				case w.bootCtx.Err() != nil:
					l3AcceptCh <- errors.New("worker stopping during l3.sock accept")
				default:
					l3AcceptCh <- fmt.Errorf("l3.sock accept aborted: %w", err)
				}
				return
			}

			if err := w.verifyL3Peer(conn); err != nil {
				// Reject unauthorized peer without closing listener.
				_ = conn.Close()
				continue
			}

			if w.isNetworkCut() || w.netCtx.Err() != nil {
				_ = conn.Close()
				w.closeL3Listener()
				l3AcceptCh <- l3net.ErrNetworkCut
				return
			}

			// Exactly 1 valid rungvx connection accepted: close listener immediately.
			w.closeL3Listener()

			// ServeL3Conn EOF (for example from POST /cut-network) MUST NOT kill rungvx.
			w.wg.Add(1)
			go func(c net.Conn) {
				defer w.wg.Done()
				_ = l3Stack.ServeL3Conn(w.netCtx, c)
			}(conn)

			l3AcceptCh <- nil
			return
		}
	}()

	return l3AcceptCh, l3AcceptDone
}

type readyMarker struct {
	Event     string `json:"event"`
	BootNonce string `json:"boot_nonce"`
}

func (w *Worker) waitForReadyMarker(br *bufio.Reader, expectedNonce string) error {
	for {
		line, oversized, err := readLineBounded(br, maxReadyLineBytes)
		if oversized {
			if err != nil {
				if errors.Is(err, io.EOF) {
					return errStdoutClosedBeforeReady
				}
				return err
			}
			continue
		}
		if len(line) > 0 {
			trimmed := bytes.TrimSpace(line)
			if len(trimmed) > 0 && trimmed[0] == '{' {
				var ev readyMarker
				if jerr := json.Unmarshal(trimmed, &ev); jerr == nil && ev.Event == "ready" {
					if subtle.ConstantTimeCompare([]byte(ev.BootNonce), []byte(expectedNonce)) == 1 {
						return nil
					}
					return errors.New("boot_nonce mismatch")
				}
			}
			_, _ = w.stdoutRing.Write(line)
			_, _ = w.stdoutRing.Write([]byte{'\n'})
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return errStdoutClosedBeforeReady
			}
			return err
		}
	}
}

func readLineBounded(br *bufio.Reader, maxBytes int) ([]byte, bool, error) {
	frag, err := br.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		// Discard remainder of the oversized line up to '\n' or EOF.
		for errors.Is(err, bufio.ErrBufferFull) {
			_, err = br.ReadSlice('\n')
		}
		return nil, true, err
	}
	if len(frag) == 0 && err != nil {
		return nil, false, err
	}
	line := bytes.TrimRight(frag, "\r\n")
	if len(line) > maxBytes {
		return nil, true, err
	}
	out := make([]byte, len(line))
	copy(out, line)
	return out, false, err
}

func shouldRetryLayerRepair(exitErr error, stderrText string) bool {
	if matchesLayerError(stderrText) {
		return true
	}
	if exitErr != nil && matchesLayerError(exitErr.Error()) {
		return true
	}
	return false
}

func matchesLayerError(s string) bool {
	if s == "" {
		return false
	}
	low := strings.ToLower(s)
	for _, kw := range []string{"layer", "erofs", "missing", "corrupt", "not found", "no such file"} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func waitChanClosed(ch <-chan struct{}, timeout time.Duration) bool {
	if ch == nil {
		return false
	}
	select {
	case <-ch:
		return true
	case <-time.After(timeout):
		return false
	}
}

func (w *Worker) handleDetach(rw http.ResponseWriter, httpReq *http.Request) {
	if httpReq.Method != http.MethodPost {
		writeJSON(rw, http.StatusMethodNotAllowed, ControlResponse{
			ProtoVersion: ProtoVersion,
			Error:        "method not allowed",
		})
		return
	}

	var req ControlRequest
	if err := decodeStrictJSONBody(httpReq.Body, maxControlBodyBytes, &req); err != nil {
		writeJSON(rw, http.StatusBadRequest, ControlResponse{
			ProtoVersion: ProtoVersion,
			Error:        err.Error(),
		})
		return
	}
	if req.ProtoVersion != ProtoVersion {
		writeJSON(rw, http.StatusBadRequest, ControlResponse{
			ProtoVersion: ProtoVersion,
			Error:        fmt.Sprintf("unsupported proto_version %d", req.ProtoVersion),
		})
		return
	}

	w.controlMu.Lock()
	defer w.controlMu.Unlock()

	w.mu.Lock()
	if !w.bootstrapped {
		w.mu.Unlock()
		writeJSON(rw, http.StatusConflict, ControlResponse{
			ProtoVersion: ProtoVersion,
			Error:        "not_bootstrapped",
		})
		return
	}
	authMode := w.meta.AuthMode
	w.mu.Unlock()

	if authMode != "broker" {
		writeJSON(rw, http.StatusBadRequest, ControlResponse{
			ProtoVersion: ProtoVersion,
			Error:        "detach is only supported for broker workspaces",
		})
		return
	}

	saved, err := w.updateMetaLocked(func(m *store.WorkspaceMeta) {
		m.Detached = true
		m.SignCommits = false
	})
	if err != nil {
		writeJSON(rw, http.StatusInternalServerError, ControlResponse{
			ProtoVersion: ProtoVersion,
			Error:        fmt.Sprintf("persist detach tombstone: %v", err),
		})
		return
	}

	w.mu.Lock()
	w.detached = true
	w.meta.Detached = true
	w.meta.SignCommits = false
	hub := w.uplinkHub
	stackObj := w.l3Stack
	netCut := w.networkCut || saved.NetworkCut
	w.mu.Unlock()

	w.closeUplinkAndHandshakes()
	if stackObj != nil {
		stackObj.Detach()
	}
	if hub != nil {
		hub.Detach()
	}
	w.removeHostEnvFile()

	writeJSON(rw, http.StatusOK, ControlResponse{
		ProtoVersion: ProtoVersion,
		OK:           true,
		Detached:     true,
		NetworkCut:   netCut,
	})
}

func (w *Worker) handleCutNetwork(rw http.ResponseWriter, httpReq *http.Request) {
	if httpReq.Method != http.MethodPost {
		writeJSON(rw, http.StatusMethodNotAllowed, ControlResponse{
			ProtoVersion: ProtoVersion,
			Error:        "method not allowed",
		})
		return
	}

	var req ControlRequest
	if err := decodeStrictJSONBody(httpReq.Body, maxControlBodyBytes, &req); err != nil {
		writeJSON(rw, http.StatusBadRequest, ControlResponse{
			ProtoVersion: ProtoVersion,
			Error:        err.Error(),
		})
		return
	}
	if req.ProtoVersion != ProtoVersion {
		writeJSON(rw, http.StatusBadRequest, ControlResponse{
			ProtoVersion: ProtoVersion,
			Error:        fmt.Sprintf("unsupported proto_version %d", req.ProtoVersion),
		})
		return
	}

	w.controlMu.Lock()
	defer w.controlMu.Unlock()

	w.mu.Lock()
	if !w.bootstrapped {
		w.mu.Unlock()
		writeJSON(rw, http.StatusConflict, ControlResponse{
			ProtoVersion: ProtoVersion,
			Error:        "not_bootstrapped",
		})
		return
	}
	authMode := w.meta.AuthMode
	w.mu.Unlock()

	if authMode != "broker" {
		writeJSON(rw, http.StatusBadRequest, ControlResponse{
			ProtoVersion: ProtoVersion,
			Error:        "cut-network is only supported for broker workspaces",
		})
		return
	}

	if _, err := w.updateMetaLocked(func(m *store.WorkspaceMeta) {
		m.Detached = true
		m.NetworkCut = true
		m.SignCommits = false
	}); err != nil {
		writeJSON(rw, http.StatusInternalServerError, ControlResponse{
			ProtoVersion: ProtoVersion,
			Error:        fmt.Sprintf("persist network_cut tombstone: %v", err),
		})
		return
	}

	w.mu.Lock()
	w.detached = true
	w.networkCut = true
	w.meta.Detached = true
	w.meta.NetworkCut = true
	w.meta.SignCommits = false
	hub := w.uplinkHub
	stackObj := w.l3Stack
	netCancel := w.netCancel
	w.mu.Unlock()

	// Close listeners and cut the L3 netstack BEFORE detaching the uplink hub
	// directly so stackObj.CutNetwork() observes and aborts all active broker
	// endpoints and flushes their TCP RSTs while l3.sock is still open.
	w.closeUplinkAndHandshakes()
	w.closeL3Listener()
	if stackObj != nil {
		stackObj.CutNetwork()
	}
	if hub != nil {
		hub.Detach()
	}
	w.removeHostEnvFile()
	if netCancel != nil {
		netCancel()
	}

	writeJSON(rw, http.StatusOK, ControlResponse{
		ProtoVersion: ProtoVersion,
		OK:           true,
		Detached:     true,
		NetworkCut:   true,
	})
}

func (w *Worker) handleStop(rw http.ResponseWriter, httpReq *http.Request) {
	if httpReq.Method != http.MethodPost {
		writeJSON(rw, http.StatusMethodNotAllowed, ControlResponse{
			ProtoVersion: ProtoVersion,
			Error:        "method not allowed",
		})
		return
	}

	var req ControlRequest
	if err := decodeStrictJSONBody(httpReq.Body, maxControlBodyBytes, &req); err != nil {
		writeJSON(rw, http.StatusBadRequest, ControlResponse{
			ProtoVersion: ProtoVersion,
			Error:        err.Error(),
		})
		return
	}
	if req.ProtoVersion != ProtoVersion {
		writeJSON(rw, http.StatusBadRequest, ControlResponse{
			ProtoVersion: ProtoVersion,
			Error:        fmt.Sprintf("unsupported proto_version %d", req.ProtoVersion),
		})
		return
	}

	w.stopMu.Lock()
	defer w.stopMu.Unlock()

	w.mu.Lock()
	if !w.bootstrapped {
		w.shuttingDown = true
		w.phase = PhaseStopped
		w.mu.Unlock()
		w.requestShutdown()
		writeJSON(rw, http.StatusOK, ControlResponse{
			ProtoVersion: ProtoVersion,
			OK:           true,
		})
		return
	}
	if w.phase == PhaseStopped || w.phase == PhaseFailed {
		det, cut := w.detached, w.networkCut
		w.mu.Unlock()
		writeJSON(rw, http.StatusOK, ControlResponse{
			ProtoVersion: ProtoVersion,
			OK:           true,
			Detached:     det,
			NetworkCut:   cut,
		})
		return
	}

	wasRunning := w.phase == PhaseRunning
	w.stopRequested = true
	w.phase = PhaseStopping
	w.state = store.StateStopping
	proc := w.proc
	procDoneCh := w.procDoneCh
	bootDoneCh := w.bootDoneCh
	rungvxBin := w.rungvxBin
	bootCancel := w.bootCancel
	netCancel := w.netCancel
	w.mu.Unlock()

	_, _ = w.updateMetaLocked(func(m *store.WorkspaceMeta) {
		m.State = store.StateStopping
	})

	// If not yet running (pulling or booting), cancel boot/net contexts
	// immediately instead of stalling on an unready ctrl.sock.
	if !wasRunning {
		if bootCancel != nil {
			bootCancel()
		}
		if netCancel != nil {
			netCancel()
		}
		if proc != nil {
			exited := false
			_ = proc.Terminate()
			if procDoneCh != nil {
				select {
				case <-procDoneCh:
					exited = true
				case <-time.After(w.stopGraceTimeout):
				}
			}
			if !exited {
				_ = proc.Kill()
				if procDoneCh != nil {
					<-procDoneCh
				}
			}
		}
		if bootDoneCh != nil {
			<-bootDoneCh
		}
		writeJSON(rw, http.StatusOK, ControlResponse{
			ProtoVersion: ProtoVersion,
			OK:           true,
			Detached:     w.isDetached(),
			NetworkCut:   w.isNetworkCut(),
		})
		return
	}

	if proc == nil {
		if bootCancel != nil {
			bootCancel()
		}
		if netCancel != nil {
			netCancel()
		}
		if bootDoneCh != nil {
			<-bootDoneCh
		}
		writeJSON(rw, http.StatusOK, ControlResponse{
			ProtoVersion: ProtoVersion,
			OK:           true,
			Detached:     w.isDetached(),
			NetworkCut:   w.isNetworkCut(),
		})
		return
	}

	// Running workspace: invoke `rungvx stop -S <rt>/ctrl.sock`, escalating to
	// SIGTERM and finally SIGKILL if the process does not exit within the grace window.
	timeoutSec := int(w.stopGraceTimeout / time.Second)
	if timeoutSec <= 0 {
		timeoutSec = 1
	}
	stopCtx, stopCancel := context.WithTimeout(context.Background(), w.stopGraceTimeout+time.Second)
	stopErr := w.stopSandbox(stopCtx, rungvxBin, w.paths.CtrlSocketPath(w.rtDir), timeoutSec)
	stopCancel()

	exited := false
	if procDoneCh != nil {
		if stopErr == nil {
			select {
			case <-procDoneCh:
				exited = true
			case <-time.After(w.stopGraceTimeout):
			}
		} else {
			select {
			case <-procDoneCh:
				exited = true
			default:
			}
		}
	}

	if !exited {
		_ = proc.Terminate()
		if procDoneCh != nil {
			select {
			case <-procDoneCh:
				exited = true
			case <-time.After(w.stopGraceTimeout):
			}
		}
	}

	if !exited {
		_ = proc.Kill()
		if procDoneCh != nil {
			<-procDoneCh
		}
	}

	if bootDoneCh != nil {
		<-bootDoneCh
	}

	writeJSON(rw, http.StatusOK, ControlResponse{
		ProtoVersion: ProtoVersion,
		OK:           true,
		Detached:     w.isDetached(),
		NetworkCut:   w.isNetworkCut(),
	})
}

func (w *Worker) updateMetaLocked(mutate func(m *store.WorkspaceMeta)) (*store.WorkspaceMeta, error) {
	lock, err := store.AcquireFileLock(w.paths.WorkspaceLockPath(w.wsID))
	if err != nil {
		return nil, err
	}
	defer func() { _ = lock.Release() }()

	metaPath := w.paths.WorkspaceMetaPath(w.wsID)
	cur, err := store.LoadWorkspaceMeta(metaPath)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
		snap := w.snapshotMeta()
		cur = &snap
	}
	if mutate != nil {
		mutate(cur)
	}
	saved, err := store.SaveWorkspaceMetaLocked(lock, metaPath, *cur)
	if err != nil {
		return nil, err
	}

	w.mu.Lock()
	w.meta = *saved
	if saved.Detached {
		w.detached = true
	}
	if saved.NetworkCut {
		w.networkCut = true
		w.detached = true
	}
	w.mu.Unlock()
	return saved, nil
}

func (w *Worker) snapshotMeta() store.WorkspaceMeta {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.meta
}

func (w *Worker) isDetached() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.detached
}

func (w *Worker) isNetworkCut() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.networkCut
}

func (w *Worker) isStopRequested() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.stopRequested
}

func (w *Worker) isShuttingDown() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.shuttingDown
}

func (w *Worker) isRunning() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.phase == PhaseRunning
}

func (w *Worker) removeHostEnvFile() {
	w.envFileMu.Lock()
	defer w.envFileMu.Unlock()
	_ = os.Remove(filepath.Join(w.rtDir, "env"))
}

func (w *Worker) removeRuntimeExitFiles() {
	w.envFileMu.Lock()
	defer w.envFileMu.Unlock()
	_ = os.Remove(filepath.Join(w.rtDir, "env"))
	_ = os.Remove(filepath.Join(w.rtDir, "boot.json"))
	_ = os.Remove(filepath.Join(w.rtDir, "profile-ca.crt"))
}

func expandLeadingHomePath(p string) (string, error) {
	if p != "~" && !strings.HasPrefix(p, "~/") && !strings.HasPrefix(p, `~\`) {
		return p, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory for %q: %w", p, err)
	}
	if p == "~" {
		return home, nil
	}
	return filepath.Join(home, p[2:]), nil
}

func formatEnvLines(lines []string) []byte {
	if len(lines) == 0 {
		return []byte{}
	}
	var buf bytes.Buffer
	for _, line := range lines {
		buf.WriteString(line)
		buf.WriteByte('\n')
	}
	return buf.Bytes()
}

func buildPullImageRef(imageRef, imageDigest string) string {
	ref := strings.TrimSpace(imageRef)
	digest := strings.TrimSpace(imageDigest)
	if digest == "" || strings.ContainsRune(ref, '@') {
		return ref
	}
	repo := ref
	lastSlash := strings.LastIndexByte(repo, '/')
	lastColon := strings.LastIndexByte(repo, ':')
	if lastColon > lastSlash {
		repo = repo[:lastColon]
	}
	if repo == "" {
		return ref
	}
	return repo + "@" + digest
}

func sanitizeHostname(name string) string {
	s := strings.TrimSpace(name)
	if s == "" || s == "--" {
		return ""
	}
	for _, r := range s {
		if r <= 0x1f || r == 0x7f {
			return ""
		}
	}
	return s
}

func generateBootNonce() (string, error) {
	var raw [16]byte
	if _, err := io.ReadFull(rand.Reader, raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

func decodeStrictJSONBody(body io.Reader, maxBytes int64, dst any) error {
	if body == nil {
		return errors.New("empty request body")
	}
	raw, err := io.ReadAll(io.LimitReader(body, maxBytes+1))
	if err != nil {
		return fmt.Errorf("read request body: %w", err)
	}
	if int64(len(raw)) > maxBytes {
		return fmt.Errorf("request body exceeds maximum size (%d bytes)", maxBytes)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return errors.New("empty JSON request body")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("decode JSON: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return errors.New("unexpected trailing data in JSON body")
	}
	return nil
}

func writeJSON(rw http.ResponseWriter, status int, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		rw.Header().Set("Content-Type", "application/json")
		rw.WriteHeader(http.StatusInternalServerError)
		_, _ = rw.Write([]byte(`{"proto_version":1,"error":"internal marshal error"}` + "\n"))
		return
	}
	data = append(data, '\n')
	rw.Header().Set("Content-Type", "application/json")
	rw.WriteHeader(status)
	_, _ = rw.Write(data)
}
