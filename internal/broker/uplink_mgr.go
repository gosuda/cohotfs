package broker

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/gosuda/cohotfs/internal/l3net"
	"github.com/gosuda/cohotfs/internal/policy"
	"github.com/gosuda/cohotfs/internal/proxy"
	"github.com/gosuda/cohotfs/internal/store"
	"github.com/hashicorp/yamux"
)

const (
	// MaxMITMStreamsPerWS caps concurrent 0x01 MITM TLS streams per workspace.
	MaxMITMStreamsPerWS = 64

	// MaxSignStreamsPerWS caps concurrent 0x02 commit-signing RPC streams per workspace.
	MaxSignStreamsPerWS = 1

	// MaxAuditStreamsPerWS caps concurrent 0x03 audit event streams per workspace.
	MaxAuditStreamsPerWS = 4

	// MaxTotalStreamsPerWS is the synchronous combined stream semaphore cap (64 + 1 + 4 = 69).
	MaxTotalStreamsPerWS = MaxMITMStreamsPerWS + MaxSignStreamsPerWS + MaxAuditStreamsPerWS

	defaultReconnectBaseBackoff = 150 * time.Millisecond
	defaultReconnectMaxBackoff  = 2 * time.Second
	defaultSignRespWriteTimeout = 5 * time.Second

	maxBrokerAuditEventTypes       = 64
	maxBrokerAuditFieldBytes       = 512
	maxBrokerAuditSuppressed int64 = 1 << 30
)

// UplinkManagerOptions configures an UplinkManager.
type UplinkManagerOptions struct {
	Paths             *store.Paths
	BrokerPrivKey     ed25519.PrivateKey
	MITMServer        *proxy.MITMServer
	Signer            *CommitSigner
	Audit             proxy.AuditSink
	GetSessionContext func(wsID string) *proxy.SessionContext
	GetSignProfile    func(wsID string) (profileName string, prof policy.Profile, ok bool)
	GetWorkspaceProf  func(wsID string) string
	IsSessionActive   func(wsID string) bool
	GetTargetConfig   func(target string) (policy.TargetConfig, bool)
	DialUplinkFunc    func(ctx context.Context, target, wsID, runtimeDir string) (net.Conn, error)
	BridgeCmdFunc     func(ctx context.Context, target policy.TargetConfig, wsID string) (*exec.Cmd, error)
	BaseBackoff       time.Duration
	MaxBackoff        time.Duration
	NowFunc           func() time.Time
}

type brokerAuditBucket struct {
	windowStart time.Time
	sent        int
	suppressed  int64
}

type wsRunner struct {
	wsID       string
	target     string
	runtimeDir string
	workerPub  ed25519.PublicKey

	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}

	totalSem chan struct{}
	mitmSem  chan struct{}
	signSem  chan struct{}
	auditSem chan struct{}

	streamWG sync.WaitGroup

	mu         sync.Mutex
	activeSess *yamux.Session
	activeConn net.Conn

	auditMu      sync.Mutex
	auditBuckets map[string]*brokerAuditBucket
}

// UplinkManager manages strictly serial per-workspace uplink watchdogs,
// Ed25519 mutual authentication, yamux server sessions, synchronous stream
// semaphore enforcement, and 0x01/0x02/0x03 stream dispatching.
type UplinkManager struct {
	paths             *store.Paths
	brokerPriv        ed25519.PrivateKey
	mitmServer        *proxy.MITMServer
	signer            *CommitSigner
	audit             proxy.AuditSink
	getSessionContext func(wsID string) *proxy.SessionContext
	getSignProfile    func(wsID string) (string, policy.Profile, bool)
	getWorkspaceProf  func(wsID string) string
	isSessionActive   func(wsID string) bool
	getTargetConfig   func(target string) (policy.TargetConfig, bool)
	dialUplinkFunc    func(ctx context.Context, target, wsID, runtimeDir string) (net.Conn, error)
	bridgeCmdFunc     func(ctx context.Context, target policy.TargetConfig, wsID string) (*exec.Cmd, error)
	baseBackoff       time.Duration
	maxBackoff        time.Duration
	nowFunc           func() time.Time

	parentCtx    context.Context
	parentCancel context.CancelFunc

	mu      sync.Mutex
	closed  bool
	runners map[string]*wsRunner
	wsLocks map[string]*sync.Mutex
}

// NewUplinkManager constructs an UplinkManager.
func NewUplinkManager(opts UplinkManagerOptions) *UplinkManager {
	baseBackoff := opts.BaseBackoff
	if baseBackoff <= 0 {
		baseBackoff = defaultReconnectBaseBackoff
	}
	maxBackoff := opts.MaxBackoff
	if maxBackoff <= 0 {
		maxBackoff = defaultReconnectMaxBackoff
	}
	if maxBackoff < baseBackoff {
		maxBackoff = baseBackoff
	}
	nowFn := opts.NowFunc
	if nowFn == nil {
		nowFn = time.Now
	}
	pCtx, pCancel := context.WithCancel(context.Background())

	return &UplinkManager{
		paths:             opts.Paths,
		brokerPriv:        append(ed25519.PrivateKey(nil), opts.BrokerPrivKey...),
		mitmServer:        opts.MITMServer,
		signer:            opts.Signer,
		audit:             opts.Audit,
		getSessionContext: opts.GetSessionContext,
		getSignProfile:    opts.GetSignProfile,
		getWorkspaceProf:  opts.GetWorkspaceProf,
		isSessionActive:   opts.IsSessionActive,
		getTargetConfig:   opts.GetTargetConfig,
		dialUplinkFunc:    opts.DialUplinkFunc,
		bridgeCmdFunc:     opts.BridgeCmdFunc,
		baseBackoff:       baseBackoff,
		maxBackoff:        maxBackoff,
		nowFunc:           nowFn,
		parentCtx:         pCtx,
		parentCancel:      pCancel,
		runners:           make(map[string]*wsRunner),
		wsLocks:           make(map[string]*sync.Mutex),
	}
}

// wsLock returns the per-ws_id serialization mutex. Callers MUST always acquire
// a per-ws mutex BEFORE acquiring m.mu (never acquire a per-ws mutex while
// holding m.mu).
func (m *UplinkManager) wsLock(wsID string) *sync.Mutex {
	m.mu.Lock()
	defer m.mu.Unlock()
	wsMu, ok := m.wsLocks[wsID]
	if !ok {
		wsMu = &sync.Mutex{}
		m.wsLocks[wsID] = wsMu
	}
	return wsMu
}

// AttachWorkspace starts (or replaces) the strictly serial uplink watchdog loop
// for wsID using the expected workerPub Ed25519 key. Concurrent AttachWorkspace
// and DetachWorkspace calls for the same ws_id are strictly serialized so a
// previous runner is always canceled and reaped before a new runner starts.
func (m *UplinkManager) AttachWorkspace(wsID, target, runtimeDir string, workerPub ed25519.PublicKey) error {
	if err := store.ValidateWSID(wsID); err != nil {
		return err
	}
	if len(workerPub) != ed25519.PublicKeySize {
		return errors.New("broker: invalid worker ed25519 public key")
	}
	if target == "" {
		target = "local"
	}

	wsMu := m.wsLock(wsID)
	wsMu.Lock()
	defer wsMu.Unlock()

	// Stop and reap any previous runner for this ws_id before starting a new one.
	m.detachHoldingWSLock(wsID)

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return errors.New("broker: uplink manager is closed")
	}

	wsCtx, wsCancel := context.WithCancel(m.parentCtx)
	runner := &wsRunner{
		wsID:         wsID,
		target:       target,
		runtimeDir:   runtimeDir,
		workerPub:    append(ed25519.PublicKey(nil), workerPub...),
		ctx:          wsCtx,
		cancel:       wsCancel,
		done:         make(chan struct{}),
		totalSem:     make(chan struct{}, MaxTotalStreamsPerWS),
		mitmSem:      make(chan struct{}, MaxMITMStreamsPerWS),
		signSem:      make(chan struct{}, MaxSignStreamsPerWS),
		auditSem:     make(chan struct{}, MaxAuditStreamsPerWS),
		auditBuckets: make(map[string]*brokerAuditBucket),
	}
	m.runners[wsID] = runner
	m.mu.Unlock()

	go m.runWorkspace(runner)
	return nil
}

// DetachWorkspace immediately cancels wsID's uplink context, closes any active
// yamux session and transport connection, kills and reaps any bridge process,
// and waits for all workspace streams and the watchdog goroutine to exit.
func (m *UplinkManager) DetachWorkspace(wsID string) {
	if wsID == "" {
		return
	}
	wsMu := m.wsLock(wsID)
	wsMu.Lock()
	defer wsMu.Unlock()

	m.detachHoldingWSLock(wsID)
}

func (m *UplinkManager) detachHoldingWSLock(wsID string) {
	m.mu.Lock()
	runner, ok := m.runners[wsID]
	if ok {
		delete(m.runners, wsID)
	}
	m.mu.Unlock()

	if !ok || runner == nil {
		return
	}
	stopRunner(runner)
}

// Close stops and reaps all active workspace uplink runners, respecting
// per-ws_id lock ordering so concurrent AttachWorkspace calls cannot leave
// orphaned runners behind.
func (m *UplinkManager) Close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	wsIDSet := make(map[string]*sync.Mutex, len(m.wsLocks)+len(m.runners))
	for wsID, wsMu := range m.wsLocks {
		wsIDSet[wsID] = wsMu
	}
	for wsID := range m.runners {
		if _, ok := wsIDSet[wsID]; !ok {
			wsMu := &sync.Mutex{}
			m.wsLocks[wsID] = wsMu
			wsIDSet[wsID] = wsMu
		}
	}
	m.mu.Unlock()

	m.parentCancel()

	for wsID, wsMu := range wsIDSet {
		wsMu.Lock()
		m.detachHoldingWSLock(wsID)
		wsMu.Unlock()
	}
	return nil
}

func stopRunner(r *wsRunner) {
	r.cancel()

	r.mu.Lock()
	sess := r.activeSess
	conn := r.activeConn
	r.mu.Unlock()

	if sess != nil {
		_ = sess.Close()
	}
	if conn != nil {
		_ = conn.SetDeadline(time.Now())
		_ = conn.Close()
	}

	<-r.done
}

func (m *UplinkManager) runWorkspace(ws *wsRunner) {
	defer func() {
		ws.streamWG.Wait()
		close(ws.done)
	}()

	backoff := m.baseBackoff

	for {
		if ws.ctx.Err() != nil {
			return
		}

		conn, cleanup, err := m.connectUplink(ws)
		if err != nil {
			if !sleepWithContext(ws.ctx, backoff) {
				return
			}
			backoff = min(backoff*2, m.maxBackoff)
			continue
		}

		// Handshake + serve yamux session synchronously. cleanup() kills and
		// reaps any bridge process BEFORE this returns, guaranteeing strictly
		// serial bridge lifecycle per ws_id.
		connected := m.serveUplinkConn(ws, conn, cleanup)
		if connected {
			backoff = m.baseBackoff
		}

		if ws.ctx.Err() != nil {
			return
		}
		if !sleepWithContext(ws.ctx, backoff) {
			return
		}
		if !connected {
			backoff = min(backoff*2, m.maxBackoff)
		}
	}
}

func (m *UplinkManager) connectUplink(ws *wsRunner) (net.Conn, func(), error) {
	connCtx, connCancel := context.WithCancel(ws.ctx)

	if m.dialUplinkFunc != nil {
		conn, err := m.dialUplinkFunc(connCtx, ws.target, ws.wsID, ws.runtimeDir)
		if err != nil {
			connCancel()
			return nil, nil, err
		}
		cleanup := func() {
			connCancel()
			_ = conn.Close()
		}
		return conn, cleanup, nil
	}

	if ws.target == "" || ws.target == "local" {
		rtDir := ws.runtimeDir
		if rtDir == "" && m.paths != nil {
			if meta, err := store.LoadWorkspaceMeta(m.paths.WorkspaceMetaPath(ws.wsID)); err == nil && meta.RuntimeDir != "" {
				rtDir = meta.RuntimeDir
			} else if m.paths.RuntimeBaseDir != "" {
				rtDir = filepath.Join(m.paths.RuntimeBaseDir, ws.wsID)
			}
		}
		if m.paths == nil || rtDir == "" {
			connCancel()
			return nil, nil, errors.New("broker: cannot determine local uplink address")
		}
		addr := m.paths.UplinkIPCAddr(rtDir, ws.wsID)
		dialCtx, dialCancel := context.WithTimeout(connCtx, 5*time.Second)
		conn, err := store.DialLocalIPC(dialCtx, addr)
		dialCancel()
		if err != nil {
			connCancel()
			return nil, nil, err
		}
		cleanup := func() {
			connCancel()
			_ = conn.Close()
		}
		return conn, cleanup, nil
	}

	// Remote workspace: launch dedicated non-ControlMaster SSH bridge.
	if m.getTargetConfig == nil {
		connCancel()
		return nil, nil, errors.New("broker: target config lookup unavailable")
	}
	tc, ok := m.getTargetConfig(ws.target)
	if !ok {
		connCancel()
		return nil, nil, fmt.Errorf("broker: unknown remote target %q", ws.target)
	}

	var cmd *exec.Cmd
	var err error
	if m.bridgeCmdFunc != nil {
		cmd, err = m.bridgeCmdFunc(connCtx, tc, ws.wsID)
		if err != nil {
			connCancel()
			return nil, nil, err
		}
	} else {
		args, argErr := BuildRemoteBridgeSSHArgs(tc, ws.wsID)
		if argErr != nil {
			connCancel()
			return nil, nil, argErr
		}
		cmd = exec.CommandContext(connCtx, "ssh", args...)
	}

	configureIsolatedCmd(cmd)
	cmd.Stderr = io.Discard
	stdin, err := cmd.StdinPipe()
	if err != nil {
		connCancel()
		return nil, nil, fmt.Errorf("broker: attach bridge stdin: %w", err)
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		_ = stdin.Close()
		connCancel()
		return nil, nil, fmt.Errorf("broker: create bridge stdout pipe: %w", err)
	}
	cmd.Stdout = outW

	if err := cmd.Start(); err != nil {
		_ = outW.Close()
		_ = outR.Close()
		_ = stdin.Close()
		connCancel()
		return nil, nil, fmt.Errorf("broker: start bridge command: %w", err)
	}
	// Close parent write end immediately so EOF is delivered cleanly when the
	// child exits and cmd.Wait() never races with yamux reads via closeAfterWait.
	_ = outW.Close()

	conn := newStdioConn(outR, stdin, func() error {
		connCancel()
		return nil
	})

	var waitOnce sync.Once
	reap := func() {
		waitOnce.Do(func() {
			connCancel()
			_ = conn.Close()
			_ = cmd.Wait()
		})
	}

	return conn, reap, nil
}

func (m *UplinkManager) serveUplinkConn(ws *wsRunner, conn net.Conn, cleanup func()) bool {
	defer cleanup()

	ws.mu.Lock()
	if ws.ctx.Err() != nil {
		ws.mu.Unlock()
		_ = conn.Close()
		return false
	}
	ws.activeConn = conn
	ws.mu.Unlock()

	defer func() {
		ws.mu.Lock()
		if ws.activeConn == conn {
			ws.activeConn = nil
		}
		ws.mu.Unlock()
		_ = conn.Close()
	}()

	// Unblock handshake or yamux immediately when ws.ctx is canceled.
	attemptDone := make(chan struct{})
	go func() {
		select {
		case <-ws.ctx.Done():
			ws.mu.Lock()
			sess := ws.activeSess
			ws.mu.Unlock()
			if sess != nil {
				_ = sess.Close()
			}
			_ = conn.SetDeadline(time.Now())
			_ = conn.Close()
		case <-attemptDone:
		}
	}()
	defer close(attemptDone)

	if _, err := l3net.BrokerUplinkHandshake(conn, ws.wsID, ws.workerPub, m.brokerPriv); err != nil {
		return false
	}

	sess, err := l3net.OpenUplinkYamuxServer(conn)
	if err != nil {
		return false
	}

	ws.mu.Lock()
	if ws.ctx.Err() != nil {
		ws.mu.Unlock()
		_ = sess.Close()
		return true
	}
	ws.activeSess = sess
	ws.mu.Unlock()

	// Derive per-session context so disconnecting this yamux session immediately
	// cancels in-flight 0x01 MITM streams and 0x02 sign waits without pinning
	// signSem across reconnects.
	sessCtx, sessCancel := context.WithCancel(ws.ctx)
	defer func() {
		sessCancel()
		_ = sess.Close()
		ws.mu.Lock()
		if ws.activeSess == sess {
			ws.activeSess = nil
		}
		ws.mu.Unlock()
	}()

	m.acceptLoop(sessCtx, ws, sess)
	return true
}

func (m *UplinkManager) acceptLoop(sessCtx context.Context, ws *wsRunner, sess *yamux.Session) {
	for {
		stream, err := sess.AcceptStream()
		if err != nil {
			return
		}

		// SYNCHRONOUSLY acquire the combined per-workspace semaphore (69 = 64 + 1 + 4)
		// BEFORE spawning any goroutine or reading the stream preamble.
		select {
		case ws.totalSem <- struct{}{}:
		default:
			_ = stream.Close()
			continue
		}

		ws.streamWG.Add(1)
		go func(st net.Conn) {
			defer ws.streamWG.Done()
			defer func() { <-ws.totalSem }()
			m.handleStream(sessCtx, ws, st)
		}(stream)
	}
}

func (m *UplinkManager) handleStream(sessCtx context.Context, ws *wsRunner, stream net.Conn) {
	defer stream.Close()

	if sessCtx.Err() != nil {
		return
	}

	streamType, metaBytes, err := l3net.ReadStreamPreamble(stream)
	if err != nil {
		return
	}

	switch streamType {
	case l3net.StreamTypeMITMTLS:
		m.handleMITMStream(sessCtx, ws, stream, metaBytes)
	case l3net.StreamTypeSignRPC:
		m.handleSignRPCStream(sessCtx, ws, stream, metaBytes)
	case l3net.StreamTypeAuditEvent:
		m.handleAuditEventStream(sessCtx, ws, metaBytes)
	default:
		// Unknown stream type: immediately closed by defer.
	}
}

func (m *UplinkManager) handleMITMStream(sessCtx context.Context, ws *wsRunner, stream net.Conn, metaBytes []byte) {
	select {
	case ws.mitmSem <- struct{}{}:
		defer func() { <-ws.mitmSem }()
	default:
		return
	}

	var hdr l3net.MITMTLSHeader
	if err := decodeStrictJSON(metaBytes, &hdr); err != nil {
		return
	}
	if m.mitmServer == nil || m.getSessionContext == nil {
		return
	}

	sessCtxObj := m.getSessionContext(ws.wsID)
	if sessCtxObj == nil {
		return
	}

	m.mitmServer.HandleStream(sessCtx, stream, sessCtxObj, hdr.TargetHost, hdr.TargetPort)
}

func (m *UplinkManager) handleSignRPCStream(sessCtx context.Context, ws *wsRunner, stream net.Conn, metaBytes []byte) {
	select {
	case ws.signSem <- struct{}{}:
		defer func() { <-ws.signSem }()
	default:
		writeSignRPCResponse(stream, l3net.SignRPCResponse{
			OK:    false,
			Error: "busy",
		})
		return
	}

	var hdr l3net.SignRPCHeader
	if err := decodeStrictJSON(metaBytes, &hdr); err != nil {
		writeSignRPCResponse(stream, l3net.SignRPCResponse{
			OK:    false,
			Error: "invalid_sign_header",
		})
		return
	}
	if hdr.Op != "sign" || hdr.PayloadLen <= 0 || hdr.PayloadLen > l3net.MaxSignPayloadBytes {
		writeSignRPCResponse(stream, l3net.SignRPCResponse{
			OK:    false,
			Error: "invalid_sign_request",
		})
		return
	}

	if err := stream.SetReadDeadline(time.Now().Add(l3net.UplinkPreambleTimeout)); err != nil {
		writeSignRPCResponse(stream, l3net.SignRPCResponse{
			OK:    false,
			Error: "read_deadline_failed",
		})
		return
	}
	payload := make([]byte, hdr.PayloadLen)
	if _, err := io.ReadFull(stream, payload); err != nil {
		writeSignRPCResponse(stream, l3net.SignRPCResponse{
			OK:    false,
			Error: "payload_read_failed",
		})
		return
	}
	_ = stream.SetReadDeadline(time.Time{})

	if m.signer == nil || m.getSignProfile == nil {
		writeSignRPCResponse(stream, l3net.SignRPCResponse{
			OK:    false,
			Error: "signing_unavailable",
		})
		return
	}

	profName, prof, ok := m.getSignProfile(ws.wsID)
	if !ok {
		writeSignRPCResponse(stream, l3net.SignRPCResponse{
			OK:    false,
			Error: "session_unavailable",
		})
		return
	}

	signCtx, cancel := context.WithTimeout(sessCtx, l3net.SignRPCBrokerTimeout)
	sig, err := m.signer.Sign(signCtx, ws.wsID, profName, prof, payload)
	cancel()
	if err != nil {
		writeSignRPCResponse(stream, l3net.SignRPCResponse{
			OK:    false,
			Error: err.Error(),
		})
		return
	}

	writeSignRPCResponse(stream, l3net.SignRPCResponse{
		OK:        true,
		Signature: sig,
	})
}

func (m *UplinkManager) handleAuditEventStream(sessCtx context.Context, ws *wsRunner, metaBytes []byte) {
	select {
	case ws.auditSem <- struct{}{}:
		defer func() { <-ws.auditSem }()
	default:
		return
	}

	if sessCtx.Err() != nil || !m.sessionActive(ws.wsID) {
		return
	}

	var hdr l3net.AuditEventHeader
	if err := decodeStrictJSON(metaBytes, &hdr); err != nil {
		return
	}
	event := sanitizeAuditField(hdr.Event)
	if event == "" {
		return
	}

	workerSuppressed := int64(hdr.SuppressedCount)
	if workerSuppressed < 0 {
		workerSuppressed = 0
	} else if workerSuppressed > maxBrokerAuditSuppressed {
		workerSuppressed = maxBrokerAuditSuppressed
	}

	now := m.nowFunc()
	ws.auditMu.Lock()
	b, ok := ws.auditBuckets[event]
	if !ok {
		if len(ws.auditBuckets) >= maxBrokerAuditEventTypes {
			ws.auditMu.Unlock()
			return
		}
		b = &brokerAuditBucket{windowStart: now}
		ws.auditBuckets[event] = b
	}
	if now.Sub(b.windowStart) >= time.Minute {
		b.windowStart = now
		b.sent = 0
	}
	if b.sent >= l3net.AuditEventRatePerMin {
		b.suppressed = saturatingAddAudit(b.suppressed, saturatingAddAudit(1, workerSuppressed))
		ws.auditMu.Unlock()
		return
	}
	b.sent++
	totalSuppressed := saturatingAddAudit(b.suppressed, workerSuppressed)
	b.suppressed = 0
	ws.auditMu.Unlock()

	if m.audit == nil || !m.sessionActive(ws.wsID) {
		return
	}
	profName := ""
	if m.getWorkspaceProf != nil {
		profName = m.getWorkspaceProf(ws.wsID)
	}
	m.audit.Record(store.AuditEntry{
		TS:              now.UTC().Format(time.RFC3339Nano),
		WSID:            ws.wsID,
		Event:           event,
		Profile:         profName,
		Host:            sanitizeAuditField(hdr.Host),
		Method:          sanitizeAuditField(hdr.Method),
		Path:            sanitizeAuditField(hdr.Path),
		Detail:          sanitizeAuditField(hdr.Detail),
		SuppressedCount: totalSuppressed,
	})
}

func (m *UplinkManager) sessionActive(wsID string) bool {
	if m.isSessionActive != nil {
		return m.isSessionActive(wsID)
	}
	if m.getWorkspaceProf != nil {
		return m.getWorkspaceProf(wsID) != ""
	}
	return true
}

func saturatingAddAudit(a, b int64) int64 {
	if a < 0 {
		a = 0
	}
	if b < 0 {
		b = 0
	}
	if a >= maxBrokerAuditSuppressed || b >= maxBrokerAuditSuppressed-a {
		return maxBrokerAuditSuppressed
	}
	return a + b
}

// BuildRemoteBridgeSSHArgs builds the hardened, dedicated non-ControlMaster SSH
// command arguments to invoke `cohotfs worker bridge <wsID>` on a remote target.
func BuildRemoteBridgeSSHArgs(tc policy.TargetConfig, wsID string) ([]string, error) {
	if err := store.ValidateWSID(wsID); err != nil {
		return nil, fmt.Errorf("broker: invalid ws_id for remote bridge: %w", err)
	}
	if err := policy.ValidateSSHHost(tc.SSHHost); err != nil {
		return nil, fmt.Errorf("broker: invalid remote target ssh_host: %w", err)
	}

	remoteBin := tc.CohotfsBin
	if remoteBin == "" {
		remoteBin = "cohotfs"
	}
	if err := policy.ValidateRemoteBinPath(remoteBin); err != nil {
		return nil, fmt.Errorf("broker: invalid remote cohotfs_bin: %w", err)
	}

	return []string{
		"-T",
		"-o", "ControlMaster=no",
		"-o", "ControlPath=none",
		"-o", "BatchMode=yes",
		"-o", "ForwardAgent=no",
		"-o", "ForwardX11=no",
		"-o", "ClearAllForwardings=yes",
		"-o", "EscapeChar=none",
		"-o", "ServerAliveInterval=5",
		"-o", "ServerAliveCountMax=2",
		"-o", "ConnectTimeout=5",
		"--",
		tc.SSHHost,
		remoteBin,
		"worker",
		"bridge",
		wsID,
	}, nil
}

func writeSignRPCResponse(stream net.Conn, resp l3net.SignRPCResponse) {
	raw, err := json.Marshal(resp)
	if err != nil {
		raw = []byte(`{"ok":false,"error":"marshal_failed"}`)
	}
	_ = stream.SetWriteDeadline(time.Now().Add(defaultSignRespWriteTimeout))
	_ = l3net.WriteLengthPrefixed4(stream, raw, l3net.MaxSignRespFrameBytes)
	_ = stream.SetWriteDeadline(time.Time{})
}

func decodeStrictJSON(data []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return errors.New("broker: trailing tokens in JSON payload")
	}
	return nil
}

func sanitizeAuditField(s string) string {
	if s == "" {
		return ""
	}
	if strings.Contains(s, "cohotfs_ph_") {
		return "[REDACTED]"
	}
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	if len(s) > maxBrokerAuditFieldBytes {
		return s[:maxBrokerAuditFieldBytes]
	}
	return s
}

func sleepWithContext(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

type stdioAddr string

func (a stdioAddr) Network() string { return "stdio" }
func (a stdioAddr) String() string  { return string(a) }

type readDeadliner interface {
	SetReadDeadline(time.Time) error
}

type writeDeadliner interface {
	SetWriteDeadline(time.Time) error
}

type stdioConn struct {
	r       io.ReadCloser
	w       io.WriteCloser
	onClose func() error

	closeOnce  sync.Once
	mu         sync.Mutex
	readTimer  *time.Timer
	writeTimer *time.Timer
}

func newStdioConn(r io.ReadCloser, w io.WriteCloser, onClose func() error) *stdioConn {
	return &stdioConn{
		r:       r,
		w:       w,
		onClose: onClose,
	}
}

func (c *stdioConn) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c *stdioConn) Write(p []byte) (int, error) { return c.w.Write(p) }
func (c *stdioConn) LocalAddr() net.Addr         { return stdioAddr("broker") }
func (c *stdioConn) RemoteAddr() net.Addr        { return stdioAddr("bridge") }

func (c *stdioConn) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.mu.Lock()
		if c.readTimer != nil {
			c.readTimer.Stop()
			c.readTimer = nil
		}
		if c.writeTimer != nil {
			c.writeTimer.Stop()
			c.writeTimer = nil
		}
		c.mu.Unlock()

		wErr := c.w.Close()
		rErr := c.r.Close()
		var cbErr error
		if c.onClose != nil {
			cbErr = c.onClose()
		}
		err = errors.Join(wErr, rErr, cbErr)
	})
	return err
}

func (c *stdioConn) SetDeadline(t time.Time) error {
	rErr := c.SetReadDeadline(t)
	wErr := c.SetWriteDeadline(t)
	return errors.Join(rErr, wErr)
}

func (c *stdioConn) SetReadDeadline(t time.Time) error {
	if rd, ok := c.r.(readDeadliner); ok {
		err := rd.SetReadDeadline(t)
		if err == nil || !errors.Is(err, os.ErrNoDeadline) {
			return err
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.readTimer != nil {
		c.readTimer.Stop()
		c.readTimer = nil
	}
	if !t.IsZero() {
		d := time.Until(t)
		if d <= 0 {
			go func() { _ = c.Close() }()
		} else {
			c.readTimer = time.AfterFunc(d, func() { _ = c.Close() })
		}
	}
	return nil
}

func (c *stdioConn) SetWriteDeadline(t time.Time) error {
	if wd, ok := c.w.(writeDeadliner); ok {
		err := wd.SetWriteDeadline(t)
		if err == nil || !errors.Is(err, os.ErrNoDeadline) {
			return err
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.writeTimer != nil {
		c.writeTimer.Stop()
		c.writeTimer = nil
	}
	if !t.IsZero() {
		d := time.Until(t)
		if d <= 0 {
			go func() { _ = c.Close() }()
		} else {
			c.writeTimer = time.AfterFunc(d, func() { _ = c.Close() })
		}
	}
	return nil
}
