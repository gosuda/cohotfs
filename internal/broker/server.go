package broker

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gosuda/cohotfs/internal/l3net"
	"github.com/gosuda/cohotfs/internal/policy"
	"github.com/gosuda/cohotfs/internal/proxy"
	"github.com/gosuda/cohotfs/internal/store"
)

const (
	maxControlReqBodyBytes  = 1 << 20
	maxBrokerKeyFileBytes   = 16 << 10
	maxBrokerPubFileBytes   = 4 << 10
	maxRootCertFileBytes    = 1 << 20
	placeholderRandBytes    = 16
	maxPrepareReloadRetries = 4
)

// BrokerConfig configures a local cohotfs Broker instance.
type BrokerConfig struct {
	Paths          *store.Paths
	ProfilesPath   string
	TargetsPath    string
	MITMOptions    []proxy.ServerOption
	GitHubProbeURL string
	HTTPClient     *http.Client
	SSHAgentSock   string
	DialUplinkFunc func(ctx context.Context, target, wsID, runtimeDir string) (net.Conn, error)
	BridgeCmdFunc  func(ctx context.Context, target policy.TargetConfig, wsID string) (*exec.Cmd, error)
	BaseBackoff    time.Duration
	MaxBackoff     time.Duration
	NowFunc        func() time.Time
}

type caKey struct {
	profile string
	caHash  string
}

type auditSinkAdapter struct {
	logger *store.AuditLogger
}

func (a auditSinkAdapter) Record(entry store.AuditEntry) {
	if a.logger != nil {
		_ = a.logger.Log(entry)
	}
}

// UnattachRequest is sent to POST /sessions/unattach to clear ephemeral worker
// and placeholder bindings and stop any active uplink or SSH bridge watchdog
// without setting irreversible Detached or NetworkCut tombstones.
type UnattachRequest struct {
	ProtoVersion int    `json:"proto_version"`
	WSID         string `json:"ws_id"`
}

// Broker is the local-only credential broker, MITM server host, commit-signing
// server, and workspace uplink manager.
type Broker struct {
	paths        *store.Paths
	profilesPath string
	targetsPath  string
	nowFunc      func() time.Time

	brokerPub    ed25519.PublicKey
	brokerPriv   ed25519.PrivateKey
	brokerPubStr string

	auditLogger *store.AuditLogger
	auditSink   proxy.AuditSink
	creds       *CredManager
	usage       *UsageTracker
	signer      *CommitSigner
	mitmServer  *proxy.MITMServer
	uplinkMgr   *UplinkManager

	// Lock ordering: per-wsID mutex (via wsLock) MUST always be acquired BEFORE b.mu.
	wsLocksMu sync.Mutex
	wsLocks   map[string]*sync.Mutex

	mu        sync.RWMutex
	reloadGen uint64
	profiles  *policy.ProfilesConfig
	targets   *policy.TargetsConfig
	sessions  *store.SessionsFile
	cas       map[caKey]*proxy.ProfileCA

	srvMu      sync.Mutex
	httpServer *http.Server
	listener   net.Listener
	closed     bool

	brokerLock *store.FileLock
	closeOnce  sync.Once
	closeErr   error
}

// NewBroker initializes the persistent Ed25519 broker keypair, audit logger,
// usage tracker, credential manager, commit signer, MITM server, uplink
// manager, and recovers persisted sessions with live profile re-intersection.
func NewBroker(cfg BrokerConfig) (*Broker, error) {
	paths := cfg.Paths
	if paths == nil {
		var err error
		paths, err = store.ResolvePaths()
		if err != nil {
			return nil, fmt.Errorf("broker: resolve paths: %w", err)
		}
	}

	brokerLock, err := store.TryAcquireFileLock(paths.BrokerLockPath())
	if err != nil {
		if errors.Is(err, store.ErrLockBusy) {
			return nil, fmt.Errorf("broker: another cohotfs broker is already running: %w", store.ErrLockBusy)
		}
		return nil, fmt.Errorf("broker: acquire broker lock %q: %w", paths.BrokerLockPath(), err)
	}
	cleanupLock := true
	defer func() {
		if cleanupLock {
			_ = brokerLock.Release()
		}
	}()

	profilesPath := cfg.ProfilesPath
	if profilesPath == "" {
		profilesPath = paths.ProfilesPath()
	}
	targetsPath := cfg.TargetsPath
	if targetsPath == "" {
		targetsPath = paths.TargetsPath()
	}
	nowFn := cfg.NowFunc
	if nowFn == nil {
		nowFn = time.Now
	}

	pub, priv, pubStr, err := loadOrCreateBrokerKeypair(paths.UplinkBrokerKeyPath(), paths.UplinkBrokerPubPath())
	if err != nil {
		return nil, err
	}

	auditLogger, err := store.NewAuditLogger(paths.AuditLogPath(), store.DefaultAuditMaxBytes, store.DefaultAuditMaxBackups)
	if err != nil {
		return nil, fmt.Errorf("broker: open audit logger: %w", err)
	}
	cleanupAudit := true
	defer func() {
		if cleanupAudit {
			_ = auditLogger.Close()
		}
	}()

	usageTracker, err := NewUsageTracker(paths.UsagePath(), nowFn)
	if err != nil {
		return nil, err
	}

	profilesCfg, err := loadOptionalProfiles(profilesPath)
	if err != nil {
		return nil, err
	}
	targetsCfg, err := loadOptionalTargets(targetsPath)
	if err != nil {
		return nil, err
	}

	sessionsFile, err := store.LoadSessions(paths.SessionsPath())
	if err != nil {
		return nil, fmt.Errorf("broker: load sessions %q: %w", paths.SessionsPath(), err)
	}

	sink := auditSinkAdapter{logger: auditLogger}
	usageTracker.SetSaveErrorHandler(func(_ error) {
		sink.Record(store.AuditEntry{
			TS:       nowFn().UTC().Format(time.RFC3339Nano),
			Event:    "usage_persist_failed",
			Decision: "warn",
			Detail:   "save_usage_error",
		})
	})

	b := &Broker{
		paths:        paths,
		profilesPath: profilesPath,
		targetsPath:  targetsPath,
		nowFunc:      nowFn,
		brokerPub:    pub,
		brokerPriv:   priv,
		brokerPubStr: pubStr,
		auditLogger:  auditLogger,
		auditSink:    sink,
		usage:        usageTracker,
		wsLocks:      make(map[string]*sync.Mutex),
		profiles:     profilesCfg,
		targets:      targetsCfg,
		sessions:     sessionsFile,
		cas:          make(map[caKey]*proxy.ProfileCA),
		brokerLock:   brokerLock,
	}

	b.creds = NewCredManager(CredManagerOptions{
		GitHubProbeURL:  cfg.GitHubProbeURL,
		HTTPClient:      cfg.HTTPClient,
		AllowBroadOAuth: b.allowBroadOAuthForProfile,
		NowFunc:         nowFn,
	})
	b.signer = NewCommitSigner(CommitSignerOptions{
		SSHAgentSock: cfg.SSHAgentSock,
		Audit:        sink,
		NowFunc:      nowFn,
	})
	b.mitmServer = proxy.NewMITMServer(b.creds, b.usage, sink, cfg.MITMOptions...)
	b.uplinkMgr = NewUplinkManager(UplinkManagerOptions{
		Paths:             paths,
		BrokerPrivKey:     priv,
		MITMServer:        b.mitmServer,
		Signer:            b.signer,
		Audit:             sink,
		GetSessionContext: b.sessionContextForWS,
		GetSignProfile:    b.signProfileForWS,
		GetWorkspaceProf:  b.workspaceProfileName,
		IsSessionActive:   b.isSessionActive,
		GetTargetConfig:   b.targetConfigForName,
		DialUplinkFunc:    cfg.DialUplinkFunc,
		BridgeCmdFunc:     cfg.BridgeCmdFunc,
		BaseBackoff:       cfg.BaseBackoff,
		MaxBackoff:        cfg.MaxBackoff,
		NowFunc:           nowFn,
	})

	if err := b.recoverPersistedSessions(); err != nil {
		_ = b.uplinkMgr.Close()
		return nil, err
	}

	cleanupAudit = false
	cleanupLock = false
	return b, nil
}

// BrokerPubKey returns the canonical "ed25519:<base64>" broker public key.
func (b *Broker) BrokerPubKey() string {
	return b.brokerPubStr
}

func (b *Broker) wsLock(wsID string) *sync.Mutex {
	b.wsLocksMu.Lock()
	defer b.wsLocksMu.Unlock()
	if b.wsLocks == nil {
		b.wsLocks = make(map[string]*sync.Mutex)
	}
	mu, ok := b.wsLocks[wsID]
	if !ok {
		mu = &sync.Mutex{}
		b.wsLocks[wsID] = mu
	}
	return mu
}

// Serve binds broker.sock (via store.ListenLocalIPC), re-attaches recovered
// active sessions, and serves the broker HTTP/JSON control API until ctx is
// canceled or Close is called.
func (b *Broker) Serve(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}

	b.srvMu.Lock()
	if b.closed {
		b.srvMu.Unlock()
		return errors.New("broker: already closed")
	}
	if b.listener != nil {
		b.srvMu.Unlock()
		return errors.New("broker: already serving")
	}

	ln, err := store.ListenLocalIPC(b.paths.BrokerAddr)
	if err != nil {
		b.srvMu.Unlock()
		return fmt.Errorf("broker: listen control IPC %q: %w", b.paths.BrokerAddr, err)
	}

	srv := &http.Server{
		Handler:           b.buildHandler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	b.listener = ln
	b.httpServer = srv
	b.srvMu.Unlock()

	b.reattachRecoveredSessions()

	ctxDone := make(chan struct{})
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		select {
		case <-ctx.Done():
			_ = b.Close()
		case <-ctxDone:
		}
	}()

	err = srv.Serve(ln)
	close(ctxDone)
	<-watchDone

	if errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

// Close shuts down the control HTTP server, detaches and reaps all workspace
// uplinks, flushes usage counters, closes the audit log, and releases the
// singleton broker.lock. Concurrent callers block until shutdown completes.
func (b *Broker) Close() error {
	b.closeOnce.Do(func() {
		b.srvMu.Lock()
		b.closed = true
		srv := b.httpServer
		ln := b.listener
		b.httpServer = nil
		b.listener = nil
		b.srvMu.Unlock()

		var errs []error
		if srv != nil {
			if err := srv.Close(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errs = append(errs, err)
			}
		} else if ln != nil {
			if err := ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
				errs = append(errs, err)
			}
		}
		if b.uplinkMgr != nil {
			if err := b.uplinkMgr.Close(); err != nil {
				errs = append(errs, err)
			}
		}
		if b.usage != nil {
			if err := b.usage.Flush(); err != nil {
				errs = append(errs, err)
			}
		}
		if b.auditLogger != nil {
			if err := b.auditLogger.Close(); err != nil {
				errs = append(errs, err)
			}
		}
		if b.brokerLock != nil {
			if err := b.brokerLock.Release(); err != nil {
				errs = append(errs, err)
			}
		}
		b.closeErr = errors.Join(errs...)
	})
	return b.closeErr
}

func (b *Broker) recoverPersistedSessions() error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.sessions == nil || len(b.sessions.Sessions) == 0 {
		return nil
	}

	wsIDs := make([]string, 0, len(b.sessions.Sessions))
	for wsID := range b.sessions.Sessions {
		wsIDs = append(wsIDs, wsID)
	}
	slices.Sort(wsIDs)

	changed := false
	for _, wsID := range wsIDs {
		sess := b.sessions.Sessions[wsID]
		if sess.WSID == "" {
			sess.WSID = wsID
			changed = true
		}

		if sess.Detached || sess.NetworkCut {
			if sess.NetworkCut && !sess.Detached {
				sess.Detached = true
				changed = true
			}
			if len(sess.PlaceholderHashes) > 0 {
				sess.PlaceholderHashes = nil
				changed = true
			}
			if sess.WorkerPubKey != "" {
				sess.WorkerPubKey = ""
				changed = true
			}
			b.sessions.Sessions[wsID] = sess
			continue
		}

		prof, ok := b.profiles.Profiles[sess.Profile]
		if !ok {
			// Profile removed: fail closed by narrowing policy to empty.
			sess.EffectivePolicy = policy.EffectivePolicy{DenyDeleteRefs: true}
			b.sessions.Sessions[wsID] = sess
			changed = true
			continue
		}

		intersected := policy.IntersectEffectivePolicies(sess.EffectivePolicy, prof.Policy)
		sess.EffectivePolicy = intersected
		b.sessions.Sessions[wsID] = sess
		changed = true

		if sess.CAGenerationHash != "" {
			ca, err := b.loadPinnedCALocked(sess.Profile, sess.CAGenerationHash, prof)
			if err != nil {
				b.auditSink.Record(store.AuditEntry{
					TS:       b.nowFunc().UTC().Format(time.RFC3339Nano),
					WSID:     wsID,
					Event:    "session_recover_ca_failed",
					Profile:  sess.Profile,
					Decision: "deny",
					Detail:   "pinned_ca_load_failed",
				})
				continue
			}
			b.cas[caKey{profile: sess.Profile, caHash: sess.CAGenerationHash}] = ca
		}
	}

	if changed {
		if err := store.SaveSessions(b.paths.SessionsPath(), b.sessions); err != nil {
			return fmt.Errorf("broker: persist recovered sessions: %w", err)
		}
	}
	return nil
}

func (b *Broker) reattachRecoveredSessions() {
	b.mu.RLock()
	wsIDs := make([]string, 0, len(b.sessions.Sessions))
	for wsID := range b.sessions.Sessions {
		wsIDs = append(wsIDs, wsID)
	}
	b.mu.RUnlock()
	slices.Sort(wsIDs)

	for _, wsID := range wsIDs {
		if store.ValidateWSID(wsID) != nil {
			continue
		}
		wsMu := b.wsLock(wsID)
		wsMu.Lock()

		b.mu.RLock()
		sess, ok := b.sessions.Sessions[wsID]
		var target string
		var workerPub ed25519.PublicKey
		eligible := false
		if ok && !sess.Detached && !sess.NetworkCut && sess.WorkerPubKey != "" {
			if _, profOK := b.profiles.Profiles[sess.Profile]; profOK {
				caOK := true
				if sess.CAGenerationHash != "" {
					_, caOK = b.cas[caKey{profile: sess.Profile, caHash: sess.CAGenerationHash}]
				}
				if caOK {
					if pub, err := l3net.ParseEd25519PubKey(sess.WorkerPubKey); err == nil {
						eligible = true
						target = sess.Target
						workerPub = pub
					}
				}
			}
		}
		b.mu.RUnlock()

		if eligible {
			_ = b.uplinkMgr.AttachWorkspace(wsID, target, "", workerPub)
		}
		wsMu.Unlock()
	}
}

func (b *Broker) loadPinnedCALocked(profileName, caHash string, liveProf policy.Profile) (*proxy.ProfileCA, error) {
	if !isValidProfilePathSegment(profileName) {
		return nil, errors.New("broker: invalid profile name for CA path")
	}
	if !isValidCAHash(caHash) {
		return nil, errors.New("broker: invalid ca_generation_hash format")
	}

	key := caKey{profile: profileName, caHash: caHash}
	if existing, ok := b.cas[key]; ok && existing != nil {
		return existing, nil
	}

	caDir := b.paths.CADir(profileName, caHash)
	liveDomains := policy.ProfileDomains(liveProf)
	if len(liveDomains) > 0 && policy.CAGenerationHash(liveProf) == caHash {
		return proxy.LoadOrCreateProfileCA(caDir, profileName, liveDomains)
	}

	// Pinned generation differs from live profiles.yaml (e.g. domains changed while
	// broker was stopped). Read root.crt, verify its PermittedDNSDomains hash matches
	// the pinned caHash, and load via LoadOrCreateProfileCA.
	rootCrtPath := filepath.Join(caDir, "root.crt")
	rootPEM, err := store.ReadFileNoFollow(rootCrtPath, maxRootCertFileBytes)
	if err != nil {
		return nil, fmt.Errorf("broker: read pinned root.crt %q: %w", rootCrtPath, err)
	}
	block, _ := pem.Decode(rootPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("broker: invalid pinned root.crt PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("broker: parse pinned root.crt: %w", err)
	}

	domains := slices.Clone(cert.PermittedDNSDomains)
	slices.Sort(domains)
	if len(domains) == 0 || hashDomainList(domains) != caHash {
		return nil, errors.New("broker: pinned root.crt domains do not match ca_generation_hash")
	}
	return proxy.LoadOrCreateProfileCA(caDir, profileName, domains)
}

func (b *Broker) ensureProfileCA(profileName, caHash string, domains []string) (*proxy.ProfileCA, error) {
	if !isValidProfilePathSegment(profileName) {
		return nil, errors.New("broker: invalid profile name for CA path")
	}
	if !isValidCAHash(caHash) {
		return nil, errors.New("broker: invalid ca_generation_hash format")
	}

	key := caKey{profile: profileName, caHash: caHash}
	b.mu.RLock()
	if existing, ok := b.cas[key]; ok && existing != nil {
		b.mu.RUnlock()
		return existing, nil
	}
	b.mu.RUnlock()

	caDir := b.paths.CADir(profileName, caHash)
	ca, err := proxy.LoadOrCreateProfileCA(caDir, profileName, domains)
	if err != nil {
		return nil, err
	}

	b.mu.Lock()
	if existing, ok := b.cas[key]; ok && existing != nil {
		b.mu.Unlock()
		return existing, nil
	}
	b.cas[key] = ca
	b.mu.Unlock()
	return ca, nil
}

func (b *Broker) buildHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", b.handleHealth)
	mux.HandleFunc("GET /sessions", b.handleListSessions)
	mux.HandleFunc("POST /sessions/prepare", b.handlePrepare)
	mux.HandleFunc("POST /sessions/attach", b.handleAttach)
	mux.HandleFunc("POST /sessions/unattach", b.handleUnattach)
	mux.HandleFunc("POST /sessions/detach", b.handleDetach)
	mux.HandleFunc("POST /sessions/remove", b.handleRemove)
	mux.HandleFunc("POST /reload", b.handleReload)
	return mux
}

func (b *Broker) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSONResponse(w, http.StatusOK, HealthResponse{
		ProtoVersion: ProtoVersion,
		OK:           true,
		BrokerPubKey: b.brokerPubStr,
	})
}

func (b *Broker) handleListSessions(w http.ResponseWriter, _ *http.Request) {
	b.mu.RLock()
	wsIDs := make([]string, 0, len(b.sessions.Sessions))
	for wsID := range b.sessions.Sessions {
		wsIDs = append(wsIDs, wsID)
	}
	slices.Sort(wsIDs)

	list := make([]store.SessionRecord, 0, len(wsIDs))
	for _, wsID := range wsIDs {
		rec := b.sessions.Sessions[wsID]
		rec.PlaceholderHashes = maps.Clone(rec.PlaceholderHashes)
		rec.EffectivePolicy = cloneEffectivePolicy(rec.EffectivePolicy)
		list = append(list, rec)
	}
	b.mu.RUnlock()

	writeJSONResponse(w, http.StatusOK, SessionsResponse{
		ProtoVersion: ProtoVersion,
		Sessions:     list,
	})
}

func (b *Broker) handlePrepare(w http.ResponseWriter, r *http.Request) {
	var req PrepareRequest
	if err := decodeControlJSON(r.Body, &req); err != nil {
		writePrepareError(w, http.StatusBadRequest, "invalid prepare request")
		return
	}
	if req.ProtoVersion != ProtoVersion {
		writePrepareError(w, http.StatusBadRequest, fmt.Sprintf("unsupported proto_version %d", req.ProtoVersion))
		return
	}
	if err := store.ValidateWSID(req.WSID); err != nil {
		writePrepareError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.ExistingNetworkCut && !req.ExistingDetached {
		writePrepareError(w, http.StatusBadRequest, "existing_network_cut requires existing_detached")
		return
	}

	wsMu := b.wsLock(req.WSID)
	wsMu.Lock()
	defer wsMu.Unlock()

	for attempt := 0; attempt < maxPrepareReloadRetries; attempt++ {
		b.mu.Lock()
		startGen := b.reloadGen
		existing, hasExisting := b.sessions.Sessions[req.WSID]
		detached := existing.Detached || req.ExistingDetached || existing.NetworkCut || req.ExistingNetworkCut
		networkCut := existing.NetworkCut || req.ExistingNetworkCut
		if networkCut {
			detached = true
		}

		if hasExisting && req.Profile != "" && existing.Profile != "" && req.Profile != existing.Profile {
			b.mu.Unlock()
			writePrepareError(w, http.StatusBadRequest, "cannot change profile of an existing workspace")
			return
		}

		profName := req.Profile
		if profName == "" && hasExisting {
			profName = existing.Profile
		}
		if profName == "" {
			profName = b.profiles.DefaultProfile
		}

		target := req.Target
		if target == "" && hasExisting {
			target = existing.Target
		}
		if target == "" {
			target = "local"
		}

		prof, profFound := b.profiles.Profiles[profName]
		if !profFound && !detached {
			b.mu.Unlock()
			writePrepareError(w, http.StatusNotFound, fmt.Sprintf("profile %q not found", profName))
			return
		}

		if detached {
			rec := existing
			rec.WSID = req.WSID
			if rec.Target == "" {
				rec.Target = target
			}
			if rec.Profile == "" {
				rec.Profile = profName
			}
			rec.Detached = true
			rec.NetworkCut = networkCut
			rec.PlaceholderHashes = nil
			rec.WorkerPubKey = ""
			b.sessions.Sessions[req.WSID] = rec
			if err := store.SaveSessions(b.paths.SessionsPath(), b.sessions); err != nil {
				b.mu.Unlock()
				writePrepareError(w, http.StatusInternalServerError, "failed to persist detached session state")
				return
			}
			b.mu.Unlock()

			b.uplinkMgr.DetachWorkspace(req.WSID)

			var mitmDomains []string
			if profFound {
				mitmDomains = policy.ProfileDomains(prof)
			}
			writeJSONResponse(w, http.StatusOK, PrepareResponse{
				ProtoVersion:    ProtoVersion,
				WSID:            req.WSID,
				Profile:         rec.Profile,
				BrokerPubKey:    b.brokerPubStr,
				MITMDomains:     mitmDomains,
				EffectivePolicy: cloneEffectivePolicy(rec.EffectivePolicy),
				Detached:        true,
				NetworkCut:      networkCut,
			})
			return
		}

		// Non-detached workspace: compute narrowed effective policy.
		var effPolicy policy.EffectivePolicy
		var err error
		if !hasExisting {
			effPolicy, err = policy.MergeEffectivePolicy(prof.Policy, req.CLIAllowRepos, req.CLIAllowPush)
			if err != nil {
				b.mu.Unlock()
				writePrepareError(w, http.StatusBadRequest, err.Error())
				return
			}
		} else {
			base := policy.IntersectEffectivePolicies(existing.EffectivePolicy, prof.Policy)
			if len(req.CLIAllowRepos) > 0 || len(req.CLIAllowPush) > 0 {
				baseRepoPolicy := policy.RepoPolicy{
					AllowedRepos:   base.AllowedRepos,
					AllowPushRefs:  base.AllowPushRefs,
					DenyPushRefs:   base.DenyPushRefs,
					DenyDeleteRefs: base.DenyDeleteRefs,
				}
				effPolicy, err = policy.MergeEffectivePolicy(baseRepoPolicy, req.CLIAllowRepos, req.CLIAllowPush)
				if err != nil {
					b.mu.Unlock()
					writePrepareError(w, http.StatusBadRequest, err.Error())
					return
				}
			} else {
				effPolicy = base
			}
		}

		// Copy profile snapshot so external signing_key_cmd and CA I/O happen outside b.mu.
		profCopy := cloneProfile(prof)
		b.mu.Unlock()

		var signingPubKey string
		if profCopy.Git.SignCommits {
			signingPubKey, err = b.signer.DeriveSigningPubKey(r.Context(), profCopy.Git)
			if err != nil {
				writePrepareError(w, http.StatusBadGateway, err.Error())
				return
			}
		}

		domains := policy.ProfileDomains(profCopy)
		var (
			caHash       string
			profileCACRT string
		)
		if len(domains) > 0 {
			caHash = policy.CAGenerationHash(profCopy)
			ca, err := b.ensureProfileCA(profName, caHash, domains)
			if err != nil {
				writePrepareError(w, http.StatusInternalServerError, fmt.Sprintf("failed to load profile CA: %v", err))
				return
			}
			profileCACRT = string(ca.RootCertPEM())
		}

		placeholderHashes := make(map[string]string, len(domains))
		bootHosts := make([]store.BootHostEntry, 0, len(domains))
		for _, host := range domains {
			hc := profCopy.Hosts[host]
			ph, phHash, err := mintPlaceholder(req.WSID, hc.Slot)
			if err != nil {
				writePrepareError(w, http.StatusInternalServerError, "failed to mint placeholder")
				return
			}
			placeholderHashes[hc.Slot] = phHash
			bootHosts = append(bootHosts, store.BootHostEntry{
				Host:          host,
				Slot:          hc.Slot,
				BasicUsername: hc.BasicUsername,
				GHHost:        hc.Inject.GHHost,
				GHUser:        hc.Inject.GHUser,
				NPMRCRegistry: hc.Inject.NPMRCRegistry,
				Placeholder:   ph,
			})
		}

		envLines := BuildBrokerEnvLines(profCopy, bootHosts, signingPubKey)
		gitInfo := store.BootGitInfo{
			Name:          profCopy.Git.Name,
			Email:         profCopy.Git.Email,
			SignCommits:   profCopy.Git.SignCommits,
			SigningPubKey: signingPubKey,
		}

		// Re-acquire b.mu and verify neither /reload nor session deletion/detach occurred.
		b.mu.Lock()
		curExisting, curHas := b.sessions.Sessions[req.WSID]
		if curExisting.Detached || curExisting.NetworkCut {
			det := true
			nc := curExisting.NetworkCut
			eff := cloneEffectivePolicy(curExisting.EffectivePolicy)
			b.mu.Unlock()
			writeJSONResponse(w, http.StatusOK, PrepareResponse{
				ProtoVersion:    ProtoVersion,
				WSID:            req.WSID,
				Profile:         profName,
				BrokerPubKey:    b.brokerPubStr,
				MITMDomains:     domains,
				EffectivePolicy: eff,
				Detached:        det,
				NetworkCut:      nc,
			})
			return
		}
		if b.reloadGen != startGen || curHas != hasExisting {
			b.mu.Unlock()
			continue
		}

		b.sessions.Sessions[req.WSID] = store.SessionRecord{
			WSID:              req.WSID,
			Target:            target,
			Profile:           profName,
			CAGenerationHash:  caHash,
			WorkerPubKey:      "",
			PlaceholderHashes: placeholderHashes,
			EffectivePolicy:   cloneEffectivePolicy(effPolicy),
			Detached:          false,
			NetworkCut:        false,
		}
		if err := store.SaveSessions(b.paths.SessionsPath(), b.sessions); err != nil {
			b.mu.Unlock()
			writePrepareError(w, http.StatusInternalServerError, "failed to persist session")
			return
		}
		b.mu.Unlock()

		// Stop any stale uplink runner from a prior run; /sessions/attach will re-attach
		// with the newly bootstrapped worker's ephemeral Ed25519 keypair.
		b.uplinkMgr.DetachWorkspace(req.WSID)

		writeJSONResponse(w, http.StatusOK, PrepareResponse{
			ProtoVersion:     ProtoVersion,
			WSID:             req.WSID,
			Profile:          profName,
			BrokerPubKey:     b.brokerPubStr,
			ProfileCACRT:     profileCACRT,
			CAGenerationHash: caHash,
			MITMDomains:      domains,
			Git:              gitInfo,
			Hosts:            bootHosts,
			EnvLines:         envLines,
			EffectivePolicy:  effPolicy,
			Detached:         false,
			NetworkCut:       false,
		})
		return
	}

	writePrepareError(w, http.StatusConflict, "concurrent configuration reload during prepare; retry")
}

func (b *Broker) handleAttach(w http.ResponseWriter, r *http.Request) {
	var req AttachRequest
	if err := decodeControlJSON(r.Body, &req); err != nil {
		writeJSONResponse(w, http.StatusBadRequest, AttachResponse{
			ProtoVersion: ProtoVersion,
			OK:           false,
			Error:        "invalid attach request",
		})
		return
	}
	if req.ProtoVersion != ProtoVersion {
		writeJSONResponse(w, http.StatusBadRequest, AttachResponse{
			ProtoVersion: ProtoVersion,
			OK:           false,
			Error:        fmt.Sprintf("unsupported proto_version %d", req.ProtoVersion),
		})
		return
	}
	if err := store.ValidateWSID(req.WSID); err != nil {
		writeJSONResponse(w, http.StatusBadRequest, AttachResponse{
			ProtoVersion: ProtoVersion,
			OK:           false,
			Error:        err.Error(),
		})
		return
	}

	workerPub, err := l3net.ParseEd25519PubKey(req.WorkerPubKey)
	if err != nil {
		writeJSONResponse(w, http.StatusBadRequest, AttachResponse{
			ProtoVersion: ProtoVersion,
			OK:           false,
			Error:        "invalid worker_pubkey",
		})
		return
	}

	wsMu := b.wsLock(req.WSID)
	wsMu.Lock()
	defer wsMu.Unlock()

	b.mu.Lock()
	sess, ok := b.sessions.Sessions[req.WSID]
	if !ok {
		b.mu.Unlock()
		writeJSONResponse(w, http.StatusNotFound, AttachResponse{
			ProtoVersion: ProtoVersion,
			OK:           false,
			Error:        "session not found",
		})
		return
	}
	if sess.Detached || sess.NetworkCut {
		b.mu.Unlock()
		writeJSONResponse(w, http.StatusConflict, AttachResponse{
			ProtoVersion: ProtoVersion,
			OK:           false,
			Error:        "session is detached",
		})
		return
	}

	sess.WorkerPubKey = req.WorkerPubKey
	if req.Target != "" {
		sess.Target = req.Target
	}
	if sess.Target == "" {
		sess.Target = "local"
	}
	b.sessions.Sessions[req.WSID] = sess
	if err := store.SaveSessions(b.paths.SessionsPath(), b.sessions); err != nil {
		b.mu.Unlock()
		writeJSONResponse(w, http.StatusInternalServerError, AttachResponse{
			ProtoVersion: ProtoVersion,
			OK:           false,
			Error:        "failed to persist session",
		})
		return
	}
	target := sess.Target
	b.mu.Unlock()

	if err := b.uplinkMgr.AttachWorkspace(req.WSID, target, req.RuntimeDir, workerPub); err != nil {
		writeJSONResponse(w, http.StatusInternalServerError, AttachResponse{
			ProtoVersion: ProtoVersion,
			OK:           false,
			Error:        err.Error(),
		})
		return
	}

	writeJSONResponse(w, http.StatusOK, AttachResponse{
		ProtoVersion: ProtoVersion,
		OK:           true,
	})
}

func (b *Broker) handleUnattach(w http.ResponseWriter, r *http.Request) {
	var req UnattachRequest
	if err := decodeControlJSON(r.Body, &req); err != nil {
		writeJSONResponse(w, http.StatusBadRequest, StatusResponse{
			ProtoVersion: ProtoVersion,
			OK:           false,
			Error:        "invalid unattach request",
		})
		return
	}
	if req.ProtoVersion != ProtoVersion {
		writeJSONResponse(w, http.StatusBadRequest, StatusResponse{
			ProtoVersion: ProtoVersion,
			OK:           false,
			Error:        fmt.Sprintf("unsupported proto_version %d", req.ProtoVersion),
		})
		return
	}
	if err := store.ValidateWSID(req.WSID); err != nil {
		writeJSONResponse(w, http.StatusBadRequest, StatusResponse{
			ProtoVersion: ProtoVersion,
			OK:           false,
			Error:        err.Error(),
		})
		return
	}

	wsMu := b.wsLock(req.WSID)
	wsMu.Lock()
	defer wsMu.Unlock()

	b.mu.Lock()
	sess, ok := b.sessions.Sessions[req.WSID]
	if !ok {
		b.mu.Unlock()
		writeJSONResponse(w, http.StatusNotFound, StatusResponse{
			ProtoVersion: ProtoVersion,
			OK:           false,
			Error:        "session not found",
		})
		return
	}

	if sess.WorkerPubKey != "" || len(sess.PlaceholderHashes) > 0 {
		sess.WorkerPubKey = ""
		sess.PlaceholderHashes = nil
		b.sessions.Sessions[req.WSID] = sess
		if err := store.SaveSessions(b.paths.SessionsPath(), b.sessions); err != nil {
			b.mu.Unlock()
			writeJSONResponse(w, http.StatusInternalServerError, StatusResponse{
				ProtoVersion: ProtoVersion,
				OK:           false,
				Error:        "failed to persist unattached session state",
			})
			return
		}
	}
	b.mu.Unlock()

	// Stop any active uplink or SSH bridge watchdog without setting Detached or NetworkCut.
	b.uplinkMgr.DetachWorkspace(req.WSID)

	writeJSONResponse(w, http.StatusOK, StatusResponse{
		ProtoVersion: ProtoVersion,
		OK:           true,
	})
}

func (b *Broker) handleDetach(w http.ResponseWriter, r *http.Request) {
	var req DetachRequest
	if err := decodeControlJSON(r.Body, &req); err != nil {
		writeJSONResponse(w, http.StatusBadRequest, DetachResponse{
			ProtoVersion: ProtoVersion,
			OK:           false,
			Error:        "invalid detach request",
		})
		return
	}
	if req.ProtoVersion != ProtoVersion {
		writeJSONResponse(w, http.StatusBadRequest, DetachResponse{
			ProtoVersion: ProtoVersion,
			OK:           false,
			Error:        fmt.Sprintf("unsupported proto_version %d", req.ProtoVersion),
		})
		return
	}
	if err := store.ValidateWSID(req.WSID); err != nil {
		writeJSONResponse(w, http.StatusBadRequest, DetachResponse{
			ProtoVersion: ProtoVersion,
			OK:           false,
			Error:        err.Error(),
		})
		return
	}

	wsMu := b.wsLock(req.WSID)
	wsMu.Lock()
	defer wsMu.Unlock()

	b.mu.Lock()
	sess := b.sessions.Sessions[req.WSID]
	sess.WSID = req.WSID
	sess.Detached = true
	sess.NetworkCut = sess.NetworkCut || req.CutNetwork
	sess.PlaceholderHashes = nil
	sess.WorkerPubKey = ""
	b.sessions.Sessions[req.WSID] = sess
	if err := store.SaveSessions(b.paths.SessionsPath(), b.sessions); err != nil {
		b.mu.Unlock()
		writeJSONResponse(w, http.StatusInternalServerError, DetachResponse{
			ProtoVersion: ProtoVersion,
			OK:           false,
			Error:        "failed to persist detached state",
		})
		return
	}
	profName := sess.Profile
	detached := sess.Detached
	networkCut := sess.NetworkCut
	b.mu.Unlock()

	// Immediately tear down active yamux session, streams, and bridge process.
	b.uplinkMgr.DetachWorkspace(req.WSID)

	b.auditSink.Record(store.AuditEntry{
		TS:       b.nowFunc().UTC().Format(time.RFC3339Nano),
		WSID:     req.WSID,
		Event:    "session_detach",
		Profile:  profName,
		Decision: "detach",
		Detail:   fmt.Sprintf("network_cut=%t", networkCut),
	})

	writeJSONResponse(w, http.StatusOK, DetachResponse{
		ProtoVersion: ProtoVersion,
		OK:           true,
		Detached:     detached,
		NetworkCut:   networkCut,
	})
}

func (b *Broker) handleRemove(w http.ResponseWriter, r *http.Request) {
	var req RemoveRequest
	if err := decodeControlJSON(r.Body, &req); err != nil {
		writeJSONResponse(w, http.StatusBadRequest, StatusResponse{
			ProtoVersion: ProtoVersion,
			OK:           false,
			Error:        "invalid remove request",
		})
		return
	}
	if req.ProtoVersion != ProtoVersion {
		writeJSONResponse(w, http.StatusBadRequest, StatusResponse{
			ProtoVersion: ProtoVersion,
			OK:           false,
			Error:        fmt.Sprintf("unsupported proto_version %d", req.ProtoVersion),
		})
		return
	}
	if err := store.ValidateWSID(req.WSID); err != nil {
		writeJSONResponse(w, http.StatusBadRequest, StatusResponse{
			ProtoVersion: ProtoVersion,
			OK:           false,
			Error:        err.Error(),
		})
		return
	}

	wsMu := b.wsLock(req.WSID)
	wsMu.Lock()
	defer wsMu.Unlock()

	// Delete session from broker state BEFORE tearing down the uplink so
	// live streams fail closed immediately and cannot race with removal.
	b.mu.Lock()
	delete(b.sessions.Sessions, req.WSID)
	saveErr := store.SaveSessions(b.paths.SessionsPath(), b.sessions)
	b.mu.Unlock()

	b.uplinkMgr.DetachWorkspace(req.WSID)

	if saveErr != nil {
		writeJSONResponse(w, http.StatusInternalServerError, StatusResponse{
			ProtoVersion: ProtoVersion,
			OK:           false,
			Error:        "failed to persist session removal",
		})
		return
	}

	writeJSONResponse(w, http.StatusOK, StatusResponse{
		ProtoVersion: ProtoVersion,
		OK:           true,
	})
}

func (b *Broker) handleReload(w http.ResponseWriter, r *http.Request) {
	// Allow empty body or optional {"proto_version":1}.
	bodyBytes, err := io.ReadAll(io.LimitReader(r.Body, maxControlReqBodyBytes+1))
	if err != nil || len(bodyBytes) > maxControlReqBodyBytes {
		writeJSONResponse(w, http.StatusBadRequest, StatusResponse{
			ProtoVersion: ProtoVersion,
			OK:           false,
			Error:        "invalid reload request body",
		})
		return
	}
	if len(strings.TrimSpace(string(bodyBytes))) > 0 {
		var req struct {
			ProtoVersion int `json:"proto_version"`
		}
		if err := decodeStrictJSON(bodyBytes, &req); err != nil || req.ProtoVersion != ProtoVersion {
			writeJSONResponse(w, http.StatusBadRequest, StatusResponse{
				ProtoVersion: ProtoVersion,
				OK:           false,
				Error:        "invalid reload request",
			})
			return
		}
	}

	newProfiles, err := loadOptionalProfiles(b.profilesPath)
	if err != nil {
		writeJSONResponse(w, http.StatusBadRequest, StatusResponse{
			ProtoVersion: ProtoVersion,
			OK:           false,
			Error:        err.Error(),
		})
		return
	}
	newTargets, err := loadOptionalTargets(b.targetsPath)
	if err != nil {
		writeJSONResponse(w, http.StatusBadRequest, StatusResponse{
			ProtoVersion: ProtoVersion,
			OK:           false,
			Error:        err.Error(),
		})
		return
	}

	b.mu.Lock()
	b.profiles = newProfiles
	b.targets = newTargets
	b.reloadGen++

	// Re-intersect live policy onto active sessions while strictly preserving
	// each running session's pinned ca_generation_hash and loaded CA instance.
	for wsID, sess := range b.sessions.Sessions {
		if sess.Detached || sess.NetworkCut {
			continue
		}
		if prof, ok := newProfiles.Profiles[sess.Profile]; ok {
			sess.EffectivePolicy = policy.IntersectEffectivePolicies(sess.EffectivePolicy, prof.Policy)
		} else {
			sess.EffectivePolicy = policy.EffectivePolicy{DenyDeleteRefs: true}
		}
		b.sessions.Sessions[wsID] = sess
	}
	saveErr := store.SaveSessions(b.paths.SessionsPath(), b.sessions)
	b.mu.Unlock()

	if b.creds != nil {
		b.creds.InvalidateAll()
	}

	if saveErr != nil {
		writeJSONResponse(w, http.StatusInternalServerError, StatusResponse{
			ProtoVersion: ProtoVersion,
			OK:           false,
			Error:        "failed to persist reloaded sessions",
		})
		return
	}

	writeJSONResponse(w, http.StatusOK, StatusResponse{
		ProtoVersion: ProtoVersion,
		OK:           true,
	})
}

func (b *Broker) allowBroadOAuthForProfile(profileName string) bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.profiles == nil {
		return false
	}
	prof, ok := b.profiles.Profiles[profileName]
	if !ok {
		return false
	}
	return prof.Policy.AllowBroadOAuth
}

func (b *Broker) isSessionActive(wsID string) bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	sess, ok := b.sessions.Sessions[wsID]
	return ok && !sess.Detached && !sess.NetworkCut
}

func (b *Broker) sessionContextForWS(wsID string) *proxy.SessionContext {
	b.mu.RLock()
	defer b.mu.RUnlock()

	sess, ok := b.sessions.Sessions[wsID]
	if !ok || sess.Detached || sess.NetworkCut {
		return nil
	}
	prof, ok := b.profiles.Profiles[sess.Profile]
	if !ok {
		return nil
	}
	ca := b.cas[caKey{profile: sess.Profile, caHash: sess.CAGenerationHash}]
	if ca == nil {
		return nil
	}

	return &proxy.SessionContext{
		WSID:              sess.WSID,
		Profile:           sess.Profile,
		EffectivePolicy:   cloneEffectivePolicy(sess.EffectivePolicy),
		Hosts:             maps.Clone(prof.Hosts),
		PlaceholderHashes: maps.Clone(sess.PlaceholderHashes),
		CA:                ca,
		ResolveLive: func() *proxy.SessionContext {
			return b.sessionContextForWS(wsID)
		},
	}
}

func (b *Broker) signProfileForWS(wsID string) (string, policy.Profile, bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	sess, ok := b.sessions.Sessions[wsID]
	if !ok || sess.Detached || sess.NetworkCut {
		return "", policy.Profile{}, false
	}
	prof, ok := b.profiles.Profiles[sess.Profile]
	if !ok {
		return "", policy.Profile{}, false
	}
	return sess.Profile, cloneProfile(prof), true
}

func (b *Broker) workspaceProfileName(wsID string) string {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if sess, ok := b.sessions.Sessions[wsID]; ok {
		return sess.Profile
	}
	return ""
}

func (b *Broker) targetConfigForName(target string) (policy.TargetConfig, bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.targets == nil || b.targets.Targets == nil {
		return policy.TargetConfig{}, false
	}
	tc, ok := b.targets.Targets[target]
	return tc, ok
}

func loadOrCreateBrokerKeypair(keyPath, pubPath string) (ed25519.PublicKey, ed25519.PrivateKey, string, error) {
	keyData, err := store.ReadFileNoFollow(keyPath, maxBrokerKeyFileBytes)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, nil, "", fmt.Errorf("broker: read uplink broker key %q: %w", keyPath, err)
		}

		pub, priv, genErr := ed25519.GenerateKey(rand.Reader)
		if genErr != nil {
			return nil, nil, "", fmt.Errorf("broker: generate ed25519 keypair: %w", genErr)
		}
		pkcs8, marshalErr := x509.MarshalPKCS8PrivateKey(priv)
		if marshalErr != nil {
			return nil, nil, "", fmt.Errorf("broker: marshal ed25519 private key: %w", marshalErr)
		}
		keyPEM := pem.EncodeToMemory(&pem.Block{
			Type:  "PRIVATE KEY",
			Bytes: pkcs8,
		})
		pubStr := l3net.FormatEd25519PubKey(pub)

		if err := store.WriteFileAtomic(keyPath, keyPEM, 0o600); err != nil {
			return nil, nil, "", fmt.Errorf("broker: persist uplink broker key: %w", err)
		}
		if err := store.WriteFileAtomic(pubPath, []byte(pubStr+"\n"), 0o600); err != nil {
			return nil, nil, "", fmt.Errorf("broker: persist uplink broker pub: %w", err)
		}
		return pub, priv, pubStr, nil
	}

	block, _ := pem.Decode(keyData)
	if block == nil {
		return nil, nil, "", fmt.Errorf("broker: invalid PEM in %q", keyPath)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, nil, "", fmt.Errorf("broker: parse private key %q: %w", keyPath, err)
	}
	priv, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, nil, "", fmt.Errorf("broker: key %q is not an Ed25519 private key", keyPath)
	}
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		return nil, nil, "", errors.New("broker: failed to derive Ed25519 public key")
	}
	pubStr := l3net.FormatEd25519PubKey(pub)

	pubData, pubErr := store.ReadFileNoFollow(pubPath, maxBrokerPubFileBytes)
	if pubErr != nil {
		if errors.Is(pubErr, os.ErrNotExist) {
			if err := store.WriteFileAtomic(pubPath, []byte(pubStr+"\n"), 0o600); err != nil {
				return nil, nil, "", fmt.Errorf("broker: persist uplink broker pub: %w", err)
			}
		} else {
			return nil, nil, "", fmt.Errorf("broker: read uplink broker pub %q: %w", pubPath, pubErr)
		}
	} else if strings.TrimSpace(string(pubData)) != pubStr {
		return nil, nil, "", fmt.Errorf("broker: %q does not match %q", pubPath, keyPath)
	}

	return pub, priv, pubStr, nil
}

func loadOptionalProfiles(path string) (*policy.ProfilesConfig, error) {
	cfg, err := policy.LoadProfiles(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &policy.ProfilesConfig{Profiles: make(map[string]policy.Profile)}, nil
		}
		return nil, err
	}
	return cfg, nil
}

func loadOptionalTargets(path string) (*policy.TargetsConfig, error) {
	cfg, err := policy.LoadTargets(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return &policy.TargetsConfig{Targets: make(map[string]policy.TargetConfig)}, nil
		}
		return nil, err
	}
	return cfg, nil
}

func mintPlaceholder(wsID, slot string) (placeholder string, sha256Hash string, err error) {
	var rnd [placeholderRandBytes]byte
	if _, err := io.ReadFull(rand.Reader, rnd[:]); err != nil {
		return "", "", err
	}
	ph := fmt.Sprintf("cohotfs_ph_%s_%s_%s", wsID, slot, hex.EncodeToString(rnd[:]))
	sum := sha256.Sum256([]byte(ph))
	return ph, "sha256:" + hex.EncodeToString(sum[:]), nil
}

func hashDomainList(sortedDomains []string) string {
	sum := sha256.Sum256([]byte(strings.Join(sortedDomains, "\n")))
	return hex.EncodeToString(sum[:4])
}

func isValidCAHash(s string) bool {
	if len(s) != 8 {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if !((b >= '0' && b <= '9') || (b >= 'a' && b <= 'f')) {
			return false
		}
	}
	return true
}

func isValidProfilePathSegment(s string) bool {
	return policy.ValidateSafeName(s) == nil
}

func cloneEffectivePolicy(in policy.EffectivePolicy) policy.EffectivePolicy {
	return policy.EffectivePolicy{
		AllowedRepos:   slices.Clone(in.AllowedRepos),
		AllowPushRefs:  slices.Clone(in.AllowPushRefs),
		DenyPushRefs:   slices.Clone(in.DenyPushRefs),
		DenyDeleteRefs: in.DenyDeleteRefs,
	}
}

func cloneProfile(in policy.Profile) policy.Profile {
	out := in
	out.Git.SigningKeyCmd = slices.Clone(in.Git.SigningKeyCmd)
	out.Policy.AllowedRepos = slices.Clone(in.Policy.AllowedRepos)
	out.Policy.AllowPushRefs = slices.Clone(in.Policy.AllowPushRefs)
	out.Policy.DenyPushRefs = slices.Clone(in.Policy.DenyPushRefs)
	if in.Hosts != nil {
		out.Hosts = make(map[string]policy.HostConfig, len(in.Hosts))
		for k, hc := range in.Hosts {
			hcCopy := hc
			hcCopy.AcceptSchemes = slices.Clone(hc.AcceptSchemes)
			hcCopy.CredentialCmd = slices.Clone(hc.CredentialCmd)
			if hc.APIPolicy != nil {
				apCopy := *hc.APIPolicy
				apCopy.Allow = slices.Clone(hc.APIPolicy.Allow)
				hcCopy.APIPolicy = &apCopy
			}
			out.Hosts[k] = hcCopy
		}
	}
	return out
}

func decodeControlJSON(body io.Reader, dst any) error {
	data, err := io.ReadAll(io.LimitReader(body, maxControlReqBodyBytes+1))
	if err != nil {
		return err
	}
	if len(data) == 0 || len(data) > maxControlReqBodyBytes {
		return errors.New("broker: invalid control JSON body size")
	}
	return decodeStrictJSON(data, dst)
}

func writeJSONResponse(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writePrepareError(w http.ResponseWriter, status int, msg string) {
	writeJSONResponse(w, status, PrepareResponse{
		ProtoVersion: ProtoVersion,
		Error:        msg,
	})
}
