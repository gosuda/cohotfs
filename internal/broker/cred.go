package broker

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/gosuda/cohotfs/internal/policy"
	"github.com/gosuda/cohotfs/internal/proxy"
	"golang.org/x/sync/singleflight"
)

const (
	defaultCredCmdTimeout       = 10 * time.Second
	defaultCredCacheTTL         = 60 * time.Second
	defaultUnauthorizedCooldown = 10 * time.Second
	defaultGitHubProbeURL       = "https://api.github.com/"
	defaultGitHubProbeUserAgent = "cohotfs-broker/2"
	maxCredOutputBytes          = 16 << 10
	minCredTokenBytes           = 16
	maxGitHubProbeDrainBytes    = 4 << 10
)

var dangerousGitHubOAuthScopes = map[string]struct{}{
	"workflow":         {},
	"admin:public_key": {},
	"delete_repo":      {},
}

// CredManagerOptions configures a CredManager.
type CredManagerOptions struct {
	GitHubProbeURL       string
	HTTPClient           *http.Client
	AllowBroadOAuth      func(profile string) bool
	CmdTimeout           time.Duration
	UnauthorizedCooldown time.Duration
	NowFunc              func() time.Time
}

type credCacheKey struct {
	profile string
	slot    string
}

type credHostKey struct {
	profile string
	host    string
}

type credCacheEntry struct {
	token          string
	fetchedAt      time.Time
	expiresAt      time.Time
	stale          bool
	broadOAuth     bool
	githubProbed   bool
	cmdFingerprint string
}

type credLoadResult struct {
	token      string
	broadOAuth bool
}

// CredManager resolves upstream credentials by directly executing configured
// credential_cmd commands (never via a shell), coalescing concurrent lookups
// per (profile, slot) with singleflight, caching in RAM only, and proactively
// probing GitHub tokens for dangerous OAuth scopes before caching.
type CredManager struct {
	githubProbeURL       string
	httpClient           *http.Client
	allowBroadOAuth      func(profile string) bool
	cmdTimeout           time.Duration
	unauthorizedCooldown time.Duration
	nowFunc              func() time.Time

	sf singleflight.Group

	mu         sync.Mutex
	gen        uint64
	cache      map[credCacheKey]*credCacheEntry
	hostToSlot map[credHostKey]string
}

var _ proxy.CredentialResolver = (*CredManager)(nil)

// NewCredManager constructs a CredManager with safe defaults.
func NewCredManager(opts CredManagerOptions) *CredManager {
	probeURL := strings.TrimSpace(opts.GitHubProbeURL)
	if probeURL == "" {
		probeURL = defaultGitHubProbeURL
	}
	cmdTimeout := opts.CmdTimeout
	if cmdTimeout <= 0 {
		cmdTimeout = defaultCredCmdTimeout
	}
	cooldown := opts.UnauthorizedCooldown
	if cooldown <= 0 {
		cooldown = defaultUnauthorizedCooldown
	}
	nowFn := opts.NowFunc
	if nowFn == nil {
		nowFn = time.Now
	}

	var client *http.Client
	if opts.HTTPClient != nil {
		cp := *opts.HTTPClient
		if cp.Timeout <= 0 {
			cp.Timeout = cmdTimeout
		}
		cp.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
		client = &cp
	} else {
		client = &http.Client{
			Timeout: cmdTimeout,
			Transport: &http.Transport{
				Proxy:       nil,
				DialContext: proxy.NewSSRFCheckedDialContext(false, cmdTimeout),
				TLSClientConfig: &tls.Config{
					MinVersion: tls.VersionTLS12,
				},
			},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}

	return &CredManager{
		githubProbeURL:       probeURL,
		httpClient:           client,
		allowBroadOAuth:      opts.AllowBroadOAuth,
		cmdTimeout:           cmdTimeout,
		unauthorizedCooldown: cooldown,
		nowFunc:              nowFn,
		cache:                make(map[credCacheKey]*credCacheEntry),
		hostToSlot:           make(map[credHostKey]string),
	}
}

// InvalidateAll clears all cached credentials and increments the generation
// counter so in-flight singleflight loads started prior to reload are not
// stored into the post-reload cache.
func (m *CredManager) InvalidateAll() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.gen++
	clear(m.cache)
	clear(m.hostToSlot)
	m.mu.Unlock()
}

// Resolve retrieves the real credential for (profile, host, cfg), using the
// RAM-only cache when fresh or executing cfg.CredentialCmd via singleflight.
func (m *CredManager) Resolve(ctx context.Context, profile, host string, cfg policy.HostConfig) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if profile == "" || cfg.Slot == "" {
		return "", errors.New("broker: credential lookup requires non-empty profile and slot")
	}

	normHost := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	needGHProbe := isGitHubHost(normHost)
	cmdFP := credentialCmdFingerprint(cfg.CredentialCmd)
	cacheKey := credCacheKey{profile: profile, slot: cfg.Slot}
	hostKey := credHostKey{profile: profile, host: normHost}

	allowBroad := m.isBroadOAuthAllowed(profile)
	now := m.nowFunc()

	m.mu.Lock()
	if normHost != "" {
		m.hostToSlot[hostKey] = cfg.Slot
	}
	if entry, ok := m.cache[cacheKey]; ok {
		if entryMatches(entry, now, cmdFP, needGHProbe, allowBroad) {
			tok := entry.token
			m.mu.Unlock()
			return tok, nil
		}
	}
	m.mu.Unlock()

	sfKey := fmt.Sprintf("%s\x00%s\x00%t\x00%s", profile, cfg.Slot, needGHProbe, cmdFP)
	resCh := m.sf.DoChan(sfKey, func() (any, error) {
		return m.loadAndCache(profile, normHost, needGHProbe, cmdFP, cfg)
	})

	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case res := <-resCh:
		if res.Err != nil {
			return "", res.Err
		}
		lr, ok := res.Val.(credLoadResult)
		if !ok || lr.token == "" {
			return "", errors.New("broker: empty credential resolved")
		}
		// Re-check allow_broad_oauth after singleflight completes in case
		// policy was narrowed via POST /reload while the lookup was in-flight.
		if lr.broadOAuth && !m.isBroadOAuthAllowed(profile) {
			return "", errors.New("broker: github token rejected after allow_broad_oauth was disabled")
		}
		return lr.token, nil
	}
}

// NotifyUnauthorized marks the cached credential for (profile, host) stale so
// the next Resolve refreshes it, subject to a 10-second cooldown since the last
// successful fetch.
func (m *CredManager) NotifyUnauthorized(profile, host string) {
	if m == nil || profile == "" || host == "" {
		return
	}
	normHost := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	hostKey := credHostKey{profile: profile, host: normHost}
	now := m.nowFunc()

	m.mu.Lock()
	defer m.mu.Unlock()

	slot, ok := m.hostToSlot[hostKey]
	if !ok || slot == "" {
		return
	}
	entry, ok := m.cache[credCacheKey{profile: profile, slot: slot}]
	if !ok {
		return
	}
	if now.Sub(entry.fetchedAt) >= m.unauthorizedCooldown {
		entry.stale = true
	}
}

func (m *CredManager) loadAndCache(profile, normHost string, needGHProbe bool, cmdFP string, cfg policy.HostConfig) (credLoadResult, error) {
	cacheKey := credCacheKey{profile: profile, slot: cfg.Slot}
	allowBroad := m.isBroadOAuthAllowed(profile)
	now := m.nowFunc()

	// Re-check cache inside singleflight and capture generation before running cmd.
	m.mu.Lock()
	startGen := m.gen
	if entry, ok := m.cache[cacheKey]; ok {
		if entryMatches(entry, now, cmdFP, needGHProbe, allowBroad) {
			res := credLoadResult{
				token:      entry.token,
				broadOAuth: entry.broadOAuth,
			}
			m.mu.Unlock()
			return res, nil
		}
	}
	m.mu.Unlock()

	tok, err := m.execCredentialCmd(cfg.CredentialCmd)
	if err != nil {
		return credLoadResult{}, err
	}

	hasBroadScope := false
	if needGHProbe {
		broadDetected, err := m.probeGitHubToken(tok, allowBroad)
		if err != nil {
			return credLoadResult{}, err
		}
		hasBroadScope = broadDetected
	}

	// Re-verify allow_broad_oauth right before caching in case /reload narrowed it.
	if hasBroadScope && !m.isBroadOAuthAllowed(profile) {
		return credLoadResult{}, errors.New("broker: github token rejected after allow_broad_oauth was disabled")
	}

	ttl := cfg.CacheTTL
	if ttl <= 0 {
		ttl = defaultCredCacheTTL
	}
	fetchedAt := m.nowFunc()

	m.mu.Lock()
	if m.gen == startGen {
		m.cache[cacheKey] = &credCacheEntry{
			token:          tok,
			fetchedAt:      fetchedAt,
			expiresAt:      fetchedAt.Add(ttl),
			stale:          false,
			broadOAuth:     hasBroadScope,
			githubProbed:   needGHProbe,
			cmdFingerprint: cmdFP,
		}
		if normHost != "" {
			m.hostToSlot[credHostKey{profile: profile, host: normHost}] = cfg.Slot
		}
	}
	m.mu.Unlock()

	return credLoadResult{
		token:      tok,
		broadOAuth: hasBroadScope,
	}, nil
}

func entryMatches(entry *credCacheEntry, now time.Time, cmdFP string, needGHProbe, allowBroad bool) bool {
	if entry == nil || entry.stale || !now.Before(entry.expiresAt) {
		return false
	}
	if entry.cmdFingerprint != cmdFP {
		return false
	}
	if needGHProbe && !entry.githubProbed {
		return false
	}
	if entry.broadOAuth && !allowBroad {
		return false
	}
	return true
}

func (m *CredManager) execCredentialCmd(cmdArgs []string) (string, error) {
	if len(cmdArgs) == 0 || strings.TrimSpace(cmdArgs[0]) == "" {
		return "", errors.New("broker: empty credential_cmd")
	}

	cmdCtx, cancel := context.WithTimeout(context.Background(), m.cmdTimeout)
	defer cancel()

	// Execute command directly without invoking any shell, isolated in its own
	// process group so timeouts terminate grandchildren holding stdout.
	cmd := exec.CommandContext(cmdCtx, cmdArgs[0], cmdArgs[1:]...)
	configureIsolatedCmd(cmd)
	cmd.Stdin = nil
	cmd.Stderr = io.Discard

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return "", errors.New("broker: failed to attach credential command stdout")
	}
	if err := cmd.Start(); err != nil {
		return "", errors.New("broker: failed to start credential command")
	}

	raw, readErr := io.ReadAll(io.LimitReader(stdout, maxCredOutputBytes+1))
	if len(raw) > maxCredOutputBytes {
		cancel()
		_ = stdout.Close()
		_ = cmd.Wait()
		zeroBytes(raw)
		return "", errors.New("broker: credential command stdout exceeded 16 KiB limit")
	}
	waitErr := cmd.Wait()

	if readErr != nil {
		zeroBytes(raw)
		return "", errors.New("broker: failed to read credential command output")
	}
	if waitErr != nil {
		zeroBytes(raw)
		if errors.Is(cmdCtx.Err(), context.DeadlineExceeded) {
			return "", errors.New("broker: credential command timed out")
		}
		return "", errors.New("broker: credential command failed")
	}

	tok := strings.Trim(string(raw), "\r\n")
	zeroBytes(raw)

	if len(tok) < minCredTokenBytes {
		return "", errors.New("broker: credential shorter than 16 bytes")
	}
	for i := 0; i < len(tok); i++ {
		if tok[i] < 0x21 || tok[i] >= 0x7f {
			return "", errors.New("broker: credential contains forbidden whitespace, control, or non-ASCII byte")
		}
	}

	return tok, nil
}

func (m *CredManager) probeGitHubToken(token string, allowBroad bool) (bool, error) {
	probeCtx, cancel := context.WithTimeout(context.Background(), m.cmdTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(probeCtx, http.MethodHead, m.githubProbeURL, nil)
	if err != nil {
		return false, errors.New("broker: failed to construct github probe request")
	}
	req.Header.Set("User-Agent", defaultGitHubProbeUserAgent)
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := m.httpClient.Do(req)
	if err != nil {
		return false, errors.New("broker: github token probe failed")
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxGitHubProbeDrainBytes))
		_ = resp.Body.Close()
	}()

	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("broker: github token probe rejected with status %d", resp.StatusCode)
	}

	var dangerousFound []string
	for _, hdrVal := range resp.Header.Values("X-OAuth-Scopes") {
		for _, rawScope := range strings.Split(hdrVal, ",") {
			scope := strings.ToLower(strings.TrimSpace(rawScope))
			if scope == "" {
				continue
			}
			if _, dangerous := dangerousGitHubOAuthScopes[scope]; dangerous {
				dangerousFound = append(dangerousFound, scope)
			}
		}
	}

	if len(dangerousFound) > 0 {
		if !allowBroad {
			return false, fmt.Errorf("broker: github token contains forbidden OAuth scope(s): %s", strings.Join(dangerousFound, ", "))
		}
		return true, nil
	}

	return false, nil
}

func (m *CredManager) isBroadOAuthAllowed(profile string) bool {
	if m.allowBroadOAuth == nil {
		return false
	}
	return m.allowBroadOAuth(profile)
}

func isGitHubHost(normHost string) bool {
	return normHost == "github.com" || normHost == "api.github.com"
}

func credentialCmdFingerprint(args []string) string {
	h := sha256.New()
	var lenBE [4]byte
	for _, arg := range args {
		binary.BigEndian.PutUint32(lenBE[:], uint32(len(arg)))
		_, _ = h.Write(lenBE[:])
		_, _ = h.Write([]byte(arg))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
