package proxy

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/textproto"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/gosuda/cohotfs/internal/policy"
	"github.com/gosuda/cohotfs/internal/store"
	"golang.org/x/net/http2"
)

const (
	defaultTLSHandshakeTimeout     = 10 * time.Second
	defaultReadHeaderTimeout       = 10 * time.Second
	defaultUpstreamRespHdrTimeout  = 5 * time.Minute
	defaultUpstreamDialTimeout     = 10 * time.Second
	defaultMaxConcurrentStreams    = 32
	defaultMaxRequestHeaderBytes   = 64 << 10
	maxPrecheckAPIBodyBytes        = 1 << 20
	maxAuditPathBytes              = 512
	placeholderPrefix              = "cohotfs_ph_"
	gitUploadPackResultContentType = "application/x-git-upload-pack-result"
)

// ErrSSRFBlocked is returned when an upstream connection resolves exclusively
// to IP addresses blocked by the SSRF policy.
var ErrSSRFBlocked = errors.New("proxy: upstream destination IP blocked by SSRF policy")

var (
	errPlaceholderLeaked = errors.New("proxy: placeholder leaked in request")
	placeholderMatcher   = NewAhoCorasick(BuildSecretPatterns([]SecretSpec{{Value: placeholderPrefix}}))
)

// CredentialResolver retrieves real upstream credentials and receives
// invalidation signals on upstream HTTP 401 responses.
type CredentialResolver interface {
	Resolve(ctx context.Context, profile, host string, cfg policy.HostConfig) (string, error)
	NotifyUnauthorized(profile, host string)
}

// UsageLimiter enforces per-(profile, host) RPM and daily request caps.
type UsageLimiter interface {
	Allow(profile, host string, limits policy.LimitsConfig) (allowed bool, reason string)
}

// AuditSink receives non-secret proxy audit events.
type AuditSink interface {
	Record(entry store.AuditEntry)
}

// SessionContext holds the per-workspace broker policy, host config,
// placeholder hashes, and profile-generation CA used while serving a stream.
type SessionContext struct {
	WSID              string
	Profile           string
	EffectivePolicy   policy.EffectivePolicy
	Hosts             map[string]policy.HostConfig
	PlaceholderHashes map[string]string
	CA                *ProfileCA
	// ResolveLive, when non-nil, is invoked per HTTP request so live
	// keep-alive HTTP/1.1 and HTTP/2 streams immediately enforce narrowed
	// policies, host removals, and detaches after POST /reload or detach.
	ResolveLive func() *SessionContext
}

// ServerOption customizes MITMServer behavior (primarily for testing).
type ServerOption func(*MITMServer)

// WithUpstreamDialContext overrides the upstream network dialer.
func WithUpstreamDialContext(fn func(ctx context.Context, network, addr string) (net.Conn, error)) ServerOption {
	return func(s *MITMServer) {
		s.customDialContext = fn
	}
}

// WithUpstreamTLSConfig sets the base TLS configuration used for upstream
// HTTPS connections.
func WithUpstreamTLSConfig(cfg *tls.Config) ServerOption {
	return func(s *MITMServer) {
		if cfg != nil {
			s.customUpstreamTLS = cfg.Clone()
		}
	}
}

// WithUpstreamResponseHeaderTimeout overrides the upstream response header
// timeout (default 5 minutes).
func WithUpstreamResponseHeaderTimeout(d time.Duration) ServerOption {
	return func(s *MITMServer) {
		if d > 0 {
			s.respHeaderTimeout = d
		}
	}
}

// MITMServer terminates guest TLS connections for authorized profile domains,
// enforces HTTP/1.1 and HTTP/2 protocol hygiene, validates placeholders and
// policies, injects real credentials, and scrubs upstream responses.
type MITMServer struct {
	creds   CredentialResolver
	limiter UsageLimiter
	audit   AuditSink

	customDialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	customUpstreamTLS *tls.Config
	respHeaderTimeout time.Duration

	publicClient  *http.Client
	privateClient *http.Client
}

// NewMITMServer constructs a MITMServer backed by creds, limiter, and audit.
func NewMITMServer(creds CredentialResolver, limiter UsageLimiter, audit AuditSink, opts ...ServerOption) *MITMServer {
	s := &MITMServer{
		creds:             creds,
		limiter:           limiter,
		audit:             audit,
		respHeaderTimeout: defaultUpstreamRespHdrTimeout,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}

	s.publicClient = s.buildUpstreamClient(false)
	s.privateClient = s.buildUpstreamClient(true)
	return s
}

func (s *MITMServer) buildUpstreamClient(allowPrivateIP bool) *http.Client {
	dialFn := s.customDialContext
	if dialFn == nil {
		dialFn = newSSRFCheckedDialContext(allowPrivateIP, nil, nil)
	}

	var tlsCfg *tls.Config
	if s.customUpstreamTLS != nil {
		tlsCfg = s.customUpstreamTLS.Clone()
	} else {
		tlsCfg = &tls.Config{
			MinVersion: tls.VersionTLS12,
		}
	}
	if tlsCfg.MinVersion == 0 {
		tlsCfg.MinVersion = tls.VersionTLS12
	}

	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           dialFn,
		TLSClientConfig:       tlsCfg,
		ForceAttemptHTTP2:     true,
		DisableCompression:    true,
		TLSHandshakeTimeout:   defaultTLSHandshakeTimeout,
		ResponseHeaderTimeout: s.respHeaderTimeout,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConns:          64,
		MaxIdleConnsPerHost:   16,
	}

	return &http.Client{
		Transport: tr,
		Timeout:   0,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// NewSSRFCheckedDialContext returns a DialContext function that resolves
// hostnames, filters resolved IP addresses through policy.IsSSRFBlocked,
// enforces port 443, and dials the validated IP literals directly to prevent
// DNS rebinding. When dialTimeout <= 0, defaultUpstreamDialTimeout is used.
func NewSSRFCheckedDialContext(allowPrivateIP bool, dialTimeout time.Duration) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if dialTimeout <= 0 {
		dialTimeout = defaultUpstreamDialTimeout
	}
	dialer := &net.Dialer{
		Timeout:   dialTimeout,
		KeepAlive: 30 * time.Second,
	}
	return newSSRFCheckedDialContext(allowPrivateIP, nil, dialer.DialContext)
}

func newSSRFCheckedDialContext(
	allowPrivateIP bool,
	resolveFn func(ctx context.Context, host string) ([]netip.Addr, error),
	rawDialFn func(ctx context.Context, network, addr string) (net.Conn, error),
) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if resolveFn == nil {
		resolveFn = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	if rawDialFn == nil {
		dialer := &net.Dialer{
			Timeout:   defaultUpstreamDialTimeout,
			KeepAlive: 30 * time.Second,
		}
		rawDialFn = dialer.DialContext
	}

	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("proxy: invalid upstream address %q: %w", addr, err)
		}
		if port != "443" {
			return nil, fmt.Errorf("proxy: upstream port %q is forbidden", port)
		}

		var candidates []netip.Addr
		if literal, err := netip.ParseAddr(host); err == nil {
			candidates = []netip.Addr{literal}
		} else {
			resolved, err := resolveFn(ctx, host)
			if err != nil {
				return nil, fmt.Errorf("proxy: resolve upstream host %q: %w", host, err)
			}
			candidates = resolved
		}

		allowed := make([]netip.Addr, 0, len(candidates))
		for _, ip := range candidates {
			if !policy.IsSSRFBlocked(ip, allowPrivateIP) {
				allowed = append(allowed, ip.Unmap())
			}
		}
		if len(allowed) == 0 {
			return nil, ErrSSRFBlocked
		}

		var lastErr error
		for _, ip := range allowed {
			target := net.JoinHostPort(ip.String(), port)
			c, err := rawDialFn(ctx, network, target)
			if err == nil {
				return c, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}
}

// HandleStream performs TLS termination (enforcing a 10-second handshake
// timeout and strict targetHost == SNI matching) and serves HTTP/1.1 or HTTP/2
// requests on conn until the stream ends or ctx is canceled.
func (s *MITMServer) HandleStream(ctx context.Context, conn net.Conn, sess *SessionContext, targetHost string, targetPort int) {
	if conn == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}

	if sess == nil || sess.CA == nil || targetPort != 443 {
		_ = conn.Close()
		return
	}

	normTarget, err := policy.NormalizeHostKey(targetHost)
	if err != nil {
		s.recordAudit(store.AuditEntry{
			WSID:     sess.WSID,
			Event:    "mitm_connect_denied",
			Profile:  sess.Profile,
			Host:     targetHost,
			Decision: "deny",
			Detail:   "invalid_target_host",
		})
		_ = conn.Close()
		return
	}

	hostCfg, ok := sess.Hosts[normTarget]
	if !ok {
		s.recordAudit(store.AuditEntry{
			WSID:     sess.WSID,
			Event:    "mitm_connect_denied",
			Profile:  sess.Profile,
			Host:     normTarget,
			Decision: "deny",
			Detail:   "host_not_in_profile",
		})
		_ = conn.Close()
		return
	}

	var negotiatedSNI string
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"h2", "http/1.1"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if hello == nil || hello.ServerName == "" || strings.HasSuffix(hello.ServerName, ".") {
				return nil, errors.New("proxy: missing or invalid TLS SNI")
			}
			if !strings.EqualFold(hello.ServerName, normTarget) {
				return nil, fmt.Errorf("proxy: TLS SNI %q does not match target host %q", hello.ServerName, normTarget)
			}
			negotiatedSNI = strings.ToLower(hello.ServerName)
			return sess.CA.GetLeafCertificate(normTarget)
		},
	}

	tlsConn := tls.Server(&deadlineCompatConn{Conn: conn}, tlsCfg)
	hsCtx, hsCancel := context.WithTimeout(ctx, defaultTLSHandshakeTimeout)
	err = tlsConn.HandshakeContext(hsCtx)
	hsCancel()
	if err != nil {
		s.recordAudit(store.AuditEntry{
			WSID:     sess.WSID,
			Event:    "mitm_tls_failed",
			Profile:  sess.Profile,
			Host:     normTarget,
			Decision: "deny",
			Detail:   "tls_handshake_failed",
		})
		_ = tlsConn.Close()
		return
	}

	state := tlsConn.ConnectionState()
	if !state.HandshakeComplete || negotiatedSNI != normTarget || !strings.EqualFold(state.ServerName, normTarget) {
		_ = tlsConn.Close()
		return
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.serveHTTP(w, r, sess, normTarget, negotiatedSNI, hostCfg)
	})

	connServedDone := make(chan struct{})
	var connServedOnce sync.Once

	baseServer := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: defaultReadHeaderTimeout,
		ReadTimeout:       0,
		WriteTimeout:      0,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    defaultMaxRequestHeaderBytes,
		ErrorLog:          log.New(io.Discard, "", 0),
		BaseContext: func(net.Listener) context.Context {
			return ctx
		},
		ConnState: func(_ net.Conn, st http.ConnState) {
			if st == http.StateClosed {
				connServedOnce.Do(func() { close(connServedDone) })
			}
		},
		TLSNextProto: make(map[string]func(*http.Server, *tls.Conn, http.Handler)),
	}

	switch state.NegotiatedProtocol {
	case "h2":
		h2Done := make(chan struct{})
		go func() {
			select {
			case <-ctx.Done():
				_ = tlsConn.Close()
			case <-h2Done:
			}
		}()

		h2s := &http2.Server{
			MaxConcurrentStreams: defaultMaxConcurrentStreams,
			IdleTimeout:          60 * time.Second,
			ReadIdleTimeout:      30 * time.Second,
			PingTimeout:          10 * time.Second,
		}
		h2s.ServeConn(tlsConn, &http2.ServeConnOpts{
			Context:    ctx,
			BaseConfig: baseServer,
			Handler:    handler,
		})
		close(h2Done)
		_ = tlsConn.Close()

	case "", "http/1.1":
		ln := newSingleConnListener(tlsConn, connServedDone)
		serveDone := make(chan struct{})
		go func() {
			select {
			case <-ctx.Done():
				_ = baseServer.Close()
				_ = tlsConn.Close()
			case <-serveDone:
			}
		}()

		_ = baseServer.Serve(ln)
		ln.waitServed()
		close(serveDone)
		_ = tlsConn.Close()

	default:
		_ = tlsConn.Close()
	}
}

func (s *MITMServer) serveHTTP(
	w http.ResponseWriter,
	r *http.Request,
	sess *SessionContext,
	normTarget string,
	negotiatedSNI string,
	hostCfg policy.HostConfig,
) {
	rawPath := rawRequestPath(r)
	auditPath := safeAuditPath(rawPath)

	deny := func(status int, event, detail string) {
		s.recordAudit(store.AuditEntry{
			WSID:     sess.WSID,
			Event:    event,
			Profile:  sess.Profile,
			Host:     normTarget,
			Method:   r.Method,
			Path:     auditPath,
			Decision: "deny",
			Status:   status,
			Detail:   detail,
		})
		http.Error(w, http.StatusText(status), status)
	}

	if sess.ResolveLive != nil {
		live := sess.ResolveLive()
		if live == nil {
			deny(http.StatusForbidden, "mitm_session_closed", "session_detached_or_removed")
			return
		}
		liveCfg, ok := live.Hosts[normTarget]
		if !ok {
			deny(http.StatusForbidden, "mitm_host_removed", "host_removed_from_profile")
			return
		}
		sess = live
		hostCfg = liveCfg
	}

	// 1. Protocol hygiene and 3-way host match (targetHost == SNI == Host/:authority).
	if r.Method == http.MethodConnect {
		deny(http.StatusForbidden, "mitm_request_denied", "connect_forbidden")
		return
	}
	if r.Header.Get("Upgrade") != "" {
		deny(http.StatusForbidden, "mitm_request_denied", "upgrade_forbidden")
		return
	}

	if r.ProtoMajor == 1 {
		if r.URL.Scheme != "" || r.URL.Host != "" || r.URL.User != nil || !strings.HasPrefix(r.RequestURI, "/") {
			deny(http.StatusBadRequest, "mitm_request_denied", "absolute_form_forbidden")
			return
		}
		if len(r.Header.Values("Host")) > 0 {
			deny(http.StatusBadRequest, "mitm_request_denied", "duplicate_host_header")
			return
		}
	} else if r.ProtoMajor == 2 {
		if r.URL.Scheme != "" || r.URL.Host != "" || r.URL.User != nil || !strings.HasPrefix(r.RequestURI, "/") {
			deny(http.StatusBadRequest, "mitm_request_denied", "h2_absolute_form_forbidden")
			return
		}
		hostHdrs := r.Header.Values("Host")
		if len(hostHdrs) > 1 {
			deny(http.StatusBadRequest, "mitm_request_denied", "duplicate_host_header")
			return
		}
		if len(hostHdrs) == 1 {
			nh, ok := normalizeRequestHost(hostHdrs[0])
			if !ok || nh != normTarget {
				deny(http.StatusForbidden, "mitm_host_mismatch", "h2_authority_host_mismatch")
				return
			}
		}
	}

	reqHost, ok := normalizeRequestHost(r.Host)
	if !ok || reqHost != normTarget || reqHost != negotiatedSNI {
		deny(http.StatusForbidden, "mitm_host_mismatch", "three_way_host_mismatch")
		return
	}

	// 2. Request path & method-override validation.
	if err := policy.ValidateRequestPath(rawPath, r.Header, hostCfg.AllowEncodedScopedPkg); err != nil {
		deny(http.StatusForbidden, "mitm_path_denied", "invalid_request_path")
		return
	}

	// 3. Extract and verify credential placeholder (if presented) and block
	// cross-domain/wrong-slot placeholder leakage across URL and headers.
	authHeaderName, hasAuth, authOK := verifyRequestPlaceholder(r.Header, hostCfg, sess.PlaceholderHashes)
	if !authOK {
		deny(http.StatusForbidden, "mitm_auth_denied", "invalid_or_wrong_slot_placeholder")
		return
	}

	if placeholderMatcher.Contains([]byte(rawPath)) || placeholderMatcher.Contains([]byte(r.URL.RawQuery)) {
		deny(http.StatusForbidden, "placeholder_leak_blocked", "placeholder_in_url")
		return
	}
	if headersLeakPlaceholder(r.Header, authHeaderName, hasAuth) {
		deny(http.StatusForbidden, "placeholder_leak_blocked", "placeholder_in_header")
		return
	}

	// 4. Git Smart-HTTP or API allowlist / GraphQL AST enforcement.
	var upstreamBody io.Reader = r.Body
	var upstreamContentLen int64 = r.ContentLength
	var stripRequestEncoding bool
	var isGitUploadPack bool

	if hostCfg.Inject.GitCredential {
		decision, status, err := InspectGitHTTPRequest(r, hostCfg, sess.EffectivePolicy)
		if err != nil {
			deny(status, "git_policy_denied", "git_request_rejected")
			return
		}
		if decision.Operation == "upload_pack" {
			isGitUploadPack = true
		}
		if decision.DecompressedBody != nil {
			upstreamBody = decision.DecompressedBody
			if closer, ok := decision.DecompressedBody.(io.Closer); ok {
				defer closer.Close()
			}
			upstreamContentLen = -1
		}
		stripRequestEncoding = decision.StripEncoding
	} else {
		if hostCfg.APIPolicy == nil {
			deny(http.StatusForbidden, "api_policy_denied", "missing_api_policy")
			return
		}

		allowed := policy.MatchAPIAllowlist(*hostCfg.APIPolicy, sess.EffectivePolicy, r.Method, rawPath, hostCfg.AllowEncodedScopedPkg)
		if !allowed {
			if hostCfg.APIPolicy.GraphQL == "readonly" && isCanonicalGraphQLReadonlyPath(rawPath) {
				if r.URL.RawQuery != "" {
					deny(http.StatusForbidden, "graphql_denied", "graphql_query_params_forbidden")
					return
				}
				isGzip, encStatus, encErr := validateSingleBodyEncoding(r.Header)
				if encErr != nil || isGzip {
					status := encStatus
					if status == 0 {
						status = http.StatusUnsupportedMediaType
					}
					deny(status, "graphql_denied", "graphql_encoding_forbidden")
					return
				}
				bodyBytes, err := readBoundedBody(r.Body, policy.MaxGraphQLBodyBytes)
				if err != nil {
					if errors.Is(err, errBodyTooLarge) {
						deny(http.StatusRequestEntityTooLarge, "graphql_denied", "graphql_body_too_large")
						return
					}
					deny(http.StatusBadRequest, "graphql_denied", "graphql_body_read_failed")
					return
				}
				if placeholderMatcher.Contains(bodyBytes) {
					deny(http.StatusForbidden, "placeholder_leak_blocked", "placeholder_in_body")
					return
				}
				if err := policy.ValidateGraphQLRequest(hostCfg.APIPolicy.GraphQL, r.Method, r.Header.Get("Content-Type"), bodyBytes); err != nil {
					deny(http.StatusForbidden, "graphql_denied", "graphql_policy_rejected")
					return
				}
				upstreamBody = bytes.NewReader(bodyBytes)
				upstreamContentLen = int64(len(bodyBytes))
			} else {
				deny(http.StatusForbidden, "api_policy_denied", "route_not_in_allowlist")
				return
			}
		} else if r.Body != nil && r.Body != http.NoBody {
			// Scan API request bodies for cross-domain placeholder leakage
			// before forwarding bytes upstream.
			prefix, more, err := readPrefixBody(r.Body, maxPrecheckAPIBodyBytes)
			if err != nil {
				deny(http.StatusBadRequest, "mitm_request_denied", "request_body_read_failed")
				return
			}
			if placeholderMatcher.Contains(prefix) {
				deny(http.StatusForbidden, "placeholder_leak_blocked", "placeholder_in_body")
				return
			}
			if !more {
				if len(prefix) == 0 {
					upstreamBody = http.NoBody
					upstreamContentLen = 0
				} else {
					upstreamBody = bytes.NewReader(prefix)
					upstreamContentLen = int64(len(prefix))
				}
			} else {
				upstreamBody = &placeholderRejectReader{
					r:  io.MultiReader(bytes.NewReader(prefix), r.Body),
					ac: placeholderMatcher,
				}
			}
		}
	}

	// 5. Usage RPM / daily circuit breaker.
	if s.limiter != nil {
		if ok, reason := s.limiter.Allow(sess.Profile, normTarget, hostCfg.Limits); !ok {
			if reason == "" {
				reason = "rate_limit_exceeded"
			}
			deny(http.StatusTooManyRequests, "rate_limit_exceeded", reason)
			return
		}
	}

	// 6. Resolve real upstream credential ONLY when the client presented a
	// verified placeholder (unauthenticated requests stay unauthenticated).
	var realToken string
	var scrubber *ResponseScrubber
	if hasAuth {
		if s.creds == nil {
			deny(http.StatusBadGateway, "credential_error", "missing_credential_resolver")
			return
		}
		tok, err := s.creds.Resolve(r.Context(), sess.Profile, normTarget, hostCfg)
		if err != nil || tok == "" {
			deny(http.StatusBadGateway, "credential_error", "credential_resolve_failed")
			return
		}
		realToken = tok
		scrubber = NewResponseScrubber([]SecretSpec{{
			Value:         realToken,
			BasicUsername: hostCfg.BasicUsername,
		}})
	}

	// 7. Build upstream HTTPS request with forced Accept-Encoding: identity.
	upURL := &url.URL{
		Scheme:   "https",
		Host:     normTarget,
		Path:     r.URL.Path,
		RawPath:  r.URL.RawPath,
		RawQuery: r.URL.RawQuery,
	}
	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, "https://"+normTarget+"/", upstreamBody)
	if err != nil {
		deny(http.StatusBadGateway, "upstream_error", "build_upstream_request_failed")
		return
	}
	upReq.URL = upURL
	upReq.Host = normTarget
	upReq.ContentLength = upstreamContentLen

	copyFilteredHeaders(upReq.Header, r.Header)
	upReq.Header.Set("Accept-Encoding", "identity")

	if stripRequestEncoding {
		upReq.Header.Del("Content-Encoding")
		upReq.Header.Del("Content-Length")
		upReq.ContentLength = -1
	} else if upstreamContentLen >= 0 {
		upReq.Header.Del("Content-Length")
	}

	if hasAuth {
		injectRealCredential(upReq.Header, hostCfg, authHeaderName, realToken)
	} else if authHeaderName != "" {
		upReq.Header.Del(authHeaderName)
	}

	// 8. Execute upstream request (no 3xx redirects followed).
	client := s.publicClient
	if hostCfg.AllowPrivateIP {
		client = s.privateClient
	}
	resp, err := client.Do(upReq)
	if err != nil {
		switch {
		case errors.Is(err, ErrGitReceiveTooLarge):
			deny(http.StatusRequestEntityTooLarge, "git_policy_denied", "git_receive_too_large")
		case errors.Is(err, errPlaceholderLeaked):
			deny(http.StatusForbidden, "placeholder_leak_blocked", "placeholder_in_body")
		case errors.Is(err, ErrSSRFBlocked):
			deny(http.StatusForbidden, "ssrf_blocked", "upstream_ip_blocked")
		default:
			deny(http.StatusBadGateway, "upstream_error", "upstream_roundtrip_failed")
		}
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusUnauthorized && hasAuth && s.creds != nil {
		s.creds.NotifyUnauthorized(sess.Profile, normTarget)
	}

	// 9. Response path: scrub headers, enforce response Content-Encoding,
	// apply binary exception ONLY for 200 OK + application/x-git-upload-pack-result,
	// stream with immediate flushing, and scrub trailers.
	outHeaders := make(http.Header, len(resp.Header))
	copyFilteredHeaders(outHeaders, resp.Header)

	if scrubber != nil && scrubber.ScrubHeaders(outHeaders) {
		s.recordAudit(store.AuditEntry{
			WSID:     sess.WSID,
			Event:    "secret_reflected_header",
			Profile:  sess.Profile,
			Host:     normTarget,
			Method:   r.Method,
			Path:     auditPath,
			Decision: "redact",
			Status:   resp.StatusCode,
			Detail:   "response_header_redacted",
		})
	}

	isGitUploadPackBinary := false
	if isGitUploadPack && resp.StatusCode == http.StatusOK {
		if mediaType, _, parseErr := mime.ParseMediaType(resp.Header.Get("Content-Type")); parseErr == nil &&
			mediaType == gitUploadPackResultContentType {
			isGitUploadPackBinary = true
		}
	}

	var respBody io.Reader = resp.Body
	if !isGitUploadPackBinary {
		ceVals := resp.Header.Values("Content-Encoding")
		if len(ceVals) > 1 {
			deny(http.StatusBadGateway, "unsupported_response_encoding", "multiple_response_content_encoding")
			return
		}
		ce := ""
		if len(ceVals) == 1 {
			ce = strings.ToLower(strings.TrimSpace(ceVals[0]))
		}
		switch ce {
		case "", "identity":
		case "gzip":
			isBodyless := r.Method == http.MethodHead ||
				resp.StatusCode == http.StatusNoContent ||
				resp.StatusCode == http.StatusNotModified ||
				resp.ContentLength == 0
			if isBodyless {
				respBody = http.NoBody
				outHeaders.Del("Content-Encoding")
			} else {
				hdrLim := &gzipHeaderLimitReader{r: resp.Body, remaining: maxGzipHeaderBytes}
				gr, err := gzip.NewReader(hdrLim)
				if err != nil {
					deny(http.StatusBadGateway, "unsupported_response_encoding", "invalid_gzip_response")
					return
				}
				hdrLim.unlock()
				gr.Multistream(false)
				defer gr.Close()
				respBody = gr
				outHeaders.Del("Content-Encoding")
				outHeaders.Del("Content-Length")
			}
		default:
			deny(http.StatusBadGateway, "unsupported_response_encoding", "forbidden_response_content_encoding")
			return
		}

		// When scrubbing is active on body-bearing responses, strip
		// Content-Length so replacing a short secret with "[REDACTED]" never
		// fails with http.ErrContentLength.
		if scrubber != nil && r.Method != http.MethodHead {
			outHeaders.Del("Content-Length")
		}
	}

	dstHdr := w.Header()
	for k, vals := range outHeaders {
		dstHdr[k] = append([]string(nil), vals...)
	}
	w.WriteHeader(resp.StatusCode)

	flusher, _ := w.(http.Flusher)
	if flusher != nil {
		flusher.Flush()
	}

	var copyErr error
	if isGitUploadPackBinary {
		copyErr = copyStreamingResponse(w, flusher, respBody, nil)
	} else {
		copyErr = copyStreamingResponse(w, flusher, respBody, scrubber)
	}

	if copyErr != nil {
		if errors.Is(copyErr, ErrSecretLeaked) {
			s.recordAudit(store.AuditEntry{
				WSID:     sess.WSID,
				Event:    "secret_reflected_body",
				Profile:  sess.Profile,
				Host:     normTarget,
				Method:   r.Method,
				Path:     auditPath,
				Decision: "abort",
				Status:   resp.StatusCode,
				Detail:   "response_body_secret_leaked",
			})
			_ = resp.Body.Close()
			panic(http.ErrAbortHandler)
		}
		return
	}

	if len(resp.Trailer) > 0 {
		scrubbedTrailers := resp.Trailer.Clone()
		if scrubber != nil && scrubber.ScrubHeaders(scrubbedTrailers) {
			s.recordAudit(store.AuditEntry{
				WSID:     sess.WSID,
				Event:    "secret_reflected_trailer",
				Profile:  sess.Profile,
				Host:     normTarget,
				Method:   r.Method,
				Path:     auditPath,
				Decision: "redact",
				Status:   resp.StatusCode,
				Detail:   "response_trailer_redacted",
			})
		}
		for k, vals := range scrubbedTrailers {
			dstHdr[http.TrailerPrefix+k] = append([]string(nil), vals...)
		}
	}

	s.recordAudit(store.AuditEntry{
		WSID:     sess.WSID,
		Event:    "mitm_request",
		Profile:  sess.Profile,
		Host:     normTarget,
		Method:   r.Method,
		Path:     auditPath,
		Decision: "allow",
		Status:   resp.StatusCode,
	})
}

func (s *MITMServer) recordAudit(entry store.AuditEntry) {
	if s.audit == nil {
		return
	}
	if entry.TS == "" {
		entry.TS = time.Now().UTC().Format(time.RFC3339Nano)
	}
	s.audit.Record(entry)
}

func safeAuditPath(rawPath string) string {
	if placeholderMatcher.Contains([]byte(rawPath)) {
		return "[REDACTED_PATH]"
	}
	if len(rawPath) > maxAuditPathBytes {
		return rawPath[:maxAuditPathBytes]
	}
	return rawPath
}

func normalizeRequestHost(raw string) (string, bool) {
	if raw == "" {
		return "", false
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] <= 0x20 || raw[i] >= 0x7f {
			return "", false
		}
	}
	host := raw
	if idx := strings.IndexByte(raw, ':'); idx >= 0 {
		if strings.IndexByte(raw[idx+1:], ':') >= 0 {
			return "", false
		}
		if raw[idx+1:] != "443" {
			return "", false
		}
		host = raw[:idx]
	}
	if host == "" || strings.HasSuffix(host, ".") {
		return "", false
	}
	norm, err := policy.NormalizeHostKey(strings.ToLower(host))
	if err != nil {
		return "", false
	}
	return norm, true
}

func verifyRequestPlaceholder(h http.Header, cfg policy.HostConfig, hashes map[string]string) (authHeaderName string, hasAuth bool, ok bool) {
	expectedHash := hashes[cfg.Slot]

	switch cfg.AuthType {
	case "basic":
		authHeaderName = "Authorization"
		vals := h.Values("Authorization")
		if len(vals) == 0 {
			return authHeaderName, false, true
		}
		if len(vals) > 1 {
			return authHeaderName, true, false
		}
		scheme, encoded, splitOK := cutAuthScheme(vals[0])
		if !splitOK || !strings.EqualFold(scheme, "basic") {
			return authHeaderName, true, false
		}
		decoded, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return authHeaderName, true, false
		}
		user, pass, hasColon := strings.Cut(string(decoded), ":")
		if !hasColon {
			return authHeaderName, true, false
		}
		if cfg.BasicUsername != "" && user != cfg.BasicUsername {
			return authHeaderName, true, false
		}
		return authHeaderName, true, verifyPlaceholderHash(pass, expectedHash)

	case "bearer":
		authHeaderName = "Authorization"
		vals := h.Values("Authorization")
		if len(vals) == 0 {
			return authHeaderName, false, true
		}
		if len(vals) > 1 {
			return authHeaderName, true, false
		}
		scheme, token, splitOK := cutAuthScheme(vals[0])
		if !splitOK {
			return authHeaderName, true, false
		}
		acceptSchemes := cfg.AcceptSchemes
		if len(acceptSchemes) == 0 {
			acceptSchemes = []string{"Bearer"}
		}
		schemeMatched := false
		for _, allowed := range acceptSchemes {
			if strings.EqualFold(scheme, allowed) {
				schemeMatched = true
				break
			}
		}
		if !schemeMatched {
			return authHeaderName, true, false
		}
		return authHeaderName, true, verifyPlaceholderHash(token, expectedHash)

	case "header":
		authHeaderName = textproto.CanonicalMIMEHeaderKey(cfg.HeaderName)
		if authHeaderName == "" {
			return "", false, false
		}
		vals := h.Values(authHeaderName)
		if len(vals) == 0 {
			return authHeaderName, false, true
		}
		if len(vals) > 1 {
			return authHeaderName, true, false
		}
		return authHeaderName, true, verifyPlaceholderHash(vals[0], expectedHash)

	default:
		return "", false, false
	}
}

func cutAuthScheme(val string) (scheme, credential string, ok bool) {
	scheme, credential, found := strings.Cut(val, " ")
	if !found || scheme == "" || credential == "" {
		return "", "", false
	}
	if strings.ContainsAny(scheme, " \t\r\n") || strings.ContainsAny(credential, " \t\r\n") {
		return "", "", false
	}
	return scheme, credential, true
}

func verifyPlaceholderHash(presented, expectedHash string) bool {
	if presented == "" || expectedHash == "" {
		return false
	}
	want := strings.ToLower(expectedHash)
	if !strings.HasPrefix(want, "sha256:") || len(want) != len("sha256:")+64 {
		return false
	}
	sum := sha256.Sum256([]byte(presented))
	actual := "sha256:" + hex.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(actual), []byte(want)) == 1
}

func headersLeakPlaceholder(h http.Header, authHeaderName string, hasAuth bool) bool {
	for k, vals := range h {
		if hasAuth && strings.EqualFold(k, authHeaderName) {
			continue
		}
		if placeholderMatcher.Contains([]byte(k)) {
			return true
		}
		for _, v := range vals {
			if placeholderMatcher.Contains([]byte(v)) {
				return true
			}
		}
		if len(vals) > 1 && sliceJoinMatches(placeholderMatcher, vals) {
			return true
		}
	}
	return false
}

func injectRealCredential(h http.Header, cfg policy.HostConfig, authHeaderName, realToken string) {
	switch cfg.AuthType {
	case "basic":
		raw := cfg.BasicUsername + ":" + realToken
		h.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(raw)))
	case "bearer":
		h.Set("Authorization", "Bearer "+realToken)
	case "header":
		h.Set(authHeaderName, realToken)
	}
}

func copyStreamingResponse(dst io.Writer, flusher http.Flusher, src io.Reader, scrubber *ResponseScrubber) error {
	buf := make([]byte, 32*1024)
	if scrubber != nil {
		sw := scrubber.NewStreamWriter(dst, flusher)
		for {
			n, readErr := src.Read(buf)
			if n > 0 {
				if _, writeErr := sw.Write(buf[:n]); writeErr != nil {
					return writeErr
				}
			}
			if readErr != nil {
				if readErr == io.EOF {
					return sw.FlushRemainder()
				}
				return readErr
			}
		}
	}

	for {
		n, readErr := src.Read(buf)
		if n > 0 {
			if err := writeAll(dst, buf[:n]); err != nil {
				return err
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if readErr != nil {
			if readErr == io.EOF {
				return nil
			}
			return readErr
		}
	}
}

func copyFilteredHeaders(dst, src http.Header) {
	connTokens := make(map[string]struct{})
	for _, v := range src.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			name := strings.ToLower(strings.TrimSpace(tok))
			if name != "" {
				connTokens[name] = struct{}{}
			}
		}
	}

	for k, vals := range src {
		lower := strings.ToLower(k)
		if isHopByHopHeader(lower) {
			continue
		}
		if _, listed := connTokens[lower]; listed {
			continue
		}
		dst[k] = append([]string(nil), vals...)
	}
}

func isHopByHopHeader(lowerName string) bool {
	switch lowerName {
	case "connection", "keep-alive", "proxy-authenticate", "proxy-authorization",
		"proxy-connection", "te", "trailer", "transfer-encoding", "upgrade":
		return true
	default:
		return false
	}
}

func isCanonicalGraphQLReadonlyPath(rawPath string) bool {
	return rawPath == "/graphql" ||
		rawPath == "/graphql/" ||
		rawPath == "/api/graphql" ||
		rawPath == "/api/graphql/"
}

var errBodyTooLarge = errors.New("proxy: request body exceeds limit")

func readBoundedBody(body io.Reader, maxBytes int64) ([]byte, error) {
	if body == nil {
		return nil, nil
	}
	data, err := io.ReadAll(io.LimitReader(body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, errBodyTooLarge
	}
	return data, nil
}

func readPrefixBody(body io.Reader, maxPrefix int64) (prefix []byte, hasMore bool, err error) {
	if body == nil {
		return nil, false, nil
	}
	data, err := io.ReadAll(io.LimitReader(body, maxPrefix+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(data)) > maxPrefix {
		return data, true, nil
	}
	return data, false, nil
}

// placeholderRejectReader scans a streamed request body using a prefix-hold
// Aho-Corasick window, releasing bytes only once confirmed safe and returning
// errPlaceholderLeaked before any byte of a matched pattern is ever delivered
// to the caller.
type placeholderRejectReader struct {
	r      io.Reader
	ac     *AhoCorasick
	state  int32
	hold   []byte
	ready  []byte
	rawBuf []byte
	eof    bool
	leaked bool
}

func (p *placeholderRejectReader) Read(dst []byte) (int, error) {
	if p.leaked {
		return 0, errPlaceholderLeaked
	}
	if len(dst) == 0 {
		return 0, nil
	}

	for len(p.ready) == 0 {
		if p.eof {
			return 0, io.EOF
		}
		if p.rawBuf == nil {
			p.rawBuf = make([]byte, 4096)
		}
		n, readErr := p.r.Read(p.rawBuf)
		if n > 0 {
			if p.ac == nil || p.ac.empty {
				p.ready = append(p.ready, p.rawBuf[:n]...)
			} else {
				for _, b := range p.rawBuf[:n] {
					if p.state == 0 && len(p.hold) == 0 {
						nxt := p.ac.rootNext[b]
						if nxt == 0 {
							p.ready = append(p.ready, b)
							continue
						}
						p.hold = append(p.hold, b)
						p.state = nxt
						if p.ac.nodes[nxt].output {
							p.leaked = true
							p.hold = p.hold[:0]
							p.ready = p.ready[:0]
							return 0, errPlaceholderLeaked
						}
						continue
					}

					nxt := p.ac.step(p.state, b)
					p.hold = append(p.hold, b)
					p.state = nxt
					if p.ac.nodes[nxt].output {
						p.leaked = true
						p.hold = p.hold[:0]
						p.ready = p.ready[:0]
						return 0, errPlaceholderLeaked
					}
					keep := int(p.ac.nodes[nxt].depth)
					if safeLen := len(p.hold) - keep; safeLen > 0 {
						p.ready = append(p.ready, p.hold[:safeLen]...)
						copy(p.hold, p.hold[safeLen:])
						p.hold = p.hold[:keep]
					}
				}
			}
		}

		if readErr != nil {
			if readErr == io.EOF {
				p.eof = true
				if len(p.hold) > 0 {
					p.ready = append(p.ready, p.hold...)
					p.hold = p.hold[:0]
					p.state = 0
				}
				break
			}
			return 0, readErr
		}
	}

	if len(p.ready) == 0 {
		return 0, io.EOF
	}
	copied := copy(dst, p.ready)
	if copied == len(p.ready) {
		p.ready = p.ready[:0]
	} else {
		copy(p.ready, p.ready[copied:])
		p.ready = p.ready[:len(p.ready)-copied]
	}
	return copied, nil
}

// singleConnListener serves exactly one pre-handshaken net.Conn to http.Server
// and waits for http.StateClosed (connServedDone) before allowing HandleStream
// to return.
type singleConnListener struct {
	conn           net.Conn
	connServedDone <-chan struct{}
	closedCh       chan struct{}
	closeOnce      sync.Once
	accepted       bool
	closed         bool
	mu             sync.Mutex
}

func newSingleConnListener(conn net.Conn, connServedDone <-chan struct{}) *singleConnListener {
	return &singleConnListener{
		conn:           conn,
		connServedDone: connServedDone,
		closedCh:       make(chan struct{}),
	}
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		return nil, net.ErrClosed
	}
	if !l.accepted {
		l.accepted = true
		c := l.conn
		l.mu.Unlock()
		return c, nil
	}
	l.mu.Unlock()

	select {
	case <-l.connServedDone:
	case <-l.closedCh:
	}
	return nil, net.ErrClosed
}

func (l *singleConnListener) waitServed() {
	l.mu.Lock()
	wasAccepted := l.accepted
	l.mu.Unlock()
	if wasAccepted {
		<-l.connServedDone
	}
}

func (l *singleConnListener) Close() error {
	l.mu.Lock()
	l.closed = true
	l.mu.Unlock()
	l.closeOnce.Do(func() {
		close(l.closedCh)
	})
	return nil
}

func (l *singleConnListener) Addr() net.Addr {
	return l.conn.LocalAddr()
}

// deadlineCompatConn translates non-temporary timeout errors (such as
// hashicorp/yamux ErrTimeout, which sets Timeout=true, Temporary=false) into
// os.ErrDeadlineExceeded (Timeout=true, Temporary=true). Go's crypto/tls
// permanently poisons Conn.in.err on any !Temporary() Read error, which
// otherwise breaks HTTP/1.1 keep-alive connections when net/http aborts a
// backgroundRead with SetReadDeadline(aLongTimeAgo).
type deadlineCompatConn struct {
	net.Conn
}

func (c *deadlineCompatConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() && !ne.Temporary() {
			return n, os.ErrDeadlineExceeded
		}
	}
	return n, err
}

func (c *deadlineCompatConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() && !ne.Temporary() {
			return n, os.ErrDeadlineExceeded
		}
	}
	return n, err
}
