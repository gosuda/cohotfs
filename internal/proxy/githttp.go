package proxy

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/gosuda/cohotfs/internal/policy"
)

const (
	maxReceivePackCmdBlockBytes int64 = 1 << 20 // 1 MiB cap on pkt-line command block
	maxLFSBatchBodyBytes        int64 = 1 << 20 // 1 MiB cap on LFS batch JSON body
	maxGzipHeaderBytes          int64 = 4 << 10 // 4 KiB cap while reading gzip header
	maxGitPktLineLen                  = 65520   // Git LARGE_PACKET_MAX
)

var (
	errGzipHeaderTooLarge = errors.New("proxy: gzip header exceeds maximum allowed size")
	errCompressedTooLarge = errors.New("proxy: compressed request body exceeds maximum allowed size")
	gitObjectFormatLegacy = string([]byte{'s', 'h', 'a', '1'})
)

// ErrGitReceiveTooLarge is returned while streaming a git-receive-pack body
// when the total decompressed byte count exceeds GitReceiveMaxBytes.
var ErrGitReceiveTooLarge = errors.New("proxy: git-receive-pack body exceeds maximum allowed size")

// GitRequestDecision describes an allowed Git Smart-HTTP or Git LFS request.
type GitRequestDecision struct {
	OwnerRepo        string
	Operation        string // "info_refs", "upload_pack", "receive_pack", "lfs_batch", "lfs_verify"
	DecompressedBody io.Reader
	StripEncoding    bool
}

// InspectGitHTTPRequest enforces default-deny Git Smart-HTTP and Git LFS
// routing, repository allowlists, read-only LFS upload blocking, and streaming
// pkt-line ref inspection on git-receive-pack. On rejection it returns a
// non-zero HTTP status code (400, 403, 413, or 415) and an error.
func InspectGitHTTPRequest(r *http.Request, hostCfg policy.HostConfig, eff policy.EffectivePolicy) (*GitRequestDecision, int, error) {
	if r == nil || r.URL == nil {
		return nil, http.StatusBadRequest, errors.New("proxy: nil git HTTP request")
	}

	rawPath := rawRequestPath(r)
	if err := policy.ValidateRequestPath(rawPath, r.Header, false); err != nil {
		return nil, http.StatusForbidden, fmt.Errorf("proxy: invalid git HTTP path: %w", err)
	}

	if len(rawPath) < 2 || rawPath[0] != '/' {
		return nil, http.StatusForbidden, errors.New("proxy: invalid git HTTP path")
	}
	segs := strings.Split(rawPath[1:], "/")
	if len(segs) < 3 {
		return nil, http.StatusForbidden, fmt.Errorf("proxy: git HTTP route %s %q is denied", r.Method, rawPath)
	}

	owner := segs[0]
	repoSeg := segs[1]
	if owner == "" || repoSeg == "" || strings.ContainsRune(owner, '%') || strings.ContainsRune(repoSeg, '%') {
		return nil, http.StatusForbidden, errors.New("proxy: invalid git repository segments")
	}
	repo := strings.TrimSuffix(repoSeg, ".git")
	if repo == "" {
		return nil, http.StatusForbidden, errors.New("proxy: empty git repository name")
	}
	ownerRepo := owner + "/" + repo

	suffix := segs[2:]
	op, status, err := matchGitRoute(r, suffix, hostCfg.AllowLFS)
	if err != nil {
		return nil, status, err
	}

	if !policy.IsRepoAllowed(eff, ownerRepo) {
		return nil, http.StatusForbidden, fmt.Errorf("proxy: repository %q is not allowed by policy", ownerRepo)
	}

	switch op {
	case "info_refs":
		if status, err := validateInfoRefsQuery(r.URL.RawQuery); err != nil {
			return nil, status, err
		}
		return &GitRequestDecision{
			OwnerRepo: ownerRepo,
			Operation: "info_refs",
		}, 0, nil

	case "upload_pack":
		return &GitRequestDecision{
			OwnerRepo: ownerRepo,
			Operation: "upload_pack",
		}, 0, nil

	case "lfs_verify":
		if !hasEffectivePushPermission(eff) {
			return nil, http.StatusForbidden, errors.New("proxy: git LFS verify is blocked under read-only push policy")
		}
		return &GitRequestDecision{
			OwnerRepo: ownerRepo,
			Operation: "lfs_verify",
		}, 0, nil

	case "lfs_batch":
		return inspectLFSBatch(r, ownerRepo, eff)

	case "receive_pack":
		return inspectGitReceivePack(r, ownerRepo, hostCfg, eff)

	default:
		return nil, http.StatusForbidden, errors.New("proxy: unsupported git operation")
	}
}

func matchGitRoute(r *http.Request, suffix []string, allowLFS bool) (string, int, error) {
	switch {
	case len(suffix) == 2 && suffix[0] == "info" && suffix[1] == "refs":
		if r.Method != http.MethodGet {
			return "", http.StatusForbidden, fmt.Errorf("proxy: method %s not allowed on info/refs", r.Method)
		}
		return "info_refs", 0, nil

	case len(suffix) == 1 && suffix[0] == "git-upload-pack":
		if r.Method != http.MethodPost {
			return "", http.StatusForbidden, fmt.Errorf("proxy: method %s not allowed on git-upload-pack", r.Method)
		}
		return "upload_pack", 0, nil

	case len(suffix) == 1 && suffix[0] == "git-receive-pack":
		if r.Method != http.MethodPost {
			return "", http.StatusForbidden, fmt.Errorf("proxy: method %s not allowed on git-receive-pack", r.Method)
		}
		return "receive_pack", 0, nil

	case len(suffix) == 4 && suffix[0] == "info" && suffix[1] == "lfs" && suffix[2] == "objects" && suffix[3] == "batch":
		if !allowLFS || r.Method != http.MethodPost {
			return "", http.StatusForbidden, errors.New("proxy: git LFS batch endpoint is denied")
		}
		return "lfs_batch", 0, nil

	case len(suffix) == 4 && suffix[0] == "info" && suffix[1] == "lfs" && suffix[2] == "objects" && suffix[3] == "verify":
		if !allowLFS || r.Method != http.MethodPost {
			return "", http.StatusForbidden, errors.New("proxy: git LFS verify endpoint is denied")
		}
		return "lfs_verify", 0, nil

	default:
		return "", http.StatusForbidden, fmt.Errorf("proxy: git HTTP route %s %q is denied", r.Method, rawRequestPath(r))
	}
}

func validateInfoRefsQuery(rawQuery string) (int, error) {
	if rawQuery == "" {
		return 0, nil
	}
	vals, err := url.ParseQuery(rawQuery)
	if err != nil {
		return http.StatusBadRequest, fmt.Errorf("proxy: invalid info/refs query: %w", err)
	}
	svcs := vals["service"]
	if len(svcs) > 1 {
		return http.StatusForbidden, errors.New("proxy: multiple service parameters on info/refs")
	}
	if len(svcs) == 1 {
		switch svcs[0] {
		case "git-upload-pack", "git-receive-pack":
		default:
			return http.StatusForbidden, fmt.Errorf("proxy: disallowed git info/refs service %q", svcs[0])
		}
	}
	return 0, nil
}

func validateSingleBodyEncoding(h http.Header) (isGzip bool, status int, err error) {
	vals := h.Values("Content-Encoding")
	if len(vals) > 1 {
		return false, http.StatusUnsupportedMediaType, errors.New("proxy: multiple Content-Encoding headers are forbidden")
	}
	if len(vals) == 0 {
		return false, 0, nil
	}
	enc := strings.ToLower(strings.TrimSpace(vals[0]))
	switch enc {
	case "", "identity":
		return false, 0, nil
	case "gzip":
		return true, 0, nil
	default:
		return false, http.StatusUnsupportedMediaType, fmt.Errorf("proxy: unsupported Content-Encoding %q", vals[0])
	}
}

func inspectLFSBatch(r *http.Request, ownerRepo string, eff policy.EffectivePolicy) (*GitRequestDecision, int, error) {
	if hasEffectivePushPermission(eff) {
		return &GitRequestDecision{
			OwnerRepo: ownerRepo,
			Operation: "lfs_batch",
		}, 0, nil
	}

	isGzip, status, err := validateSingleBodyEncoding(r.Header)
	if err != nil {
		return nil, status, err
	}

	body := r.Body
	if body == nil {
		body = http.NoBody
	}
	var src io.Reader = body
	if isGzip {
		compLim := &overflowLimitReader{r: body, remaining: maxLFSBatchBodyBytes}
		hdrLim := &gzipHeaderLimitReader{r: compLim, remaining: maxGzipHeaderBytes}
		gr, err := gzip.NewReader(hdrLim)
		if err != nil {
			if hdrLim.exceeded || compLim.exceeded || errors.Is(err, errGzipHeaderTooLarge) || errors.Is(err, errCompressedTooLarge) {
				return nil, http.StatusRequestEntityTooLarge, fmt.Errorf("proxy: LFS batch gzip input too large: %w", err)
			}
			return nil, http.StatusBadRequest, fmt.Errorf("proxy: invalid gzip LFS batch body: %w", err)
		}
		hdrLim.unlock()
		gr.Multistream(false)
		defer gr.Close()
		src = gr
	}

	data, err := io.ReadAll(io.LimitReader(src, maxLFSBatchBodyBytes+1))
	if err != nil {
		if errors.Is(err, errCompressedTooLarge) {
			return nil, http.StatusRequestEntityTooLarge, errors.New("proxy: compressed LFS batch body exceeds 1 MiB limit")
		}
		return nil, http.StatusBadRequest, fmt.Errorf("proxy: read LFS batch body: %w", err)
	}
	if int64(len(data)) > maxLFSBatchBodyBytes {
		return nil, http.StatusRequestEntityTooLarge, errors.New("proxy: LFS batch body exceeds 1 MiB limit")
	}

	op, err := extractStrictLFSOperation(data)
	if err != nil {
		return nil, http.StatusBadRequest, err
	}
	if strings.EqualFold(op, "upload") {
		return nil, http.StatusForbidden, errors.New("proxy: git LFS upload operation is blocked under read-only push policy")
	}
	if !strings.EqualFold(op, "download") {
		return nil, http.StatusForbidden, fmt.Errorf("proxy: git LFS operation %q is denied under read-only push policy", op)
	}

	return &GitRequestDecision{
		OwnerRepo:        ownerRepo,
		Operation:        "lfs_batch",
		DecompressedBody: bytes.NewReader(data),
		StripEncoding:    isGzip,
	}, 0, nil
}

func extractStrictLFSOperation(data []byte) (string, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return "", errors.New("proxy: empty LFS batch body")
	}
	if !utf8.Valid(data) {
		return "", errors.New("proxy: LFS batch body is not valid UTF-8")
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return "", errors.New("proxy: LFS batch body must be a JSON object")
	}

	seen := make(map[string]struct{})
	var op string
	hasOp := false

	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return "", fmt.Errorf("proxy: invalid LFS JSON key: %w", err)
		}
		key, ok := keyTok.(string)
		if !ok {
			return "", errors.New("proxy: expected string key in LFS batch JSON")
		}
		lowerKey := strings.ToLower(key)
		if _, dup := seen[lowerKey]; dup {
			return "", fmt.Errorf("proxy: duplicate JSON key %q in LFS batch body", key)
		}
		seen[lowerKey] = struct{}{}

		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return "", fmt.Errorf("proxy: invalid LFS JSON value for %q: %w", key, err)
		}
		if lowerKey == "operation" {
			trimmed := bytes.TrimSpace(raw)
			if len(trimmed) == 0 || trimmed[0] != '"' {
				return "", errors.New("proxy: LFS batch 'operation' must be a JSON string")
			}
			if err := json.Unmarshal(trimmed, &op); err != nil {
				return "", fmt.Errorf("proxy: decode LFS operation: %w", err)
			}
			hasOp = true
		}
	}

	endTok, err := dec.Token()
	if err != nil || endTok != json.Delim('}') {
		return "", errors.New("proxy: malformed closing '}' in LFS batch JSON")
	}
	if _, err := dec.Token(); err != io.EOF {
		return "", errors.New("proxy: unexpected trailing data in LFS batch JSON")
	}
	if !hasOp {
		return "", errors.New("proxy: LFS batch JSON missing 'operation' field")
	}
	return op, nil
}

func inspectGitReceivePack(r *http.Request, ownerRepo string, hostCfg policy.HostConfig, eff policy.EffectivePolicy) (*GitRequestDecision, int, error) {
	isGzip, status, err := validateSingleBodyEncoding(r.Header)
	if err != nil {
		return nil, status, err
	}

	maxBytes := hostCfg.GitReceiveMaxBytes
	if maxBytes <= 0 {
		maxBytes = policy.DefaultGitReceiveMaxBytes
	}
	if !isGzip && r.ContentLength > maxBytes {
		return nil, http.StatusRequestEntityTooLarge, ErrGitReceiveTooLarge
	}

	maxCmdBytes := maxReceivePackCmdBlockBytes
	if maxBytes < maxCmdBytes {
		maxCmdBytes = maxBytes
	}

	body := r.Body
	if body == nil {
		body = http.NoBody
	}

	var rawStream io.Reader = body
	var gr *gzip.Reader
	if isGzip {
		// Allow modest DEFLATE stored-block framing overhead (~0.1% + 64 KiB) for
		// incompressible git packfiles near maxBytes while keeping decompressed cap strict.
		overhead := maxBytes/1000 + (64 << 10)
		maxCompressed := int64(math.MaxInt64)
		if maxBytes <= math.MaxInt64-overhead {
			maxCompressed = maxBytes + overhead
		}
		compLim := &overflowLimitReader{r: body, remaining: maxCompressed}
		hdrLim := &gzipHeaderLimitReader{r: compLim, remaining: maxGzipHeaderBytes}
		gr, err = gzip.NewReader(hdrLim)
		if err != nil {
			if hdrLim.exceeded || compLim.exceeded || errors.Is(err, errGzipHeaderTooLarge) || errors.Is(err, errCompressedTooLarge) {
				return nil, http.StatusRequestEntityTooLarge, fmt.Errorf("proxy: git-receive-pack gzip input too large: %w", err)
			}
			return nil, http.StatusBadRequest, fmt.Errorf("proxy: invalid gzip git-receive-pack stream: %w", err)
		}
		hdrLim.unlock()
		gr.Multistream(false)
		rawStream = gr
	}

	closeGzipOnErr := func() {
		if gr != nil {
			_ = gr.Close()
		}
	}

	var prefixBuf bytes.Buffer
	var totalRead int64
	var seenCommand bool
	var expectedOIDLen int
	sawFlush := false

	for {
		if totalRead+4 > maxCmdBytes {
			closeGzipOnErr()
			return nil, http.StatusRequestEntityTooLarge, errors.New("proxy: git-receive-pack command block exceeds size limit")
		}

		var lenHdr [4]byte
		if _, err := io.ReadFull(rawStream, lenHdr[:]); err != nil {
			closeGzipOnErr()
			if errors.Is(err, errCompressedTooLarge) {
				return nil, http.StatusRequestEntityTooLarge, ErrGitReceiveTooLarge
			}
			return nil, http.StatusBadRequest, fmt.Errorf("proxy: read git pkt-line length: %w", err)
		}
		prefixBuf.Write(lenHdr[:])
		totalRead += 4

		pktLen, ok := parseGitPktLen(lenHdr)
		if !ok {
			closeGzipOnErr()
			return nil, http.StatusBadRequest, errors.New("proxy: invalid git pkt-line hex length")
		}
		if pktLen == 0 {
			sawFlush = true
			break
		}
		if pktLen < 4 || pktLen > maxGitPktLineLen {
			closeGzipOnErr()
			return nil, http.StatusBadRequest, fmt.Errorf("proxy: invalid git pkt-line length %d", pktLen)
		}

		payloadLen := pktLen - 4
		if payloadLen == 0 {
			closeGzipOnErr()
			return nil, http.StatusBadRequest, errors.New("proxy: empty git pkt-line in command block")
		}
		if totalRead+int64(payloadLen) > maxCmdBytes {
			closeGzipOnErr()
			return nil, http.StatusRequestEntityTooLarge, errors.New("proxy: git-receive-pack command block exceeds size limit")
		}

		payload := make([]byte, payloadLen)
		if _, err := io.ReadFull(rawStream, payload); err != nil {
			closeGzipOnErr()
			if errors.Is(err, errCompressedTooLarge) {
				return nil, http.StatusRequestEntityTooLarge, ErrGitReceiveTooLarge
			}
			return nil, http.StatusBadRequest, fmt.Errorf("proxy: read git pkt-line payload: %w", err)
		}
		prefixBuf.Write(payload)
		totalRead += int64(payloadLen)

		if isPushCertPayload(payload) {
			closeGzipOnErr()
			return nil, http.StatusForbidden, errors.New("proxy: git push-cert is denied by policy")
		}

		if bytes.HasPrefix(payload, []byte("shallow ")) {
			oidBytes := bytes.TrimSuffix(payload[len("shallow "):], []byte{'\n'})
			if bytes.ContainsAny(oidBytes, "\r\n\t \x00") {
				closeGzipOnErr()
				return nil, http.StatusBadRequest, errors.New("proxy: malformed shallow pkt-line")
			}
			oid := string(oidBytes)
			if !policy.IsValidOID(oid) || policy.IsZeroOID(oid) {
				closeGzipOnErr()
				return nil, http.StatusBadRequest, fmt.Errorf("proxy: invalid shallow OID %q", oid)
			}
			if expectedOIDLen == 0 {
				expectedOIDLen = len(oid)
			} else if len(oid) != expectedOIDLen {
				closeGzipOnErr()
				return nil, http.StatusBadRequest, errors.New("proxy: inconsistent OID hash length in git-receive-pack")
			}
			continue
		}

		cmdPart, capsPart, hasNul := bytes.Cut(payload, []byte{0})
		if hasNul {
			if seenCommand {
				closeGzipOnErr()
				return nil, http.StatusBadRequest, errors.New("proxy: capabilities only permitted on first receive-pack command")
			}
			if bytes.IndexByte(capsPart, 0) >= 0 {
				closeGzipOnErr()
				return nil, http.StatusBadRequest, errors.New("proxy: multiple NUL bytes in receive-pack command")
			}
			capsClean := bytes.TrimSuffix(capsPart, []byte{'\n'})
			for _, b := range capsClean {
				if b < 0x20 || b == 0x7f {
					closeGzipOnErr()
					return nil, http.StatusBadRequest, errors.New("proxy: control character in receive-pack capabilities")
				}
			}
			for _, tok := range strings.Fields(string(capsClean)) {
				if !isAllowedReceivePackCapability(tok) {
					closeGzipOnErr()
					return nil, http.StatusForbidden, fmt.Errorf("proxy: git receive-pack capability %q is denied by policy", tok)
				}
			}
		} else {
			cmdPart = bytes.TrimSuffix(cmdPart, []byte{'\n'})
		}

		if bytes.ContainsAny(cmdPart, "\r\n\t\x00") {
			closeGzipOnErr()
			return nil, http.StatusBadRequest, errors.New("proxy: control character in receive-pack command")
		}

		parts := strings.Split(string(cmdPart), " ")
		if len(parts) != 3 {
			closeGzipOnErr()
			return nil, http.StatusBadRequest, errors.New("proxy: malformed receive-pack command line")
		}

		oldOID, newOID, refname := parts[0], parts[1], parts[2]
		if !policy.IsValidOID(oldOID) || !policy.IsValidOID(newOID) || len(oldOID) != len(newOID) {
			closeGzipOnErr()
			return nil, http.StatusBadRequest, errors.New("proxy: invalid OID in receive-pack command")
		}
		if expectedOIDLen == 0 {
			expectedOIDLen = len(oldOID)
		} else if len(oldOID) != expectedOIDLen {
			closeGzipOnErr()
			return nil, http.StatusBadRequest, errors.New("proxy: mixed OID hash lengths in receive-pack commands")
		}
		if policy.IsZeroOID(oldOID) && policy.IsZeroOID(newOID) {
			closeGzipOnErr()
			return nil, http.StatusBadRequest, errors.New("proxy: receive-pack command has zero old and new OIDs")
		}

		if err := policy.CheckRefFormat(refname); err != nil {
			closeGzipOnErr()
			return nil, http.StatusForbidden, fmt.Errorf("proxy: invalid ref format %q: %w", refname, err)
		}
		if eff.DenyDeleteRefs && policy.IsZeroOID(newOID) {
			closeGzipOnErr()
			return nil, http.StatusForbidden, fmt.Errorf("proxy: deleting ref %q is denied by policy", refname)
		}
		if !policy.IsPushRefAllowed(eff, refname) {
			closeGzipOnErr()
			return nil, http.StatusForbidden, fmt.Errorf("proxy: pushing ref %q is not allowed by policy", refname)
		}
		seenCommand = true
	}

	if !sawFlush {
		closeGzipOnErr()
		return nil, http.StatusBadRequest, errors.New("proxy: git-receive-pack missing flush-pkt")
	}
	if !seenCommand {
		closeGzipOnErr()
		if len(eff.AllowPushRefs) == 0 {
			return nil, http.StatusForbidden, errors.New("proxy: git push is denied under read-only push policy")
		}
		return nil, http.StatusBadRequest, errors.New("proxy: git-receive-pack contains no ref update commands")
	}

	remaining := maxBytes - int64(prefixBuf.Len())
	capped := &cappedReceiveReader{
		r:         rawStream,
		remaining: remaining,
		gr:        gr,
		origBody:  body,
	}
	decompressed := &gitReceiveStream{
		r:      io.MultiReader(bytes.NewReader(prefixBuf.Bytes()), capped),
		closer: capped,
	}

	return &GitRequestDecision{
		OwnerRepo:        ownerRepo,
		Operation:        "receive_pack",
		DecompressedBody: decompressed,
		StripEncoding:    true,
	}, 0, nil
}

func hasEffectivePushPermission(eff policy.EffectivePolicy) bool {
	if len(eff.AllowPushRefs) == 0 {
		return false
	}
	prof := policy.RepoPolicy{
		AllowedRepos:   []string{"a/b"},
		AllowPushRefs:  eff.AllowPushRefs,
		DenyPushRefs:   eff.DenyPushRefs,
		DenyDeleteRefs: eff.DenyDeleteRefs,
	}
	for _, allowPat := range eff.AllowPushRefs {
		probe := allowPat
		if allowPat == "refs/**" || allowPat == "**" {
			probe = "refs/heads/**"
		}
		if _, err := policy.MergeEffectivePolicy(prof, nil, []string{probe}); err == nil {
			return true
		}
	}
	return false
}

func isAllowedReceivePackCapability(tok string) bool {
	switch tok {
	case "report-status", "report-status-v2", "side-band-64k", "quiet", "atomic", "ofs-delta":
		return true
	}
	if val, ok := strings.CutPrefix(tok, "agent="); ok {
		return len(val) > 0 && len(val) <= 128
	}
	if val, ok := strings.CutPrefix(tok, "object-format="); ok {
		return val == gitObjectFormatLegacy || val == "sha256"
	}
	return false
}

func isPushCertPayload(payload []byte) bool {
	if bytes.Equal(payload, []byte("push-cert")) {
		return true
	}
	if bytes.HasPrefix(payload, []byte("push-cert")) && len(payload) > len("push-cert") {
		next := payload[len("push-cert")]
		if next == 0 || next == ' ' || next == '\n' || next == '\r' || next == '-' || next == '=' {
			return true
		}
	}
	if bytes.HasPrefix(payload, []byte("certificate version ")) {
		return true
	}
	return false
}

func parseGitPktLen(hdr [4]byte) (int, bool) {
	val := 0
	for i := 0; i < 4; i++ {
		b := hdr[i]
		var nib int
		switch {
		case b >= '0' && b <= '9':
			nib = int(b - '0')
		case b >= 'a' && b <= 'f':
			nib = int(b-'a') + 10
		case b >= 'A' && b <= 'F':
			nib = int(b-'A') + 10
		default:
			return 0, false
		}
		val = (val << 4) | nib
	}
	return val, true
}

func rawRequestPath(r *http.Request) string {
	if strings.HasPrefix(r.RequestURI, "/") {
		pathOnly, _, _ := strings.Cut(r.RequestURI, "?")
		return pathOnly
	}
	if r.URL.RawPath != "" {
		return r.URL.RawPath
	}
	return r.URL.Path
}

type cappedReceiveReader struct {
	r         io.Reader
	remaining int64
	gr        *gzip.Reader
	origBody  io.Closer
	closed    bool
}

func (c *cappedReceiveReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if c.remaining <= 0 {
		var probe [1]byte
		_, err := io.ReadFull(c.r, probe[:])
		if err == nil {
			return 0, ErrGitReceiveTooLarge
		}
		if errors.Is(err, errCompressedTooLarge) {
			return 0, ErrGitReceiveTooLarge
		}
		if err == io.EOF {
			if cerr := c.closeGzip(); cerr != nil {
				return 0, cerr
			}
			return 0, io.EOF
		}
		return 0, err
	}

	buf := p
	if int64(len(buf)) > c.remaining {
		buf = p[:c.remaining]
	}
	n, err := c.r.Read(buf)
	c.remaining -= int64(n)
	if errors.Is(err, errCompressedTooLarge) {
		return n, ErrGitReceiveTooLarge
	}
	if err == io.EOF {
		if cerr := c.closeGzip(); cerr != nil {
			return n, cerr
		}
	}
	return n, err
}

// gzipHeaderLimitReader caps bytes read while gzip.NewReader parses the gzip
// header so unterminated FNAME/FCOMMENT fields cannot OOM the broker. Once
// unlock() is called after gzip.NewReader succeeds, the stream passes through
// without enforcing the header cap on the compressed payload.
type gzipHeaderLimitReader struct {
	r         io.Reader
	remaining int64
	unlocked  bool
	exceeded  bool
}

func (g *gzipHeaderLimitReader) Read(p []byte) (int, error) {
	if g.unlocked {
		return g.r.Read(p)
	}
	if len(p) == 0 {
		return 0, nil
	}
	if g.remaining <= 0 {
		g.exceeded = true
		return 0, errGzipHeaderTooLarge
	}
	if int64(len(p)) > g.remaining {
		p = p[:g.remaining]
	}
	n, err := g.r.Read(p)
	g.remaining -= int64(n)
	return n, err
}

func (g *gzipHeaderLimitReader) unlock() {
	g.unlocked = true
}

// overflowLimitReader reads at most remaining bytes and returns
// errCompressedTooLarge if additional input bytes exist beyond the cap.
type overflowLimitReader struct {
	r         io.Reader
	remaining int64
	exceeded  bool
}

func (o *overflowLimitReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if o.remaining <= 0 {
		var probe [1]byte
		_, err := io.ReadFull(o.r, probe[:])
		if err == nil {
			o.exceeded = true
			return 0, errCompressedTooLarge
		}
		return 0, err
	}
	if int64(len(p)) > o.remaining {
		p = p[:o.remaining]
	}
	n, err := o.r.Read(p)
	o.remaining -= int64(n)
	return n, err
}

func (c *cappedReceiveReader) closeGzip() error {
	if c.gr == nil {
		return nil
	}
	gr := c.gr
	c.gr = nil
	return gr.Close()
}

func (c *cappedReceiveReader) Close() error {
	if c.closed {
		return nil
	}
	c.closed = true
	var firstErr error
	if err := c.closeGzip(); err != nil {
		firstErr = err
	}
	if c.origBody != nil {
		if err := c.origBody.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

type gitReceiveStream struct {
	r      io.Reader
	closer io.Closer
}

func (s *gitReceiveStream) Read(p []byte) (int, error) {
	return s.r.Read(p)
}

func (s *gitReceiveStream) Close() error {
	if s.closer != nil {
		return s.closer.Close()
	}
	return nil
}
