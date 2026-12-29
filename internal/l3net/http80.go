package l3net

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gosuda/cohotfs/internal/policy"
)

const (
	// PlaceholderPrefix is the fixed prefix of every broker-issued placeholder token.
	PlaceholderPrefix = "cohotfs_ph_"

	// MaxHTTP80HeaderBytes caps raw HTTP/1.1 request headers and trailers on port 80 (16 KiB).
	MaxHTTP80HeaderBytes = 16 << 10

	// DefaultHTTP80HeaderTimeout bounds reading HTTP/1.1 request headers from guest.
	DefaultHTTP80HeaderTimeout = 15 * time.Second

	// DefaultHTTP80IOTimeout bounds upstream response header reads and writes.
	DefaultHTTP80IOTimeout = 60 * time.Second

	maxHTTP80ChunkLineBytes = 1024
	maxHTTP80ChunkSize      = 64 << 20
	maxHTTP80InfoResponses  = 8
	http80ErrorWriteTimeout = 5 * time.Second
	scanSubChunkSize        = 4096
)

var (
	// ErrPlaceholderDetected is returned by ScanWriter when a placeholder pattern
	// (raw or 3-offset standard/URL-safe Base64) matches in the stream.
	ErrPlaceholderDetected = errors.New("l3net: placeholder token detected")

	errHTTP80BadRequest        = errors.New("l3net: invalid HTTP/1.1 request")
	errHTTP80HeadersTooLarge   = errors.New("l3net: HTTP/1.1 headers exceed 16 KiB")
	errHTTP80MITMBlocked       = errors.New("l3net: MITM domain blocked on plaintext HTTP :80")
	errHTTP80ExpectationFailed = errors.New("l3net: unsupported Expect header")
)

type idleDeadlineConn struct {
	net.Conn
	readIdle  time.Duration
	writeIdle time.Duration
}

func (c *idleDeadlineConn) Read(p []byte) (int, error) {
	if c.readIdle > 0 {
		_ = c.Conn.SetReadDeadline(time.Now().Add(c.readIdle))
	}
	return c.Conn.Read(p)
}

func (c *idleDeadlineConn) Write(p []byte) (int, error) {
	if c.writeIdle > 0 {
		_ = c.Conn.SetWriteDeadline(time.Now().Add(c.writeIdle))
	}
	return c.Conn.Write(p)
}

type acNode struct {
	next  [256]int32
	depth int
	match bool
}

// PlaceholderScanner is a pure-Go Aho-Corasick DFA matcher for PlaceholderPrefix
// in raw form and in all 3-byte alignment offsets (0, 1, 2) of standard and
// URL-safe Base64 encodings. It is immutable and safe for concurrent use.
type PlaceholderScanner struct {
	nodes  []acNode
	maxLen int
}

// NewPlaceholderScanner compiles the Aho-Corasick DFA for "cohotfs_ph_" plus
// its 3-offset (0, 1, 2) standard and URL-safe Base64 invariant substrings.
func NewPlaceholderScanner() *PlaceholderScanner {
	patterns := buildPlaceholderPatterns(PlaceholderPrefix)
	return newAhoCorasickScanner(patterns)
}

func buildPlaceholderPatterns(prefix string) [][]byte {
	seen := make(map[string]struct{}, 7)
	patterns := make([][]byte, 0, 7)
	add := func(p string) {
		if p == "" {
			return
		}
		if _, dup := seen[p]; dup {
			return
		}
		seen[p] = struct{}{}
		patterns = append(patterns, []byte(p))
	}

	add(prefix)

	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.URLEncoding,
	}
	for _, enc := range encodings {
		for off := 0; off < 3; off++ {
			buf := make([]byte, off+len(prefix))
			copy(buf[off:], prefix)
			encoded := enc.EncodeToString(buf)
			// Leading Base64 characters tainted by the off unknown prefix bytes.
			start := (off*8 + 5) / 6
			// Trailing index of fully determined Base64 characters inside prefix.
			end := ((off + len(prefix)) * 8) / 6
			if end > start && end <= len(encoded) {
				add(encoded[start:end])
			}
		}
	}
	return patterns
}

func newAhoCorasickScanner(patterns [][]byte) *PlaceholderScanner {
	nodes := make([]acNode, 1)
	maxLen := 0

	for _, pat := range patterns {
		if len(pat) == 0 {
			continue
		}
		if len(pat) > maxLen {
			maxLen = len(pat)
		}
		u := int32(0)
		for _, b := range pat {
			v := nodes[u].next[b]
			if v == 0 {
				v = int32(len(nodes))
				nodes = append(nodes, acNode{depth: nodes[u].depth + 1})
				nodes[u].next[b] = v
			}
			u = v
		}
		nodes[u].match = true
	}

	fail := make([]int32, len(nodes))
	queue := make([]int32, 0, len(nodes))
	for b := 0; b < 256; b++ {
		if v := nodes[0].next[b]; v != 0 {
			fail[v] = 0
			queue = append(queue, v)
		}
	}

	for head := 0; head < len(queue); head++ {
		u := queue[head]
		if nodes[fail[u]].match {
			nodes[u].match = true
		}
		for b := 0; b < 256; b++ {
			v := nodes[u].next[b]
			if v != 0 {
				fail[v] = nodes[fail[u]].next[b]
				queue = append(queue, v)
			} else {
				nodes[u].next[b] = nodes[fail[u]].next[b]
			}
		}
	}

	return &PlaceholderScanner{
		nodes:  nodes,
		maxLen: maxLen,
	}
}

// Contains reports whether data contains any placeholder pattern.
func (s *PlaceholderScanner) Contains(data []byte) bool {
	if s == nil || len(s.nodes) == 0 {
		return false
	}
	state := int32(0)
	for _, b := range data {
		state = s.nodes[state].next[b]
		if s.nodes[state].match {
			return true
		}
	}
	return false
}

// ContainsString reports whether str contains any placeholder pattern.
func (s *PlaceholderScanner) ContainsString(str string) bool {
	if s == nil || len(s.nodes) == 0 {
		return false
	}
	state := int32(0)
	for i := 0; i < len(str); i++ {
		state = s.nodes[state].next[str[i]]
		if s.nodes[state].match {
			return true
		}
	}
	return false
}

// ScanWriter is a streaming prefix-hold io.Writer backed by a PlaceholderScanner.
// It holds the longest active pattern prefix so that if a match completes, it
// triggers onMatch and returns ErrPlaceholderDetected BEFORE any byte of the
// matched pattern is written to dst.
type ScanWriter struct {
	scanner  *PlaceholderScanner
	dst      io.Writer
	onMatch  func()
	once     sync.Once
	state    int32
	pending  []byte
	detected bool
}

// NewScanWriter creates a streaming prefix-hold writer wrapping dst.
func (s *PlaceholderScanner) NewScanWriter(dst io.Writer, onMatch func()) *ScanWriter {
	capHint := scanSubChunkSize + s.maxLen
	if capHint < 64 {
		capHint = 64
	}
	return &ScanWriter{
		scanner: s,
		dst:     dst,
		onMatch: onMatch,
		pending: make([]byte, 0, capHint),
	}
}

// Detected reports whether a placeholder match has been triggered.
func (w *ScanWriter) Detected() bool {
	return w.detected
}

// Write scans p through the Aho-Corasick DFA while holding active prefixes.
// Zero bytes of any matching pattern ever reach the underlying writer.
func (w *ScanWriter) Write(p []byte) (int, error) {
	if w.detected {
		return 0, ErrPlaceholderDetected
	}
	if len(p) == 0 {
		return 0, nil
	}

	nodes := w.scanner.nodes
	total := 0
	for len(p) > 0 {
		n := len(p)
		if n > scanSubChunkSize {
			n = scanSubChunkSize
		}
		chunk := p[:n]
		p = p[n:]

		for _, b := range chunk {
			w.state = nodes[w.state].next[b]
			w.pending = append(w.pending, b)
			if nodes[w.state].match {
				w.detected = true
				w.pending = w.pending[:0]
				if w.onMatch != nil {
					w.once.Do(w.onMatch)
				}
				return total, ErrPlaceholderDetected
			}
		}

		hold := nodes[w.state].depth
		if hold > len(w.pending) {
			hold = len(w.pending)
		}
		safeLen := len(w.pending) - hold
		if safeLen > 0 {
			if err := writeFull(w.dst, w.pending[:safeLen]); err != nil {
				return total, err
			}
			copy(w.pending, w.pending[safeLen:])
			w.pending = w.pending[:hold]
		}
		total += n
	}

	return total, nil
}

// Flush writes any remaining held prefix bytes after the stream completes cleanly.
func (w *ScanWriter) Flush() error {
	if w.detected {
		return ErrPlaceholderDetected
	}
	if len(w.pending) == 0 {
		return nil
	}
	if err := writeFull(w.dst, w.pending); err != nil {
		return err
	}
	w.pending = w.pending[:0]
	return nil
}

// HTTP80Config configures HandleHTTP80 for a single guest TCP :80 flow.
type HTTP80Config struct {
	DestIP        netip.Addr
	VIPMap        *VIPMap
	Scanner       *PlaceholderScanner
	DialContext   func(ctx context.Context, network, addr string) (net.Conn, error)
	AuditFunc     func(AuditEventHeader)
	HeaderTimeout time.Duration
	IOTimeout     time.Duration
}

// HandleHTTP80 processes a plaintext HTTP/1.1 connection on port 80 with strict
// request validation, MITM host rejection, request-line/header placeholder
// scanning prior to sending 0 bytes upstream, and streaming prefix-hold body
// scanning (including dechunked bodies and trailers).
func HandleHTTP80(ctx context.Context, guestConn net.Conn, cfg HTTP80Config) {
	defer guestConn.Close()

	if !cfg.DestIP.IsValid() || policy.IsSSRFBlocked(cfg.DestIP, false) {
		return
	}
	scanner := cfg.Scanner
	if scanner == nil {
		scanner = NewPlaceholderScanner()
	}
	dialFn := cfg.DialContext
	if dialFn == nil {
		d := &net.Dialer{Timeout: DefaultDialTimeout}
		dialFn = d.DialContext
	}
	headerTimeout := cfg.HeaderTimeout
	if headerTimeout <= 0 {
		headerTimeout = DefaultHTTP80HeaderTimeout
	}
	ioTimeout := cfg.IOTimeout
	if ioTimeout <= 0 {
		ioTimeout = DefaultHTTP80IOTimeout
	}

	emitAudit := func(ev AuditEventHeader) {
		if cfg.AuditFunc != nil {
			cfg.AuditFunc(ev)
		}
	}

	guestIdle := &idleDeadlineConn{Conn: guestConn, writeIdle: ioTimeout}
	br := bufio.NewReaderSize(guestIdle, MaxHTTP80HeaderBytes)
	var upConn net.Conn
	var upIdle *idleDeadlineConn
	var upReader *bufio.Reader
	closeUpstream := func() {
		if upConn != nil {
			_ = upConn.SetDeadline(time.Now())
			_ = upConn.Close()
			upConn = nil
			upIdle = nil
			upReader = nil
		}
	}
	defer closeUpstream()

	for {
		if ctx.Err() != nil {
			return
		}
		// Enforce a fixed total header read deadline (anti-slowloris).
		guestIdle.readIdle = 0
		_ = guestConn.SetReadDeadline(time.Now().Add(headerTimeout))
		rawHeaders, err := readRawHTTPHeaders(br, MaxHTTP80HeaderBytes)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return
			}
			if errors.Is(err, errHTTP80HeadersTooLarge) {
				writeSimpleHTTPResponse(guestConn, "431 Request Header Fields Too Large", "headers too large")
			} else {
				writeSimpleHTTPResponse(guestConn, "400 Bad Request", "invalid HTTP request")
			}
			return
		}

		parsedMeta, err := validateRawHTTP80Headers(rawHeaders, cfg.VIPMap)
		if err != nil {
			if errors.Is(err, errHTTP80MITMBlocked) {
				emitAudit(AuditEventHeader{
					Event:  "http80_mitm_host_blocked",
					Host:   parsedMeta.normHost,
					Method: parsedMeta.method,
					Path:   sanitizeAuditPath(parsedMeta.path, scanner),
					Detail: "mitm_domain_on_http80",
				})
				writeSimpleHTTPResponse(guestConn, "403 Forbidden", "MITM domain blocked on HTTP :80")
				return
			}
			if errors.Is(err, errHTTP80ExpectationFailed) {
				writeSimpleHTTPResponse(guestConn, "417 Expectation Failed", "unsupported Expect header")
				return
			}
			writeSimpleHTTPResponse(guestConn, "400 Bad Request", "invalid HTTP request")
			return
		}

		req, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(rawHeaders)))
		if err != nil {
			writeSimpleHTTPResponse(guestConn, "400 Bad Request", "invalid HTTP request")
			return
		}

		// Scan entire raw request line + headers BEFORE sending 0 bytes upstream.
		if scanner.Contains(rawHeaders) {
			closeUpstream()
			emitAudit(AuditEventHeader{
				Event:  "http80_placeholder_blocked",
				Host:   parsedMeta.normHost,
				Method: req.Method,
				Path:   sanitizeAuditPath(req.URL.Path, scanner),
				Detail: "request_header",
			})
			writeSimpleHTTPResponse(guestConn, "403 Forbidden", "blocked: placeholder token")
			return
		}

		// Dial upstream only after request validation and header scan pass.
		if upConn == nil {
			dialCtx, cancel := context.WithTimeout(ctx, DefaultDialTimeout)
			c, dialErr := dialFn(dialCtx, "tcp", net.JoinHostPort(cfg.DestIP.Unmap().String(), "80"))
			cancel()
			if dialErr != nil {
				writeSimpleHTTPResponse(guestConn, "502 Bad Gateway", "upstream dial failed")
				return
			}
			upConn = c
			upIdle = &idleDeadlineConn{Conn: upConn, readIdle: ioTimeout, writeIdle: ioTimeout}
			upReader = bufio.NewReader(upIdle)
		}

		// Serialize sanitized request headers to upstream with sliding write deadline.
		outHeaders := buildUpstreamHTTP80Headers(req, parsedMeta.normHost, parsedMeta.isChunked, parsedMeta.hasCL)
		if err := writeFull(upIdle, outHeaders); err != nil {
			closeUpstream()
			writeSimpleHTTPResponse(guestConn, "502 Bad Gateway", "upstream write failed")
			return
		}

		// Because Expect: 100-continue is stripped before forwarding upstream,
		// acknowledge HTTP/1.1 clients expecting a body immediately so curl and
		// strict HTTP/1.1 clients do not stall waiting for 100 Continue.
		if parsedMeta.expect100Continue && req.ProtoMajor == 1 && req.ProtoMinor >= 1 && (parsedMeta.isChunked || req.ContentLength > 0) {
			_ = guestConn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if err := writeFull(guestConn, []byte("HTTP/1.1 100 Continue\r\n\r\n")); err != nil {
				closeUpstream()
				return
			}
			_ = guestConn.SetWriteDeadline(time.Time{})
		}

		// Stream body through prefix-hold scanner with sliding idle deadlines.
		guestIdle.readIdle = ioTimeout
		_ = guestConn.SetReadDeadline(time.Now().Add(ioTimeout))
		abortUp := func() {
			if upConn != nil {
				_ = upConn.SetDeadline(time.Now())
				_ = upConn.Close()
			}
		}

		var bodyErr error
		switch {
		case parsedMeta.isChunked:
			bodyErr = forwardChunkedBodyScanned(br, upIdle, scanner, abortUp)
		case req.ContentLength > 0:
			bodyErr = forwardFixedBodyScanned(br, upIdle, req.ContentLength, scanner, abortUp)
		}
		guestIdle.readIdle = 0
		if bodyErr != nil {
			closeUpstream()
			if errors.Is(bodyErr, ErrPlaceholderDetected) {
				emitAudit(AuditEventHeader{
					Event:  "http80_placeholder_blocked",
					Host:   parsedMeta.normHost,
					Method: req.Method,
					Path:   sanitizeAuditPath(req.URL.Path, scanner),
					Detail: "request_body",
				})
				writeSimpleHTTPResponse(guestConn, "403 Forbidden", "blocked: placeholder token")
				return
			}
			if errors.Is(bodyErr, errHTTP80BadRequest) || errors.Is(bodyErr, errHTTP80HeadersTooLarge) {
				writeSimpleHTTPResponse(guestConn, "400 Bad Request", "invalid HTTP request body")
				return
			}
			writeSimpleHTTPResponse(guestConn, "502 Bad Gateway", "upstream body relay failed")
			return
		}
		_ = upConn.SetWriteDeadline(time.Time{})

		// Read upstream response, looping past non-101 1xx informational responses
		// so keep-alive framing never loses synchronization.
		var resp *http.Response
		infoCount := 0
		for {
			r, rerr := http.ReadResponse(upReader, req)
			if rerr != nil {
				closeUpstream()
				writeSimpleHTTPResponse(guestConn, "502 Bad Gateway", "upstream response failed")
				return
			}
			if r.StatusCode == http.StatusSwitchingProtocols {
				_ = r.Body.Close()
				closeUpstream()
				return
			}
			if r.StatusCode >= 100 && r.StatusCode <= 199 {
				_ = r.Body.Close()
				infoCount++
				if infoCount > maxHTTP80InfoResponses {
					closeUpstream()
					writeSimpleHTTPResponse(guestConn, "502 Bad Gateway", "too many informational responses")
					return
				}
				continue
			}
			resp = r
			break
		}

		writeErr := resp.Write(guestIdle)
		_ = resp.Body.Close()
		_ = guestConn.SetWriteDeadline(time.Time{})
		_ = upConn.SetReadDeadline(time.Time{})
		if writeErr != nil {
			return
		}

		if req.Close || resp.Close || (req.ProtoMajor == 1 && req.ProtoMinor == 0) {
			return
		}
	}
}

func readRawHTTPHeaders(br *bufio.Reader, maxBytes int) ([]byte, error) {
	buf := make([]byte, 0, 1024)
	for {
		line, err := readBoundedLine(br, maxBytes-len(buf))
		if err != nil {
			if errors.Is(err, io.EOF) && len(buf) == 0 && len(line) == 0 {
				return nil, io.EOF
			}
			if errors.Is(err, errHTTP80HeadersTooLarge) {
				return nil, errHTTP80HeadersTooLarge
			}
			return nil, errHTTP80BadRequest
		}
		if len(line) < 2 || line[len(line)-2] != '\r' || line[len(line)-1] != '\n' {
			return nil, errHTTP80BadRequest
		}
		// Reject bare CR or NUL inside header line.
		inner := line[:len(line)-2]
		if bytes.IndexByte(inner, '\r') >= 0 || bytes.IndexByte(inner, 0) >= 0 {
			return nil, errHTTP80BadRequest
		}
		buf = append(buf, line...)
		if len(inner) == 0 {
			if len(buf) <= 2 {
				return nil, errHTTP80BadRequest
			}
			return buf, nil
		}
	}
}

func readBoundedLine(br *bufio.Reader, limit int) ([]byte, error) {
	if limit <= 0 {
		return nil, errHTTP80HeadersTooLarge
	}
	var line []byte
	for {
		frag, err := br.ReadSlice('\n')
		if len(line)+len(frag) > limit {
			return nil, errHTTP80HeadersTooLarge
		}
		line = append(line, frag...)
		if err == nil {
			return line, nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return line, err
	}
}

type http80HeaderMeta struct {
	method            string
	path              string
	normHost          string
	isChunked         bool
	hasCL             bool
	expect100Continue bool
}

func validateRawHTTP80Headers(raw []byte, vipMap *VIPMap) (http80HeaderMeta, error) {
	var meta http80HeaderMeta
	trimmed := bytes.TrimSuffix(raw, []byte("\r\n\r\n"))
	lines := bytes.Split(trimmed, []byte("\r\n"))
	if len(lines) < 2 {
		return meta, errHTTP80BadRequest
	}

	// Strict request line: METHOD SP REQUEST-TARGET SP HTTP-VERSION.
	reqLine := string(lines[0])
	sp1 := strings.IndexByte(reqLine, ' ')
	if sp1 <= 0 {
		return meta, errHTTP80BadRequest
	}
	rest := reqLine[sp1+1:]
	sp2 := strings.IndexByte(rest, ' ')
	if sp2 <= 0 || strings.IndexByte(rest[sp2+1:], ' ') >= 0 {
		return meta, errHTTP80BadRequest
	}
	method := reqLine[:sp1]
	target := rest[:sp2]
	version := rest[sp2+1:]

	if !isValidHTTPToken(method) {
		return meta, errHTTP80BadRequest
	}
	if strings.EqualFold(method, "CONNECT") {
		return meta, errHTTP80BadRequest
	}
	if version != "HTTP/1.1" && version != "HTTP/1.0" {
		return meta, errHTTP80BadRequest
	}
	// Reject absolute-form and authority-form targets; only origin-form (or OPTIONS *).
	if target == "*" {
		if method != http.MethodOptions {
			return meta, errHTTP80BadRequest
		}
	} else if !strings.HasPrefix(target, "/") {
		return meta, errHTTP80BadRequest
	}

	meta.method = method
	if qIdx := strings.IndexByte(target, '?'); qIdx >= 0 {
		meta.path = target[:qIdx]
	} else {
		meta.path = target
	}

	hostCount := 0
	rawHost := ""
	clCount := 0
	teCount := 0
	teVal := ""

	for _, lineBytes := range lines[1:] {
		if len(lineBytes) == 0 {
			return meta, errHTTP80BadRequest
		}
		// Reject obs-fold (header continuation starting with space or tab).
		if lineBytes[0] == ' ' || lineBytes[0] == '\t' {
			return meta, errHTTP80BadRequest
		}
		colon := bytes.IndexByte(lineBytes, ':')
		if colon <= 0 {
			return meta, errHTTP80BadRequest
		}
		name := string(lineBytes[:colon])
		if !isValidHTTPToken(name) {
			return meta, errHTTP80BadRequest
		}
		val := strings.Trim(string(lineBytes[colon+1:]), " \t")

		switch strings.ToLower(name) {
		case "host":
			hostCount++
			rawHost = val
		case "content-length":
			clCount++
			if val == "" {
				return meta, errHTTP80BadRequest
			}
			for i := 0; i < len(val); i++ {
				if val[i] < '0' || val[i] > '9' {
					return meta, errHTTP80BadRequest
				}
			}
			if _, err := strconv.ParseInt(val, 10, 64); err != nil {
				return meta, errHTTP80BadRequest
			}
		case "transfer-encoding":
			teCount++
			teVal = val
		case "upgrade":
			if val != "" {
				return meta, errHTTP80BadRequest
			}
		case "connection":
			for _, tok := range strings.Split(val, ",") {
				if strings.EqualFold(strings.TrimSpace(tok), "upgrade") {
					return meta, errHTTP80BadRequest
				}
			}
		case "expect":
			if val != "" {
				if !strings.EqualFold(val, "100-continue") {
					return meta, errHTTP80ExpectationFailed
				}
				meta.expect100Continue = true
			}
		}
	}

	// Enforce single non-empty Host (even for HTTP/1.0).
	if hostCount != 1 {
		return meta, errHTTP80BadRequest
	}
	if clCount > 1 || teCount > 1 || (clCount > 0 && teCount > 0) {
		return meta, errHTTP80BadRequest
	}
	meta.hasCL = clCount == 1
	if teCount == 1 {
		if version == "HTTP/1.0" {
			return meta, errHTTP80BadRequest
		}
		if !strings.EqualFold(teVal, "chunked") {
			return meta, errHTTP80BadRequest
		}
		meta.isChunked = true
	}

	normHost, err := normalizeHTTP80Host(rawHost)
	if err != nil {
		return meta, errHTTP80BadRequest
	}
	meta.normHost = normHost

	if vipMap != nil && vipMap.IsMITMDomain(normHost) {
		return meta, errHTTP80MITMBlocked
	}

	return meta, nil
}

func normalizeHTTP80Host(rawHost string) (string, error) {
	if rawHost == "" || len(rawHost) > 260 {
		return "", errHTTP80BadRequest
	}
	for i := 0; i < len(rawHost); i++ {
		b := rawHost[i]
		if b <= 0x20 || b >= 0x7f || b == '@' || b == '/' || b == '?' || b == '#' || b == '[' || b == ']' {
			return "", errHTTP80BadRequest
		}
	}

	hostPart := rawHost
	if idx := strings.IndexByte(rawHost, ':'); idx >= 0 {
		// Reject multiple colons, empty host, empty port ("example.com:"), or any port other than exact "80".
		if idx == 0 || strings.IndexByte(rawHost[idx+1:], ':') >= 0 {
			return "", errHTTP80BadRequest
		}
		portPart := rawHost[idx+1:]
		if portPart != "80" {
			return "", errHTTP80BadRequest
		}
		hostPart = rawHost[:idx]
	}

	if hostPart == "" || strings.HasPrefix(hostPart, ".") || strings.HasSuffix(hostPart, "..") {
		return "", errHTTP80BadRequest
	}

	norm := strings.ToLower(strings.TrimSuffix(hostPart, "."))
	if norm == "" {
		return "", errHTTP80BadRequest
	}

	if ip, err := netip.ParseAddr(norm); err == nil {
		if !ip.Is4() || ip.Zone() != "" {
			return "", errHTTP80BadRequest
		}
		return norm, nil
	}

	if _, err := policy.NormalizeHostKey(norm); err != nil {
		return "", errHTTP80BadRequest
	}
	return norm, nil
}

func isValidHTTPToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		isAlpha := (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
		isDigit := b >= '0' && b <= '9'
		isSpecial := strings.IndexByte("!#$%&'*+-.^_`|~", b) >= 0
		if !isAlpha && !isDigit && !isSpecial {
			return false
		}
	}
	return true
}

func buildUpstreamHTTP80Headers(req *http.Request, normHost string, isChunked, hasCL bool) []byte {
	var buf bytes.Buffer
	_, _ = fmt.Fprintf(&buf, "%s %s %s\r\n", req.Method, req.RequestURI, req.Proto)
	_, _ = fmt.Fprintf(&buf, "Host: %s\r\n", normHost)
	hdr := req.Header.Clone()
	hdr.Del("Host")
	hdr.Del("Expect")
	hdr.Del("Transfer-Encoding")
	hdr.Del("Content-Length")
	if isChunked {
		buf.WriteString("Transfer-Encoding: chunked\r\n")
	} else if req.ContentLength > 0 {
		buf.WriteString("Content-Length: ")
		buf.WriteString(strconv.FormatInt(req.ContentLength, 10))
		buf.WriteString("\r\n")
	} else if hasCL {
		buf.WriteString("Content-Length: 0\r\n")
	}
	_ = hdr.Write(&buf)
	buf.WriteString("\r\n")
	return buf.Bytes()
}

func forwardFixedBodyScanned(br *bufio.Reader, upWriter io.Writer, contentLen int64, scanner *PlaceholderScanner, onMatch func()) error {
	sw := scanner.NewScanWriter(upWriter, onMatch)
	if _, err := io.CopyN(sw, br, contentLen); err != nil {
		return err
	}
	return sw.Flush()
}

func validateChunkedTrailerLine(inner []byte) error {
	if bytes.IndexByte(inner, '\r') >= 0 || bytes.IndexByte(inner, 0) >= 0 {
		return errHTTP80BadRequest
	}
	// Reject obs-fold continuation lines.
	if inner[0] == ' ' || inner[0] == '\t' {
		return errHTTP80BadRequest
	}
	colon := bytes.IndexByte(inner, ':')
	if colon <= 0 {
		return errHTTP80BadRequest
	}
	name := string(inner[:colon])
	if !isValidHTTPToken(name) {
		return errHTTP80BadRequest
	}
	switch strings.ToLower(name) {
	case "content-length", "transfer-encoding", "host", "upgrade", "connection", "te":
		return errHTTP80BadRequest
	}
	for _, b := range inner[colon+1:] {
		if (b < 0x20 && b != '\t') || b == 0x7f {
			return errHTTP80BadRequest
		}
	}
	return nil
}

func forwardChunkedBodyScanned(br *bufio.Reader, upWriter io.Writer, scanner *PlaceholderScanner, onMatch func()) error {
	cw := httputil.NewChunkedWriter(upWriter)
	sw := scanner.NewScanWriter(cw, onMatch)

	for {
		sizeLine, err := readBoundedLine(br, maxHTTP80ChunkLineBytes)
		if err != nil {
			if errors.Is(err, errHTTP80HeadersTooLarge) {
				return errHTTP80HeadersTooLarge
			}
			return errHTTP80BadRequest
		}
		if len(sizeLine) < 3 || sizeLine[len(sizeLine)-2] != '\r' || sizeLine[len(sizeLine)-1] != '\n' {
			return errHTTP80BadRequest
		}
		lineBody := sizeLine[:len(sizeLine)-2]
		if bytes.IndexByte(lineBody, '\r') >= 0 || bytes.IndexByte(lineBody, 0) >= 0 {
			return errHTTP80BadRequest
		}
		if scanner.Contains(lineBody) {
			onMatch()
			return ErrPlaceholderDetected
		}
		// Strip optional chunk extensions after ';'.
		if semi := bytes.IndexByte(lineBody, ';'); semi >= 0 {
			lineBody = lineBody[:semi]
		}
		sizeStr := strings.Trim(string(lineBody), " \t")
		if sizeStr == "" || len(sizeStr) > 16 {
			return errHTTP80BadRequest
		}
		chunkSize, err := strconv.ParseUint(sizeStr, 16, 64)
		if err != nil || chunkSize > maxHTTP80ChunkSize {
			return errHTTP80BadRequest
		}

		if chunkSize == 0 {
			break
		}

		if _, err := io.CopyN(sw, br, int64(chunkSize)); err != nil {
			return err
		}

		var crlf [2]byte
		if _, err := io.ReadFull(br, crlf[:]); err != nil {
			return errHTTP80BadRequest
		}
		if crlf[0] != '\r' || crlf[1] != '\n' {
			return errHTTP80BadRequest
		}
	}

	if err := sw.Flush(); err != nil {
		return err
	}
	if err := cw.Close(); err != nil {
		return err
	}

	// Read and strictly validate optional trailer lines up to the terminating
	// empty CRLF line, scanning all trailer bytes before writing to upstream.
	var trailers bytes.Buffer
	for {
		line, err := readBoundedLine(br, MaxHTTP80HeaderBytes-trailers.Len())
		if err != nil {
			if errors.Is(err, errHTTP80HeadersTooLarge) {
				return errHTTP80HeadersTooLarge
			}
			return errHTTP80BadRequest
		}
		if len(line) < 2 || line[len(line)-2] != '\r' || line[len(line)-1] != '\n' {
			return errHTTP80BadRequest
		}
		inner := line[:len(line)-2]
		if len(inner) > 0 {
			if err := validateChunkedTrailerLine(inner); err != nil {
				return err
			}
		}
		trailers.Write(line)
		if len(inner) == 0 {
			break
		}
	}

	trailerBytes := trailers.Bytes()
	if scanner.Contains(trailerBytes) {
		onMatch()
		return ErrPlaceholderDetected
	}
	return writeFull(upWriter, trailerBytes)
}

func sanitizeAuditPath(path string, scanner *PlaceholderScanner) string {
	if path == "" {
		return "/"
	}
	if len(path) > 256 {
		path = path[:256]
	}
	if scanner != nil && scanner.ContainsString(path) {
		return "[REDACTED]"
	}
	return path
}

func writeSimpleHTTPResponse(w io.Writer, status, body string) {
	if dl, ok := w.(interface{ SetWriteDeadline(time.Time) error }); ok {
		_ = dl.SetWriteDeadline(time.Now().Add(http80ErrorWriteTimeout))
		defer func() { _ = dl.SetWriteDeadline(time.Time{}) }()
	}
	resp := fmt.Sprintf("HTTP/1.1 %s\r\nConnection: close\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n%s", status, len(body), body)
	_ = writeFull(w, []byte(resp))
}
