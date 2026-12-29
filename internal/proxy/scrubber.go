package proxy

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

// ErrSecretLeaked is returned by ScrubStreamWriter when an upstream response
// body matches any protected secret representation.
var ErrSecretLeaked = errors.New("upstream response attempted to reflect secret")

var redactedReplacement = []byte("[REDACTED]")

// SecretSpec describes a single secret value (and optional HTTP Basic username)
// whose raw and encoded variants must be blocked from reflection.
type SecretSpec struct {
	Value         string
	BasicUsername string
}

// BuildSecretPatterns expands specs into a deterministic, deduplicated list of
// patterns covering raw values, 3-byte alignment offsets (0, 1, 2) of both
// standard Base64 and URL-safe Base64 (using boundary-invariant inner
// substrings), HTTP Basic base64(user:value) plus its 3-offset alignment
// substrings when BasicUsername is non-empty, and URL-encoded forms.
func BuildSecretPatterns(specs []SecretSpec) []string {
	seen := make(map[string]struct{})
	var patterns []string
	add := func(p string) {
		if p == "" {
			return
		}
		if _, dup := seen[p]; dup {
			return
		}
		seen[p] = struct{}{}
		patterns = append(patterns, p)
	}

	for _, spec := range specs {
		if spec.Value == "" {
			continue
		}
		add(spec.Value)
		addBase64AlignmentPatterns(spec.Value, add)

		if spec.BasicUsername != "" {
			basic := spec.BasicUsername + ":" + spec.Value
			add(base64.StdEncoding.EncodeToString([]byte(basic)))
			add(base64.URLEncoding.EncodeToString([]byte(basic)))
			addBase64AlignmentPatterns(basic, add)
		}

		qe := url.QueryEscape(spec.Value)
		add(qe)
		add(lowercasePercentHex(qe))
		qeSlash := strings.ReplaceAll(qe, "%2F", "/")
		add(qeSlash)
		add(lowercasePercentHex(qeSlash))

		pe := url.PathEscape(spec.Value)
		add(pe)
		add(lowercasePercentHex(pe))
		peSlash := strings.ReplaceAll(pe, "%2F", "/")
		add(peSlash)
		add(lowercasePercentHex(peSlash))

		strictNoSlash := percentEncodeStrict(spec.Value, false)
		add(strictNoSlash)
		add(lowercasePercentHex(strictNoSlash))

		strictKeepSlash := percentEncodeStrict(spec.Value, true)
		add(strictKeepSlash)
		add(lowercasePercentHex(strictKeepSlash))

		if jsonEsc, err := json.Marshal(spec.Value); err == nil && len(jsonEsc) >= 2 {
			inner := string(jsonEsc[1 : len(jsonEsc)-1])
			add(inner)
			add(uppercaseUnicodeEscapes(inner))
		}
	}

	return patterns
}

func addBase64AlignmentPatterns(s string, add func(string)) {
	raw := []byte(s)
	if len(raw) == 0 {
		return
	}

	// Include full standard and URL-safe Base64 encodings (covers very short
	// inputs too; for inputs >= 3 bytes offset 0 below is already a prefix).
	add(base64.StdEncoding.EncodeToString(raw))
	add(base64.URLEncoding.EncodeToString(raw))

	encodings := []*base64.Encoding{
		base64.RawStdEncoding,
		base64.RawURLEncoding,
	}

	// Base64 maps 3 input bytes to 4 output characters. For each starting byte
	// alignment offset in {0, 1, 2}, drop leading characters mixed with
	// preceding bytes (0, 2, or 3 chars) and drop the trailing character when
	// the combined length is not a multiple of 3 (mixed with following bytes).
	for offset := 0; offset <= 2; offset++ {
		buf := make([]byte, offset+len(raw))
		copy(buf[offset:], raw)

		skip := 0
		switch offset {
		case 1:
			skip = 2
		case 2:
			skip = 3
		}
		drop := 0
		if len(buf)%3 != 0 {
			drop = 1
		}

		for _, enc := range encodings {
			encoded := enc.EncodeToString(buf)
			end := len(encoded) - drop
			if end-skip >= 3 {
				add(encoded[skip:end])
			}
		}
	}
}

func lowercasePercentHex(s string) string {
	if !strings.ContainsRune(s, '%') {
		return s
	}
	b := []byte(s)
	for i := 0; i+2 < len(b); i++ {
		if b[i] == '%' {
			if b[i+1] >= 'A' && b[i+1] <= 'F' {
				b[i+1] += 'a' - 'A'
			}
			if b[i+2] >= 'A' && b[i+2] <= 'F' {
				b[i+2] += 'a' - 'A'
			}
			i += 2
		}
	}
	return string(b)
}

func percentEncodeStrict(s string, keepSlash bool) string {
	const upperHex = "0123456789ABCDEF"
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		isUnreserved := (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '.' || c == '_' || c == '~'
		if isUnreserved || (keepSlash && c == '/') {
			sb.WriteByte(c)
		} else {
			sb.WriteByte('%')
			sb.WriteByte(upperHex[c>>4])
			sb.WriteByte(upperHex[c&0x0f])
		}
	}
	return sb.String()
}

func uppercaseUnicodeEscapes(s string) string {
	if !strings.Contains(s, `\u`) {
		return s
	}
	b := []byte(s)
	for i := 0; i+5 < len(b); i++ {
		if b[i] == '\\' && b[i+1] == 'u' {
			for j := i + 2; j <= i+5; j++ {
				if b[j] >= 'a' && b[j] <= 'f' {
					b[j] -= 'a' - 'A'
				}
			}
			i += 5
		}
	}
	return string(b)
}

type acEdge struct {
	ch   byte
	next int32
}

type acNode struct {
	edges  []acEdge
	fail   int32
	depth  int32
	output bool
}

// AhoCorasick is an immutable, deterministic pure-Go multi-pattern byte
// matcher safe for concurrent read-only use.
type AhoCorasick struct {
	nodes    []acNode
	rootNext [256]int32
	empty    bool
}

// NewAhoCorasick compiles a multi-pattern Aho-Corasick automaton over patterns.
func NewAhoCorasick(patterns []string) *AhoCorasick {
	ac := &AhoCorasick{
		nodes: make([]acNode, 1),
	}

	hasAny := false
	for _, pat := range patterns {
		if pat == "" {
			continue
		}
		hasAny = true
		u := int32(0)
		for i := 0; i < len(pat); i++ {
			ch := pat[i]
			nxt := ac.findEdge(u, ch)
			if nxt == 0 {
				nxt = int32(len(ac.nodes))
				ac.nodes = append(ac.nodes, acNode{
					depth: ac.nodes[u].depth + 1,
				})
				ac.insertEdge(u, ch, nxt)
			}
			u = nxt
		}
		ac.nodes[u].output = true
	}

	if !hasAny {
		ac.empty = true
		return ac
	}

	// Populate O(1) root transition table and seed BFS with depth-1 nodes.
	queue := make([]int32, 0, len(ac.nodes))
	for _, e := range ac.nodes[0].edges {
		ac.rootNext[e.ch] = e.next
		ac.nodes[e.next].fail = 0
		queue = append(queue, e.next)
	}

	for head := 0; head < len(queue); head++ {
		u := queue[head]
		for _, e := range ac.nodes[u].edges {
			v := e.next
			ch := e.ch

			f := ac.nodes[u].fail
			for f != 0 && ac.findEdge(f, ch) == 0 {
				f = ac.nodes[f].fail
			}
			if nxt := ac.findEdge(f, ch); nxt != 0 {
				ac.nodes[v].fail = nxt
			} else {
				ac.nodes[v].fail = 0
			}
			if ac.nodes[ac.nodes[v].fail].output {
				ac.nodes[v].output = true
			}
			queue = append(queue, v)
		}
	}

	return ac
}

func (ac *AhoCorasick) findEdge(u int32, ch byte) int32 {
	edges := ac.nodes[u].edges
	if len(edges) <= 8 {
		for _, e := range edges {
			if e.ch == ch {
				return e.next
			}
		}
		return 0
	}
	idx := sort.Search(len(edges), func(i int) bool {
		return edges[i].ch >= ch
	})
	if idx < len(edges) && edges[idx].ch == ch {
		return edges[idx].next
	}
	return 0
}

func (ac *AhoCorasick) insertEdge(u int32, ch byte, next int32) {
	edges := ac.nodes[u].edges
	idx := sort.Search(len(edges), func(i int) bool {
		return edges[i].ch >= ch
	})
	edges = append(edges, acEdge{})
	copy(edges[idx+1:], edges[idx:])
	edges[idx] = acEdge{ch: ch, next: next}
	ac.nodes[u].edges = edges
}

func (ac *AhoCorasick) step(state int32, ch byte) int32 {
	if state == 0 {
		return ac.rootNext[ch]
	}
	for {
		if nxt := ac.findEdge(state, ch); nxt != 0 {
			return nxt
		}
		state = ac.nodes[state].fail
		if state == 0 {
			return ac.rootNext[ch]
		}
	}
}

// Contains reports whether data contains any pattern compiled into ac.
func (ac *AhoCorasick) Contains(data []byte) bool {
	if ac == nil || ac.empty || len(data) == 0 {
		return false
	}
	state := int32(0)
	for _, b := range data {
		state = ac.step(state, b)
		if ac.nodes[state].output {
			return true
		}
	}
	return false
}

// ResponseScrubber detects and redacts reflected secrets across HTTP headers,
// trailers, and streamed response bodies.
type ResponseScrubber struct {
	ac *AhoCorasick
}

// NewResponseScrubber constructs a ResponseScrubber for the given secrets.
func NewResponseScrubber(specs []SecretSpec) *ResponseScrubber {
	patterns := BuildSecretPatterns(specs)
	return &ResponseScrubber{
		ac: NewAhoCorasick(patterns),
	}
}

// ContainsSecret reports whether data contains any raw or encoded secret form.
func (s *ResponseScrubber) ContainsSecret(data []byte) bool {
	if s == nil || s.ac == nil {
		return false
	}
	return s.ac.Contains(data)
}

// ScrubHeaders inspects all header names and values in h, redacting matching
// values to "[REDACTED]" (or removing matching header names). It returns true
// if any secret reflection was detected.
func (s *ResponseScrubber) ScrubHeaders(h http.Header) bool {
	if s == nil || s.ac == nil || s.ac.empty || len(h) == 0 {
		return false
	}
	leaked := false
	for k, vals := range h {
		if s.ac.Contains([]byte(k)) {
			delete(h, k)
			leaked = true
			continue
		}
		redactedIdx := make([]bool, len(vals))
		for i, v := range vals {
			if s.ac.Contains([]byte(v)) {
				vals[i] = "[REDACTED]"
				redactedIdx[i] = true
				leaked = true
			}
		}
		if len(vals) > 1 {
			remaining := make([]string, 0, len(vals))
			for i, v := range vals {
				if !redactedIdx[i] {
					remaining = append(remaining, v)
				}
			}
			if (len(remaining) > 1 && sliceJoinMatches(s.ac, remaining)) || sliceJoinMatches(s.ac, vals) {
				h[k] = []string{"[REDACTED]"}
				leaked = true
			}
		}
	}
	return leaked
}

func sliceJoinMatches(ac *AhoCorasick, vals []string) bool {
	return ac.Contains([]byte(strings.Join(vals, ", "))) ||
		ac.Contains([]byte(strings.Join(vals, ","))) ||
		ac.Contains([]byte(strings.Join(vals, "")))
}

// ScrubStreamWriter is a prefix-hold streaming io.Writer that flushes safe
// bytes immediately (preserving zero-lag SSE delivery), holds only the active
// partial-match prefix bytes, and writes "[REDACTED]" followed by returning
// ErrSecretLeaked on any full pattern match.
type ScrubStreamWriter struct {
	ac      *AhoCorasick
	dst     io.Writer
	flusher http.Flusher

	state  int32
	hold   []byte
	outBuf []byte
	leaked bool
}

// NewStreamWriter wraps dst (and optional flusher) in a ScrubStreamWriter.
func (s *ResponseScrubber) NewStreamWriter(dst io.Writer, flusher http.Flusher) *ScrubStreamWriter {
	var ac *AhoCorasick
	if s != nil {
		ac = s.ac
	}
	return &ScrubStreamWriter{
		ac:      ac,
		dst:     dst,
		flusher: flusher,
	}
}

// Write scans p through the Aho-Corasick automaton, forwarding confirmed safe
// bytes immediately and flushing when flusher is non-nil. If any secret
// pattern completes, it writes "[REDACTED]", flushes if possible, and returns
// ErrSecretLeaked.
func (w *ScrubStreamWriter) Write(p []byte) (int, error) {
	if w.leaked {
		return 0, ErrSecretLeaked
	}
	if len(p) == 0 {
		return 0, nil
	}
	if w.ac == nil || w.ac.empty {
		if err := writeAll(w.dst, p); err != nil {
			return 0, err
		}
		if w.flusher != nil {
			w.flusher.Flush()
		}
		return len(p), nil
	}

	w.outBuf = w.outBuf[:0]
	for i, b := range p {
		if w.state == 0 && len(w.hold) == 0 {
			nxt := w.ac.rootNext[b]
			if nxt == 0 {
				w.outBuf = append(w.outBuf, b)
				continue
			}
			w.hold = append(w.hold, b)
			w.state = nxt
			if w.ac.nodes[nxt].output {
				w.abortOnLeak()
				return i, ErrSecretLeaked
			}
			continue
		}

		nxt := w.ac.step(w.state, b)
		w.hold = append(w.hold, b)
		w.state = nxt

		if w.ac.nodes[nxt].output {
			w.abortOnLeak()
			return i, ErrSecretLeaked
		}

		keep := int(w.ac.nodes[nxt].depth)
		if safeLen := len(w.hold) - keep; safeLen > 0 {
			w.outBuf = append(w.outBuf, w.hold[:safeLen]...)
			copy(w.hold, w.hold[safeLen:])
			w.hold = w.hold[:keep]
		}
	}

	if len(w.outBuf) > 0 {
		if err := writeAll(w.dst, w.outBuf); err != nil {
			return 0, err
		}
		if w.flusher != nil {
			w.flusher.Flush()
		}
	}
	return len(p), nil
}

func (w *ScrubStreamWriter) abortOnLeak() {
	if len(w.outBuf) > 0 {
		_ = writeAll(w.dst, w.outBuf)
		w.outBuf = w.outBuf[:0]
	}
	_ = writeAll(w.dst, redactedReplacement)
	if w.flusher != nil {
		w.flusher.Flush()
	}
	w.hold = w.hold[:0]
	w.state = 0
	w.leaked = true
}

// FlushRemainder writes any non-matching trailing prefix bytes buffered at EOF.
func (w *ScrubStreamWriter) FlushRemainder() error {
	if w.leaked {
		return ErrSecretLeaked
	}
	if len(w.hold) == 0 {
		return nil
	}
	err := writeAll(w.dst, w.hold)
	w.hold = w.hold[:0]
	w.state = 0
	if err == nil && w.flusher != nil {
		w.flusher.Flush()
	}
	return err
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if n > 0 {
			data = data[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}
