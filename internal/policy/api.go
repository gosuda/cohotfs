package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/parser"
)

const (
	// MaxGraphQLBodyBytes is the maximum GraphQL JSON request body size (256 KiB).
	MaxGraphQLBodyBytes = 256 << 10
	maxGraphQLTokens    = 65536
)

// ValidateRequestPath validates rawPath and request headers against path
// traversal, header method override, query/fragment delimiter smuggling,
// control/non-ASCII bytes, and dangerous percent-encodings. Encoded slashes
// (%2f / %2F) are rejected unless allowEncodedScopedPkg is true and rawPath
// strictly matches "/@<scope>%2f<pkg>".
func ValidateRequestPath(rawPath string, headers http.Header, allowEncodedScopedPkg bool) error {
	for k := range headers {
		if strings.EqualFold(k, "X-HTTP-Method-Override") ||
			strings.EqualFold(k, "X-Method-Override") ||
			strings.EqualFold(k, "X-HTTP-Method") {
			return fmt.Errorf("policy: method override header %q is forbidden", k)
		}
	}

	if rawPath == "" {
		return errors.New("policy: request path is empty")
	}
	if rawPath[0] != '/' {
		return fmt.Errorf("policy: request path %q must start with '/'", rawPath)
	}

	for i := 0; i < len(rawPath); i++ {
		b := rawPath[i]
		if b <= 0x20 || b >= 0x7f {
			return fmt.Errorf("policy: request path contains forbidden control, space, or non-ASCII byte 0x%02x", b)
		}
		switch b {
		case '\\':
			return errors.New("policy: request path must not contain backslash")
		case '?':
			return errors.New("policy: request path must not contain '?'")
		case '#':
			return errors.New("policy: request path must not contain '#'")
		}
	}

	if strings.Contains(rawPath, "//") {
		return errors.New("policy: request path must not contain '//'")
	}
	if strings.Contains(rawPath, "..") {
		return errors.New("policy: request path must not contain '..'")
	}

	// Reject single-dot path segments ("/." or "/./").
	if rawPath != "/" {
		for _, seg := range strings.Split(rawPath[1:], "/") {
			if seg == "." || seg == ".." {
				return fmt.Errorf("policy: request path contains forbidden dot segment %q", seg)
			}
		}
	}

	// Validate all percent-encodings.
	sawEncodedSlash := false
	for i := 0; i < len(rawPath); i++ {
		if rawPath[i] != '%' {
			continue
		}
		if i+2 >= len(rawPath) {
			return errors.New("policy: truncated percent-encoding in request path")
		}
		hi, ok1 := decodeHexNibble(rawPath[i+1])
		lo, ok2 := decodeHexNibble(rawPath[i+2])
		if !ok1 || !ok2 {
			return errors.New("policy: invalid hex in percent-encoding")
		}
		decoded := (hi << 4) | lo
		if decoded < 0x20 || decoded == 0x7f {
			return fmt.Errorf("policy: percent-encoded control byte %%%c%c is forbidden", rawPath[i+1], rawPath[i+2])
		}
		switch decoded {
		case '.':
			return errors.New("policy: percent-encoded '.' (%2e) is forbidden")
		case '\\':
			return errors.New("policy: percent-encoded '\\' (%5c) is forbidden")
		case '?':
			return errors.New("policy: percent-encoded '?' (%3f) is forbidden")
		case '#':
			return errors.New("policy: percent-encoded '#' (%23) is forbidden")
		case '/':
			if !allowEncodedScopedPkg {
				return errors.New("policy: percent-encoded '/' (%2f) is forbidden")
			}
			sawEncodedSlash = true
		}
		i += 2
	}

	if sawEncodedSlash && !isValidEncodedScopedPkgPath(rawPath) {
		return errors.New("policy: percent-encoded '/' (%2f) is only permitted for '/@<scope>%2f<pkg>'")
	}

	return nil
}

func decodeHexNibble(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10, true
	default:
		return 0, false
	}
}

// isValidEncodedScopedPkgPath reports whether rawPath strictly matches
// "/@<scope>%2f<pkg>" (case-insensitive %2f/%2F) with safe npm scope/package
// names and no additional slashes or percent-encodings.
func isValidEncodedScopedPkgPath(rawPath string) bool {
	rest, ok := strings.CutPrefix(rawPath, "/@")
	if !ok {
		return false
	}
	// Find the single encoded slash (%2f or %2F).
	sepIdx := -1
	for i := 0; i+2 < len(rest); i++ {
		if rest[i] == '%' && rest[i+1] == '2' && (rest[i+2] == 'f' || rest[i+2] == 'F') {
			if sepIdx >= 0 {
				return false
			}
			sepIdx = i
			i += 2
		}
	}
	if sepIdx <= 0 {
		return false
	}
	scope := rest[:sepIdx]
	pkg := rest[sepIdx+3:]
	return isValidNPMIdent(scope) && isValidNPMIdent(pkg)
}

func isValidNPMIdent(s string) bool {
	if s == "" || s == "." || s == ".." || len(s) > 214 {
		return false
	}
	if strings.Contains(s, "..") {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '.' || b == '_' || b == '-') {
			return false
		}
	}
	return true
}

// isGraphQLPath reports whether rawPath (or any iteratively percent-decoded
// form up to 4 passes) targets a GraphQL endpoint (/graphql or /api/graphql,
// case-insensitively, with or without trailing slash or subpath). It fails
// closed (returns true) on malformed or excessively nested percent-encodings.
func isGraphQLPath(rawPath string) bool {
	if matchesGraphQLPath(rawPath) {
		return true
	}
	const maxDecodePasses = 4
	cur := rawPath
	for pass := 0; pass < maxDecodePasses; pass++ {
		next, changed, ok := percentDecodeOnce(cur, pass == 0)
		if !ok {
			return true
		}
		if !changed {
			return false
		}
		if matchesGraphQLPath(next) {
			return true
		}
		cur = next
	}
	return hasValidPercentEscape(cur)
}

func matchesGraphQLPath(p string) bool {
	trimmed := strings.TrimSuffix(strings.ToLower(p), "/")
	return trimmed == "/graphql" ||
		strings.HasPrefix(trimmed, "/graphql/") ||
		trimmed == "/api/graphql" ||
		strings.HasPrefix(trimmed, "/api/graphql/")
}

func percentDecodeOnce(s string, strictMalformed bool) (decoded string, changed bool, ok bool) {
	if !strings.ContainsRune(s, '%') {
		return s, false, true
	}
	var sb strings.Builder
	sb.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			sb.WriteByte(s[i])
			continue
		}
		if i+2 >= len(s) {
			if strictMalformed {
				return "", false, false
			}
			sb.WriteByte('%')
			continue
		}
		hi, ok1 := decodeHexNibble(s[i+1])
		lo, ok2 := decodeHexNibble(s[i+2])
		if !ok1 || !ok2 {
			if strictMalformed {
				return "", false, false
			}
			sb.WriteByte('%')
			continue
		}
		sb.WriteByte((hi << 4) | lo)
		changed = true
		i += 2
	}
	return sb.String(), changed, true
}

func hasValidPercentEscape(s string) bool {
	for i := 0; i+2 < len(s); i++ {
		if s[i] == '%' {
			if _, ok1 := decodeHexNibble(s[i+1]); ok1 {
				if _, ok2 := decodeHexNibble(s[i+2]); ok2 {
					return true
				}
			}
		}
	}
	return false
}

// MatchAPIAllowlist evaluates whether an HTTP method and rawPath are permitted
// by pol and eff under default-deny allowlist semantics. GraphQL endpoints are
// unconditionally denied here so they must pass ValidateGraphQLRequest.
func MatchAPIAllowlist(pol APIPolicy, eff EffectivePolicy, method, rawPath string, allowEncodedScopedPkg bool) bool {
	if pol.Mode != "allowlist" {
		return false
	}
	switch method {
	case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS":
	default:
		return false
	}
	if err := ValidateRequestPath(rawPath, nil, allowEncodedScopedPkg); err != nil {
		return false
	}
	if isGraphQLPath(rawPath) {
		return false
	}

	for _, rule := range pol.Allow {
		ruleMethod, rulePattern, ok := strings.Cut(rule, " ")
		if !ok || ruleMethod != method || rulePattern == "" || rulePattern[0] != '/' {
			continue
		}
		if matchAPIPathPattern(rulePattern, rawPath, eff) {
			return true
		}
	}
	return false
}

func matchAPIPathPattern(rulePattern, rawPath string, eff EffectivePolicy) bool {
	if rulePattern == "/**" {
		return strings.HasPrefix(rawPath, "/")
	}
	if rulePattern == "/" {
		return rawPath == "/"
	}
	if rawPath == "/" {
		return false
	}

	pSegs := strings.Split(rulePattern[1:], "/")
	rSegs := strings.Split(rawPath[1:], "/")

	// Memoized DP over (pattern segment index, request segment index).
	m := len(pSegs)
	n := len(rSegs)
	memo := make([]int8, (m+1)*(n+1))

	var dp func(i, j int) bool
	dp = func(i, j int) bool {
		idx := i*(n+1) + j
		if memo[idx] != 0 {
			return memo[idx] == 1
		}

		res := false
		switch {
		case i == m && j == n:
			res = true
		case i == m:
			res = false
		case pSegs[i] == "{allowed_repo}":
			if j+1 < n && rSegs[j] != "" && rSegs[j+1] != "" &&
				!strings.ContainsRune(rSegs[j], '%') && !strings.ContainsRune(rSegs[j+1], '%') {
				if IsRepoAllowed(eff, rSegs[j]+"/"+rSegs[j+1]) {
					res = dp(i+1, j+2)
				}
			}
		case pSegs[i] == "**":
			if i == m-1 {
				// Trailing /** requires at least one non-empty remaining segment.
				if j < n {
					allNonEmpty := true
					for k := j; k < n; k++ {
						if rSegs[k] == "" {
							allNonEmpty = false
							break
						}
					}
					res = allNonEmpty
				}
			} else {
				// Middle /**/ matches zero or more non-empty segments.
				if dp(i+1, j) {
					res = true
				} else if j < n && rSegs[j] != "" {
					res = dp(i, j+1)
				}
			}
		default:
			if j < n && rSegs[j] != "" && matchSingleSegment(pSegs[i], rSegs[j]) {
				res = dp(i+1, j+1)
			}
		}

		if res {
			memo[idx] = 1
		} else {
			memo[idx] = -1
		}
		return res
	}

	return dp(0, 0)
}

// matchSingleSegment matches seg against pat (case-sensitive) where '*'
// matches zero or more bytes within the single segment.
func matchSingleSegment(pat, seg string) bool {
	if seg == "" {
		return false
	}
	pIdx, sIdx := 0, 0
	starIdx, matchIdx := -1, 0

	for sIdx < len(seg) {
		if pIdx < len(pat) && pat[pIdx] == seg[sIdx] {
			pIdx++
			sIdx++
		} else if pIdx < len(pat) && pat[pIdx] == '*' {
			starIdx = pIdx
			matchIdx = sIdx
			pIdx++
		} else if starIdx != -1 {
			pIdx = starIdx + 1
			matchIdx++
			sIdx = matchIdx
		} else {
			return false
		}
	}
	for pIdx < len(pat) && pat[pIdx] == '*' {
		pIdx++
	}
	return pIdx == len(pat)
}

// ValidateGraphQLRequest strictly validates an HTTP GraphQL request using a
// real GraphQL AST parser. It requires mode == "readonly", HTTP POST,
// application/json Content-Type, body <= 256 KiB, a single non-batched JSON
// object with no duplicate or unknown fields, at least one operation, and every
// operation in the parsed document to be ast.Query.
func ValidateGraphQLRequest(mode string, method, contentType string, body []byte) error {
	if mode != "readonly" {
		return fmt.Errorf("policy: GraphQL requests are denied under mode %q", mode)
	}
	if method != http.MethodPost {
		return fmt.Errorf("policy: GraphQL requires POST method, got %q", method)
	}
	mediaType, params, err := mime.ParseMediaType(contentType)
	if err != nil || mediaType != "application/json" {
		return fmt.Errorf("policy: GraphQL requires application/json Content-Type, got %q", contentType)
	}
	if charset, ok := params["charset"]; ok && !strings.EqualFold(charset, "utf-8") {
		return fmt.Errorf("policy: GraphQL unsupported charset %q (only utf-8 is permitted)", charset)
	}
	if len(body) == 0 {
		return errors.New("policy: empty GraphQL request body")
	}
	if len(body) > MaxGraphQLBodyBytes {
		return fmt.Errorf("policy: GraphQL request body size %d exceeds maximum %d bytes", len(body), MaxGraphQLBodyBytes)
	}
	if !utf8.Valid(body) {
		return errors.New("policy: GraphQL request body is not valid UTF-8")
	}

	queryStr, err := parseStrictGraphQLJSON(body)
	if err != nil {
		return err
	}
	if strings.TrimSpace(queryStr) == "" {
		return errors.New("policy: GraphQL query string is empty")
	}

	doc, err := parser.ParseQueryWithTokenLimit(&ast.Source{
		Name:  "request.graphql",
		Input: queryStr,
	}, maxGraphQLTokens)
	if err != nil {
		return fmt.Errorf("policy: parse GraphQL query: %w", err)
	}
	if doc == nil || len(doc.Operations) == 0 {
		return errors.New("policy: GraphQL document must contain at least one query operation")
	}

	for _, op := range doc.Operations {
		if op == nil || op.Operation != ast.Query {
			opType := ast.Operation("<nil>")
			if op != nil {
				opType = op.Operation
			}
			return fmt.Errorf("policy: GraphQL operation %q is forbidden in readonly mode", opType)
		}
	}

	return nil
}

// parseStrictGraphQLJSON decodes a single JSON object containing only the
// standard GraphQL keys ("query", optional "variables", optional "operationName")
// while rejecting batched arrays, duplicate keys (case-insensitively), unknown
// fields (such as persisted-query extensions), and trailing JSON tokens.
func parseStrictGraphQLJSON(body []byte) (string, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	tok, err := dec.Token()
	if err != nil {
		return "", fmt.Errorf("policy: invalid GraphQL JSON body: %w", err)
	}
	if tok != json.Delim('{') {
		return "", errors.New("policy: GraphQL body must be a single JSON object")
	}

	seenKeys := make(map[string]struct{}, 3)
	var query string
	var hasQuery bool

	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return "", fmt.Errorf("policy: invalid GraphQL JSON key: %w", err)
		}
		key, ok := keyTok.(string)
		if !ok {
			return "", errors.New("policy: expected JSON string key in GraphQL body")
		}

		lowerKey := strings.ToLower(key)
		if _, dup := seenKeys[lowerKey]; dup {
			return "", fmt.Errorf("policy: duplicate JSON key %q in GraphQL body", key)
		}
		seenKeys[lowerKey] = struct{}{}

		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return "", fmt.Errorf("policy: invalid JSON value for key %q: %w", key, err)
		}
		trimmed := bytes.TrimSpace(raw)

		switch key {
		case "query":
			if len(trimmed) == 0 || trimmed[0] != '"' {
				return "", errors.New("policy: GraphQL 'query' field must be a JSON string")
			}
			if err := json.Unmarshal(trimmed, &query); err != nil {
				return "", fmt.Errorf("policy: invalid GraphQL 'query' string: %w", err)
			}
			hasQuery = true

		case "variables":
			if !bytes.Equal(trimmed, []byte("null")) && (len(trimmed) == 0 || trimmed[0] != '{') {
				return "", errors.New("policy: GraphQL 'variables' field must be a JSON object or null")
			}

		case "operationName":
			if !bytes.Equal(trimmed, []byte("null")) {
				if len(trimmed) == 0 || trimmed[0] != '"' {
					return "", errors.New("policy: GraphQL 'operationName' field must be a JSON string or null")
				}
				var opName string
				if err := json.Unmarshal(trimmed, &opName); err != nil {
					return "", fmt.Errorf("policy: invalid GraphQL 'operationName' string: %w", err)
				}
			}

		default:
			return "", fmt.Errorf("policy: unsupported field %q in GraphQL request body", key)
		}
	}

	endTok, err := dec.Token()
	if err != nil || endTok != json.Delim('}') {
		return "", errors.New("policy: malformed closing '}' in GraphQL JSON body")
	}
	if _, err := dec.Token(); err != io.EOF {
		return "", errors.New("policy: unexpected trailing data after GraphQL JSON object")
	}
	if !hasQuery {
		return "", errors.New("policy: GraphQL request body missing required 'query' field")
	}
	return query, nil
}
