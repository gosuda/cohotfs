package policy

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const (
	// MaxCommitPayloadBytes is the maximum raw commit payload size accepted for signing.
	MaxCommitPayloadBytes = 64 << 10
	// MaxCommitterClockSkew is the maximum allowed difference between committer
	// timestamp and broker time.
	MaxCommitterClockSkew = 5 * time.Minute
)

// CommitInfo holds the strictly validated metadata of a Git commit payload.
type CommitInfo struct {
	TreeOID        string
	ParentOIDs     []string
	AuthorName     string
	AuthorEmail    string
	AuthorTime     time.Time
	CommitterName  string
	CommitterEmail string
	CommitterTime  time.Time
	Message        string
}

// ValidateCommitPayload strictly validates a raw Git commit payload before
// signing. It enforces:
//   - payload length in (0, 64 KiB], no CR ('\r') or NUL ('\x00'), mandatory "\n\n" separator;
//   - strict header order before "\n\n": exactly 1 tree -> 0+ parent -> 1 author -> 1 committer;
//   - 40- or 64-char lowercase hex OIDs of consistent hash length;
//   - rejection of continuation headers (leading space/tab), gpgsig, mergetag,
//     tag objects (git tag -s), and any unknown headers;
//   - exact author and committer name/email match against expectedName/expectedEmail;
//   - strict "<unix-ts> <+-HHMM>" timestamp syntax, with +-5 minute clock skew
//     enforced on committer time only (preserving original author time on amend/rebase).
func ValidateCommitPayload(payload []byte, expectedName, expectedEmail string, now time.Time) (*CommitInfo, error) {
	if expectedName == "" || expectedEmail == "" {
		return nil, errors.New("policy: expected git name and email must be non-empty")
	}
	if len(payload) == 0 {
		return nil, errors.New("policy: empty commit payload")
	}
	if len(payload) > MaxCommitPayloadBytes {
		return nil, fmt.Errorf("policy: commit payload size %d exceeds maximum %d bytes", len(payload), MaxCommitPayloadBytes)
	}
	if bytes.IndexByte(payload, '\r') >= 0 {
		return nil, errors.New("policy: commit payload must not contain CR")
	}
	if bytes.IndexByte(payload, 0x00) >= 0 {
		return nil, errors.New("policy: commit payload must not contain NUL")
	}

	sepIdx := bytes.Index(payload, []byte("\n\n"))
	if sepIdx < 0 {
		return nil, errors.New("policy: commit payload missing header/body '\\n\\n' separator")
	}
	if sepIdx == 0 {
		return nil, errors.New("policy: commit payload has empty header block")
	}

	headerBlock := string(payload[:sepIdx])
	message := string(payload[sepIdx+2:])
	lines := strings.Split(headerBlock, "\n")

	const (
		expectTree = iota
		expectParentOrAuthor
		expectCommitter
		expectDone
	)

	state := expectTree
	info := &CommitInfo{
		Message: message,
	}

	for idx, line := range lines {
		if line == "" {
			return nil, fmt.Errorf("policy: commit header line %d is empty", idx+1)
		}
		if line[0] == ' ' || line[0] == '\t' {
			return nil, fmt.Errorf("policy: commit header line %d has forbidden continuation indentation", idx+1)
		}
		for i := 0; i < len(line); i++ {
			if line[i] < 0x20 || line[i] == 0x7f {
				return nil, fmt.Errorf("policy: commit header line %d contains control character 0x%02x", idx+1, line[i])
			}
		}

		switch state {
		case expectTree:
			oid, ok := strings.CutPrefix(line, "tree ")
			if !ok {
				return nil, fmt.Errorf("policy: commit header line %d must start with 'tree '", idx+1)
			}
			if !IsValidOID(oid) {
				return nil, fmt.Errorf("policy: invalid tree OID %q", oid)
			}
			info.TreeOID = oid
			state = expectParentOrAuthor

		case expectParentOrAuthor:
			if oid, ok := strings.CutPrefix(line, "parent "); ok {
				if !IsValidOID(oid) {
					return nil, fmt.Errorf("policy: invalid parent OID %q", oid)
				}
				if len(oid) != len(info.TreeOID) {
					return nil, fmt.Errorf("policy: parent OID length %d mismatches tree OID length %d", len(oid), len(info.TreeOID))
				}
				info.ParentOIDs = append(info.ParentOIDs, oid)
				continue
			}
			if ident, ok := strings.CutPrefix(line, "author "); ok {
				name, email, ts, err := parseCommitIdent(ident)
				if err != nil {
					return nil, fmt.Errorf("policy: invalid author header: %w", err)
				}
				if name != expectedName || email != expectedEmail {
					return nil, fmt.Errorf("policy: author identity %q <%s> does not match expected profile %q <%s>", name, email, expectedName, expectedEmail)
				}
				info.AuthorName = name
				info.AuthorEmail = email
				info.AuthorTime = ts
				state = expectCommitter
				continue
			}
			return nil, fmt.Errorf("policy: unexpected commit header at line %d (expected 'parent ' or 'author ')", idx+1)

		case expectCommitter:
			ident, ok := strings.CutPrefix(line, "committer ")
			if !ok {
				return nil, fmt.Errorf("policy: commit header line %d must start with 'committer '", idx+1)
			}
			name, email, ts, err := parseCommitIdent(ident)
			if err != nil {
				return nil, fmt.Errorf("policy: invalid committer header: %w", err)
			}
			if name != expectedName || email != expectedEmail {
				return nil, fmt.Errorf("policy: committer identity %q <%s> does not match expected profile %q <%s>", name, email, expectedName, expectedEmail)
			}
			skew := ts.Sub(now)
			if skew < -MaxCommitterClockSkew || skew > MaxCommitterClockSkew {
				return nil, fmt.Errorf("policy: committer timestamp skew %s exceeds allowed +-%s window", skew, MaxCommitterClockSkew)
			}
			info.CommitterName = name
			info.CommitterEmail = email
			info.CommitterTime = ts
			state = expectDone

		case expectDone:
			return nil, fmt.Errorf("policy: forbidden extra commit header at line %d", idx+1)
		}
	}

	if state != expectDone {
		return nil, errors.New("policy: incomplete commit headers (require tree, author, committer)")
	}

	return info, nil
}

// parseCommitIdent parses "<name> <<email>> <unix-ts> <+-HHMM>" strictly.
func parseCommitIdent(s string) (name, email string, ts time.Time, err error) {
	ltIdx := strings.IndexByte(s, '<')
	gtIdx := strings.IndexByte(s, '>')
	if ltIdx < 2 || gtIdx <= ltIdx+1 {
		return "", "", time.Time{}, errors.New("malformed name/email delimiters")
	}
	if strings.LastIndexByte(s, '<') != ltIdx || strings.LastIndexByte(s, '>') != gtIdx {
		return "", "", time.Time{}, errors.New("duplicate '<' or '>' delimiters")
	}
	if s[ltIdx-1] != ' ' {
		return "", "", time.Time{}, errors.New("missing space before '<'")
	}

	name = s[:ltIdx-1]
	email = s[ltIdx+1 : gtIdx]
	if name == "" || email == "" {
		return "", "", time.Time{}, errors.New("empty name or email")
	}
	if strings.ContainsAny(email, " \t") {
		return "", "", time.Time{}, errors.New("email must not contain whitespace")
	}

	rest := s[gtIdx+1:]
	if len(rest) < 2 || rest[0] != ' ' {
		return "", "", time.Time{}, errors.New("missing space after '>'")
	}
	rest = rest[1:]

	spIdx := strings.IndexByte(rest, ' ')
	if spIdx <= 0 || spIdx != strings.LastIndexByte(rest, ' ') {
		return "", "", time.Time{}, errors.New("expected exactly '<unix-ts> <+-HHMM>'")
	}

	tsStr := rest[:spIdx]
	tzStr := rest[spIdx+1:]

	if len(tsStr) == 0 || len(tsStr) > 15 {
		return "", "", time.Time{}, errors.New("invalid unix timestamp length")
	}
	if len(tsStr) > 1 && tsStr[0] == '0' {
		return "", "", time.Time{}, errors.New("unix timestamp must not have leading zeros")
	}
	for i := 0; i < len(tsStr); i++ {
		if tsStr[i] < '0' || tsStr[i] > '9' {
			return "", "", time.Time{}, errors.New("unix timestamp must be ASCII digits")
		}
	}
	sec, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil || sec < 0 {
		return "", "", time.Time{}, errors.New("invalid unix timestamp value")
	}

	if len(tzStr) != 5 {
		return "", "", time.Time{}, errors.New("timezone offset must be 5 characters (<+-HHMM>)")
	}
	var sign int
	switch tzStr[0] {
	case '+':
		sign = 1
	case '-':
		sign = -1
	default:
		return "", "", time.Time{}, errors.New("timezone offset must start with '+' or '-'")
	}
	for i := 1; i < 5; i++ {
		if tzStr[i] < '0' || tzStr[i] > '9' {
			return "", "", time.Time{}, errors.New("timezone offset digits must be ASCII")
		}
	}
	hh := int(tzStr[1]-'0')*10 + int(tzStr[2]-'0')
	mm := int(tzStr[3]-'0')*10 + int(tzStr[4]-'0')
	if hh > 23 || mm > 59 {
		return "", "", time.Time{}, errors.New("timezone offset out of range")
	}

	loc := time.FixedZone("", sign*(hh*3600+mm*60))
	return name, email, time.Unix(sec, 0).In(loc), nil
}
