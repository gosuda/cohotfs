package policy

import (
	"bytes"
	"net/http"
	"strings"
	"testing"
	"time"
)

func FuzzCheckRefFormat(f *testing.F) {
	seeds := []string{
		"",
		"refs/heads/main",
		"refs/heads/work/feat-1",
		"refs/tags/v1.0.0",
		"refs/heads/foo..bar",
		"refs/heads/foo.lock",
		"refs/heads/foo.lock/bar",
		"refs/heads/.hidden",
		"refs/heads//main",
		"refs/heads/a@{0}",
		"refs/heads/a~1",
		"HEAD",
		"@",
		"/refs/heads/main",
		"refs/heads/main/",
		"refs/heads/main.",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, ref string) {
		err := CheckRefFormat(ref)
		if err != nil {
			return
		}
		if ref == "" || !strings.ContainsRune(ref, '/') {
			t.Fatalf("accepted ref without '/': %q", ref)
		}
		if ref[0] == '/' || ref[len(ref)-1] == '/' || ref[len(ref)-1] == '.' {
			t.Fatalf("accepted ref with invalid boundary: %q", ref)
		}
		if strings.Contains(ref, "..") || strings.Contains(ref, "//") || strings.Contains(ref, "@{") {
			t.Fatalf("accepted ref with forbidden sequence: %q", ref)
		}
		for i := 0; i < len(ref); i++ {
			b := ref[i]
			if b <= 0x20 || b == 0x7f || strings.IndexByte("~^:?*[\\", b) >= 0 {
				t.Fatalf("accepted ref with forbidden byte 0x%02x: %q", b, ref)
			}
		}
		for _, comp := range strings.Split(ref, "/") {
			if comp == "" || comp[0] == '.' || strings.HasSuffix(comp, ".lock") {
				t.Fatalf("accepted ref with invalid component %q: %q", comp, ref)
			}
		}
	})
}

func FuzzValidateCommitPayload(f *testing.F) {
	now := time.Unix(1700000000, 0).UTC()
	tree40 := "2222222222222222222222222222222222222222"
	parent40 := "3333333333333333333333333333333333333333"

	f.Add([]byte("tree " + tree40 + "\nparent " + parent40 + "\nauthor work-dev <dev@company.local> 1700000000 +0000\ncommitter work-dev <dev@company.local> 1700000000 +0000\n\nhello\n"))
	f.Add([]byte("object " + tree40 + "\ntype commit\ntag v1\ntagger work-dev <dev@company.local> 1700000000 +0000\n\ntag\n"))
	f.Add([]byte("tree " + tree40 + "\nauthor work-dev <dev@company.local> 1700000000 +0000\ncommitter work-dev <dev@company.local> 1700000000 +0000\ngpgsig x\n\nmsg\n"))
	f.Add([]byte(""))
	f.Add([]byte("\n\n"))

	f.Fuzz(func(t *testing.T, payload []byte) {
		info, err := ValidateCommitPayload(payload, "work-dev", "dev@company.local", now)
		if err != nil {
			return
		}
		if info == nil {
			t.Fatal("nil CommitInfo with nil error")
		}
		if len(payload) == 0 || len(payload) > MaxCommitPayloadBytes {
			t.Fatalf("accepted invalid payload size %d", len(payload))
		}
		if bytes.IndexByte(payload, '\r') >= 0 || bytes.IndexByte(payload, 0x00) >= 0 {
			t.Fatal("accepted payload containing CR or NUL")
		}
		if !bytes.Contains(payload, []byte("\n\n")) {
			t.Fatal("accepted payload missing header/body separator")
		}
		if !IsValidOID(info.TreeOID) {
			t.Fatalf("accepted invalid TreeOID %q", info.TreeOID)
		}
		for _, p := range info.ParentOIDs {
			if !IsValidOID(p) || len(p) != len(info.TreeOID) {
				t.Fatalf("accepted invalid ParentOID %q", p)
			}
		}
		if info.AuthorName != "work-dev" || info.AuthorEmail != "dev@company.local" {
			t.Fatalf("accepted mismatched author %q <%s>", info.AuthorName, info.AuthorEmail)
		}
		if info.CommitterName != "work-dev" || info.CommitterEmail != "dev@company.local" {
			t.Fatalf("accepted mismatched committer %q <%s>", info.CommitterName, info.CommitterEmail)
		}
		skew := info.CommitterTime.Sub(now)
		if skew < -MaxCommitterClockSkew || skew > MaxCommitterClockSkew {
			t.Fatalf("accepted out-of-window committer skew %s", skew)
		}
	})
}

func FuzzValidateRequestPath(f *testing.F) {
	f.Add("/repos/myorg/backend/pulls", false)
	f.Add("/@myorg%2fmypkg", true)
	f.Add("/@myorg%2Fmypkg", false)
	f.Add("/repos/myorg/../other", false)
	f.Add("/repos/myorg/%2e%2e/other", true)
	f.Add("/repos//backend", false)
	f.Add("/repos/myorg%5cbackend", true)
	f.Add("/repos/myorg%00backend", false)
	f.Add("/repos/myorg?query=1", false)
	f.Add("/repos/myorg#frag", true)
	f.Add("/repos/myorg%3fquery=1", false)
	f.Add("/repos/myorg%23frag", true)
	f.Add("/repos/myorg/\x80", false)
	f.Add("", false)

	f.Fuzz(func(t *testing.T, rawPath string, allowScoped bool) {
		// Always verify method override headers block even if rawPath is valid.
		for _, hdr := range []string{"X-HTTP-Method-Override", "X-Method-Override", "X-HTTP-Method"} {
			if err := ValidateRequestPath(rawPath, http.Header{hdr: {"DELETE"}}, allowScoped); err == nil {
				t.Fatalf("accepted request with %s for %q", hdr, rawPath)
			}
		}

		err := ValidateRequestPath(rawPath, nil, allowScoped)
		if err != nil {
			return
		}
		if rawPath == "" || rawPath[0] != '/' {
			t.Fatalf("accepted path not starting with '/': %q", rawPath)
		}
		for i := 0; i < len(rawPath); i++ {
			if rawPath[i] <= 0x20 || rawPath[i] >= 0x7f {
				t.Fatalf("accepted control, space, or non-ASCII byte 0x%02x: %q", rawPath[i], rawPath)
			}
		}
		if strings.Contains(rawPath, "..") || strings.Contains(rawPath, "//") || strings.ContainsAny(rawPath, "\\?#") {
			t.Fatalf("accepted forbidden path sequence: %q", rawPath)
		}
		lower := strings.ToLower(rawPath)
		if strings.Contains(lower, "%2e") || strings.Contains(lower, "%5c") ||
			strings.Contains(lower, "%00") || strings.Contains(lower, "%3f") || strings.Contains(lower, "%23") {
			t.Fatalf("accepted forbidden percent-encoding: %q", rawPath)
		}
		if strings.Contains(lower, "%2f") {
			if !allowScoped || !strings.HasPrefix(rawPath, "/@") {
				t.Fatalf("accepted %%2f outside scoped npm exception (allowScoped=%v): %q", allowScoped, rawPath)
			}
		}
	})
}
