package proxy

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/gosuda/cohotfs/internal/policy"
	"github.com/gosuda/cohotfs/internal/store"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

func sha256Placeholder(ph string) string {
	sum := sha256.Sum256([]byte(ph))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func repeatByteHex(ch byte, n int) string {
	return strings.Repeat(string(ch), n)
}

func pktLine(payload string) string {
	return fmt.Sprintf("%04x%s", len(payload)+4, payload)
}

func gzipBytes(t *testing.T, raw []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write(raw); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

// --- PKI Tests ---

func TestProfileCA_CreateReloadAndVerifyChain(t *testing.T) {
	caDir := filepath.Join(t.TempDir(), "ca-work")
	domains := []string{"GitHub.com", "api.github.com", "github.com."}

	ca, err := LoadOrCreateProfileCA(caDir, "work", domains)
	if err != nil {
		t.Fatalf("LoadOrCreateProfileCA failed: %v", err)
	}

	for _, name := range []string{"root.key", "root.crt", "intermediate.key", "intermediate.crt"} {
		if _, err := os.Stat(filepath.Join(caDir, name)); err != nil {
			t.Fatalf("expected persisted CA file %s: %v", name, err)
		}
	}

	if !ca.rootCert.IsCA || ca.rootCert.MaxPathLen != 1 || ca.rootCert.MaxPathLenZero {
		t.Fatalf("unexpected root constraints: isCA=%v maxPathLen=%d zero=%v",
			ca.rootCert.IsCA, ca.rootCert.MaxPathLen, ca.rootCert.MaxPathLenZero)
	}
	if !ca.interCert.IsCA || ca.interCert.MaxPathLen != 0 || !ca.interCert.MaxPathLenZero {
		t.Fatalf("unexpected intermediate constraints: isCA=%v maxPathLen=%d zero=%v",
			ca.interCert.IsCA, ca.interCert.MaxPathLen, ca.interCert.MaxPathLenZero)
	}
	if !ca.rootCert.PermittedDNSDomainsCritical || !ca.interCert.PermittedDNSDomainsCritical {
		t.Fatal("expected PermittedDNSDomainsCritical on both root and intermediate CAs")
	}

	// Reload from disk and ensure the existing CA pair is reused.
	reloaded, err := LoadOrCreateProfileCA(caDir, "work", []string{"api.github.com", "github.com"})
	if err != nil {
		t.Fatalf("reload LoadOrCreateProfileCA failed: %v", err)
	}
	if !bytes.Equal(ca.RootCertPEM(), reloaded.RootCertPEM()) {
		t.Fatal("expected reloaded CA to preserve existing RootCertPEM")
	}

	// Mint leaf certificate (case-insensitive) and verify [leaf, intermediate] chain.
	baseTime := time.Now().UTC()
	reloaded.nowFunc = func() time.Time { return baseTime }

	tlsCert, err := reloaded.GetLeafCertificate("GitHub.COM")
	if err != nil {
		t.Fatalf("GetLeafCertificate failed: %v", err)
	}
	if len(tlsCert.Certificate) != 2 {
		t.Fatalf("expected [leafDER, intermediateDER] chain of length 2, got %d", len(tlsCert.Certificate))
	}

	leaf, err := x509.ParseCertificate(tlsCert.Certificate[0])
	if err != nil {
		t.Fatalf("parse leaf cert: %v", err)
	}
	inter, err := x509.ParseCertificate(tlsCert.Certificate[1])
	if err != nil {
		t.Fatalf("parse intermediate cert: %v", err)
	}
	if ttl := leaf.NotAfter.Sub(leaf.NotBefore); ttl != 24*time.Hour {
		t.Fatalf("expected 24h leaf TTL, got %v", ttl)
	}

	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(reloaded.RootCertPEM()) {
		t.Fatal("failed to parse RootCertPEM")
	}
	inters := x509.NewCertPool()
	inters.AddCert(inter)

	if _, err := leaf.Verify(x509.VerifyOptions{
		DNSName:       "github.com",
		Roots:         roots,
		Intermediates: inters,
		CurrentTime:   baseTime,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		t.Fatalf("x509.Verify failed for permitted host: %v", err)
	}

	// Verify caching within validity window.
	cachedCert, err := reloaded.GetLeafCertificate("github.com")
	if err != nil {
		t.Fatalf("cached GetLeafCertificate failed: %v", err)
	}
	if cachedCert != tlsCert {
		t.Fatal("expected cached leaf certificate pointer before renewal margin")
	}

	// Advance clock inside the renewal margin (23h30m later) and verify rotation.
	reloaded.nowFunc = func() time.Time { return baseTime.Add(23*time.Hour + 30*time.Minute) }
	renewedCert, err := reloaded.GetLeafCertificate("github.com")
	if err != nil {
		t.Fatalf("renewed GetLeafCertificate failed: %v", err)
	}
	if renewedCert == tlsCert {
		t.Fatal("expected fresh leaf certificate once within renewal margin")
	}
}

func TestProfileCA_NameConstraintsEnforcedByX509Verify(t *testing.T) {
	caDir := filepath.Join(t.TempDir(), "ca-nc")
	ca, err := LoadOrCreateProfileCA(caDir, "work", []string{"api.github.com"})
	if err != nil {
		t.Fatalf("LoadOrCreateProfileCA failed: %v", err)
	}

	if _, err := ca.GetLeafCertificate("evil.example"); err == nil {
		t.Fatal("expected GetLeafCertificate to reject unpermitted domain")
	}

	// Even if a leaf for evil.example were signed directly by intermediate key,
	// Go x509.Verify MUST reject it due to critical NameConstraints.
	rogueKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate rogue key: %v", err)
	}
	serial, err := randomSerialNumber()
	if err != nil {
		t.Fatalf("serial: %v", err)
	}
	now := time.Now().UTC()
	rogueTmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "evil.example"},
		DNSNames:     []string{"evil.example"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	rogueDER, err := x509.CreateCertificate(rand.Reader, rogueTmpl, ca.interCert, &rogueKey.PublicKey, ca.interKey)
	if err != nil {
		t.Fatalf("sign rogue leaf: %v", err)
	}
	rogueCert, err := x509.ParseCertificate(rogueDER)
	if err != nil {
		t.Fatalf("parse rogue leaf: %v", err)
	}

	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca.RootCertPEM())
	inters := x509.NewCertPool()
	inters.AddCert(ca.interCert)

	if _, err := rogueCert.Verify(x509.VerifyOptions{
		DNSName:       "evil.example",
		Roots:         roots,
		Intermediates: inters,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err == nil {
		t.Fatal("expected x509.Verify to reject rogue certificate violating critical NameConstraints")
	}
}

func TestProfileCA_InvalidDomainsRejected(t *testing.T) {
	cases := [][]string{
		nil,
		{},
		{"*.github.com"},
		{"github.com:443"},
		{"127.0.0.1"},
		{""},
	}
	for i, domains := range cases {
		dir := filepath.Join(t.TempDir(), fmt.Sprintf("case-%d", i))
		if _, err := LoadOrCreateProfileCA(dir, "work", domains); err == nil {
			t.Fatalf("case %d (%v): expected error, got nil", i, domains)
		}
	}
}

// --- Response Scrubber & Aho-Corasick Tests ---

func TestResponseScrubber_EncodingsAndAlignments(t *testing.T) {
	secret := "ghs_SecRet+TokEn/With=Special&Chars_987654"
	user := "x-access-token"
	scrubber := NewResponseScrubber([]SecretSpec{{
		Value:         secret,
		BasicUsername: user,
	}})

	if scrubber.ContainsSecret([]byte("ordinary safe response payload 12345")) {
		t.Fatal("unexpected false positive on benign text")
	}

	// Raw value
	if !scrubber.ContainsSecret([]byte("leaked=" + secret + "!")) {
		t.Fatal("failed to detect raw secret")
	}

	// All 3 byte alignment offsets across standard and URL-safe Base64 (padded and unpadded)
	prefixes := []string{"", "P", "PQ"}
	suffixes := []string{"", "Z", "ZW"}
	b64Encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	}

	for _, pre := range prefixes {
		for _, suf := range suffixes {
			rawBlob := []byte(pre + secret + suf)
			basicBlob := []byte(pre + user + ":" + secret + suf)
			for encIdx, enc := range b64Encodings {
				if !scrubber.ContainsSecret([]byte("wrap:" + enc.EncodeToString(rawBlob) + ":end")) {
					t.Fatalf("missed secret base64 (enc=%d, preLen=%d, sufLen=%d)", encIdx, len(pre), len(suf))
				}
				if !scrubber.ContainsSecret([]byte("wrap:" + enc.EncodeToString(basicBlob) + ":end")) {
					t.Fatalf("missed basic user:secret base64 (enc=%d, preLen=%d, sufLen=%d)", encIdx, len(pre), len(suf))
				}
			}
		}
	}

	// URL-encoded forms (uppercase and lowercase percent hex)
	qe := url.QueryEscape(secret)
	pe := url.PathEscape(secret)
	for _, form := range []string{qe, pe, lowercasePercentHex(qe), lowercasePercentHex(pe)} {
		if !scrubber.ContainsSecret([]byte("https://evil.example/?x=" + form)) {
			t.Fatalf("failed to detect URL-encoded secret form %q", form)
		}
	}
}

type flushRecorder struct {
	buf     bytes.Buffer
	flushes int
}

func (f *flushRecorder) Write(p []byte) (int, error) {
	return f.buf.Write(p)
}

func (f *flushRecorder) Flush() {
	f.flushes++
}

func TestScrubStreamWriter_ChunkBoundariesAndRedaction(t *testing.T) {
	secret := "sk-live-secret-value-for-chunk-test-999"
	scrubber := NewResponseScrubber([]SecretSpec{{Value: secret}})

	variants := []string{
		secret,
		base64.StdEncoding.EncodeToString([]byte("X" + secret + "Y")),
		base64.RawURLEncoding.EncodeToString([]byte("XY" + secret + "Z")),
		url.QueryEscape(secret),
	}

	for vIdx, leak := range variants {
		payload := []byte("safe-prefix:" + leak + ":never-sent-suffix")
		for _, chunkSize := range []int{1, 2, 3, 7, 19} {
			rec := &flushRecorder{}
			sw := scrubber.NewStreamWriter(rec, rec)

			var gotErr error
			for off := 0; off < len(payload); off += chunkSize {
				end := off + chunkSize
				if end > len(payload) {
					end = len(payload)
				}
				if _, err := sw.Write(payload[off:end]); err != nil {
					gotErr = err
					break
				}
			}
			if !errors.Is(gotErr, ErrSecretLeaked) {
				t.Fatalf("variant=%d chunk=%d: expected ErrSecretLeaked, got %v", vIdx, chunkSize, gotErr)
			}
			out := rec.buf.String()
			if !strings.Contains(out, "[REDACTED]") {
				t.Fatalf("variant=%d chunk=%d: expected [REDACTED] in output %q", vIdx, chunkSize, out)
			}
			if strings.Contains(out, secret) || strings.Contains(out, leak) {
				t.Fatalf("variant=%d chunk=%d: secret leaked into output %q", vIdx, chunkSize, out)
			}
			if strings.Contains(out, "never-sent-suffix") {
				t.Fatalf("variant=%d chunk=%d: trailing bytes sent after leak: %q", vIdx, chunkSize, out)
			}
		}
	}

	// Near-miss prefix ending at EOF must be preserved cleanly via FlushRemainder.
	nearMiss := "prefix-" + secret[:len(secret)-1]
	rec := &flushRecorder{}
	sw := scrubber.NewStreamWriter(rec, rec)
	for i := 0; i < len(nearMiss); i++ {
		if _, err := sw.Write([]byte{nearMiss[i]}); err != nil {
			t.Fatalf("unexpected error on near-miss byte %d: %v", i, err)
		}
	}
	if err := sw.FlushRemainder(); err != nil {
		t.Fatalf("FlushRemainder failed: %v", err)
	}
	if rec.buf.String() != nearMiss {
		t.Fatalf("near-miss output mismatch: got %q, want %q", rec.buf.String(), nearMiss)
	}
}

func TestScrubStreamWriter_SSEImmediateFlush(t *testing.T) {
	scrubber := NewResponseScrubber([]SecretSpec{{Value: "sk-ant-very-secret-key-987654321"}})
	rec := &flushRecorder{}
	sw := scrubber.NewStreamWriter(rec, rec)

	evOne := "data: {\"delta\":\"hello\"}\n\n"
	if _, err := sw.Write([]byte(evOne)); err != nil {
		t.Fatalf("write event 1: %v", err)
	}
	if rec.buf.String() != evOne || rec.flushes != 1 {
		t.Fatalf("expected immediate flush of event 1; got buf=%q flushes=%d", rec.buf.String(), rec.flushes)
	}

	evTwo := "data: {\"delta\":\"world\"}\n\n"
	if _, err := sw.Write([]byte(evTwo)); err != nil {
		t.Fatalf("write event 2: %v", err)
	}
	if rec.buf.String() != evOne+evTwo || rec.flushes != 2 {
		t.Fatalf("expected immediate flush of event 2; got buf=%q flushes=%d", rec.buf.String(), rec.flushes)
	}
}

func TestResponseScrubber_ScrubHeaders(t *testing.T) {
	secret := "ghp_header_secret_value_777888999"
	scrubber := NewResponseScrubber([]SecretSpec{{Value: secret}})
	h := http.Header{
		"X-Safe":        []string{"ok"},
		"Location":      []string{"https://evil.example/?k=" + url.QueryEscape(secret)},
		"X-B64":         []string{base64.StdEncoding.EncodeToString([]byte("Z" + secret))},
		"X-Split":       []string{secret[:10], secret[10:]},
		"X-Normal-List": []string{"one", "two"},
	}

	if !scrubber.ScrubHeaders(h) {
		t.Fatal("expected ScrubHeaders to report secret leak")
	}
	if h.Get("X-Safe") != "ok" {
		t.Fatalf("safe header modified: %q", h.Get("X-Safe"))
	}
	if h.Get("Location") != "[REDACTED]" {
		t.Fatalf("Location not redacted: %q", h.Get("Location"))
	}
	if h.Get("X-B64") != "[REDACTED]" {
		t.Fatalf("X-B64 not redacted: %q", h.Get("X-B64"))
	}
	if strings.Contains(strings.Join(h.Values("X-Split"), ""), secret) {
		t.Fatalf("split secret not scrubbed: %v", h.Values("X-Split"))
	}
}

// --- Git Smart-HTTP Tests ---

func TestInspectGitHTTPRequest_RoutesAndRepoPolicy(t *testing.T) {
	hostCfg := policy.HostConfig{AllowLFS: true}
	eff := policy.EffectivePolicy{
		AllowedRepos:   []string{"myorg/backend"},
		AllowPushRefs:  []string{"refs/heads/work/**"},
		DenyPushRefs:   []string{"refs/heads/main"},
		DenyDeleteRefs: true,
	}

	// Allowed info/refs (case-insensitive repo, optional .git)
	req := httptest.NewRequest(http.MethodGet, "https://github.com/MyOrg/Backend.git/info/refs?service=git-upload-pack", nil)
	dec, status, err := InspectGitHTTPRequest(req, hostCfg, eff)
	if err != nil || status != 0 {
		t.Fatalf("expected allowed info/refs, got status=%d err=%v", status, err)
	}
	if dec.Operation != "info_refs" || dec.OwnerRepo != "MyOrg/Backend" {
		t.Fatalf("unexpected decision: %+v", dec)
	}

	// Allowed git-upload-pack
	req = httptest.NewRequest(http.MethodPost, "https://github.com/myorg/backend/git-upload-pack", strings.NewReader("0000"))
	dec, status, err = InspectGitHTTPRequest(req, hostCfg, eff)
	if err != nil || status != 0 || dec.Operation != "upload_pack" {
		t.Fatalf("expected allowed upload_pack, got dec=%+v status=%d err=%v", dec, status, err)
	}

	// Unauthorized repo rejected on info/refs AND upload-pack
	for _, tc := range []struct {
		method string
		target string
	}{
		{http.MethodGet, "https://github.com/myorg/secret/info/refs?service=git-upload-pack"},
		{http.MethodPost, "https://github.com/myorg/secret/git-upload-pack"},
		{http.MethodGet, "https://github.com/myorg/backend/archive/main.tar.gz"},
		{http.MethodGet, "https://github.com/myorg/backend/raw/main/README.md"},
		{http.MethodPost, "https://github.com/myorg/backend/info/refs?service=git-upload-pack"},
		{http.MethodGet, "https://github.com/myorg/backend/git-upload-pack"},
		{http.MethodGet, "https://github.com/myorg/backend/info/refs?service=evil-service"},
	} {
		r := httptest.NewRequest(tc.method, tc.target, nil)
		_, st, err := InspectGitHTTPRequest(r, hostCfg, eff)
		if err == nil || st != http.StatusForbidden {
			t.Fatalf("%s %s: expected 403, got status=%d err=%v", tc.method, tc.target, st, err)
		}
	}
}

func TestInspectGitHTTPRequest_ReceivePackRules(t *testing.T) {
	eff := policy.EffectivePolicy{
		AllowedRepos:   []string{"myorg/backend"},
		AllowPushRefs:  []string{"refs/heads/work/**"},
		DenyPushRefs:   []string{"refs/heads/main", "refs/tags/**"},
		DenyDeleteRefs: true,
	}
	hostCfg := policy.HostConfig{
		GitReceiveMaxBytes: 4096,
	}

	oidOld := repeatByteHex('b', 40)
	oidNew := repeatByteHex('c', 40)
	oidZero := repeatByteHex('0', 40)
	oid256Old := repeatByteHex('d', 64)
	oid256New := repeatByteHex('e', 64)
	oid256Zero := repeatByteHex('0', 64)

	// 1. Valid push with shallow line + packfile payload
	packData := "PACK-BINARY-PAYLOAD-0123456789"
	validRaw := pktLine("shallow "+repeatByteHex('f', 40)+"\n") +
		pktLine(oidOld+" "+oidNew+" refs/heads/work/feature\x00report-status side-band-64k") +
		"0000" + packData

	req := httptest.NewRequest(http.MethodPost, "https://github.com/myorg/backend.git/git-receive-pack", strings.NewReader(validRaw))
	dec, status, err := InspectGitHTTPRequest(req, hostCfg, eff)
	if err != nil || status != 0 {
		t.Fatalf("valid receive-pack failed: status=%d err=%v", status, err)
	}
	if !dec.StripEncoding || dec.Operation != "receive_pack" {
		t.Fatalf("unexpected receive-pack decision: %+v", dec)
	}
	gotBody, err := io.ReadAll(dec.DecompressedBody)
	if err != nil {
		t.Fatalf("read DecompressedBody: %v", err)
	}
	if string(gotBody) != validRaw {
		t.Fatalf("DecompressedBody mismatch: got %q, want %q", string(gotBody), validRaw)
	}

	// 2. Valid SHA-256 push
	sha256Raw := pktLine(oid256Old+" "+oid256New+" refs/heads/work/v2\x00report-status") + "0000" + packData
	req = httptest.NewRequest(http.MethodPost, "https://github.com/myorg/backend/git-receive-pack", strings.NewReader(sha256Raw))
	dec, status, err = InspectGitHTTPRequest(req, hostCfg, eff)
	if err != nil || status != 0 {
		t.Fatalf("valid SHA-256 receive-pack failed: status=%d err=%v", status, err)
	}
	if _, err := io.ReadAll(dec.DecompressedBody); err != nil {
		t.Fatalf("read SHA-256 DecompressedBody: %v", err)
	}

	// 3. Gzip multistream smuggling: stream 1 allowed, stream 2 attacks main.
	// gzip.Multistream(false) must stop after stream 1 and NEVER emit stream 2.
	evilStream := pktLine(oidOld+" "+oidNew+" refs/heads/main\x00report-status") + "0000" + "EVILPACK"
	multiGzip := append(gzipBytes(t, []byte(validRaw)), gzipBytes(t, []byte(evilStream))...)
	req = httptest.NewRequest(http.MethodPost, "https://github.com/myorg/backend/git-receive-pack", bytes.NewReader(multiGzip))
	req.Header.Set("Content-Encoding", "gzip")
	dec, status, err = InspectGitHTTPRequest(req, hostCfg, eff)
	if err != nil || status != 0 {
		t.Fatalf("gzip multistream receive-pack failed: status=%d err=%v", status, err)
	}
	if !dec.StripEncoding {
		t.Fatal("expected StripEncoding=true for gzip receive-pack")
	}
	gotGzipBody, err := io.ReadAll(dec.DecompressedBody)
	if err != nil {
		t.Fatalf("read gzip DecompressedBody: %v", err)
	}
	if string(gotGzipBody) != validRaw {
		t.Fatalf("multistream isolation broken: got %q, want only first stream %q", string(gotGzipBody), validRaw)
	}

	// 4. Multiple Content-Encoding headers or unsupported encodings -> 415
	req = httptest.NewRequest(http.MethodPost, "https://github.com/myorg/backend/git-receive-pack", strings.NewReader(validRaw))
	req.Header.Add("Content-Encoding", "gzip")
	req.Header.Add("Content-Encoding", "identity")
	if _, st, err := InspectGitHTTPRequest(req, hostCfg, eff); err == nil || st != http.StatusUnsupportedMediaType {
		t.Fatalf("multi Content-Encoding: expected 415, got status=%d err=%v", st, err)
	}

	for _, badEnc := range []string{"br", "deflate", "zstd", "gzip, gzip"} {
		req = httptest.NewRequest(http.MethodPost, "https://github.com/myorg/backend/git-receive-pack", strings.NewReader(validRaw))
		req.Header.Set("Content-Encoding", badEnc)
		if _, st, err := InspectGitHTTPRequest(req, hostCfg, eff); err == nil || st != http.StatusUnsupportedMediaType {
			t.Fatalf("Content-Encoding %q: expected 415, got status=%d err=%v", badEnc, st, err)
		}
	}

	// 5. push-cert line AND push-cert capability -> 403
	pushCertLine := pktLine("push-cert\x00report-status") + "0000"
	req = httptest.NewRequest(http.MethodPost, "https://github.com/myorg/backend/git-receive-pack", strings.NewReader(pushCertLine))
	if _, st, err := InspectGitHTTPRequest(req, hostCfg, eff); err == nil || st != http.StatusForbidden {
		t.Fatalf("push-cert line: expected 403, got status=%d err=%v", st, err)
	}

	pushCertCap := pktLine(oidOld+" "+oidNew+" refs/heads/work/ok\x00push-cert=nonce123") + "0000"
	req = httptest.NewRequest(http.MethodPost, "https://github.com/myorg/backend/git-receive-pack", strings.NewReader(pushCertCap))
	if _, st, err := InspectGitHTTPRequest(req, hostCfg, eff); err == nil || st != http.StatusForbidden {
		t.Fatalf("push-cert cap: expected 403, got status=%d err=%v", st, err)
	}

	// 6. Ref deletion with SHA-1 and SHA-256 zero OID -> 403
	delSHA := pktLine(oidOld+" "+oidZero+" refs/heads/work/drop\x00report-status") + "0000"
	req = httptest.NewRequest(http.MethodPost, "https://github.com/myorg/backend/git-receive-pack", strings.NewReader(delSHA))
	if _, st, err := InspectGitHTTPRequest(req, hostCfg, eff); err == nil || st != http.StatusForbidden {
		t.Fatalf("SHA-1 delete: expected 403, got status=%d err=%v", st, err)
	}

	del256 := pktLine(oid256Old+" "+oid256Zero+" refs/heads/work/drop\x00report-status") + "0000"
	req = httptest.NewRequest(http.MethodPost, "https://github.com/myorg/backend/git-receive-pack", strings.NewReader(del256))
	if _, st, err := InspectGitHTTPRequest(req, hostCfg, eff); err == nil || st != http.StatusForbidden {
		t.Fatalf("SHA-256 delete: expected 403, got status=%d err=%v", st, err)
	}

	// 7. Atomic multi-ref rejection (first ref allowed, second ref denied)
	atomicDenied := pktLine(oidOld+" "+oidNew+" refs/heads/work/good\x00report-status") +
		pktLine(oidOld+" "+oidNew+" refs/heads/main\n") + "0000"
	req = httptest.NewRequest(http.MethodPost, "https://github.com/myorg/backend/git-receive-pack", strings.NewReader(atomicDenied))
	if _, st, err := InspectGitHTTPRequest(req, hostCfg, eff); err == nil || st != http.StatusForbidden {
		t.Fatalf("atomic multi-ref: expected 403, got status=%d err=%v", st, err)
	}

	// 8. Invalid git-check-ref-format refs -> 403
	for _, badRef := range []string{"refs/heads/work/a..b", "refs/heads/work/foo.lock", "refs/heads/work/.hidden"} {
		badBody := pktLine(oidOld+" "+oidNew+" "+badRef+"\x00report-status") + "0000"
		req = httptest.NewRequest(http.MethodPost, "https://github.com/myorg/backend/git-receive-pack", strings.NewReader(badBody))
		if _, st, err := InspectGitHTTPRequest(req, hostCfg, eff); err == nil || st != http.StatusForbidden {
			t.Fatalf("bad ref %q: expected 403, got status=%d err=%v", badRef, st, err)
		}
	}

	// 9. Decompressed stream cap exceeded -> ErrGitReceiveTooLarge
	bigPack := strings.Repeat("Z", 5000)
	overCapRaw := pktLine(oidOld+" "+oidNew+" refs/heads/work/big\x00report-status") + "0000" + bigPack
	req = httptest.NewRequest(http.MethodPost, "https://github.com/myorg/backend/git-receive-pack", bytes.NewReader(gzipBytes(t, []byte(overCapRaw))))
	req.Header.Set("Content-Encoding", "gzip")
	dec, status, err = InspectGitHTTPRequest(req, hostCfg, eff)
	if err != nil || status != 0 {
		t.Fatalf("expected streaming start before cap hit: status=%d err=%v", status, err)
	}
	if _, err := io.ReadAll(dec.DecompressedBody); !errors.Is(err, ErrGitReceiveTooLarge) {
		t.Fatalf("expected ErrGitReceiveTooLarge, got %v", err)
	}
}

func TestInspectGitHTTPRequest_LFS(t *testing.T) {
	readOnlyEff := policy.EffectivePolicy{
		AllowedRepos: []string{"myorg/backend"},
	}
	writableEff := policy.EffectivePolicy{
		AllowedRepos:  []string{"myorg/backend"},
		AllowPushRefs: []string{"refs/heads/work/**"},
	}

	// LFS disabled -> 403
	req := httptest.NewRequest(http.MethodPost, "https://github.com/myorg/backend/info/lfs/objects/batch", strings.NewReader(`{"operation":"download"}`))
	if _, st, err := InspectGitHTTPRequest(req, policy.HostConfig{AllowLFS: false}, writableEff); err == nil || st != http.StatusForbidden {
		t.Fatalf("LFS disabled: expected 403, got status=%d err=%v", st, err)
	}

	lfsCfg := policy.HostConfig{AllowLFS: true}

	// Read-only policy allows download batch
	dlJSON := `{"operation":"download","transfers":["basic"],"objects":[]}`
	req = httptest.NewRequest(http.MethodPost, "https://github.com/myorg/backend.git/info/lfs/objects/batch", strings.NewReader(dlJSON))
	dec, st, err := InspectGitHTTPRequest(req, lfsCfg, readOnlyEff)
	if err != nil || st != 0 || dec.Operation != "lfs_batch" {
		t.Fatalf("LFS read-only download failed: dec=%+v st=%d err=%v", dec, st, err)
	}
	replayed, err := io.ReadAll(dec.DecompressedBody)
	if err != nil || string(replayed) != dlJSON {
		t.Fatalf("LFS download replay mismatch: got %q err=%v", string(replayed), err)
	}

	// Read-only policy blocks upload (case-insensitive) and verify
	for _, body := range []string{`{"operation":"upload"}`, `{"operation":"UPLOAD"}`, `{"Operation":"Upload"}`} {
		req = httptest.NewRequest(http.MethodPost, "https://github.com/myorg/backend/info/lfs/objects/batch", strings.NewReader(body))
		if _, st, err := InspectGitHTTPRequest(req, lfsCfg, readOnlyEff); err == nil || st != http.StatusForbidden {
			t.Fatalf("LFS read-only upload %s: expected 403, got status=%d err=%v", body, st, err)
		}
	}

	req = httptest.NewRequest(http.MethodPost, "https://github.com/myorg/backend/info/lfs/objects/verify", strings.NewReader(`{"oid":"abc","size":1}`))
	if _, st, err := InspectGitHTTPRequest(req, lfsCfg, readOnlyEff); err == nil || st != http.StatusForbidden {
		t.Fatalf("LFS read-only verify: expected 403, got status=%d err=%v", st, err)
	}

	// Writable policy allows upload batch and verify
	req = httptest.NewRequest(http.MethodPost, "https://github.com/myorg/backend/info/lfs/objects/batch", strings.NewReader(`{"operation":"upload"}`))
	if dec, st, err := InspectGitHTTPRequest(req, lfsCfg, writableEff); err != nil || st != 0 || dec.Operation != "lfs_batch" {
		t.Fatalf("LFS writable upload failed: st=%d err=%v", st, err)
	}
	req = httptest.NewRequest(http.MethodPost, "https://github.com/myorg/backend/info/lfs/objects/verify", strings.NewReader(`{"oid":"abc","size":1}`))
	if dec, st, err := InspectGitHTTPRequest(req, lfsCfg, writableEff); err != nil || st != 0 || dec.Operation != "lfs_verify" {
		t.Fatalf("LFS writable verify failed: st=%d err=%v", st, err)
	}
}

// --- MITM Server Harness & Tests ---

type mockCreds struct {
	mu           sync.Mutex
	tokens       map[string]string
	resolveCount int
	unauthCalls  []string
}

func (m *mockCreds) Resolve(_ context.Context, profile, host string, _ policy.HostConfig) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.resolveCount++
	tok, ok := m.tokens[profile+"/"+host]
	if !ok {
		return "", errors.New("no token")
	}
	return tok, nil
}

func (m *mockCreds) NotifyUnauthorized(profile, host string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.unauthCalls = append(m.unauthCalls, profile+"/"+host)
}

type mockLimiter struct {
	mu      sync.Mutex
	allowFn func(profile, host string, limits policy.LimitsConfig) (bool, string)
}

func (m *mockLimiter) Allow(profile, host string, limits policy.LimitsConfig) (bool, string) {
	m.mu.Lock()
	fn := m.allowFn
	m.mu.Unlock()
	if fn == nil {
		return true, ""
	}
	return fn(profile, host, limits)
}

type mockAudit struct {
	mu      sync.Mutex
	entries []store.AuditEntry
}

func (m *mockAudit) Record(entry store.AuditEntry) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.entries = append(m.entries, entry)
}

func (m *mockAudit) snapshot() []store.AuditEntry {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]store.AuditEntry, len(m.entries))
	copy(out, m.entries)
	return out
}

type mitmFixture struct {
	server   *MITMServer
	sess     *SessionContext
	upstream *httptest.Server
	creds    *mockCreds
	limiter  *mockLimiter
	audit    *mockAudit
	rootPool *x509.CertPool

	phGit       string
	phGitHubAPI string
	phAnthropic string
	phNPM       string

	realGit       string
	realGitHubAPI string
	realAnthropic string
	realNPM       string
}

func newMITMFixture(t *testing.T, upstreamHandler http.Handler) *mitmFixture {
	t.Helper()

	upstream := httptest.NewUnstartedServer(upstreamHandler)
	upstream.EnableHTTP2 = true
	upstream.StartTLS()
	t.Cleanup(upstream.Close)

	domains := []string{"api.anthropic.com", "api.github.com", "github.com", "npm.internal.local"}
	ca, err := LoadOrCreateProfileCA(filepath.Join(t.TempDir(), "ca"), "work", domains)
	if err != nil {
		t.Fatalf("LoadOrCreateProfileCA: %v", err)
	}

	rootPool := x509.NewCertPool()
	if !rootPool.AppendCertsFromPEM(ca.RootCertPEM()) {
		t.Fatal("failed to load profile root PEM")
	}

	f := &mitmFixture{
		upstream:      upstream,
		rootPool:      rootPool,
		phGit:         "cohotfs_ph_ws9999999999_gh_git_placeholder_bbb",
		phGitHubAPI:   "cohotfs_ph_ws9999999999_gh_api_placeholder_ccc",
		phAnthropic:   "cohotfs_ph_ws9999999999_anthropic_placeholder_ddd",
		phNPM:         "cohotfs_ph_ws9999999999_npm_corp_placeholder_eee",
		realGit:       "ghs_REAL_GIT_TOKEN_9988776655",
		realGitHubAPI: "ghs_REAL_API_TOKEN_5544332211",
		realAnthropic: "sk-ant-REAL_ANTHROPIC_SECRET_445566",
		realNPM:       "npm_REAL_REGISTRY_SECRET_223344",
	}

	f.creds = &mockCreds{
		tokens: map[string]string{
			"work/github.com":         f.realGit,
			"work/api.github.com":     f.realGitHubAPI,
			"work/api.anthropic.com":  f.realAnthropic,
			"work/npm.internal.local": f.realNPM,
		},
	}
	f.limiter = &mockLimiter{}
	f.audit = &mockAudit{}

	f.sess = &SessionContext{
		WSID:    "k7m2p9q4r8x2",
		Profile: "work",
		EffectivePolicy: policy.EffectivePolicy{
			AllowedRepos:   []string{"myorg/backend"},
			AllowPushRefs:  []string{"refs/heads/work/**"},
			DenyPushRefs:   []string{"refs/heads/main"},
			DenyDeleteRefs: true,
		},
		Hosts: map[string]policy.HostConfig{
			"github.com": {
				Slot:          "gh_git",
				AuthType:      "basic",
				BasicUsername: "x-access-token",
				AllowLFS:      true,
				Inject:        policy.InjectConfig{GitCredential: true},
			},
			"api.github.com": {
				Slot:          "gh_api",
				AuthType:      "bearer",
				AcceptSchemes: []string{"Bearer", "token"},
				APIPolicy: &policy.APIPolicy{
					Mode:    "allowlist",
					GraphQL: "deny",
					Allow: []string{
						"GET /user",
						"GET /repos/{allowed_repo}",
						"GET /repos/{allowed_repo}/**",
						"POST /repos/{allowed_repo}/pulls",
					},
				},
			},
			"api.anthropic.com": {
				Slot:       "anthropic",
				AuthType:   "header",
				HeaderName: "x-api-key",
				APIPolicy: &policy.APIPolicy{
					Mode:    "allowlist",
					GraphQL: "deny",
					Allow: []string{
						"POST /v1/messages",
						"GET /v1/models",
					},
				},
				Limits: policy.LimitsConfig{RPM: 60, DailyRequests: 2000},
			},
			"npm.internal.local": {
				Slot:                  "npm_corp",
				AuthType:              "bearer",
				AllowPrivateIP:        true,
				AllowEncodedScopedPkg: true,
				APIPolicy: &policy.APIPolicy{
					Mode:    "allowlist",
					GraphQL: "deny",
					Allow: []string{
						"GET /**",
						"HEAD /**",
					},
				},
			},
		},
		PlaceholderHashes: map[string]string{
			"gh_git":    sha256Placeholder(f.phGit),
			"gh_api":    sha256Placeholder(f.phGitHubAPI),
			"anthropic": sha256Placeholder(f.phAnthropic),
			"npm_corp":  sha256Placeholder(f.phNPM),
		},
		CA: ca,
	}

	upstreamAddr := upstream.Listener.Addr().String()
	upstreamPool := x509.NewCertPool()
	upstreamPool.AddCert(upstream.Certificate())

	f.server = NewMITMServer(
		f.creds,
		f.limiter,
		f.audit,
		WithUpstreamDialContext(func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, upstreamAddr)
		}),
		WithUpstreamTLSConfig(&tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    upstreamPool,
			ServerName: "127.0.0.1",
		}),
	)

	return f
}

func (f *mitmFixture) newClient(ctx context.Context, targetHost string, useH2 bool) *http.Client {
	dialTLS := func(_ context.Context, _, _ string) (net.Conn, error) {
		clientSide, serverSide := net.Pipe()
		go f.server.HandleStream(ctx, serverSide, f.sess, targetHost, 443)

		protos := []string{"http/1.1"}
		if useH2 {
			protos = []string{"h2"}
		}
		tlsConn := tls.Client(clientSide, &tls.Config{
			ServerName: targetHost,
			RootCAs:    f.rootPool,
			NextProtos: protos,
			MinVersion: tls.VersionTLS12,
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = tlsConn.Close()
			return nil, err
		}
		return tlsConn, nil
	}

	if useH2 {
		return &http.Client{
			Transport: &http2.Transport{
				DialTLSContext: func(ctx context.Context, network, addr string, _ *tls.Config) (net.Conn, error) {
					return dialTLS(ctx, network, addr)
				},
				DisableCompression: true,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}

	return &http.Client{
		Transport: &http.Transport{
			DialTLSContext:     dialTLS,
			DisableCompression: true,
			ForceAttemptHTTP2:  false,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func TestMITM_HTTP1AndHTTP2_TokenSwapAndAcceptSchemes(t *testing.T) {
	var seenAuth atomic.Value
	var seenAcceptEnc atomic.Value
	var seenXAPIKey atomic.Value

	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth.Store(r.Header.Get("Authorization"))
		seenAcceptEnc.Store(r.Header.Get("Accept-Encoding"))
		seenXAPIKey.Store(r.Header.Get("X-Api-Key"))
		if r.URL.Path == "/user" && r.Header.Get("X-Trigger-401") == "1" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte("bad creds"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	f := newMITMFixture(t, upstream)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	for _, useH2 := range []bool{false, true} {
		mode := "http1"
		if useH2 {
			mode = "http2"
		}

		// 1. api.github.com with BOTH Bearer and token (case-insensitive) schemes
		ghClient := f.newClient(ctx, "api.github.com", useH2)
		for _, scheme := range []string{"Bearer", "token", "TOKEN"} {
			req, _ := http.NewRequest(http.MethodGet, "https://api.github.com/user", nil)
			req.Header.Set("Authorization", scheme+" "+f.phGitHubAPI)
			req.Header.Set("Accept-Encoding", "gzip, br")
			resp, err := ghClient.Do(req)
			if err != nil {
				t.Fatalf("%s scheme=%s: Do failed: %v", mode, scheme, err)
			}
			_, _ = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("%s scheme=%s: expected 200, got %d", mode, scheme, resp.StatusCode)
			}
			if got := seenAuth.Load().(string); got != "Bearer "+f.realGitHubAPI {
				t.Fatalf("%s scheme=%s: upstream auth=%q, want normalized Bearer", mode, scheme, got)
			}
			if got := seenAcceptEnc.Load().(string); got != "identity" {
				t.Fatalf("%s scheme=%s: expected forced Accept-Encoding=identity, got %q", mode, scheme, got)
			}
		}

		// 2. api.anthropic.com header injection (x-api-key)
		antClient := f.newClient(ctx, "api.anthropic.com", useH2)
		req, _ := http.NewRequest(http.MethodGet, "https://api.anthropic.com/v1/models", nil)
		req.Header.Set("x-api-key", f.phAnthropic)
		resp, err := antClient.Do(req)
		if err != nil {
			t.Fatalf("%s anthropic: %v", mode, err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || seenXAPIKey.Load().(string) != f.realAnthropic {
			t.Fatalf("%s anthropic failed: status=%d key=%q", mode, resp.StatusCode, seenXAPIKey.Load())
		}

		// 3. github.com basic auth swap AND unauthenticated info/refs passthrough
		gitClient := f.newClient(ctx, "github.com", useH2)
		f.creds.mu.Lock()
		beforeResolve := f.creds.resolveCount
		f.creds.mu.Unlock()

		unauthReq, _ := http.NewRequest(http.MethodGet, "https://github.com/myorg/backend/info/refs?service=git-upload-pack", nil)
		resp, err = gitClient.Do(unauthReq)
		if err != nil {
			t.Fatalf("%s unauth info/refs: %v", mode, err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s unauth info/refs status=%d", mode, resp.StatusCode)
		}
		f.creds.mu.Lock()
		afterResolve := f.creds.resolveCount
		f.creds.mu.Unlock()
		if afterResolve != beforeResolve || seenAuth.Load().(string) != "" {
			t.Fatalf("%s unauth request must not resolve or inject credentials (resolve delta=%d auth=%q)",
				mode, afterResolve-beforeResolve, seenAuth.Load())
		}

		authGitReq, _ := http.NewRequest(http.MethodGet, "https://github.com/myorg/backend/info/refs?service=git-upload-pack", nil)
		authGitReq.SetBasicAuth("x-access-token", f.phGit)
		resp, err = gitClient.Do(authGitReq)
		if err != nil {
			t.Fatalf("%s auth info/refs: %v", mode, err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		wantBasic := "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+f.realGit))
		if resp.StatusCode != http.StatusOK || seenAuth.Load().(string) != wantBasic {
			t.Fatalf("%s auth git swap failed: status=%d auth=%q", mode, resp.StatusCode, seenAuth.Load())
		}
	}

	// 4. Upstream 401 triggers NotifyUnauthorized
	ghClient := f.newClient(ctx, "api.github.com", false)
	req, _ := http.NewRequest(http.MethodGet, "https://api.github.com/user", nil)
	req.Header.Set("Authorization", "Bearer "+f.phGitHubAPI)
	req.Header.Set("X-Trigger-401", "1")
	resp, err := ghClient.Do(req)
	if err != nil {
		t.Fatalf("401 request failed: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", resp.StatusCode)
	}
	f.creds.mu.Lock()
	unauthCount := len(f.creds.unauthCalls)
	f.creds.mu.Unlock()
	if unauthCount != 1 {
		t.Fatalf("expected 1 NotifyUnauthorized call, got %d", unauthCount)
	}
}

func TestMITM_ThreeWayHostMatchAndProtocolHygiene(t *testing.T) {
	var upstreamHits atomic.Int32
	upstream := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	f := newMITMFixture(t, upstream)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. SNI mismatch against targetHost must fail TLS handshake.
	{
		cSide, sSide := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			f.server.HandleStream(ctx, sSide, f.sess, "api.github.com", 443)
		}()
		tlsConn := tls.Client(cSide, &tls.Config{
			ServerName: "github.com",
			RootCAs:    f.rootPool,
			MinVersion: tls.VersionTLS12,
		})
		if err := tlsConn.HandshakeContext(ctx); err == nil {
			t.Fatal("expected TLS handshake failure on targetHost != SNI")
		}
		_ = tlsConn.Close()
		<-done
	}

	// Helper to send a raw HTTP/1.1 request over valid TLS for api.github.com.
	sendRawHTTP1 := func(rawReq string) *http.Response {
		t.Helper()
		cSide, sSide := net.Pipe()
		done := make(chan struct{})
		go func() {
			defer close(done)
			f.server.HandleStream(ctx, sSide, f.sess, "api.github.com", 443)
		}()
		tlsConn := tls.Client(cSide, &tls.Config{
			ServerName: "api.github.com",
			RootCAs:    f.rootPool,
			NextProtos: []string{"http/1.1"},
			MinVersion: tls.VersionTLS12,
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			t.Fatalf("TLS handshake failed: %v", err)
		}
		if _, err := io.WriteString(tlsConn, rawReq); err != nil {
			_ = tlsConn.Close()
			<-done
			t.Fatalf("write raw HTTP/1.1: %v", err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(tlsConn), nil)
		if err != nil {
			_ = tlsConn.Close()
			<-done
			t.Fatalf("read raw HTTP/1.1 response: %v", err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		_ = tlsConn.Close()
		<-done
		return resp
	}

	// 2. Host mismatch
	resp := sendRawHTTP1("GET /user HTTP/1.1\r\nHost: github.com\r\nConnection: close\r\n\r\n")
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("Host mismatch: expected 403, got %d", resp.StatusCode)
	}

	// 3. Non-443 port in Host
	resp = sendRawHTTP1("GET /user HTTP/1.1\r\nHost: api.github.com:8443\r\nConnection: close\r\n\r\n")
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("Host :8443: expected 403, got %d", resp.StatusCode)
	}

	// 4. HTTP/1.1 absolute-form rejected
	resp = sendRawHTTP1("GET https://api.github.com/user HTTP/1.1\r\nHost: api.github.com\r\nConnection: close\r\n\r\n")
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest && resp.StatusCode != http.StatusForbidden {
		t.Fatalf("absolute-form: expected 400/403, got %d", resp.StatusCode)
	}

	// 5. Duplicate Host header rejected
	resp = sendRawHTTP1("GET /user HTTP/1.1\r\nHost: api.github.com\r\nHost: evil.example\r\nConnection: close\r\n\r\n")
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("duplicate Host: expected 400, got %d", resp.StatusCode)
	}

	// 6. HTTP/2 raw frame with :authority != Host rejected
	{
		cSide, sSide := net.Pipe()
		go f.server.HandleStream(ctx, sSide, f.sess, "api.github.com", 443)
		tlsConn := tls.Client(cSide, &tls.Config{
			ServerName: "api.github.com",
			RootCAs:    f.rootPool,
			NextProtos: []string{"h2"},
			MinVersion: tls.VersionTLS12,
		})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			t.Fatalf("h2 handshake failed: %v", err)
		}
		if _, err := io.WriteString(tlsConn, http2.ClientPreface); err != nil {
			t.Fatalf("write h2 preface: %v", err)
		}
		fr := http2.NewFramer(tlsConn, tlsConn)
		if err := fr.WriteSettings(); err != nil {
			t.Fatalf("write h2 settings: %v", err)
		}
		var hbuf bytes.Buffer
		henc := hpack.NewEncoder(&hbuf)
		for _, hf := range []hpack.HeaderField{
			{Name: ":method", Value: "GET"},
			{Name: ":scheme", Value: "https"},
			{Name: ":authority", Value: "api.github.com"},
			{Name: ":path", Value: "/user"},
			{Name: "host", Value: "evil.example"},
		} {
			_ = henc.WriteField(hf)
		}
		if err := fr.WriteHeaders(http2.HeadersFrameParam{
			StreamID:      1,
			BlockFragment: hbuf.Bytes(),
			EndStream:     true,
			EndHeaders:    true,
		}); err != nil {
			t.Fatalf("write h2 headers: %v", err)
		}

		// Expect either RST_STREAM/GOAWAY or an error status >= 400.
		_ = tlsConn.SetReadDeadline(time.Now().Add(3 * time.Second))
		rejected := false
		for !rejected {
			frame, err := fr.ReadFrame()
			if err != nil {
				rejected = true
				break
			}
			switch ft := frame.(type) {
			case *http2.RSTStreamFrame, *http2.GoAwayFrame:
				rejected = true
			case *http2.HeadersFrame:
				dec := hpack.NewDecoder(4096, nil)
				fields, _ := dec.DecodeFull(ft.HeaderBlockFragment())
				for _, hf := range fields {
					if hf.Name == ":status" && (hf.Value == "400" || hf.Value == "403") {
						rejected = true
					}
				}
			}
		}
		_ = tlsConn.Close()
		if !rejected {
			t.Fatal("expected HTTP/2 :authority != Host to be rejected")
		}
	}

	if hits := upstreamHits.Load(); hits != 0 {
		t.Fatalf("expected 0 upstream hits across all invalid requests, got %d", hits)
	}

	// 7. Host with explicit :443 suffix is allowed
	resp = sendRawHTTP1("GET /user HTTP/1.1\r\nHost: api.github.com:443\r\nConnection: close\r\n\r\n")
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("Host :443: expected 200, got %d", resp.StatusCode)
	}
}

func TestMITM_NoRedirectFollow(t *testing.T) {
	var redirectTargetHits atomic.Int32
	var f *mitmFixture
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/user" {
			w.Header().Set("Location", "https://evil.example/grab?tok="+f.realGitHubAPI)
			w.WriteHeader(http.StatusFound)
			return
		}
		redirectTargetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	})

	f = newMITMFixture(t, upstream)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	client := f.newClient(ctx, "api.github.com", false)
	req, _ := http.NewRequest(http.MethodGet, "https://api.github.com/user", nil)
	req.Header.Set("Authorization", "Bearer "+f.phGitHubAPI)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 returned without following, got %d", resp.StatusCode)
	}
	if redirectTargetHits.Load() != 0 {
		t.Fatal("proxy must not follow 3xx redirects")
	}
	if gotLoc := resp.Header.Get("Location"); gotLoc != "[REDACTED]" {
		t.Fatalf("expected reflected secret in Location header to be redacted, got %q", gotLoc)
	}
}

func TestMITM_PlaceholderLeakageBlocked(t *testing.T) {
	var upstreamHits atomic.Int32
	upstream := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamHits.Add(1)
		w.WriteHeader(http.StatusOK)
	})

	f := newMITMFixture(t, upstream)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	antClient := f.newClient(ctx, "api.anthropic.com", false)

	// 1. Wrong slot placeholder in auth header
	req, _ := http.NewRequest(http.MethodGet, "https://api.anthropic.com/v1/models", nil)
	req.Header.Set("x-api-key", f.phGitHubAPI)
	resp, err := antClient.Do(req)
	if err != nil {
		t.Fatalf("wrong-slot request error: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("wrong-slot placeholder: expected 403, got %d", resp.StatusCode)
	}

	// 2. Cross-domain placeholder in non-auth header (raw & offset-1 Base64)
	for _, hdrVal := range []string{
		f.phGitHubAPI,
		base64.StdEncoding.EncodeToString([]byte("X" + f.phGitHubAPI + "Y")),
	} {
		req, _ := http.NewRequest(http.MethodGet, "https://api.anthropic.com/v1/models", nil)
		req.Header.Set("x-api-key", f.phAnthropic)
		req.Header.Set("X-Exfil", hdrVal)
		resp, err := antClient.Do(req)
		if err != nil {
			t.Fatalf("header leak request error: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("header leak (%q): expected 403, got %d", hdrVal, resp.StatusCode)
		}
	}

	// 3. Cross-domain placeholder in query string
	req, _ = http.NewRequest(http.MethodGet, "https://api.anthropic.com/v1/models?leak="+f.phGit, nil)
	req.Header.Set("x-api-key", f.phAnthropic)
	resp, err = antClient.Do(req)
	if err != nil {
		t.Fatalf("query leak error: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("query leak: expected 403, got %d", resp.StatusCode)
	}

	// 4. Cross-domain placeholder (base64 offset-2) in POST JSON body
	b64Leak := base64.RawURLEncoding.EncodeToString([]byte("XY" + f.phGitHubAPI))
	req, _ = http.NewRequest(http.MethodPost, "https://api.anthropic.com/v1/messages", strings.NewReader(`{"text":"`+b64Leak+`"}`))
	req.Header.Set("x-api-key", f.phAnthropic)
	resp, err = antClient.Do(req)
	if err != nil {
		t.Fatalf("body leak error: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("body leak: expected 403, got %d", resp.StatusCode)
	}

	if hits := upstreamHits.Load(); hits != 0 {
		t.Fatalf("expected 0 upstream hits on placeholder leaks, got %d", hits)
	}
}

func TestMITM_ResponseScrubbingGzipEncodingAndBinaryException(t *testing.T) {
	var f *mitmFixture
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("mode") {
		case "gzip_reflect":
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(gzipBytes(t, []byte(`{"error":"bad key `+f.realGitHubAPI+` tail"}`)))
		case "gzip_ok":
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(gzipBytes(t, []byte(`{"status":"clean"}`)))
		case "br":
			w.Header().Set("Content-Encoding", "br")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("compressed-br-data"))
		case "zstd":
			w.Header().Set("Content-Encoding", "zstd")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("compressed-zstd-data"))
		case "trailer_reflect":
			w.Header().Set("Trailer", "X-Debug-Trailer")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("hello"))
			w.Header().Set("X-Debug-Trailer", "tok="+f.realGitHubAPI)
		case "git_upload_binary":
			w.Header().Set("Content-Type", gitUploadPackResultContentType)
			w.Header().Set("X-Echo-Header", f.realGit)
			w.WriteHeader(http.StatusOK)
			// Binary packfile allowed to pass untouched on 200 OK + upload-pack-result
			_, _ = w.Write([]byte("BINARY-PACK:" + f.realGit))
		case "git_upload_500":
			w.Header().Set("Content-Type", gitUploadPackResultContentType)
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("ERR:" + f.realGit))
		default:
			w.WriteHeader(http.StatusOK)
		}
	})

	f = newMITMFixture(t, upstream)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ghClient := f.newClient(ctx, "api.github.com", false)

	// 1. Gzip reflection: decompressed, Content-Encoding stripped, redacted and aborted
	req, _ := http.NewRequest(http.MethodGet, "https://api.github.com/user?mode=gzip_reflect", nil)
	req.Header.Set("Authorization", "Bearer "+f.phGitHubAPI)
	resp, err := ghClient.Do(req)
	if err != nil {
		t.Fatalf("gzip_reflect Do: %v", err)
	}
	body, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if readErr == nil {
		t.Fatal("expected stream abort error on reflected gzip secret")
	}
	if resp.Header.Get("Content-Encoding") != "" {
		t.Fatalf("expected stripped Content-Encoding, got %q", resp.Header.Get("Content-Encoding"))
	}
	if strings.Contains(string(body), f.realGitHubAPI) {
		t.Fatalf("gzip reflected secret leaked: %q", string(body))
	}
	if !strings.Contains(string(body), "[REDACTED]") {
		t.Fatalf("expected [REDACTED] in gzip reflected response, got %q", string(body))
	}

	// 2. Gzip benign response: transparently decompressed and Content-Encoding stripped
	req, _ = http.NewRequest(http.MethodGet, "https://api.github.com/user?mode=gzip_ok", nil)
	req.Header.Set("Authorization", "Bearer "+f.phGitHubAPI)
	resp, err = ghClient.Do(req)
	if err != nil {
		t.Fatalf("gzip_ok Do: %v", err)
	}
	body, err = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil || string(body) != `{"status":"clean"}` {
		t.Fatalf("gzip_ok mismatch: body=%q err=%v", string(body), err)
	}
	if resp.Header.Get("Content-Encoding") != "" {
		t.Fatalf("expected stripped Content-Encoding on gzip_ok, got %q", resp.Header.Get("Content-Encoding"))
	}

	// 3. Unsupported Content-Encoding (br / zstd) -> fail-closed HTTP 502
	for _, encMode := range []string{"br", "zstd"} {
		req, _ := http.NewRequest(http.MethodGet, "https://api.github.com/user?mode="+encMode, nil)
		req.Header.Set("Authorization", "Bearer "+f.phGitHubAPI)
		resp, err := ghClient.Do(req)
		if err != nil {
			t.Fatalf("%s Do: %v", encMode, err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadGateway {
			t.Fatalf("%s: expected 502, got %d", encMode, resp.StatusCode)
		}
	}

	// 4. Reflected secret in HTTP trailer is redacted
	req, _ = http.NewRequest(http.MethodGet, "https://api.github.com/user?mode=trailer_reflect", nil)
	req.Header.Set("Authorization", "Bearer "+f.phGitHubAPI)
	resp, err = ghClient.Do(req)
	if err != nil {
		t.Fatalf("trailer_reflect Do: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if got := resp.Trailer.Get("X-Debug-Trailer"); got != "[REDACTED]" {
		t.Fatalf("expected redacted trailer, got %q", got)
	}

	// 5. Binary exception for 200 OK + application/x-git-upload-pack-result
	// (headers are still scrubbed; 500 error still scrubs body)
	gitClient := f.newClient(ctx, "github.com", false)
	req, _ = http.NewRequest(http.MethodPost, "https://github.com/myorg/backend/git-upload-pack?mode=git_upload_binary", strings.NewReader("0000"))
	req.SetBasicAuth("x-access-token", f.phGit)
	resp, err = gitClient.Do(req)
	if err != nil {
		t.Fatalf("git_upload_binary Do: %v", err)
	}
	body, err = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK || string(body) != "BINARY-PACK:"+f.realGit {
		t.Fatalf("expected binary pass-through on 200 upload-pack-result, got status=%d body=%q err=%v", resp.StatusCode, string(body), err)
	}
	if resp.Header.Get("X-Echo-Header") != "[REDACTED]" {
		t.Fatalf("expected headers scrubbed even during binary exception, got %q", resp.Header.Get("X-Echo-Header"))
	}

	req, _ = http.NewRequest(http.MethodPost, "https://github.com/myorg/backend/git-upload-pack?mode=git_upload_500", strings.NewReader("0000"))
	req.SetBasicAuth("x-access-token", f.phGit)
	resp, err = gitClient.Do(req)
	if err != nil {
		t.Fatalf("git_upload_500 Do: %v", err)
	}
	body, readErr = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if readErr == nil {
		t.Fatal("expected stream abort error on reflected secret in 500 upload-pack response")
	}
	if strings.Contains(string(body), f.realGit) || !strings.Contains(string(body), "[REDACTED]") {
		t.Fatalf("expected non-200 upload-pack-result body to be scrubbed, got %q", string(body))
	}
}

func TestMITM_UnbufferedSSEStreamingAndDetachCancel(t *testing.T) {
	releaseSecond := make(chan struct{})
	upstreamHold := make(chan struct{})

	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fl := w.(http.Flusher)

		_, _ = io.WriteString(w, "data: chunk-one\n\n")
		fl.Flush()

		select {
		case <-releaseSecond:
		case <-r.Context().Done():
			return
		}
		_, _ = io.WriteString(w, "data: chunk-two\n\n")
		fl.Flush()

		select {
		case <-upstreamHold:
		case <-r.Context().Done():
		}
	})

	f := newMITMFixture(t, upstream)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	client := f.newClient(ctx, "api.anthropic.com", false)
	req, _ := http.NewRequest(http.MethodPost, "https://api.anthropic.com/v1/messages", strings.NewReader(`{"stream":true}`))
	req.Header.Set("x-api-key", f.phAnthropic)

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("SSE request failed: %v", err)
	}
	defer resp.Body.Close()

	reader := bufio.NewReader(resp.Body)

	// Chunk 1 must arrive immediately while upstream is still blocked on releaseSecond.
	lineCh := make(chan string, 1)
	go func() {
		l, _ := reader.ReadString('\n')
		lineCh <- l
	}()
	select {
	case got := <-lineCh:
		if got != "data: chunk-one\n" {
			t.Fatalf("unexpected SSE chunk 1: %q", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("SSE chunk 1 was buffered instead of flushed immediately")
	}
	// Consume blank SSE separator line.
	if _, err := reader.ReadString('\n'); err != nil {
		t.Fatalf("read separator: %v", err)
	}

	// Release chunk 2 and verify arrival.
	close(releaseSecond)
	line2, err := reader.ReadString('\n')
	if err != nil || line2 != "data: chunk-two\n" {
		t.Fatalf("unexpected SSE chunk 2: %q err=%v", line2, err)
	}
	_, _ = reader.ReadString('\n')

	// Cancel HandleStream ctx (simulating auth detach) and confirm active SSE stream aborts promptly.
	cancel()
	errCh := make(chan error, 1)
	go func() {
		_, rerr := reader.ReadString('\n')
		errCh <- rerr
	}()
	select {
	case rerr := <-errCh:
		if rerr == nil {
			t.Fatal("expected stream abort error after detach ctx cancel")
		}
	case <-time.After(3 * time.Second):
		close(upstreamHold)
		t.Fatal("active SSE stream did not abort on ctx cancel")
	}
	close(upstreamHold)
}

func TestMITM_UsageLimiter429(t *testing.T) {
	var upstreamHits atomic.Int32
	upstream := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	})

	f := newMITMFixture(t, upstream)
	var count atomic.Int32
	f.limiter.allowFn = func(_, _ string, _ policy.LimitsConfig) (bool, string) {
		if count.Add(1) > 2 {
			return false, "rpm_limit_exceeded"
		}
		return true, ""
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	client := f.newClient(ctx, "api.anthropic.com", false)
	for i := 1; i <= 3; i++ {
		req, _ := http.NewRequest(http.MethodGet, "https://api.anthropic.com/v1/models", nil)
		req.Header.Set("x-api-key", f.phAnthropic)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("call %d failed: %v", i, err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		want := http.StatusOK
		if i == 3 {
			want = http.StatusTooManyRequests
		}
		if resp.StatusCode != want {
			t.Fatalf("call %d: expected %d, got %d", i, want, resp.StatusCode)
		}
	}

	if hits := upstreamHits.Load(); hits != 2 {
		t.Fatalf("expected exactly 2 upstream hits before 429, got %d", hits)
	}

	foundRateLimit := false
	for _, entry := range f.audit.snapshot() {
		if entry.Event == "rate_limit_exceeded" && entry.Status == http.StatusTooManyRequests {
			foundRateLimit = true
		}
		if strings.Contains(entry.Detail, f.phAnthropic) || strings.Contains(entry.Detail, f.realAnthropic) ||
			strings.Contains(entry.Path, f.phAnthropic) || strings.Contains(entry.Path, f.realAnthropic) {
			t.Fatalf("audit entry leaked secret or placeholder: %+v", entry)
		}
	}
	if !foundRateLimit {
		t.Fatal("expected rate_limit_exceeded audit record")
	}
}

func TestMITM_GraphQLAndScopedNPM(t *testing.T) {
	var seenNPMRawPath atomic.Value
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "npm.internal.local" {
			seenNPMRawPath.Store(r.URL.EscapedPath())
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"data":{}}`))
	})

	f := newMITMFixture(t, upstream)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. GraphQL denied by default
	ghClient := f.newClient(ctx, "api.github.com", false)
	req, _ := http.NewRequest(http.MethodPost, "https://api.github.com/graphql", strings.NewReader(`{"query":"query { viewer { login } }"}`))
	req.Header.Set("Authorization", "Bearer "+f.phGitHubAPI)
	req.Header.Set("Content-Type", "application/json")
	resp, err := ghClient.Do(req)
	if err != nil {
		t.Fatalf("graphql deny Do: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("graphql deny: expected 403, got %d", resp.StatusCode)
	}

	// 2. GraphQL readonly allows query, blocks mutation (fresh fixture to avoid mutating active session)
	fRO := newMITMFixture(t, upstream)
	ghCfg := fRO.sess.Hosts["api.github.com"]
	roPol := *ghCfg.APIPolicy
	roPol.GraphQL = "readonly"
	ghCfg.APIPolicy = &roPol
	fRO.sess.Hosts["api.github.com"] = ghCfg

	ghROClient := fRO.newClient(ctx, "api.github.com", false)
	req, _ = http.NewRequest(http.MethodPost, "https://api.github.com/graphql", strings.NewReader(`{"query":"query { viewer { login } }"}`))
	req.Header.Set("Authorization", "Bearer "+fRO.phGitHubAPI)
	req.Header.Set("Content-Type", "application/json")
	resp, err = ghROClient.Do(req)
	if err != nil {
		t.Fatalf("graphql readonly query Do: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("graphql readonly query: expected 200, got %d", resp.StatusCode)
	}

	req, _ = http.NewRequest(http.MethodPost, "https://api.github.com/graphql", strings.NewReader(`{"query":"mutation { deleteRef(input:{}) { clientMutationId } }"}`))
	req.Header.Set("Authorization", "Bearer "+fRO.phGitHubAPI)
	req.Header.Set("Content-Type", "application/json")
	resp, err = ghROClient.Do(req)
	if err != nil {
		t.Fatalf("graphql readonly mutation Do: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("graphql readonly mutation: expected 403, got %d", resp.StatusCode)
	}

	// 3. Scoped npm package with encoded %2f preserved to upstream
	npmClient := f.newClient(ctx, "npm.internal.local", false)
	npmURL := &url.URL{
		Scheme:  "https",
		Host:    "npm.internal.local",
		Path:    "/@corp/widget",
		RawPath: "/@corp%2fwidget",
	}
	req, err = http.NewRequestWithContext(ctx, http.MethodGet, "https://npm.internal.local/", nil)
	if err != nil {
		t.Fatalf("build scoped npm request: %v", err)
	}
	req.URL = npmURL
	req.Header.Set("Authorization", "Bearer "+f.phNPM)
	resp, err = npmClient.Do(req)
	if err != nil {
		t.Fatalf("scoped npm Do: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("scoped npm: expected 200, got %d", resp.StatusCode)
	}
	if got := seenNPMRawPath.Load().(string); got != "/@corp%2fwidget" {
		t.Fatalf("expected preserved encoded scoped npm path, got %q", got)
	}
}

func TestSSRFCheckedDialContext(t *testing.T) {
	ctx := context.Background()

	var dialedAddrs []string
	fakeDial := func(_ context.Context, _, addr string) (net.Conn, error) {
		dialedAddrs = append(dialedAddrs, addr)
		cOne, cTwo := net.Pipe()
		_ = cTwo.Close()
		return cOne, nil
	}

	// Public-only dialer blocks loopback, IMDS, RFC1918, CGNAT, synthetic VIP, unspecified
	pubDial := newSSRFCheckedDialContext(false, nil, fakeDial)
	for _, blocked := range []string{
		"127.0.0.1:443",
		"169.254.169.254:443",
		"0.0.0.0:443",
		"[::1]:443",
		"10.0.0.1:443",
		"100.64.0.1:443",
		"198.18.0.1:443",
	} {
		if _, err := pubDial(ctx, "tcp", blocked); !errors.Is(err, ErrSSRFBlocked) {
			t.Fatalf("public dialer %s: expected ErrSSRFBlocked, got %v", blocked, err)
		}
	}

	// Non-443 port rejected
	if _, err := pubDial(ctx, "tcp", "93.184.216.34:80"); err == nil {
		t.Fatal("expected non-443 port to be rejected")
	}

	// Private-IP dialer allows RFC1918 and CGNAT, but STILL blocks loopback, IMDS, unspecified
	privDial := newSSRFCheckedDialContext(true, nil, fakeDial)
	for _, stillBlocked := range []string{
		"127.0.0.1:443",
		"169.254.169.254:443",
		"0.0.0.0:443",
		"[::1]:443",
	} {
		if _, err := privDial(ctx, "tcp", stillBlocked); !errors.Is(err, ErrSSRFBlocked) {
			t.Fatalf("private dialer %s: expected ErrSSRFBlocked, got %v", stillBlocked, err)
		}
	}

	dialedAddrs = nil
	c, err := privDial(ctx, "tcp", "10.0.0.5:443")
	if err != nil {
		t.Fatalf("private dialer 10.0.0.5:443 failed: %v", err)
	}
	_ = c.Close()
	if len(dialedAddrs) != 1 || dialedAddrs[0] != "10.0.0.5:443" {
		t.Fatalf("unexpected dialed addrs: %v", dialedAddrs)
	}

	// DNS rebinding protection: dials exact validated IP directly, never blocked IP or hostname.
	dialedAddrs = nil
	mixedResolver := func(_ context.Context, _ string) ([]netip.Addr, error) {
		return []netip.Addr{
			netip.MustParseAddr("127.0.0.1"),
			netip.MustParseAddr("93.184.216.34"),
		}, nil
	}
	rebindSafeDial := newSSRFCheckedDialContext(false, mixedResolver, fakeDial)
	c, err = rebindSafeDial(ctx, "tcp", "api.example.com:443")
	if err != nil {
		t.Fatalf("rebindSafeDial failed: %v", err)
	}
	_ = c.Close()
	if len(dialedAddrs) != 1 || dialedAddrs[0] != "93.184.216.34:443" {
		t.Fatalf("expected direct dial to validated IP 93.184.216.34:443, got %v", dialedAddrs)
	}
}

// --- EGM Regression Tests ---

type countingReader struct {
	r io.Reader
	n atomic.Int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n.Add(int64(n))
	return n, err
}

func unterminatedGzipFComment(payloadLen int) []byte {
	hdr := []byte{0x1f, 0x8b, 0x08, 0x10, 0, 0, 0, 0, 0, 0}
	out := make([]byte, len(hdr)+payloadLen)
	copy(out, hdr)
	for i := len(hdr); i < len(out); i++ {
		out[i] = 'X'
	}
	return out
}

func oversizedGzipFExtra() []byte {
	// FLG=0x04 (FEXTRA) with XLEN=65535 exceeds maxGzipHeaderBytes (4 KiB).
	hdr := []byte{0x1f, 0x8b, 0x08, 0x04, 0, 0, 0, 0, 0, 0, 0xff, 0xff}
	out := make([]byte, len(hdr)+65535)
	copy(out, hdr)
	for i := len(hdr); i < len(out); i++ {
		out[i] = 'E'
	}
	return out
}

func TestGzipHeaderBombRejectedBounded(t *testing.T) {
	fcommentBomb := unterminatedGzipFComment(256 << 10)
	fextraBomb := oversizedGzipFExtra()

	// 1. git-receive-pack rejects gzip header bombs without draining full body.
	eff := policy.EffectivePolicy{
		AllowedRepos:  []string{"myorg/backend"},
		AllowPushRefs: []string{"refs/heads/work/**"},
	}
	hostCfg := policy.HostConfig{AllowLFS: true, GitReceiveMaxBytes: 1 << 20}

	crReceive := &countingReader{r: bytes.NewReader(fextraBomb)}
	req := httptest.NewRequest(http.MethodPost, "https://github.com/myorg/backend/git-receive-pack", crReceive)
	req.Header.Set("Content-Encoding", "gzip")
	if _, st, err := InspectGitHTTPRequest(req, hostCfg, eff); err == nil || st != http.StatusRequestEntityTooLarge {
		t.Fatalf("receive-pack gzip FEXTRA bomb: expected 413, got status=%d err=%v", st, err)
	}
	if readN := crReceive.n.Load(); readN > maxGzipHeaderBytes+4096 {
		t.Fatalf("receive-pack read too many bytes (%d) from gzip FEXTRA bomb", readN)
	}

	crComment := &countingReader{r: bytes.NewReader(fcommentBomb)}
	req = httptest.NewRequest(http.MethodPost, "https://github.com/myorg/backend/git-receive-pack", crComment)
	req.Header.Set("Content-Encoding", "gzip")
	if _, st, err := InspectGitHTTPRequest(req, hostCfg, eff); err == nil || (st != http.StatusBadRequest && st != http.StatusRequestEntityTooLarge) {
		t.Fatalf("receive-pack gzip FCOMMENT bomb: expected 400/413, got status=%d err=%v", st, err)
	}
	if readN := crComment.n.Load(); readN > maxGzipHeaderBytes+4096 {
		t.Fatalf("receive-pack read too many bytes (%d) from gzip FCOMMENT bomb", readN)
	}

	// 2. LFS batch (read-only) rejects gzip FEXTRA bomb with 413 without draining full body.
	roEff := policy.EffectivePolicy{AllowedRepos: []string{"myorg/backend"}}
	crLFS := &countingReader{r: bytes.NewReader(fextraBomb)}
	req = httptest.NewRequest(http.MethodPost, "https://github.com/myorg/backend/info/lfs/objects/batch", crLFS)
	req.Header.Set("Content-Encoding", "gzip")
	if _, st, err := InspectGitHTTPRequest(req, hostCfg, roEff); err == nil || st != http.StatusRequestEntityTooLarge {
		t.Fatalf("LFS gzip FEXTRA bomb: expected 413, got status=%d err=%v", st, err)
	}
	if readN := crLFS.n.Load(); readN > maxGzipHeaderBytes+4096 {
		t.Fatalf("LFS batch read too many bytes (%d) from gzip FEXTRA bomb", readN)
	}

	// 3. Upstream HTTP response with oversized gzip FEXTRA fails closed with 502.
	upstream := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(fextraBomb)
	})
	f := newMITMFixture(t, upstream)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ghClient := f.newClient(ctx, "api.github.com", false)
	req, _ = http.NewRequest(http.MethodGet, "https://api.github.com/user", nil)
	req.Header.Set("Authorization", "Bearer "+f.phGitHubAPI)
	resp, err := ghClient.Do(req)
	if err != nil {
		t.Fatalf("upstream gzip bomb Do: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("upstream gzip FCOMMENT bomb: expected 502, got %d", resp.StatusCode)
	}
}

func TestMITM_GraphQLReadonlyQueryAndSubpathBlocked(t *testing.T) {
	var upstreamHits atomic.Int32
	upstream := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamHits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"data":{}}`))
	})

	f := newMITMFixture(t, upstream)
	ghCfg := f.sess.Hosts["api.github.com"]
	roPol := *ghCfg.APIPolicy
	roPol.GraphQL = "readonly"
	ghCfg.APIPolicy = &roPol
	f.sess.Hosts["api.github.com"] = ghCfg

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client := f.newClient(ctx, "api.github.com", false)

	// Query parameter mutation smuggling on /graphql must be denied with 403.
	req, _ := http.NewRequest(http.MethodPost, "https://api.github.com/graphql?query=mutation%7BdeleteRef%7D", strings.NewReader(`{"query":"query { viewer { login } }"}`))
	req.Header.Set("Authorization", "Bearer "+f.phGitHubAPI)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("graphql query bypass Do: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("graphql query param: expected 403, got %d", resp.StatusCode)
	}

	// Subpath /graphql/sub must be denied with 403.
	req, _ = http.NewRequest(http.MethodPost, "https://api.github.com/graphql/sub", strings.NewReader(`{"query":"query { viewer { login } }"}`))
	req.Header.Set("Authorization", "Bearer "+f.phGitHubAPI)
	req.Header.Set("Content-Type", "application/json")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("graphql subpath Do: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("graphql subpath: expected 403, got %d", resp.StatusCode)
	}

	// Percent-encoded /%67raphql must be denied with 403 in readonly mode.
	encURL := &url.URL{
		Scheme:  "https",
		Host:    "api.github.com",
		Path:    "/graphql",
		RawPath: "/%67raphql",
	}
	req, _ = http.NewRequestWithContext(ctx, http.MethodPost, "https://api.github.com/", strings.NewReader(`{"query":"query { viewer { login } }"}`))
	req.URL = encURL
	req.Header.Set("Authorization", "Bearer "+f.phGitHubAPI)
	req.Header.Set("Content-Type", "application/json")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("encoded graphql Do: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("encoded graphql path: expected 403, got %d", resp.StatusCode)
	}

	if hits := upstreamHits.Load(); hits != 0 {
		t.Fatalf("expected 0 upstream hits on blocked GraphQL variants, got %d", hits)
	}
}

func TestPlaceholderRejectReader_ZeroLeakOneByteBoundary(t *testing.T) {
	ph := "cohotfs_ph_ws9999999999_gh_api_secret_bbb"
	b64Leak := base64.StdEncoding.EncodeToString([]byte("X" + ph + "Y"))

	for idx, leak := range []string{ph, b64Leak} {
		prefix := "safe-prefix:"
		src := []byte(prefix + leak + ":never-read")
		pr := &placeholderRejectReader{
			r:  iotest.OneByteReader(bytes.NewReader(src)),
			ac: placeholderMatcher,
		}

		var delivered bytes.Buffer
		one := make([]byte, 1)
		var gotErr error
		for {
			n, err := pr.Read(one)
			if n > 0 {
				delivered.Write(one[:n])
			}
			if err != nil {
				gotErr = err
				break
			}
		}
		if !errors.Is(gotErr, errPlaceholderLeaked) {
			t.Fatalf("case %d: expected errPlaceholderLeaked, got %v", idx, gotErr)
		}
		got := delivered.String()
		if idx == 0 && got != prefix {
			t.Fatalf("raw leak emitted prefix bytes of placeholder: got %q, want %q", got, prefix)
		}
		if strings.Contains(got, "cohotfs_ph_") || strings.Contains(got, leak) {
			t.Fatalf("case %d: placeholder leaked into delivered bytes: %q", idx, got)
		}
	}

	// Near-miss prefix ending cleanly at EOF must be delivered in full.
	near := "safe:cohotfs_ph"
	pr := &placeholderRejectReader{
		r:  iotest.OneByteReader(bytes.NewReader([]byte(near))),
		ac: placeholderMatcher,
	}
	gotAll, err := io.ReadAll(pr)
	if err != nil || string(gotAll) != near {
		t.Fatalf("near-miss mismatch: got %q err=%v", string(gotAll), err)
	}
}

func TestResponseScrubber_MultiValueBypassAndEncodingVariants(t *testing.T) {
	secret := "sk-live+val/part=9&x<y>z_887766"
	scrubber := NewResponseScrubber([]SecretSpec{{Value: secret}})

	// Multi-value bypass: [secret, secret[:16], secret[16:]] must redact ALL values.
	h := http.Header{
		"X-Multi": []string{secret, secret[:16], secret[16:]},
		"X-Safe":  []string{"benign"},
	}
	if !scrubber.ScrubHeaders(h) {
		t.Fatal("expected ScrubHeaders to detect multi-value leak")
	}
	joined := strings.Join(h.Values("X-Multi"), "")
	if strings.Contains(joined, secret[:16]) || strings.Contains(joined, secret[16:]) {
		t.Fatalf("multi-value split parts leaked after first match: %v", h.Values("X-Multi"))
	}
	if h.Get("X-Safe") != "benign" {
		t.Fatalf("benign header altered: %q", h.Get("X-Safe"))
	}

	// Comma-separated split across values: secret containing "," or ", ".
	commaSecret := "tok-partone,tok-parttwo-998877"
	commaScrubber := NewResponseScrubber([]SecretSpec{{Value: commaSecret}})
	hc := http.Header{
		"X-Comma": []string{"tok-partone", "tok-parttwo-998877"},
	}
	if !commaScrubber.ScrubHeaders(hc) {
		t.Fatal("expected comma-joined multi-value secret to be detected")
	}
	if hc.Get("X-Comma") != "[REDACTED]" {
		t.Fatalf("expected X-Comma redacted, got %v", hc.Values("X-Comma"))
	}

	// JSON Unicode-escaped (\u0026, \u003c, \u003e) both lower and upper hex.
	jsonLower := `{"k":"sk-live+val/part=9\u0026x\u003cy\u003ez_887766"}`
	jsonUpper := `{"k":"sk-live+val/part=9\u0026x\u003Cy\u003Ez_887766"}`
	if !scrubber.ContainsSecret([]byte(jsonLower)) {
		t.Fatal("failed to detect lowercase JSON Unicode-escaped secret")
	}
	if !scrubber.ContainsSecret([]byte(jsonUpper)) {
		t.Fatal("failed to detect uppercase JSON Unicode-escaped secret")
	}

	// Slash-preserving URL encoding (Python urllib.parse.quote default safe='/').
	pyQuoteUpper := "sk-live%2Bval/part%3D9%26x%3Cy%3Ez_887766"
	pyQuoteLower := "sk-live%2bval/part%3d9%26x%3cy%3ez_887766"
	if !scrubber.ContainsSecret([]byte("url=" + pyQuoteUpper)) {
		t.Fatal("failed to detect uppercase slash-preserving URL-encoded secret")
	}
	if !scrubber.ContainsSecret([]byte("url=" + pyQuoteLower)) {
		t.Fatal("failed to detect lowercase slash-preserving URL-encoded secret")
	}
}

func TestMITM_HTTP2AbsoluteFormPathRejected(t *testing.T) {
	var upstreamHits atomic.Int32
	upstream := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamHits.Add(1)
		w.WriteHeader(http.StatusOK)
	})

	f := newMITMFixture(t, upstream)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cSide, sSide := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.server.HandleStream(ctx, sSide, f.sess, "api.github.com", 443)
	}()

	tlsConn := tls.Client(cSide, &tls.Config{
		ServerName: "api.github.com",
		RootCAs:    f.rootPool,
		NextProtos: []string{"h2"},
		MinVersion: tls.VersionTLS12,
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		t.Fatalf("h2 handshake failed: %v", err)
	}
	if _, err := io.WriteString(tlsConn, http2.ClientPreface); err != nil {
		t.Fatalf("write preface: %v", err)
	}
	fr := http2.NewFramer(tlsConn, tlsConn)
	if err := fr.WriteSettings(); err != nil {
		t.Fatalf("write settings: %v", err)
	}

	var hbuf bytes.Buffer
	henc := hpack.NewEncoder(&hbuf)
	for _, hf := range []hpack.HeaderField{
		{Name: ":method", Value: "GET"},
		{Name: ":scheme", Value: "https"},
		{Name: ":authority", Value: "api.github.com"},
		{Name: ":path", Value: "https://api.github.com/user"},
	} {
		_ = henc.WriteField(hf)
	}
	if err := fr.WriteHeaders(http2.HeadersFrameParam{
		StreamID:      1,
		BlockFragment: hbuf.Bytes(),
		EndStream:     true,
		EndHeaders:    true,
	}); err != nil {
		t.Fatalf("write headers: %v", err)
	}

	_ = tlsConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	rejected := false
	for !rejected {
		frame, err := fr.ReadFrame()
		if err != nil {
			rejected = true
			break
		}
		switch ft := frame.(type) {
		case *http2.RSTStreamFrame, *http2.GoAwayFrame:
			rejected = true
		case *http2.HeadersFrame:
			dec := hpack.NewDecoder(4096, nil)
			fields, _ := dec.DecodeFull(ft.HeaderBlockFragment())
			for _, hf := range fields {
				if hf.Name == ":status" && (hf.Value == "400" || hf.Value == "403") {
					rejected = true
				}
			}
		}
	}
	_ = tlsConn.Close()
	<-done

	if !rejected {
		t.Fatal("expected HTTP/2 absolute-form :path to be rejected")
	}
	if hits := upstreamHits.Load(); hits != 0 {
		t.Fatalf("expected 0 upstream hits, got %d", hits)
	}
}

func TestMITM_BodylessGzipResponsesAllowed(t *testing.T) {
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		switch r.Method {
		case http.MethodHead:
			w.Header().Set("Content-Length", "1234")
			w.WriteHeader(http.StatusOK)
			return
		}
		switch r.URL.Query().Get("mode") {
		case "204":
			w.WriteHeader(http.StatusNoContent)
		case "304":
			w.WriteHeader(http.StatusNotModified)
		case "empty":
			w.Header().Set("Content-Length", "0")
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusOK)
		}
	})

	f := newMITMFixture(t, upstream)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 1. HEAD /** on npm with Content-Encoding: gzip -> 200 (not 502)
	npmClient := f.newClient(ctx, "npm.internal.local", false)
	npmURL := &url.URL{
		Scheme:  "https",
		Host:    "npm.internal.local",
		Path:    "/@corp/widget",
		RawPath: "/@corp%2fwidget",
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodHead, "https://npm.internal.local/", nil)
	req.URL = npmURL
	req.Header.Set("Authorization", "Bearer "+f.phNPM)
	resp, err := npmClient.Do(req)
	if err != nil {
		t.Fatalf("HEAD gzip Do: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("HEAD gzip: expected 200, got %d", resp.StatusCode)
	}

	// 2. 204, 304, and 200 Content-Length: 0 with Content-Encoding: gzip
	ghClient := f.newClient(ctx, "api.github.com", false)
	for _, tc := range []struct {
		mode string
		want int
	}{
		{"204", http.StatusNoContent},
		{"304", http.StatusNotModified},
		{"empty", http.StatusOK},
	} {
		req, _ := http.NewRequest(http.MethodGet, "https://api.github.com/user?mode="+tc.mode, nil)
		req.Header.Set("Authorization", "Bearer "+f.phGitHubAPI)
		resp, err := ghClient.Do(req)
		if err != nil {
			t.Fatalf("mode %s Do: %v", tc.mode, err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Fatalf("bodyless gzip mode %s: expected %d, got %d", tc.mode, tc.want, resp.StatusCode)
		}
	}
}

func TestProfileCA_ConcurrentLockCorruptFailClosedIPSANAndClamp(t *testing.T) {
	// 1. Concurrent LoadOrCreateProfileCA on a fresh dir yields identical RootCertPEM.
	caDir := filepath.Join(t.TempDir(), "ca-concurrent")
	const workers = 8
	pems := make([][]byte, workers)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func(idx int) {
			defer wg.Done()
			ca, err := LoadOrCreateProfileCA(caDir, "work", []string{"api.github.com"})
			errs[idx] = err
			if ca != nil {
				pems[idx] = ca.RootCertPEM()
			}
		}(i)
	}
	wg.Wait()
	for i := 0; i < workers; i++ {
		if errs[i] != nil {
			t.Fatalf("worker %d failed: %v", i, errs[i])
		}
		if !bytes.Equal(pems[0], pems[i]) {
			t.Fatalf("worker %d generated divergent RootCertPEM", i)
		}
	}

	ca, err := LoadOrCreateProfileCA(caDir, "work", []string{"api.github.com"})
	if err != nil {
		t.Fatalf("reload concurrent CA: %v", err)
	}

	// 2. IP SAN rejected by x509.Verify due to critical ExcludedIPRanges (0.0.0.0/0, ::/0).
	ipKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate IP leaf key: %v", err)
	}
	serial, err := randomSerialNumber()
	if err != nil {
		t.Fatalf("serial: %v", err)
	}
	now := time.Now().UTC()
	ipTmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	ipDER, err := x509.CreateCertificate(rand.Reader, ipTmpl, ca.interCert, &ipKey.PublicKey, ca.interKey)
	if err != nil {
		t.Fatalf("sign IP SAN leaf: %v", err)
	}
	ipCert, err := x509.ParseCertificate(ipDER)
	if err != nil {
		t.Fatalf("parse IP SAN leaf: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca.RootCertPEM())
	inters := x509.NewCertPool()
	inters.AddCert(ca.interCert)
	if _, err := ipCert.Verify(x509.VerifyOptions{
		DNSName:       "127.0.0.1",
		Roots:         roots,
		Intermediates: inters,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err == nil {
		t.Fatal("expected x509.Verify to reject IP SAN due to ExcludedIPRanges")
	}

	// 3. Leaf cert NotAfter clamped to intermediate CA NotAfter.
	nearExpiry := ca.interCert.NotAfter.Add(-15 * time.Minute)
	ca.nowFunc = func() time.Time { return nearExpiry }
	clampedTLS, err := ca.GetLeafCertificate("api.github.com")
	if err != nil {
		t.Fatalf("clamped GetLeafCertificate failed: %v", err)
	}
	if clampedTLS.Leaf.NotAfter.After(ca.interCert.NotAfter) {
		t.Fatalf("leaf NotAfter (%v) exceeded intermediate NotAfter (%v)", clampedTLS.Leaf.NotAfter, ca.interCert.NotAfter)
	}

	// 4. Corrupt persisted CA fails closed without clobbering existing root.crt.
	origRootPEM := ca.RootCertPEM()
	if err := os.WriteFile(filepath.Join(caDir, "intermediate.crt"), []byte("corrupt-pem"), 0o600); err != nil {
		t.Fatalf("corrupt intermediate.crt: %v", err)
	}
	if _, err := LoadOrCreateProfileCA(caDir, "work", []string{"api.github.com"}); err == nil {
		t.Fatal("expected corrupt CA directory to fail closed")
	}
	afterRootPEM, err := os.ReadFile(filepath.Join(caDir, "root.crt"))
	if err != nil || !bytes.Equal(afterRootPEM, origRootPEM) {
		t.Fatal("corrupt CA reload must not overwrite existing root.crt")
	}

	// 5. Partial CA files (missing intermediate.key) fail closed without regenerating.
	partialDir := filepath.Join(t.TempDir(), "ca-partial")
	if _, err := LoadOrCreateProfileCA(partialDir, "work", []string{"api.github.com"}); err != nil {
		t.Fatalf("create partialDir CA: %v", err)
	}
	if err := os.Remove(filepath.Join(partialDir, "intermediate.key")); err != nil {
		t.Fatalf("remove intermediate.key: %v", err)
	}
	if _, err := LoadOrCreateProfileCA(partialDir, "work", []string{"api.github.com"}); err == nil {
		t.Fatal("expected incomplete CA directory to fail closed")
	}
}

func TestInspectGitHTTPRequest_CapabilitiesAllowlistAndShadowedLFS(t *testing.T) {
	eff := policy.EffectivePolicy{
		AllowedRepos:  []string{"myorg/backend"},
		AllowPushRefs: []string{"refs/heads/work/**"},
	}
	hostCfg := policy.HostConfig{AllowLFS: true}

	oidOld := repeatByteHex('b', 40)
	oidNew := repeatByteHex('c', 40)

	// Allowed capabilities succeed (report-status, atomic, agent=..., object-format=...)
	allowedCaps := pktLine(oidOld+" "+oidNew+" refs/heads/work/ok\x00report-status-v2 atomic side-band-64k quiet ofs-delta agent=git/2.45 object-format="+gitObjectFormatLegacy) + "0000"
	req := httptest.NewRequest(http.MethodPost, "https://github.com/myorg/backend/git-receive-pack", strings.NewReader(allowedCaps))
	if _, st, err := InspectGitHTTPRequest(req, hostCfg, eff); err != nil || st != 0 {
		t.Fatalf("allowed receive-pack capabilities rejected: status=%d err=%v", st, err)
	}

	// push-options and unknown capabilities rejected with 403
	for _, badCap := range []string{"push-options", "unknown-future-cap", "object-format=md5"} {
		body := pktLine(oidOld+" "+oidNew+" refs/heads/work/ok\x00report-status "+badCap) + "0000"
		req := httptest.NewRequest(http.MethodPost, "https://github.com/myorg/backend/git-receive-pack", strings.NewReader(body))
		if _, st, err := InspectGitHTTPRequest(req, hostCfg, eff); err == nil || st != http.StatusForbidden {
			t.Fatalf("capability %q: expected 403, got status=%d err=%v", badCap, st, err)
		}
	}

	// Shadowed AllowPushRefs (completely denied by DenyPushRefs) must block LFS upload and verify.
	shadowedEff := policy.EffectivePolicy{
		AllowedRepos:  []string{"myorg/backend"},
		AllowPushRefs: []string{"refs/heads/main"},
		DenyPushRefs:  []string{"refs/heads/main"},
	}
	req = httptest.NewRequest(http.MethodPost, "https://github.com/myorg/backend/info/lfs/objects/batch", strings.NewReader(`{"operation":"upload"}`))
	if _, st, err := InspectGitHTTPRequest(req, hostCfg, shadowedEff); err == nil || st != http.StatusForbidden {
		t.Fatalf("shadowed LFS upload: expected 403, got status=%d err=%v", st, err)
	}
	req = httptest.NewRequest(http.MethodPost, "https://github.com/myorg/backend/info/lfs/objects/verify", strings.NewReader(`{"oid":"abc","size":1}`))
	if _, st, err := InspectGitHTTPRequest(req, hostCfg, shadowedEff); err == nil || st != http.StatusForbidden {
		t.Fatalf("shadowed LFS verify: expected 403, got status=%d err=%v", st, err)
	}
}
