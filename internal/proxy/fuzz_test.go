package proxy

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/gosuda/cohotfs/internal/policy"
)

func FuzzInspectGitReceivePack(f *testing.F) {
	oidOld := repeatByteHex('b', 40)
	oidNew := repeatByteHex('c', 40)
	oidZero := repeatByteHex('0', 40)
	oid256Old := repeatByteHex('d', 64)
	oid256New := repeatByteHex('e', 64)
	oid256Zero := repeatByteHex('0', 64)

	validPush := []byte(pktLine(oidOld+" "+oidNew+" refs/heads/work/ok\x00report-status") + "0000PACKDATA")
	valid256 := []byte(pktLine(oid256Old+" "+oid256New+" refs/heads/work/ok\x00report-status") + "0000PACKDATA")
	shallowPush := []byte(pktLine("shallow "+repeatByteHex('f', 40)+"\n") +
		pktLine(oidOld+" "+oidNew+" refs/heads/work/ok\x00report-status") + "0000PACK")
	delPush := []byte(pktLine(oidOld+" "+oidZero+" refs/heads/work/ok\x00report-status") + "0000")
	del256Push := []byte(pktLine(oid256Old+" "+oid256Zero+" refs/heads/work/ok\x00report-status") + "0000")
	deniedMain := []byte(pktLine(oidOld+" "+oidNew+" refs/heads/main\x00report-status") + "0000")
	pushCert := []byte(pktLine("push-cert\x00report-status") + "0000")
	pushOpts := []byte(pktLine(oidOld+" "+oidNew+" refs/heads/work/ok\x00report-status push-options") + "0000")
	badRef := []byte(pktLine(oidOld+" "+oidNew+" refs/heads/work/a..b\x00report-status") + "0000")

	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write(validPush)
	_ = gw.Close()
	gw2 := gzip.NewWriter(&gzBuf)
	_, _ = gw2.Write(deniedMain)
	_ = gw2.Close()

	f.Add(validPush, uint8(0))
	f.Add(validPush, uint8(1))
	f.Add(validPush, uint8(3))
	f.Add(valid256, uint8(0))
	f.Add(shallowPush, uint8(0))
	f.Add(delPush, uint8(0))
	f.Add(del256Push, uint8(0))
	f.Add(deniedMain, uint8(0))
	f.Add(pushCert, uint8(0))
	f.Add(pushOpts, uint8(0))
	f.Add(badRef, uint8(0))
	f.Add(gzBuf.Bytes(), uint8(2))
	f.Add([]byte("0000"), uint8(0))
	f.Add([]byte("0003"), uint8(0))
	f.Add([]byte("0004"), uint8(0))
	f.Add([]byte("zzzz"), uint8(0))
	f.Add(validPush, uint8(4))

	eff := policy.EffectivePolicy{
		AllowedRepos:   []string{"myorg/backend"},
		AllowPushRefs:  []string{"refs/heads/work/**"},
		DenyPushRefs:   []string{"refs/heads/main", "refs/tags/**"},
		DenyDeleteRefs: true,
	}
	hostCfg := policy.HostConfig{
		GitReceiveMaxBytes: 64 << 10,
	}

	f.Fuzz(func(t *testing.T, body []byte, encMode uint8) {
		mode := encMode % 5
		var wireBody []byte
		var contentEnc string

		switch mode {
		case 0:
			wireBody = body
		case 1:
			wireBody = body
			contentEnc = "identity"
		case 2:
			wireBody = body
			contentEnc = "gzip"
		case 3:
			var buf bytes.Buffer
			zw := gzip.NewWriter(&buf)
			_, _ = zw.Write(body)
			_ = zw.Close()
			wireBody = buf.Bytes()
			contentEnc = "gzip"
		case 4:
			wireBody = body
			contentEnc = "br"
		}

		req := httptest.NewRequest(http.MethodPost, "https://github.com/myorg/backend/git-receive-pack", bytes.NewReader(wireBody))
		if contentEnc != "" {
			req.Header.Set("Content-Encoding", contentEnc)
		}

		dec, status, err := InspectGitHTTPRequest(req, hostCfg, eff)
		if mode == 4 {
			if err == nil || status != http.StatusUnsupportedMediaType {
				t.Fatalf("unsupported encoding br must return 415, got status=%d err=%v", status, err)
			}
			return
		}
		if err != nil {
			if status == 0 {
				t.Fatalf("expected non-zero HTTP status on rejection, got err=%v", err)
			}
			return
		}
		if status != 0 || dec == nil || dec.Operation != "receive_pack" || !dec.StripEncoding || dec.DecompressedBody == nil {
			t.Fatalf("invalid success decision: dec=%+v status=%d", dec, status)
		}

		out, readErr := io.ReadAll(dec.DecompressedBody)
		if closer, ok := dec.DecompressedBody.(io.Closer); ok {
			_ = closer.Close()
		}
		if readErr != nil && !errors.Is(readErr, ErrGitReceiveTooLarge) {
			// A corrupt trailing gzip stream beyond the command block is allowed to fail at read time.
			return
		}

		// Independent oracle: parse leading pkt-lines of out up to 0000 and verify every invariant.
		verifyAllowedReceivePackOracle(t, out, eff)
	})
}

func verifyAllowedReceivePackOracle(t *testing.T, data []byte, eff policy.EffectivePolicy) {
	t.Helper()
	pos := 0
	cmdCount := 0
	for {
		if pos+4 > len(data) {
			t.Fatalf("oracle: accepted stream truncated before flush-pkt (len=%d)", len(data))
		}
		n, err := strconv.ParseInt(string(data[pos:pos+4]), 16, 32)
		if err != nil {
			t.Fatalf("oracle: invalid pkt-line header %q", string(data[pos:pos+4]))
		}
		pos += 4
		if n == 0 {
			break
		}
		if n < 4 || pos+int(n-4) > len(data) {
			t.Fatalf("oracle: invalid pkt-line len %d", n)
		}
		payload := data[pos : pos+int(n-4)]
		pos += int(n - 4)

		if bytes.HasPrefix(payload, []byte("push-cert")) {
			t.Fatalf("oracle: push-cert slipped through: %q", string(payload))
		}
		if bytes.HasPrefix(payload, []byte("shallow ")) {
			continue
		}
		cmd, caps, hasNul := bytes.Cut(payload, []byte{0})
		if hasNul {
			for _, tok := range strings.Fields(string(bytes.TrimSuffix(caps, []byte{'\n'}))) {
				if !isAllowedReceivePackCapability(tok) {
					t.Fatalf("oracle: disallowed capability slipped through: %q", tok)
				}
			}
		} else {
			cmd = bytes.TrimSuffix(cmd, []byte{'\n'})
		}
		parts := strings.Split(string(cmd), " ")
		if len(parts) != 3 {
			t.Fatalf("oracle: malformed command slipped through: %q", string(cmd))
		}
		oldOID, newOID, ref := parts[0], parts[1], parts[2]
		if !policy.IsValidOID(oldOID) || !policy.IsValidOID(newOID) {
			t.Fatalf("oracle: invalid OID slipped through: %q %q", oldOID, newOID)
		}
		if eff.DenyDeleteRefs && policy.IsZeroOID(newOID) {
			t.Fatalf("oracle: zero-OID ref deletion slipped through for %q", ref)
		}
		if err := policy.CheckRefFormat(ref); err != nil {
			t.Fatalf("oracle: invalid ref format slipped through: %q (%v)", ref, err)
		}
		if !policy.IsPushRefAllowed(eff, ref) {
			t.Fatalf("oracle: disallowed ref slipped through: %q", ref)
		}
		cmdCount++
	}
	if cmdCount == 0 {
		t.Fatal("oracle: accepted receive-pack with zero commands")
	}
}

func FuzzScrubStreamWriter(f *testing.F) {
	secret := "sk-fuzz-SecRet+Val/778899=end"
	spec := SecretSpec{Value: secret, BasicUsername: "x-access-token"}
	patterns := BuildSecretPatterns([]SecretSpec{spec})
	scrubber := NewResponseScrubber([]SecretSpec{spec})

	f.Add([]byte("clean response text without secrets"), uint8(3))
	f.Add([]byte("before "+secret+" after"), uint8(1))
	f.Add([]byte("b64:"+base64.StdEncoding.EncodeToString([]byte("X"+secret+"Y"))), uint8(2))
	f.Add([]byte("url:"+url.QueryEscape(secret)), uint8(4))
	f.Add([]byte("near:"+secret[:len(secret)-1]+"X"), uint8(1))

	f.Fuzz(func(t *testing.T, data []byte, rawChunk uint8) {
		chunkSize := int(rawChunk%32) + 1
		expectedLeak := scrubber.ContainsSecret(data)

		var out bytes.Buffer
		sw := scrubber.NewStreamWriter(&out, nil)

		var gotErr error
		for off := 0; off < len(data); off += chunkSize {
			end := off + chunkSize
			if end > len(data) {
				end = len(data)
			}
			if _, err := sw.Write(data[off:end]); err != nil {
				gotErr = err
				break
			}
		}
		if gotErr == nil {
			gotErr = sw.FlushRemainder()
		}

		if expectedLeak {
			if !errors.Is(gotErr, ErrSecretLeaked) {
				t.Fatalf("expected ErrSecretLeaked (chunk=%d), got %v", chunkSize, gotErr)
			}
			written := out.Bytes()
			if !bytes.Contains(written, []byte("[REDACTED]")) {
				t.Fatalf("expected [REDACTED] marker in scrubbed output")
			}
			for _, pat := range patterns {
				if bytes.Contains(written, []byte(pat)) {
					t.Fatalf("pattern %q leaked into scrubbed stream output", pat)
				}
			}
		} else {
			if gotErr != nil {
				t.Fatalf("unexpected error on clean input (chunk=%d): %v", chunkSize, gotErr)
			}
			if !bytes.Equal(out.Bytes(), data) {
				t.Fatalf("clean input corrupted (chunk=%d): len got=%d want=%d", chunkSize, out.Len(), len(data))
			}
		}
	})
}
