package broker

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gosuda/cohotfs/internal/l3net"
	"github.com/gosuda/cohotfs/internal/policy"
	"github.com/gosuda/cohotfs/internal/proxy"
	"github.com/gosuda/cohotfs/internal/store"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// TestBrokerHelperProcess acts as a cross-platform subprocess helper for
// testing direct exec.CommandContext credential commands, signing_key_cmd, and
// remote bridge process reaping without invoking a shell.
func TestBrokerHelperProcess(t *testing.T) {
	args := flag.Args()
	if len(args) < 2 || args[0] != "broker-helper" {
		return
	}

	mode := args[1]
	switch mode {
	case "print-token":
		// args: broker-helper print-token <counterFile> <tokenValue>
		if len(args) < 4 {
			os.Exit(2)
		}
		if args[2] != "-" {
			f, err := os.OpenFile(args[2], os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
			if err == nil {
				_, _ = f.WriteString("x\n")
				_ = f.Close()
			}
		}
		// Small delay so concurrent callers hit singleflight together.
		time.Sleep(40 * time.Millisecond)
		_, _ = os.Stdout.WriteString(args[3] + "\r\n")
		os.Exit(0)

	case "read-token-file":
		// args: broker-helper read-token-file <counterFile> <tokenFile>
		if len(args) < 4 {
			os.Exit(2)
		}
		if args[2] != "-" {
			f, err := os.OpenFile(args[2], os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
			if err == nil {
				_, _ = f.WriteString("x\n")
				_ = f.Close()
			}
		}
		data, err := os.ReadFile(args[3])
		if err != nil {
			os.Exit(3)
		}
		_, _ = os.Stdout.Write(data)
		os.Exit(0)

	case "huge-stdout":
		chunk := bytes.Repeat([]byte("Z"), 20*1024)
		_, _ = os.Stdout.Write(chunk)
		os.Exit(0)

	case "fail-secret-stderr":
		_, _ = os.Stdout.WriteString("LEAKED_STDOUT_SECRET_TOKEN_9876543210")
		_, _ = os.Stderr.WriteString("LEAKED_STDERR_SECRET_TOKEN_9876543210")
		os.Exit(1)

	case "sleep":
		time.Sleep(5 * time.Second)
		_, _ = os.Stdout.WriteString("too-late-token-0123456789")
		os.Exit(0)

	case "read-key-file":
		if len(args) < 3 {
			os.Exit(2)
		}
		data, err := os.ReadFile(args[2])
		if err != nil {
			os.Exit(3)
		}
		_, _ = os.Stdout.Write(data)
		os.Exit(0)

	case "wait-file-then-token":
		// args: broker-helper wait-file-then-token <startedFile> <releaseFile> <tokenValue>
		if len(args) < 5 {
			os.Exit(2)
		}
		_ = os.WriteFile(args[2], []byte("started"), 0o600)
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(args[3]); err == nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		_, _ = os.Stdout.WriteString(args[4] + "\n")
		os.Exit(0)

	case "serial-bridge":
		// args: broker-helper serial-bridge <activeMarkerFile> <logFile>
		if len(args) < 4 {
			os.Exit(2)
		}
		marker := args[2]
		logFile := args[3]
		// Attempt exclusive creation of marker file. If another bridge process
		// was still alive when this process started, record an overlap error!
		mf, err := os.OpenFile(marker, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			lf, _ := os.OpenFile(logFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
			if lf != nil {
				_, _ = lf.WriteString("OVERLAP\n")
				_ = lf.Close()
			}
			os.Exit(4)
		}
		_ = mf.Close()
		lf, _ := os.OpenFile(logFile, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if lf != nil {
			_, _ = lf.WriteString("START\n")
			_ = lf.Close()
		}
		time.Sleep(35 * time.Millisecond)
		_ = os.Remove(marker)
		// Exit immediately without speaking valid handshake so watchdog retries serially.
		os.Exit(0)
	}
	os.Exit(99)
}

func helperCmdArgs(mode string, extra ...string) []string {
	args := []string{os.Args[0], "-test.run=^TestBrokerHelperProcess$", "--", "broker-helper", mode}
	return append(args, extra...)
}

func shortTestRuntimeDir(t *testing.T) string {
	t.Helper()
	base := "/tmp"
	if runtime.GOOS == "windows" {
		base = ""
	}
	dir, err := os.MkdirTemp(base, "ch-")
	if err != nil {
		t.Fatalf("create short temp dir: %v", err)
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(dir)
	})
	return dir
}

func makeValidCommitPayload(name, email string, authorTime, committerTime time.Time, treeOID string, parents []string, msg string) []byte {
	var sb strings.Builder
	fmt.Fprintf(&sb, "tree %s\n", treeOID)
	for _, p := range parents {
		fmt.Fprintf(&sb, "parent %s\n", p)
	}
	fmt.Fprintf(&sb, "author %s <%s> %d +0000\n", name, email, authorTime.Unix())
	fmt.Fprintf(&sb, "committer %s <%s> %d +0000\n", name, email, committerTime.Unix())
	sb.WriteString("\n")
	sb.WriteString(msg)
	return []byte(sb.String())
}

// verifySSHSigArmorIndependent is an independent OpenSSH SSHSIG v1 parser and
// cryptographic verifier used as a test oracle.
func verifySSHSigArmorIndependent(armor string, wantNamespace string, payload []byte, wantPub ssh.PublicKey) error {
	block, rest := pem.Decode([]byte(armor))
	if block == nil {
		return errors.New("failed to decode PEM armor")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return errors.New("unexpected trailing bytes after PEM block")
	}
	if block.Type != "SSH SIGNATURE" {
		return fmt.Errorf("unexpected PEM block type %q", block.Type)
	}

	r := bytes.NewReader(block.Bytes)
	magic := make([]byte, 6)
	if _, err := io.ReadFull(r, magic); err != nil {
		return fmt.Errorf("read magic: %w", err)
	}
	if string(magic) != "SSHSIG" {
		return fmt.Errorf("unexpected magic %q", string(magic))
	}

	var ver uint32
	if err := binary.Read(r, binary.BigEndian, &ver); err != nil {
		return fmt.Errorf("read version: %w", err)
	}
	if ver != 1 {
		return fmt.Errorf("unexpected SSHSIG version %d", ver)
	}

	readStr := func() ([]byte, error) {
		var n uint32
		if err := binary.Read(r, binary.BigEndian, &n); err != nil {
			return nil, err
		}
		b := make([]byte, n)
		if _, err := io.ReadFull(r, b); err != nil {
			return nil, err
		}
		return b, nil
	}

	pubWire, err := readStr()
	if err != nil {
		return fmt.Errorf("read pubkey: %w", err)
	}
	nsWire, err := readStr()
	if err != nil {
		return fmt.Errorf("read namespace: %w", err)
	}
	reservedWire, err := readStr()
	if err != nil {
		return fmt.Errorf("read reserved: %w", err)
	}
	hashAlgWire, err := readStr()
	if err != nil {
		return fmt.Errorf("read hash_algorithm: %w", err)
	}
	sigWire, err := readStr()
	if err != nil {
		return fmt.Errorf("read signature: %w", err)
	}
	if r.Len() != 0 {
		return fmt.Errorf("unexpected %d trailing bytes in SSHSIG blob", r.Len())
	}

	if string(nsWire) != wantNamespace {
		return fmt.Errorf("namespace = %q, want %q", string(nsWire), wantNamespace)
	}
	if len(reservedWire) != 0 {
		return fmt.Errorf("reserved must be empty, got %d bytes", len(reservedWire))
	}
	if string(hashAlgWire) != "sha512" {
		return fmt.Errorf("hash_algorithm = %q, want sha512", string(hashAlgWire))
	}

	pub, err := ssh.ParsePublicKey(pubWire)
	if err != nil {
		return fmt.Errorf("parse embedded pubkey: %w", err)
	}
	if wantPub != nil && !bytes.Equal(pub.Marshal(), wantPub.Marshal()) {
		return errors.New("embedded pubkey does not match expected public key")
	}

	var sig ssh.Signature
	if err := ssh.Unmarshal(sigWire, &sig); err != nil {
		return fmt.Errorf("unmarshal ssh signature: %w", err)
	}

	digest := sha512.Sum512(payload)
	var preamble bytes.Buffer
	preamble.WriteString("SSHSIG")
	appendStr := func(b []byte) {
		_ = binary.Write(&preamble, binary.BigEndian, uint32(len(b)))
		preamble.Write(b)
	}
	appendStr([]byte(wantNamespace))
	appendStr(nil)
	appendStr([]byte("sha512"))
	appendStr(digest[:])

	return pub.Verify(preamble.Bytes(), &sig)
}

func TestBuildBrokerEnvLines(t *testing.T) {
	prof := policy.Profile{
		Git: policy.GitConfig{
			Name:        "Work Dev",
			Email:       "dev@company.local",
			SignCommits: true,
		},
		Hosts: map[string]policy.HostConfig{
			"github.com": {
				Slot:          "gh_git",
				AuthType:      "basic",
				BasicUsername: "x-access-token",
				Inject: policy.InjectConfig{
					GitCredential: true,
				},
			},
			"api.github.com": {
				Slot:     "gh_api",
				AuthType: "bearer",
				Inject: policy.InjectConfig{
					Env:    "GH_TOKEN",
					GHHost: "github.com",
					GHUser: "work-dev",
				},
			},
			"npm.internal.local": {
				Slot:     "npm_corp",
				AuthType: "bearer",
				Inject: policy.InjectConfig{
					NPMRCRegistry: "https://npm.internal.local/",
				},
			},
		},
	}

	hosts := []store.BootHostEntry{
		{Host: "api.github.com", Slot: "gh_api", GHHost: "github.com", GHUser: "work-dev", Placeholder: "cohotfs_ph_k7m2p9q4r8x1_gh_api_00112233"},
		{Host: "github.com", Slot: "gh_git", BasicUsername: "x-access-token", Placeholder: "cohotfs_ph_k7m2p9q4r8x1_gh_git_44556677"},
		{Host: "npm.internal.local", Slot: "npm_corp", NPMRCRegistry: "https://npm.internal.local/", Placeholder: "cohotfs_ph_k7m2p9q4r8x1_npm_corp_8899bbcc"},
	}

	pubKey := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIG9exampleKeyData"
	lines := BuildBrokerEnvLines(prof, hosts, pubKey)

	kv := make(map[string]string, len(lines))
	for _, line := range lines {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			t.Fatalf("invalid env line without '=': %q", line)
		}
		if strings.HasPrefix(v, "\"") || strings.HasSuffix(v, "\"") || strings.HasPrefix(v, "'") || strings.HasSuffix(v, "'") {
			t.Fatalf("env line %q must not quote value", line)
		}
		kv[k] = v
	}

	wantCA := "/run/cohotfs/ca-bundle.crt"
	for _, k := range []string{
		"SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS", "REQUESTS_CA_BUNDLE",
		"CURL_CA_BUNDLE", "GIT_SSL_CAINFO", "CARGO_HTTP_CAINFO", "DENO_CERT",
	} {
		if kv[k] != wantCA {
			t.Errorf("%s = %q, want %q", k, kv[k], wantCA)
		}
	}
	if kv["UV_NATIVE_TLS"] != "true" {
		t.Errorf("UV_NATIVE_TLS = %q, want true", kv["UV_NATIVE_TLS"])
	}
	if kv["APT_CONFIG"] != "/run/cohotfs/apt-ca.conf" {
		t.Errorf("APT_CONFIG = %q, want /run/cohotfs/apt-ca.conf", kv["APT_CONFIG"])
	}
	if kv["GH_CONFIG_DIR"] != "/run/cohotfs/gh" {
		t.Errorf("GH_CONFIG_DIR = %q, want /run/cohotfs/gh", kv["GH_CONFIG_DIR"])
	}
	if kv["NPM_CONFIG_USERCONFIG"] != "/run/cohotfs/npmrc" {
		t.Errorf("NPM_CONFIG_USERCONFIG = %q, want /run/cohotfs/npmrc", kv["NPM_CONFIG_USERCONFIG"])
	}
	if kv["GH_TOKEN"] != "cohotfs_ph_k7m2p9q4r8x1_gh_api_00112233" {
		t.Errorf("GH_TOKEN = %q, unexpected placeholder", kv["GH_TOKEN"])
	}

	cnt, err := strconv.Atoi(kv["GIT_CONFIG_COUNT"])
	if err != nil || cnt <= 0 {
		t.Fatalf("invalid GIT_CONFIG_COUNT %q", kv["GIT_CONFIG_COUNT"])
	}

	type pair struct{ k, v string }
	gotGit := make([]pair, cnt)
	for i := 0; i < cnt; i++ {
		gotGit[i] = pair{
			k: kv[fmt.Sprintf("GIT_CONFIG_KEY_%d", i)],
			v: kv[fmt.Sprintf("GIT_CONFIG_VALUE_%d", i)],
		}
	}

	wantGit := []pair{
		{k: "user.name", v: "Work Dev"},
		{k: "user.email", v: "dev@company.local"},
		{k: "url.https://github.com/.insteadOf", v: "git@github.com:"},
		{k: "url.https://github.com/.insteadOf", v: "ssh://git@github.com/"},
		{k: "credential.helper", v: ""},
		{k: "credential.https://github.com.helper", v: ""},
		{k: "credential.helper", v: "!/run/cohotfs/bin/cohotfs-shim credential-helper"},
		{k: "commit.gpgsign", v: "true"},
		{k: "gpg.format", v: "ssh"},
		{k: "gpg.ssh.program", v: "/run/cohotfs/bin/cohotfs-shim"},
		{k: "user.signingkey", v: "key::" + pubKey},
	}

	if len(gotGit) != len(wantGit) {
		t.Fatalf("git config count = %d, want %d; got=%+v", len(gotGit), len(wantGit), gotGit)
	}
	for i := range wantGit {
		if gotGit[i] != wantGit[i] {
			t.Errorf("git config[%d] = %+v, want %+v", i, gotGit[i], wantGit[i])
		}
	}

	// Verify GH_CONFIG_DIR, NPM_CONFIG_USERCONFIG, and signing keys are omitted when absent.
	minProf := policy.Profile{
		Git: policy.GitConfig{Name: "Dev", Email: "dev@example.local", SignCommits: false},
		Hosts: map[string]policy.HostConfig{
			"api.anthropic.com": {
				Slot:   "anthropic",
				Inject: policy.InjectConfig{Env: "ANTHROPIC_API_KEY"},
			},
		},
	}
	minLines := BuildBrokerEnvLines(minProf, []store.BootHostEntry{
		{Host: "api.anthropic.com", Slot: "anthropic", Placeholder: "cohotfs_ph_k7m2p9q4r8x1_anthropic_0011"},
	}, "")
	joined := strings.Join(minLines, "\n")
	for _, forbidden := range []string{"GH_CONFIG_DIR=", "NPM_CONFIG_USERCONFIG=", "commit.gpgsign", "user.signingkey"} {
		if strings.Contains(joined, forbidden) {
			t.Errorf("unexpected %q in minimal env lines", forbidden)
		}
	}
}

func TestCredManager_ExecCacheSingleflightCooldown(t *testing.T) {
	dir := t.TempDir()
	counterFile := filepath.Join(dir, "count.txt")
	tokenFile := filepath.Join(dir, "token.txt")
	if err := os.WriteFile(tokenFile, []byte("first_valid_secret_token_0123456789\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var clockMu sync.Mutex
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	cm := NewCredManager(CredManagerOptions{
		CmdTimeout: 2 * time.Second,
		NowFunc:    nowFn,
	})

	cfg := policy.HostConfig{
		Slot:          "anthropic",
		CacheTTL:      60 * time.Second,
		CredentialCmd: helperCmdArgs("read-token-file", counterFile, tokenFile),
	}

	// Singleflight: 10 concurrent lookups should execute credential_cmd only once.
	var wg sync.WaitGroup
	errs := make(chan error, 10)
	tokens := make(chan string, 10)
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tok, err := cm.Resolve(context.Background(), "work", "api.anthropic.com", cfg)
			if err != nil {
				errs <- err
				return
			}
			tokens <- tok
		}()
	}
	wg.Wait()
	close(errs)
	close(tokens)

	for err := range errs {
		t.Fatalf("unexpected Resolve error: %v", err)
	}
	for tok := range tokens {
		if tok != "first_valid_secret_token_0123456789" {
			t.Fatalf("got token %q, want trimmed first token", tok)
		}
	}

	countData, err := os.ReadFile(counterFile)
	if err != nil {
		t.Fatalf("read counter file: %v", err)
	}
	if calls := len(bytes.Split(bytes.TrimSpace(countData), []byte("\n"))); calls != 1 {
		t.Fatalf("expected singleflight 1 exec call, got %d", calls)
	}

	// Rotate token on disk; NotifyUnauthorized within 10s cooldown must NOT refresh.
	if err := os.WriteFile(tokenFile, []byte("second_rotated_secret_token_9876543210\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	advance(5 * time.Second)
	cm.NotifyUnauthorized("work", "api.anthropic.com")
	tok, err := cm.Resolve(context.Background(), "work", "api.anthropic.com", cfg)
	if err != nil {
		t.Fatalf("Resolve during cooldown: %v", err)
	}
	if tok != "first_valid_secret_token_0123456789" {
		t.Fatalf("cooldown violated: got %q, want cached first token", tok)
	}

	// Advance past 10s cooldown; NotifyUnauthorized must mark stale and refresh.
	advance(6 * time.Second)
	cm.NotifyUnauthorized("work", "api.anthropic.com")
	tok, err = cm.Resolve(context.Background(), "work", "api.anthropic.com", cfg)
	if err != nil {
		t.Fatalf("Resolve after cooldown: %v", err)
	}
	if tok != "second_rotated_secret_token_9876543210" {
		t.Fatalf("got %q, want rotated second token", tok)
	}

	// TTL expiry triggers fresh lookup without NotifyUnauthorized.
	if err := os.WriteFile(tokenFile, []byte("third_expired_secret_token_0123456789\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	advance(61 * time.Second)
	tok, err = cm.Resolve(context.Background(), "work", "api.anthropic.com", cfg)
	if err != nil {
		t.Fatalf("Resolve after TTL expiry: %v", err)
	}
	if tok != "third_expired_secret_token_0123456789" {
		t.Fatalf("got %q, want third token after TTL", tok)
	}

	// Reject < 16 bytes.
	shortCfg := policy.HostConfig{
		Slot:          "short",
		CredentialCmd: helperCmdArgs("print-token", "-", "short15bytes123"),
	}
	if _, err := cm.Resolve(context.Background(), "work", "short.local", shortCfg); err == nil {
		t.Fatal("expected rejection for < 16 byte token")
	}

	// Reject > 16 KiB stdout.
	hugeCfg := policy.HostConfig{
		Slot:          "huge",
		CredentialCmd: helperCmdArgs("huge-stdout"),
	}
	if _, err := cm.Resolve(context.Background(), "work", "huge.local", hugeCfg); err == nil {
		t.Fatal("expected rejection for > 16 KiB stdout")
	}

	// Failed command must NEVER leak stdout or stderr into returned error.
	failCfg := policy.HostConfig{
		Slot:          "fail",
		CredentialCmd: helperCmdArgs("fail-secret-stderr"),
	}
	_, err = cm.Resolve(context.Background(), "work", "fail.local", failCfg)
	if err == nil {
		t.Fatal("expected error from failing credential_cmd")
	}
	if strings.Contains(err.Error(), "LEAKED_") || strings.Contains(err.Error(), "9876543210") {
		t.Fatalf("credential command error leaked stdout/stderr: %v", err)
	}

	// Timeout enforcement.
	fastCM := NewCredManager(CredManagerOptions{CmdTimeout: 150 * time.Millisecond})
	slowCfg := policy.HostConfig{
		Slot:          "slow",
		CredentialCmd: helperCmdArgs("sleep"),
	}
	if _, err := fastCM.Resolve(context.Background(), "work", "slow.local", slowCfg); err == nil {
		t.Fatal("expected timeout error from slow credential_cmd")
	}
}

func TestCredManager_GitHubProactiveProbe(t *testing.T) {
	var (
		probeMu     sync.Mutex
		probeCount  int
		probeStatus = http.StatusOK
		probeScopes = ""
		lastUA      string
		lastMethod  string
		lastAuth    string
	)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		probeMu.Lock()
		probeCount++
		lastUA = r.Header.Get("User-Agent")
		lastMethod = r.Method
		lastAuth = r.Header.Get("Authorization")
		st := probeStatus
		sc := probeScopes
		probeMu.Unlock()

		if sc != "" {
			w.Header().Set("X-OAuth-Scopes", sc)
		}
		if st == http.StatusFound {
			w.Header().Set("Location", "/other")
		}
		w.WriteHeader(st)
	}))
	defer srv.Close()

	var allowBroad atomic.Bool

	cm := NewCredManager(CredManagerOptions{
		GitHubProbeURL:  srv.URL + "/",
		HTTPClient:      srv.Client(),
		AllowBroadOAuth: func(string) bool { return allowBroad.Load() },
	})

	tokVal := "ghp_validProbeToken0123456789abcdef"
	ghCfg := policy.HostConfig{
		Slot:          "gh_api",
		CacheTTL:      60 * time.Second,
		CredentialCmd: helperCmdArgs("print-token", "-", tokVal),
	}

	// 1. Dangerous OAuth scopes fail closed and are NOT cached.
	for _, scopes := range []string{"repo, WORKFLOW", "read:user, admin:public_key", "delete_repo"} {
		probeMu.Lock()
		probeStatus = http.StatusOK
		probeScopes = scopes
		probeMu.Unlock()

		if _, err := cm.Resolve(context.Background(), "work", "api.github.com", ghCfg); err == nil {
			t.Fatalf("expected failure for dangerous X-OAuth-Scopes %q", scopes)
		}
	}

	// 2. Non-200 status codes fail closed and are NOT cached.
	for _, st := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusFound} {
		probeMu.Lock()
		probeStatus = st
		probeScopes = ""
		probeMu.Unlock()

		if _, err := cm.Resolve(context.Background(), "work", "github.com", ghCfg); err == nil {
			t.Fatalf("expected failure for GitHub probe HTTP %d", st)
		}
	}

	// 3. 200 OK with no dangerous scopes succeeds and caches.
	probeMu.Lock()
	probeStatus = http.StatusOK
	probeScopes = ""
	beforeCount := probeCount
	probeMu.Unlock()

	got, err := cm.Resolve(context.Background(), "work", "api.github.com", ghCfg)
	if err != nil {
		t.Fatalf("expected valid FG-PAT probe to succeed: %v", err)
	}
	if got != tokVal {
		t.Fatalf("got token %q, want %q", got, tokVal)
	}

	probeMu.Lock()
	if probeCount != beforeCount+1 {
		t.Fatalf("expected 1 probe call, got %d", probeCount-beforeCount)
	}
	if lastMethod != http.MethodHead || lastUA != "cohotfs-broker/2" || lastAuth != "Bearer "+tokVal {
		t.Fatalf("unexpected probe request: method=%q ua=%q auth=%q", lastMethod, lastUA, lastAuth)
	}
	probeMu.Unlock()

	// Cached hit must NOT re-probe.
	if _, err := cm.Resolve(context.Background(), "work", "api.github.com", ghCfg); err != nil {
		t.Fatalf("cached Resolve failed: %v", err)
	}
	probeMu.Lock()
	if probeCount != beforeCount+1 {
		t.Fatalf("cached Resolve unexpectedly triggered probe")
	}
	probeMu.Unlock()

	// 4. Broad OAuth allowed when profile.policy.allow_broad_oauth == true,
	//    and immediately rejected if allow_broad_oauth flips back to false.
	broadCfg := policy.HostConfig{
		Slot:          "gh_broad",
		CacheTTL:      60 * time.Second,
		CredentialCmd: helperCmdArgs("print-token", "-", "gho_broadOAuthToken0123456789abcdef"),
	}
	probeMu.Lock()
	probeStatus = http.StatusOK
	probeScopes = "repo, workflow"
	probeMu.Unlock()

	allowBroad.Store(true)
	if _, err := cm.Resolve(context.Background(), "work", "github.com", broadCfg); err != nil {
		t.Fatalf("expected broad OAuth allowed when allow_broad_oauth=true: %v", err)
	}

	allowBroad.Store(false)
	if _, err := cm.Resolve(context.Background(), "work", "github.com", broadCfg); err == nil {
		t.Fatal("expected cached broad OAuth token rejected after allow_broad_oauth=false")
	}
}

func TestUsageTracker_RPMDailyPersistenceAndRollover(t *testing.T) {
	dir := t.TempDir()
	usagePath := filepath.Join(dir, "usage.json")

	now := time.Date(2026, 6, 15, 23, 59, 0, 0, time.UTC)
	nowFn := func() time.Time { return now }

	ut, err := NewUsageTracker(usagePath, nowFn)
	if err != nil {
		t.Fatalf("NewUsageTracker: %v", err)
	}

	limits := policy.LimitsConfig{RPM: 2, DailyRequests: 3}

	// First 2 requests succeed.
	for i := 0; i < 2; i++ {
		ok, reason := ut.Allow("work", "api.anthropic.com", limits)
		if !ok {
			t.Fatalf("request %d unexpectedly denied: %s", i+1, reason)
		}
	}
	// 3rd request within same minute hits RPM limit and must NOT consume daily quota.
	if ok, reason := ut.Allow("work", "api.anthropic.com", limits); ok || reason != "rpm_limit_exceeded" {
		t.Fatalf("expected rpm_limit_exceeded, got ok=%v reason=%q", ok, reason)
	}

	// Separate (profile, host) pair has independent quota.
	if ok, reason := ut.Allow("personal", "api.anthropic.com", limits); !ok {
		t.Fatalf("different profile unexpectedly denied: %s", reason)
	}

	// Reload from disk to verify atomic persistence of daily count (= 2 for work).
	utReloaded, err := NewUsageTracker(usagePath, nowFn)
	if err != nil {
		t.Fatalf("reload UsageTracker: %v", err)
	}

	// Advance 30s (still same UTC day 23:59:30, fresh RPM window on reloaded tracker):
	// 3rd daily request succeeds, 4th hits daily_limit_exceeded!
	now = now.Add(30 * time.Second)
	if ok, reason := utReloaded.Allow("work", "api.anthropic.com", limits); !ok {
		t.Fatalf("3rd daily request failed: %s", reason)
	}
	if ok, reason := utReloaded.Allow("work", "api.anthropic.com", limits); ok || reason != "daily_limit_exceeded" {
		t.Fatalf("expected daily_limit_exceeded, got ok=%v reason=%q", ok, reason)
	}

	// Cross UTC midnight (2026-06-16 00:00:31Z) -> daily counter resets.
	now = time.Date(2026, 6, 16, 0, 0, 31, 0, time.UTC)
	if ok, reason := utReloaded.Allow("work", "api.anthropic.com", limits); !ok {
		t.Fatalf("expected allow after UTC midnight reset, got %s", reason)
	}
}

func TestCommitSigner_SSHAgentAndKeyCmdAndVerify(t *testing.T) {
	// 1. Start a real local ssh-agent Unix socket hosting two Ed25519 keys + one RSA key.
	rtDir := shortTestRuntimeDir(t)
	agentSock := filepath.Join(rtDir, "agent.sock")
	ln, err := net.Listen("unix", agentSock)
	if err != nil {
		t.Fatalf("listen ssh-agent unix socket: %v", err)
	}
	defer ln.Close()

	_, otherPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, targetPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	targetSigner, err := ssh.NewSignerFromKey(targetPriv)
	if err != nil {
		t.Fatal(err)
	}
	targetPubStr := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(targetSigner.PublicKey())))

	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaSigner, err := ssh.NewSignerFromKey(rsaPriv)
	if err != nil {
		t.Fatal(err)
	}
	rsaPubStr := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(rsaSigner.PublicKey())))

	_, missingPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	missingSigner, err := ssh.NewSignerFromKey(missingPriv)
	if err != nil {
		t.Fatal(err)
	}
	missingPubStr := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(missingSigner.PublicKey())))

	kr := agent.NewKeyring()
	if err := kr.Add(agent.AddedKey{PrivateKey: otherPriv, Comment: "other"}); err != nil {
		t.Fatal(err)
	}
	if err := kr.Add(agent.AddedKey{PrivateKey: targetPriv, Comment: "target"}); err != nil {
		t.Fatal(err)
	}
	if err := kr.Add(agent.AddedKey{PrivateKey: rsaPriv, Comment: "rsa"}); err != nil {
		t.Fatal(err)
	}

	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = agent.ServeAgent(kr, conn)
			}(c)
		}
	}()

	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	auditLogger, err := store.NewAuditLogger(auditPath, 1<<20, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer auditLogger.Close()

	now := time.Date(2026, 6, 15, 15, 0, 0, 0, time.UTC)
	signer := NewCommitSigner(CommitSignerOptions{
		SSHAgentSock: agentSock,
		Audit:        auditSinkAdapter{logger: auditLogger},
		NowFunc:      func() time.Time { return now },
	})

	treeOID := strings.Repeat("b", 40)
	parentOID := strings.Repeat("c", 40)
	// Amend/rebase scenario: old author time (1 day earlier), fresh committer time.
	payload := makeValidCommitPayload("Work Dev", "dev@company.local", now.Add(-24*time.Hour), now.Add(-1*time.Minute), treeOID, []string{parentOID}, "feat: test commit\n")

	prof := policy.Profile{
		Git: policy.GitConfig{
			Name:           "Work Dev",
			Email:          "dev@company.local",
			SignCommits:    true,
			SSHAgentPubKey: targetPubStr,
			SignRPM:        2,
		},
	}

	// Sign via ssh-agent matching exact Ed25519 key.
	armor, err := signer.Sign(context.Background(), "k7m2p9q4r8x1", "work", prof, payload)
	if err != nil {
		t.Fatalf("Sign via ssh-agent failed: %v", err)
	}
	if err := verifySSHSigArmorIndependent(armor, "git", payload, targetSigner.PublicKey()); err != nil {
		t.Fatalf("independent SSHSIG verification failed: %v", err)
	}

	// Sign via ssh-agent with RSA key (must use rsa-sha2-512).
	rsaProf := prof
	rsaProf.Git.SSHAgentPubKey = rsaPubStr
	rsaArmor, err := signer.Sign(context.Background(), "k7m2p9q4r8x1", "work", rsaProf, payload)
	if err != nil {
		t.Fatalf("Sign via ssh-agent RSA failed: %v", err)
	}
	if err := verifySSHSigArmorIndependent(rsaArmor, "git", payload, rsaSigner.PublicKey()); err != nil {
		t.Fatalf("independent RSA SSHSIG verification failed: %v", err)
	}

	// Rate limit (SignRPM = 2) blocks 3rd sign in same minute.
	if _, err := signer.Sign(context.Background(), "k7m2p9q4r8x1", "work", prof, payload); err == nil {
		t.Fatal("expected sign_rpm rate limit error")
	}

	// Advance clock by 61s to reset RPM window.
	now = now.Add(61 * time.Second)
	freshPayload := makeValidCommitPayload("Work Dev", "dev@company.local", now.Add(-2*time.Hour), now, treeOID, []string{parentOID}, "second commit\n")

	// Missing key in agent must fail closed (NEVER pick arbitrary key!).
	missingProf := prof
	missingProf.Git.SSHAgentPubKey = missingPubStr
	if _, err := signer.Sign(context.Background(), "k7m2p9q4r8x1", "work", missingProf, freshPayload); err == nil {
		t.Fatal("expected error when ssh_agent_pubkey is absent from agent")
	}

	// Disabled sign_commits must fail closed.
	disabledProf := prof
	disabledProf.Git.SignCommits = false
	if _, err := signer.Sign(context.Background(), "k7m2p9q4r8x1", "work", disabledProf, freshPayload); err == nil {
		t.Fatal("expected error when sign_commits is false")
	}

	// Tag object (git tag -s) must fail closed.
	tagPayload := []byte("object " + treeOID + "\ntype commit\ntag v1.0.0\ntagger Work Dev <dev@company.local> " + strconv.FormatInt(now.Unix(), 10) + " +0000\n\nrelease\n")
	if _, err := signer.Sign(context.Background(), "k7m2p9q4r8x1", "work", prof, tagPayload); err == nil {
		t.Fatal("expected tag object to fail closed")
	}

	// 2. Test signing_key_cmd backend + DeriveSigningPubKey.
	_, cmdPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cmdSigner, err := ssh.NewSignerFromKey(cmdPriv)
	if err != nil {
		t.Fatal(err)
	}
	wantCmdPub := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cmdSigner.PublicKey())))
	keyPEMBlock, err := ssh.MarshalPrivateKey(cmdPriv, "")
	if err != nil {
		t.Fatalf("ssh.MarshalPrivateKey: %v", err)
	}
	keyFile := filepath.Join(t.TempDir(), "signing_key")
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(keyPEMBlock), 0o600); err != nil {
		t.Fatal(err)
	}

	cmdProf := policy.Profile{
		Git: policy.GitConfig{
			Name:          "Work Dev",
			Email:         "dev@company.local",
			SignCommits:   true,
			SigningKeyCmd: helperCmdArgs("read-key-file", keyFile),
			SignRPM:       10,
		},
	}

	derivedPub, err := DeriveSigningPubKey(context.Background(), cmdProf.Git)
	if err != nil {
		t.Fatalf("DeriveSigningPubKey: %v", err)
	}
	if derivedPub != wantCmdPub {
		t.Fatalf("DeriveSigningPubKey = %q, want %q", derivedPub, wantCmdPub)
	}

	cmdArmor, err := signer.Sign(context.Background(), "k7m2p9q4r8x1", "cmdprof", cmdProf, freshPayload)
	if err != nil {
		t.Fatalf("Sign via signing_key_cmd: %v", err)
	}
	if err := verifySSHSigArmorIndependent(cmdArmor, "git", freshPayload, cmdSigner.PublicKey()); err != nil {
		t.Fatalf("independent signing_key_cmd SSHSIG verification failed: %v", err)
	}

	// Verify audit log recorded tree/parents and zero private key material.
	auditBytes, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	auditText := string(auditBytes)
	wantDetail := fmt.Sprintf("tree=%s parents=%s", treeOID, parentOID)
	if !strings.Contains(auditText, wantDetail) {
		t.Fatalf("audit log missing %q:\n%s", wantDetail, auditText)
	}
	if strings.Contains(auditText, "OPENSSH PRIVATE KEY") || strings.Contains(auditText, "PRIVATE KEY") {
		t.Fatalf("audit log leaked private key material")
	}
}

func TestUplinkManager_SyncSemaphore69_Dispatch_And_SerialBridge(t *testing.T) {
	// 1. Verify BuildRemoteBridgeSSHArgs exact flags and input validation.
	args, err := BuildRemoteBridgeSSHArgs(policy.TargetConfig{
		SSHHost:    "devbox.example",
		CohotfsBin: "~/.local/bin/cohotfs",
	}, "k7m2p9q4r8x1")
	if err != nil {
		t.Fatalf("BuildRemoteBridgeSSHArgs: %v", err)
	}
	wantArgs := []string{
		"-T",
		"-o", "ControlMaster=no",
		"-o", "ControlPath=none",
		"-o", "BatchMode=yes",
		"-o", "ForwardAgent=no",
		"-o", "ForwardX11=no",
		"-o", "ClearAllForwardings=yes",
		"-o", "EscapeChar=none",
		"-o", "ServerAliveInterval=5",
		"-o", "ServerAliveCountMax=2",
		"-o", "ConnectTimeout=5",
		"--",
		"devbox.example",
		"~/.local/bin/cohotfs",
		"worker",
		"bridge",
		"k7m2p9q4r8x1",
	}
	if strings.Join(args, "\x00") != strings.Join(wantArgs, "\x00") {
		t.Fatalf("BuildRemoteBridgeSSHArgs = %v, want %v", args, wantArgs)
	}
	for _, validBin := range []string{"cohotfs", "~/.local/bin/cohotfs-v2+rc1", "/usr/local/bin/cohotfs_2.0"} {
		if _, err := BuildRemoteBridgeSSHArgs(policy.TargetConfig{SSHHost: "box", CohotfsBin: validBin}, "k7m2p9q4r8x1"); err != nil {
			t.Fatalf("expected valid cohotfs_bin %q, got error: %v", validBin, err)
		}
	}
	if _, err := BuildRemoteBridgeSSHArgs(policy.TargetConfig{SSHHost: "-oProxyCommand=bad"}, "k7m2p9q4r8x1"); err == nil {
		t.Fatal("expected rejection of leading '-' ssh_host")
	}
	if _, err := BuildRemoteBridgeSSHArgs(policy.TargetConfig{SSHHost: "box;id"}, "k7m2p9q4r8x1"); err == nil {
		t.Fatal("expected rejection of shell metacharacter in ssh_host")
	}
	if _, err := BuildRemoteBridgeSSHArgs(policy.TargetConfig{SSHHost: "dev@[2001:db8::1]"}, "k7m2p9q4r8x1"); err != nil {
		t.Fatalf("expected valid bracketed IPv6 ssh_host, got error: %v", err)
	}
	for _, badBin := range []string{
		"-cohotfs",
		"~other/bin/cohotfs",
		"~",
		"~/",
		"~/../evil/cohotfs",
		"/usr/../bin/cohotfs",
		"cohotfs=1",
		"cohotfs#comment",
		"cohotfs;id",
		"~/a//b",
		"~/dir/",
		"cohotfs with space",
	} {
		if _, err := BuildRemoteBridgeSSHArgs(policy.TargetConfig{SSHHost: "box", CohotfsBin: badBin}, "k7m2p9q4r8x1"); err == nil {
			t.Fatalf("expected rejection of disallowed cohotfs_bin %q", badBin)
		}
	}

	// 2. Test synchronous 69-stream total semaphore drop, 0x02 busy response,
	//    and 0x03 broker-side 10/min rate limit + suppressed_count.
	brokerPub, brokerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	workerPub, workerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	var (
		auditMu      sync.Mutex
		auditEntries []store.AuditEntry
	)
	memAudit := funcAuditSink(func(e store.AuditEntry) {
		auditMu.Lock()
		auditEntries = append(auditEntries, e)
		auditMu.Unlock()
	})

	var clockMu sync.Mutex
	now := time.Date(2026, 6, 15, 16, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}

	// Prepare a signing key for 0x02 tests.
	_, signKeyPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signKeySSH, err := ssh.NewSignerFromKey(signKeyPriv)
	if err != nil {
		t.Fatal(err)
	}
	keyPEMBlock, err := ssh.MarshalPrivateKey(signKeyPriv, "")
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(t.TempDir(), "k")
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(keyPEMBlock), 0o600); err != nil {
		t.Fatal(err)
	}

	commitSigner := NewCommitSigner(CommitSignerOptions{
		Audit:   memAudit,
		NowFunc: nowFn,
	})

	signProf := policy.Profile{
		Git: policy.GitConfig{
			Name:          "Dev",
			Email:         "dev@example.local",
			SignCommits:   true,
			SigningKeyCmd: helperCmdArgs("read-key-file", keyFile),
			SignRPM:       20,
		},
	}

	wsID := "k7m2p9q4r8x1"
	clientConn, serverConn := net.Pipe()
	var dialedOnce atomic.Bool
	mgr := NewUplinkManager(UplinkManagerOptions{
		BrokerPrivKey: brokerPriv,
		Signer:        commitSigner,
		Audit:         memAudit,
		GetSignProfile: func(id string) (string, policy.Profile, bool) {
			if id == wsID {
				return "work", signProf, true
			}
			return "", policy.Profile{}, false
		},
		GetWorkspaceProf: func(string) string { return "work" },
		DialUplinkFunc: func(ctx context.Context, _, _, _ string) (net.Conn, error) {
			if dialedOnce.CompareAndSwap(false, true) {
				return serverConn, nil
			}
			<-ctx.Done()
			return nil, ctx.Err()
		},
		BaseBackoff: 20 * time.Millisecond,
		NowFunc:     nowFn,
	})
	defer mgr.Close()

	if err := mgr.AttachWorkspace(wsID, "local", "", workerPub); err != nil {
		t.Fatalf("AttachWorkspace: %v", err)
	}

	if err := l3net.WorkerUplinkHandshake(clientConn, wsID, 1, brokerPub, workerPriv); err != nil {
		t.Fatalf("WorkerUplinkHandshake: %v", err)
	}
	clientSess, err := l3net.OpenUplinkYamuxClient(clientConn)
	if err != nil {
		t.Fatalf("OpenUplinkYamuxClient: %v", err)
	}
	defer clientSess.Close()

	// 2a. Synchronous 69-stream total semaphore drop test.
	// Open 69 streams and write NOTHING so each goroutine blocks inside ReadStreamPreamble,
	// occupying all 69 totalSem slots.
	getRunner := func() *wsRunner {
		mgr.mu.Lock()
		defer mgr.mu.Unlock()
		return mgr.runners[wsID]
	}
	held := make([]net.Conn, 0, MaxTotalStreamsPerWS)
	for i := 0; i < MaxTotalStreamsPerWS; i++ {
		st, err := clientSess.OpenStream()
		if err != nil {
			t.Fatalf("open held stream %d: %v", i, err)
		}
		held = append(held, st)
	}
	waitForCondition(t, 2*time.Second, func() bool {
		r := getRunner()
		return r != nil && len(r.totalSem) == MaxTotalStreamsPerWS
	})

	// The 70th stream MUST be immediately closed by acceptLoop without waiting 5s!
	overflow, err := clientSess.OpenStream()
	if err != nil {
		t.Fatalf("open 70th stream: %v", err)
	}
	_ = overflow.SetReadDeadline(time.Now().Add(1 * time.Second))
	var one [1]byte
	startDrop := time.Now()
	_, readErr := overflow.Read(one[:])
	dropDur := time.Since(startDrop)
	_ = overflow.Close()
	if readErr == nil {
		t.Fatal("expected 70th stream to be immediately closed when 69 totalSem slots are saturated")
	}
	if dropDur > 800*time.Millisecond {
		t.Fatalf("70th stream drop took %s, expected immediate close", dropDur)
	}

	// Release all 69 held streams and wait for semaphore to drain completely.
	for _, st := range held {
		_ = st.Close()
	}
	waitForCondition(t, 2*time.Second, func() bool {
		r := getRunner()
		return r != nil && len(r.totalSem) == 0
	})

	// 2b. Test 0x02 busy response when a first 0x02 stream is in progress.
	sign1, err := clientSess.OpenStream()
	if err != nil {
		t.Fatalf("open sign1: %v", err)
	}
	// Send preamble promising 100 bytes, but hold payload bytes so signSem (cap 1) stays held.
	if err := l3net.WriteStreamPreamble(sign1, l3net.StreamTypeSignRPC, l3net.SignRPCHeader{
		Op:         "sign",
		PayloadLen: 100,
	}); err != nil {
		t.Fatalf("write sign1 preamble: %v", err)
	}
	waitForCondition(t, 2*time.Second, func() bool {
		r := getRunner()
		return r != nil && len(r.signSem) == 1
	})

	sign2, err := clientSess.OpenStream()
	if err != nil {
		t.Fatalf("open sign2: %v", err)
	}
	if err := l3net.WriteStreamPreamble(sign2, l3net.StreamTypeSignRPC, l3net.SignRPCHeader{
		Op:         "sign",
		PayloadLen: 10,
	}); err != nil {
		t.Fatalf("write sign2 preamble: %v", err)
	}
	_ = sign2.SetReadDeadline(time.Now().Add(2 * time.Second))
	busyRaw, err := l3net.ReadLengthPrefixed4(sign2, l3net.MaxSignRespFrameBytes)
	if err != nil {
		t.Fatalf("read busy response: %v", err)
	}
	var busyResp l3net.SignRPCResponse
	if err := json.Unmarshal(busyRaw, &busyResp); err != nil {
		t.Fatalf("unmarshal busy response: %v", err)
	}
	if busyResp.OK || busyResp.Error != "busy" {
		t.Fatalf("got busyResp=%+v, want {OK:false Error:\"busy\"}", busyResp)
	}
	_ = sign2.Close()
	_ = sign1.Close()
	waitForCondition(t, 2*time.Second, func() bool {
		r := getRunner()
		return r != nil && len(r.signSem) == 0
	})

	// 2c. Valid 0x02 signing RPC produces cryptographically verifiable SSHSIG armor.
	validPayload := makeValidCommitPayload("Dev", "dev@example.local", now, now, strings.Repeat("b", 40), nil, "hello\n")
	sign3, err := clientSess.OpenStream()
	if err != nil {
		t.Fatalf("open sign3: %v", err)
	}
	if err := l3net.WriteStreamPreamble(sign3, l3net.StreamTypeSignRPC, l3net.SignRPCHeader{
		Op:         "sign",
		PayloadLen: len(validPayload),
	}); err != nil {
		t.Fatalf("write sign3 preamble: %v", err)
	}
	if _, err := sign3.Write(validPayload); err != nil {
		t.Fatalf("write sign3 payload: %v", err)
	}
	_ = sign3.SetReadDeadline(time.Now().Add(5 * time.Second))
	okRaw, err := l3net.ReadLengthPrefixed4(sign3, l3net.MaxSignRespFrameBytes)
	_ = sign3.Close()
	if err != nil {
		t.Fatalf("read sign3 response: %v", err)
	}
	var okResp l3net.SignRPCResponse
	if err := json.Unmarshal(okRaw, &okResp); err != nil {
		t.Fatalf("unmarshal sign3 response: %v", err)
	}
	if !okResp.OK {
		t.Fatalf("sign3 failed: %+v", okResp)
	}
	if err := verifySSHSigArmorIndependent(okResp.Signature, "git", validPayload, signKeySSH.PublicKey()); err != nil {
		t.Fatalf("verify sign3 SSHSIG: %v", err)
	}

	// 2d. Test 0x03 broker-side 10/min rate limit + suppressed_count aggregation.
	sendAudit := func(detail string) {
		st, err := clientSess.OpenStream()
		if err != nil {
			t.Fatalf("open audit stream: %v", err)
		}
		if err := l3net.WriteStreamPreamble(st, l3net.StreamTypeAuditEvent, l3net.AuditEventHeader{
			Event:  "http80_placeholder_blocked",
			Host:   "evil.example",
			Method: "POST",
			Path:   "/leak/cohotfs_ph_k7m2p9q4r8x1_gh_0011",
			Detail: detail,
		}); err != nil {
			t.Fatalf("write audit preamble: %v", err)
		}
		_ = st.Close()
	}

	for i := 0; i < 15; i++ {
		sendAudit(fmt.Sprintf("attempt-%d", i))
	}
	waitForCondition(t, 2*time.Second, func() bool {
		auditMu.Lock()
		defer auditMu.Unlock()
		cnt := 0
		for _, e := range auditEntries {
			if e.Event == "http80_placeholder_blocked" {
				cnt++
			}
		}
		return cnt == 10
	})
	// Brief wait to ensure the 5 rate-limited events were processed and counted.
	time.Sleep(100 * time.Millisecond)

	auditMu.Lock()
	http80Count := 0
	for _, e := range auditEntries {
		if e.Event == "http80_placeholder_blocked" {
			http80Count++
			if strings.Contains(e.Path, "cohotfs_ph_") {
				auditMu.Unlock()
				t.Fatalf("audit entry leaked placeholder in path: %q", e.Path)
			}
		}
	}
	auditMu.Unlock()
	if http80Count != 10 {
		t.Fatalf("expected exactly 10 audit entries in first minute, got %d", http80Count)
	}

	// Advance clock by 61s and send 1 more event; suppressed_count must report 5!
	clockMu.Lock()
	now = now.Add(61 * time.Second)
	clockMu.Unlock()

	sendAudit("after-window")
	waitForCondition(t, 2*time.Second, func() bool {
		auditMu.Lock()
		defer auditMu.Unlock()
		for _, e := range auditEntries {
			if e.Event == "http80_placeholder_blocked" && e.Detail == "after-window" {
				return e.SuppressedCount == 5
			}
		}
		return false
	})

	// 3. Test strictly serial remote bridge watchdog reap invariant.
	bridgeDir := t.TempDir()
	markerPath := filepath.Join(bridgeDir, "active.marker")
	logPath := filepath.Join(bridgeDir, "bridge.log")

	serialMgr := NewUplinkManager(UplinkManagerOptions{
		BrokerPrivKey: brokerPriv,
		GetTargetConfig: func(target string) (policy.TargetConfig, bool) {
			return policy.TargetConfig{SSHHost: "remote-box"}, target == "remote-dev"
		},
		BridgeCmdFunc: func(ctx context.Context, _ policy.TargetConfig, _ string) (*exec.Cmd, error) {
			cmdArgs := helperCmdArgs("serial-bridge", markerPath, logPath)
			return exec.CommandContext(ctx, cmdArgs[0], cmdArgs[1:]...), nil
		},
		BaseBackoff: 15 * time.Millisecond,
		MaxBackoff:  20 * time.Millisecond,
	})
	if err := serialMgr.AttachWorkspace("m3n4p5q6r7s8", "remote-dev", "", workerPub); err != nil {
		t.Fatalf("AttachWorkspace serial bridge: %v", err)
	}

	waitForCondition(t, 3*time.Second, func() bool {
		data, err := os.ReadFile(logPath)
		if err != nil {
			return false
		}
		return strings.Count(string(data), "START\n") >= 3
	})
	_ = serialMgr.Close()

	logData, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read serial bridge log: %v", err)
	}
	if strings.Contains(string(logData), "OVERLAP") {
		t.Fatalf("serial bridge watchdog overlapped two bridge processes:\n%s", string(logData))
	}
}

func TestBroker_EndToEnd_MITM_Detach_Restart_LiveCAReload(t *testing.T) {
	homeDir := t.TempDir()
	rtBase := shortTestRuntimeDir(t)
	paths, err := store.ResolvePathsWithBase(homeDir, rtBase)
	if err != nil {
		t.Fatalf("ResolvePathsWithBase: %v", err)
	}

	// Real local ssh-agent socket for E2E 0x02 signing RPC.
	agentSock := filepath.Join(rtBase, "e2e-agent.sock")
	agentLn, err := net.Listen("unix", agentSock)
	if err != nil {
		t.Fatalf("listen e2e ssh-agent: %v", err)
	}
	defer agentLn.Close()

	_, commitKeyPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	commitKeySigner, err := ssh.NewSignerFromKey(commitKeyPriv)
	if err != nil {
		t.Fatal(err)
	}
	commitKeyPubStr := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(commitKeySigner.PublicKey())))
	kr := agent.NewKeyring()
	if err := kr.Add(agent.AddedKey{PrivateKey: commitKeyPriv, Comment: "e2e"}); err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := agentLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = agent.ServeAgent(kr, conn)
			}(c)
		}
	}()

	// Mock TLS upstream serving Git Smart-HTTP, GitHub API, Anthropic SSE, and scoped npm.
	const (
		realGitHubTok = "ghs_realGitHubSecretToken0123456789bcde"
		realAnthroTok = "sk-ant-realAnthropicKey0123456789bcde"
		realNPMTok    = "npm_realRegistryToken0123456789bcde"
	)

	sseHoldCh := make(chan struct{})

	upstreamHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Host {
		case "github.com":
			user, pass, ok := r.BasicAuth()
			if !ok || user != "x-access-token" || pass != realGitHubTok {
				http.Error(w, "unauthorized git", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/x-git-upload-pack-advertisement")
			_, _ = w.Write([]byte("001e# service=git-upload-pack\n0000"))

		case "api.github.com":
			if r.Method == http.MethodHead && r.URL.Path == "/" {
				if r.Header.Get("Authorization") != "Bearer "+realGitHubTok || r.Header.Get("User-Agent") != "cohotfs-broker/2" {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				w.WriteHeader(http.StatusOK)
				return
			}
			if r.Header.Get("Authorization") != "Bearer "+realGitHubTok {
				http.Error(w, "unauthorized gh api", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"path":%q,"ok":true}`, r.URL.Path)

		case "api.anthropic.com":
			if r.Header.Get("x-api-key") != realAnthroTok {
				http.Error(w, "unauthorized anthropic", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			flusher, _ := w.(http.Flusher)

			if r.URL.Query().Get("hold") == "1" {
				_, _ = w.Write([]byte("data: held-start\n\n"))
				if flusher != nil {
					flusher.Flush()
				}
				select {
				case <-sseHoldCh:
				case <-r.Context().Done():
				}
				return
			}

			for i := 1; i <= 3; i++ {
				_, _ = fmt.Fprintf(w, "data: chunk-%d\n\n", i)
				if flusher != nil {
					flusher.Flush()
				}
			}

		case "npm.internal.local":
			if r.Header.Get("Authorization") != "Bearer "+realNPMTok {
				http.Error(w, "unauthorized npm", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"raw_path":%q}`, r.URL.EscapedPath())

		default:
			http.Error(w, "unknown host", http.StatusNotFound)
		}
	})

	upstreamSrv, upstreamPool := startMultiHostTLSServer(t, []string{
		"github.com", "api.github.com", "api.anthropic.com", "npm.internal.local", "api.extra.local",
	}, upstreamHandler)
	defer upstreamSrv.Close()

	upstreamDial := func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, upstreamSrv.Listener.Addr().String())
	}
	probeClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: upstreamDial,
			TLSClientConfig: &tls.Config{
				RootCAs:    upstreamPool,
				MinVersion: tls.VersionTLS12,
			},
		},
	}

	writeProfilesYAML := func(allowedRepoPat string, includeExtraHost bool) {
		t.Helper()
		ghCmd, _ := json.Marshal(helperCmdArgs("print-token", "-", realGitHubTok))
		anthroCmd, _ := json.Marshal(helperCmdArgs("print-token", "-", realAnthroTok))
		npmCmd, _ := json.Marshal(helperCmdArgs("print-token", "-", realNPMTok))

		var extraBlock string
		if includeExtraHost {
			extraBlock = fmt.Sprintf(`
      api.extra.local:
        slot: extra_slot
        auth_type: bearer
        credential_cmd: %s
        api_policy:
          mode: allowlist
          allow:
            - "GET /ping"
`, string(npmCmd))
		}

		yamlContent := fmt.Sprintf(`default_profile: work
profiles:
  work:
    git:
      name: "Work Dev"
      email: "dev@company.local"
      sign_commits: true
      ssh_agent_pubkey: %q
      sign_rpm: 20
    policy:
      allowed_repos: [%q]
      allow_push_refs: ["refs/heads/work/**"]
      deny_push_refs: ["refs/heads/main", "refs/tags/**"]
      deny_delete_refs: true
      allow_broad_oauth: false
    hosts:
      github.com:
        slot: gh_git
        auth_type: basic
        basic_username: "x-access-token"
        credential_cmd: %s
        allow_lfs: true
        inject:
          git_credential: true
      api.github.com:
        slot: gh_api
        auth_type: bearer
        accept_schemes: ["Bearer", "token"]
        credential_cmd: %s
        inject:
          env: "GH_TOKEN"
          gh_host: "github.com"
          gh_user: "work-dev"
        api_policy:
          mode: allowlist
          allow:
            - "GET /repos/{allowed_repo}/**"
          graphql: deny
      api.anthropic.com:
        slot: anthropic
        auth_type: header
        header_name: "x-api-key"
        credential_cmd: %s
        inject:
          env: "ANTHROPIC_API_KEY"
        api_policy:
          mode: allowlist
          allow:
            - "POST /v1/messages"
      npm.internal.local:
        slot: npm_corp
        auth_type: bearer
        allow_encoded_scoped_pkg: true
        credential_cmd: %s
        inject:
          npmrc_registry: "https://npm.internal.local/"
        api_policy:
          mode: allowlist
          allow:
            - "GET /**"
%s`, commitKeyPubStr, allowedRepoPat, string(ghCmd), string(ghCmd), string(anthroCmd), string(npmCmd), extraBlock)

		if err := store.WriteFileAtomic(paths.ProfilesPath(), []byte(yamlContent), 0o600); err != nil {
			t.Fatalf("write profiles.yaml: %v", err)
		}
	}

	writeProfilesYAML("myorg/*", false)

	// Shared worker UplinkHub map wired via DialUplinkFunc so broker and worker
	// connect in-process over net.Pipe() without real SSH or extra sockets.
	var (
		hubsMu sync.Mutex
		hubs   = make(map[string]*l3net.UplinkHub)
	)
	dialUplink := func(ctx context.Context, _, wsID, _ string) (net.Conn, error) {
		hubsMu.Lock()
		hub := hubs[wsID]
		hubsMu.Unlock()
		if hub == nil {
			return nil, errors.New("worker hub not ready")
		}
		workerSide, brokerSide := net.Pipe()
		go func() {
			_ = hub.AcceptConn(workerSide)
		}()
		return brokerSide, nil
	}

	startBroker := func() (*Broker, context.CancelFunc, <-chan error) {
		t.Helper()
		b, err := NewBroker(BrokerConfig{
			Paths:          paths,
			GitHubProbeURL: "https://api.github.com/",
			HTTPClient:     probeClient,
			SSHAgentSock:   agentSock,
			DialUplinkFunc: dialUplink,
			BaseBackoff:    25 * time.Millisecond,
			MaxBackoff:     100 * time.Millisecond,
			MITMOptions: []proxy.ServerOption{
				proxy.WithUpstreamDialContext(upstreamDial),
				proxy.WithUpstreamTLSConfig(&tls.Config{
					RootCAs:    upstreamPool,
					MinVersion: tls.VersionTLS12,
				}),
			},
		})
		if err != nil {
			t.Fatalf("NewBroker: %v", err)
		}
		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() {
			errCh <- b.Serve(ctx)
		}()

		client := store.HTTPClientForIPC(paths.BrokerAddr, 2*time.Second)
		waitForCondition(t, 3*time.Second, func() bool {
			resp, err := client.Get("http://broker/health")
			if err != nil {
				return false
			}
			_ = resp.Body.Close()
			return resp.StatusCode == http.StatusOK
		})
		return b, cancel, errCh
	}

	bOne, cancelOne, errChOne := startBroker()
	ipcClient := store.HTTPClientForIPC(paths.BrokerAddr, 5*time.Second)

	// 1. Check GET /health.
	var healthResp HealthResponse
	doBrokerJSON(t, ipcClient, http.MethodGet, "http://broker/health", nil, http.StatusOK, &healthResp)
	if !healthResp.OK || healthResp.ProtoVersion != ProtoVersion || healthResp.BrokerPubKey == "" {
		t.Fatalf("unexpected health response: %+v", healthResp)
	}
	brokerPub, err := l3net.ParseEd25519PubKey(healthResp.BrokerPubKey)
	if err != nil {
		t.Fatalf("parse broker pubkey: %v", err)
	}

	// 2. Prepare wsOne.
	wsOne := "k7m2p9q4r8x1"
	var prepOne PrepareResponse
	doBrokerJSON(t, ipcClient, http.MethodPost, "http://broker/sessions/prepare", PrepareRequest{
		ProtoVersion: ProtoVersion,
		WSID:         wsOne,
		Target:       "local",
		Profile:      "work",
	}, http.StatusOK, &prepOne)

	if prepOne.Detached || prepOne.ProfileCACRT == "" || prepOne.CAGenerationHash == "" {
		t.Fatalf("unexpected PrepareResponse: %+v", prepOne)
	}
	if !prepOne.Git.SignCommits || prepOne.Git.SigningPubKey != commitKeyPubStr {
		t.Fatalf("unexpected Git info in PrepareResponse: %+v", prepOne.Git)
	}

	placeholders := make(map[string]string, len(prepOne.Hosts))
	for _, h := range prepOne.Hosts {
		placeholders[h.Slot] = h.Placeholder
		if !strings.HasPrefix(h.Placeholder, "cohotfs_ph_"+wsOne+"_"+h.Slot+"_") {
			t.Fatalf("unexpected placeholder format: %q", h.Placeholder)
		}
	}

	// Verify sessions.json persists ONLY sha256:<hex> hashes and NEVER raw placeholders!
	rawSessionsBytes, err := os.ReadFile(paths.SessionsPath())
	if err != nil {
		t.Fatalf("read sessions.json: %v", err)
	}
	if strings.Contains(string(rawSessionsBytes), "cohotfs_ph_") {
		t.Fatal("sessions.json leaked raw placeholder value")
	}

	// 3. Create worker UplinkHub and attach wsOne.
	workerPub, workerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hubOne := l3net.NewUplinkHub(wsOne, brokerPub, workerPriv)
	defer hubOne.Detach()
	hubsMu.Lock()
	hubs[wsOne] = hubOne
	hubsMu.Unlock()

	var attachResp AttachResponse
	doBrokerJSON(t, ipcClient, http.MethodPost, "http://broker/sessions/attach", AttachRequest{
		ProtoVersion: ProtoVersion,
		WSID:         wsOne,
		Target:       "local",
		WorkerPubKey: l3net.FormatEd25519PubKey(workerPub),
	}, http.StatusOK, &attachResp)
	if !attachResp.OK {
		t.Fatalf("attach failed: %+v", attachResp)
	}
	waitForCondition(t, 3*time.Second, hubOne.IsOnline)

	// Build guest HTTP client trusting ONLY wsOne's original ProfileCACRT (H_old).
	caPoolOld := x509.NewCertPool()
	if !caPoolOld.AppendCertsFromPEM([]byte(prepOne.ProfileCACRT)) {
		t.Fatal("failed to parse prepOne ProfileCACRT")
	}
	guestClient := newGuestMITMClient(hubOne, caPoolOld)

	// 4. E2E Git Smart-HTTP (allowed vs denied repo).
	gitReq, _ := http.NewRequest(http.MethodGet, "https://github.com/myorg/backend.git/info/refs?service=git-upload-pack", nil)
	gitReq.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("x-access-token:"+placeholders["gh_git"])))
	gitResp, err := guestClient.Do(gitReq)
	if err != nil {
		t.Fatalf("Git Smart-HTTP request failed: %v", err)
	}
	gitBody, _ := io.ReadAll(gitResp.Body)
	_ = gitResp.Body.Close()
	if gitResp.StatusCode != http.StatusOK || !strings.Contains(string(gitBody), "service=git-upload-pack") {
		t.Fatalf("Git Smart-HTTP unexpected status=%d body=%q", gitResp.StatusCode, string(gitBody))
	}

	denyGitReq, _ := http.NewRequest(http.MethodGet, "https://github.com/otherorg/secret.git/info/refs?service=git-upload-pack", nil)
	denyGitReq.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("x-access-token:"+placeholders["gh_git"])))
	denyGitResp, err := guestClient.Do(denyGitReq)
	if err != nil {
		t.Fatalf("Git denied request failed: %v", err)
	}
	_ = denyGitResp.Body.Close()
	if denyGitResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed git repo, got %d", denyGitResp.StatusCode)
	}

	// 5. E2E GitHub API (accepts "token" scheme, blocks GraphQL).
	ghReq, _ := http.NewRequest(http.MethodGet, "https://api.github.com/repos/myorg/backend/issues", nil)
	ghReq.Header.Set("Authorization", "token "+placeholders["gh_api"])
	ghResp, err := guestClient.Do(ghReq)
	if err != nil {
		t.Fatalf("GitHub API request failed: %v", err)
	}
	_ = ghResp.Body.Close()
	if ghResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for GitHub API, got %d", ghResp.StatusCode)
	}

	gqlReq, _ := http.NewRequest(http.MethodPost, "https://api.github.com/graphql", strings.NewReader(`{"query":"{ viewer { login } }"}`))
	gqlReq.Header.Set("Authorization", "Bearer "+placeholders["gh_api"])
	gqlReq.Header.Set("Content-Type", "application/json")
	gqlResp, err := guestClient.Do(gqlReq)
	if err != nil {
		t.Fatalf("GraphQL request failed: %v", err)
	}
	_ = gqlResp.Body.Close()
	if gqlResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for denied GraphQL, got %d", gqlResp.StatusCode)
	}

	// 6. E2E Anthropic SSE streaming.
	sseReq, _ := http.NewRequest(http.MethodPost, "https://api.anthropic.com/v1/messages", strings.NewReader(`{"model":"test"}`))
	sseReq.Header.Set("x-api-key", placeholders["anthropic"])
	sseResp, err := guestClient.Do(sseReq)
	if err != nil {
		t.Fatalf("SSE request failed: %v", err)
	}
	sseBody, _ := io.ReadAll(sseResp.Body)
	_ = sseResp.Body.Close()
	if sseResp.StatusCode != http.StatusOK || !strings.Contains(string(sseBody), "data: chunk-3") {
		t.Fatalf("SSE unexpected status=%d body=%q", sseResp.StatusCode, string(sseBody))
	}

	// 7. E2E Scoped npm encoded slash (/@corp%2fwidget).
	npmReq, _ := http.NewRequest(http.MethodGet, "https://npm.internal.local/@corp%2fwidget", nil)
	npmReq.Header.Set("Authorization", "Bearer "+placeholders["npm_corp"])
	npmResp, err := guestClient.Do(npmReq)
	if err != nil {
		t.Fatalf("npm request failed: %v", err)
	}
	npmBody, _ := io.ReadAll(npmResp.Body)
	_ = npmResp.Body.Close()
	if npmResp.StatusCode != http.StatusOK || !strings.Contains(string(npmBody), "@corp%2fwidget") {
		t.Fatalf("npm unexpected status=%d body=%q", npmResp.StatusCode, string(npmBody))
	}

	// 8. E2E Commit signing RPC via UplinkHub.SignCommit.
	commitPayload := makeValidCommitPayload("Work Dev", "dev@company.local", time.Now().UTC(), time.Now().UTC(), strings.Repeat("b", 40), []string{strings.Repeat("c", 40)}, "e2e sign\n")
	signResp, err := hubOne.SignCommit(context.Background(), commitPayload)
	if err != nil || !signResp.OK {
		t.Fatalf("UplinkHub.SignCommit failed: resp=%+v err=%v", signResp, err)
	}
	if err := verifySSHSigArmorIndependent(signResp.Signature, "git", commitPayload, commitKeySigner.PublicKey()); err != nil {
		t.Fatalf("E2E SSHSIG verification failed: %v", err)
	}

	// 9. Live profiles.yaml domain reload: running wsOne MUST keep H_old CA generation,
	//    while new wsTwo gets the new CA generation!
	writeProfilesYAML("myorg/*", true)
	var reloadResp StatusResponse
	doBrokerJSON(t, ipcClient, http.MethodPost, "http://broker/reload", nil, http.StatusOK, &reloadResp)
	if !reloadResp.OK {
		t.Fatalf("reload failed: %+v", reloadResp)
	}

	// wsOne still passes TLS verification using caPoolOld!
	ghAfterReload, _ := http.NewRequest(http.MethodGet, "https://api.github.com/repos/myorg/backend/pulls", nil)
	ghAfterReload.Header.Set("Authorization", "Bearer "+placeholders["gh_api"])
	respReload, err := guestClient.Do(ghAfterReload)
	if err != nil {
		t.Fatalf("wsOne request after live domain reload failed: %v", err)
	}
	_ = respReload.Body.Close()
	if respReload.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 after live domain reload, got %d", respReload.StatusCode)
	}

	// Prepare wsTwo -> gets NEW ca_generation_hash != prepOne.CAGenerationHash.
	wsTwo := "w2x3y4z5b6c7"
	var prepTwo PrepareResponse
	doBrokerJSON(t, ipcClient, http.MethodPost, "http://broker/sessions/prepare", PrepareRequest{
		ProtoVersion: ProtoVersion,
		WSID:         wsTwo,
		Target:       "local",
		Profile:      "work",
	}, http.StatusOK, &prepTwo)
	if prepTwo.CAGenerationHash == prepOne.CAGenerationHash {
		t.Fatalf("expected new CA generation hash for wsTwo after adding domain, both got %q", prepTwo.CAGenerationHash)
	}

	// 10. Broker restart recovery: stop broker 1, narrow profile policy offline, start broker 2!
	cancelOne()
	_ = bOne.Close()
	if err := <-errChOne; err != nil {
		t.Fatalf("broker 1 Serve exited with error: %v", err)
	}

	// Narrow allowed_repos from "myorg/*" to "myorg/only-allowed" while broker is offline!
	writeProfilesYAML("myorg/only-allowed", true)

	bTwo, cancelTwo, errChTwo := startBroker()
	defer func() {
		cancelTwo()
		_ = bTwo.Close()
		<-errChTwo
	}()

	ipcClient2 := store.HTTPClientForIPC(paths.BrokerAddr, 5*time.Second)

	// Verify persistent broker public key remained identical across restart.
	var healthTwo HealthResponse
	doBrokerJSON(t, ipcClient2, http.MethodGet, "http://broker/health", nil, http.StatusOK, &healthTwo)
	if healthTwo.BrokerPubKey != healthResp.BrokerPubKey {
		t.Fatalf("broker pubkey changed across restart: %q != %q", healthTwo.BrokerPubKey, healthResp.BrokerPubKey)
	}

	// Wait for recovered wsOne to automatically re-attach with a fresh generation (> 1)!
	waitForCondition(t, 4*time.Second, func() bool {
		return hubOne.IsOnline() && hubOne.ActiveGen() >= 2
	})

	// Fresh guest client using wsOne's ORIGINAL H_old CA pool:
	// - myorg/only-allowed MUST succeed (200 OK)
	// - myorg/backend MUST now be denied (403 Forbidden) due to re-intersected policy!
	guestAfterRestart := newGuestMITMClient(hubOne, caPoolOld)

	okNarrowReq, _ := http.NewRequest(http.MethodGet, "https://api.github.com/repos/myorg/only-allowed/issues", nil)
	okNarrowReq.Header.Set("Authorization", "Bearer "+placeholders["gh_api"])
	okNarrowResp, err := guestAfterRestart.Do(okNarrowReq)
	if err != nil {
		t.Fatalf("allowed repo after restart failed: %v", err)
	}
	_ = okNarrowResp.Body.Close()
	if okNarrowResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for narrowed allowed repo after restart, got %d", okNarrowResp.StatusCode)
	}

	deniedNarrowReq, _ := http.NewRequest(http.MethodGet, "https://api.github.com/repos/myorg/backend/issues", nil)
	deniedNarrowReq.Header.Set("Authorization", "Bearer "+placeholders["gh_api"])
	deniedNarrowResp, err := guestAfterRestart.Do(deniedNarrowReq)
	if err != nil {
		t.Fatalf("narrowed-out repo request after restart failed: %v", err)
	}
	_ = deniedNarrowResp.Body.Close()
	if deniedNarrowResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for narrowed-out repo after broker restart, got %d", deniedNarrowResp.StatusCode)
	}

	// 11. Immediate Detach kill of an active SSE stream + monotonic tombstone persistence!
	holdReq, _ := http.NewRequest(http.MethodPost, "https://api.anthropic.com/v1/messages?hold=1", strings.NewReader(`{}`))
	holdReq.Header.Set("x-api-key", placeholders["anthropic"])
	holdResp, err := guestAfterRestart.Do(holdReq)
	if err != nil {
		t.Fatalf("start held SSE stream: %v", err)
	}

	// Confirm the SSE stream is actively flowing and held open.
	reader := bufio.NewReader(holdResp.Body)
	firstLine, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(firstLine, "held-start") {
		_ = holdResp.Body.Close()
		t.Fatalf("failed reading initial SSE line: %q err=%v", firstLine, err)
	}

	streamEndedCh := make(chan error, 1)
	go func() {
		_, rErr := io.ReadAll(reader)
		_ = holdResp.Body.Close()
		streamEndedCh <- rErr
	}()

	// Detach wsOne immediately while SSE stream is active!
	var detachResp DetachResponse
	doBrokerJSON(t, ipcClient2, http.MethodPost, "http://broker/sessions/detach", DetachRequest{
		ProtoVersion: ProtoVersion,
		WSID:         wsOne,
		CutNetwork:   true,
	}, http.StatusOK, &detachResp)
	if !detachResp.OK || !detachResp.Detached || !detachResp.NetworkCut {
		t.Fatalf("unexpected detach response: %+v", detachResp)
	}

	// Active SSE stream must terminate promptly without closing sseHoldCh!
	select {
	case <-streamEndedCh:
	case <-time.After(3 * time.Second):
		close(sseHoldCh)
		t.Fatal("active SSE stream was NOT immediately killed by POST /sessions/detach")
	}
	close(sseHoldCh)

	// Re-attaching a detached workspace MUST fail with 409 Conflict.
	var reattachResp AttachResponse
	doBrokerJSON(t, ipcClient2, http.MethodPost, "http://broker/sessions/attach", AttachRequest{
		ProtoVersion: ProtoVersion,
		WSID:         wsOne,
		Target:       "local",
		WorkerPubKey: l3net.FormatEd25519PubKey(workerPub),
	}, http.StatusConflict, &reattachResp)

	// Re-preparing a detached workspace respects monotonic tombstones and returns no CA/placeholders/env.
	var prepDetached PrepareResponse
	doBrokerJSON(t, ipcClient2, http.MethodPost, "http://broker/sessions/prepare", PrepareRequest{
		ProtoVersion:       ProtoVersion,
		WSID:               wsOne,
		Target:             "local",
		Profile:            "work",
		ExistingDetached:   false,
		ExistingNetworkCut: false,
	}, http.StatusOK, &prepDetached)
	if !prepDetached.Detached || !prepDetached.NetworkCut || prepDetached.ProfileCACRT != "" || len(prepDetached.Hosts) != 0 || len(prepDetached.EnvLines) != 0 {
		t.Fatalf("detached prepare violated monotonic tombstone: %+v", prepDetached)
	}

	// GET /sessions lists wsOne (detached, empty placeholder_hashes) and wsTwo.
	var sessList SessionsResponse
	doBrokerJSON(t, ipcClient2, http.MethodGet, "http://broker/sessions", nil, http.StatusOK, &sessList)
	if len(sessList.Sessions) != 2 {
		t.Fatalf("expected 2 sessions, got %d", len(sessList.Sessions))
	}
	for _, s := range sessList.Sessions {
		if s.WSID == wsOne && (!s.Detached || !s.NetworkCut || len(s.PlaceholderHashes) != 0) {
			t.Fatalf("unexpected wsOne session record after detach: %+v", s)
		}
	}

	// POST /sessions/remove removes wsTwo.
	var rmResp StatusResponse
	doBrokerJSON(t, ipcClient2, http.MethodPost, "http://broker/sessions/remove", RemoveRequest{
		ProtoVersion: ProtoVersion,
		WSID:         wsTwo,
	}, http.StatusOK, &rmResp)
	if !rmResp.OK {
		t.Fatalf("remove wsTwo failed: %+v", rmResp)
	}
}

func TestBuildBrokerEnvLines_InvalidEnvAndHostRejected(t *testing.T) {
	prof := policy.Profile{
		Git: policy.GitConfig{Name: "Dev", Email: "dev@example.local"},
		Hosts: map[string]policy.HostConfig{
			"ok.example.local": {
				Slot:   "ok_slot",
				Inject: policy.InjectConfig{Env: "VALID_TOKEN_2"},
			},
			"bad1.example.local": {
				Slot:   "bad_eq",
				Inject: policy.InjectConfig{Env: "BAD=INJECT"},
			},
			"bad2.example.local": {
				Slot:   "bad_digit",
				Inject: policy.InjectConfig{Env: "2LEADING_DIGIT"},
			},
			"bad3.example.local": {
				Slot:   "bad_dash",
				Inject: policy.InjectConfig{Env: "BAD-DASH"},
			},
			"bad4.example.local": {
				Slot:   "bad_space",
				Inject: policy.InjectConfig{Env: "HAS SPACE"},
			},
			"bad=host.local": {
				Slot:   "bad_host_eq",
				Inject: policy.InjectConfig{GitCredential: true},
			},
		},
	}

	hosts := []store.BootHostEntry{
		{Host: "ok.example.local", Slot: "ok_slot", Placeholder: "cohotfs_ph_k7m2p9q4r8x1_ok_slot_00112233"},
		{Host: "bad1.example.local", Slot: "bad_eq", Placeholder: "cohotfs_ph_k7m2p9q4r8x1_bad_eq_00112233"},
		{Host: "bad2.example.local", Slot: "bad_digit", Placeholder: "cohotfs_ph_k7m2p9q4r8x1_bad_digit_00112233"},
		{Host: "bad3.example.local", Slot: "bad_dash", Placeholder: "cohotfs_ph_k7m2p9q4r8x1_bad_dash_00112233"},
		{Host: "bad4.example.local", Slot: "bad_space", Placeholder: "cohotfs_ph_k7m2p9q4r8x1_bad_space_00112233"},
		{Host: "bad=host.local", Slot: "bad_host_eq", Placeholder: "cohotfs_ph_k7m2p9q4r8x1_bad_host_00112233"},
	}

	lines := BuildBrokerEnvLines(prof, hosts, "")
	joined := strings.Join(lines, "\n")

	if !strings.Contains(joined, "VALID_TOKEN_2=cohotfs_ph_k7m2p9q4r8x1_ok_slot_00112233") {
		t.Fatalf("missing valid env var in output:\n%s", joined)
	}
	for _, forbidden := range []string{"BAD=INJECT", "2LEADING_DIGIT", "BAD-DASH", "HAS SPACE", "bad=host.local"} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("invalid env/host %q leaked into BuildBrokerEnvLines:\n%s", forbidden, joined)
		}
	}
}

func TestCredManager_InvalidateAll_GithubProbed_And_TokenValidation(t *testing.T) {
	var (
		probeMu     sync.Mutex
		probeCount  int
		probeScopes = "repo, workflow"
	)
	probeSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		probeMu.Lock()
		probeCount++
		sc := probeScopes
		probeMu.Unlock()
		if sc != "" {
			w.Header().Set("X-OAuth-Scopes", sc)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer probeSrv.Close()

	cm := NewCredManager(CredManagerOptions{
		GitHubProbeURL: probeSrv.URL + "/",
		HTTPClient:     probeSrv.Client(),
	})

	// 1. Slot reuse across non-GitHub and GitHub hosts MUST NOT skip GitHub probe.
	sharedTok := "gho_sharedSlotToken0123456789abcdef"
	sharedCfg := policy.HostConfig{
		Slot:          "shared_slot",
		CacheTTL:      5 * time.Minute,
		CredentialCmd: helperCmdArgs("print-token", "-", sharedTok),
	}
	got, err := cm.Resolve(context.Background(), "work", "other.example.local", sharedCfg)
	if err != nil || got != sharedTok {
		t.Fatalf("non-GitHub resolve failed: tok=%q err=%v", got, err)
	}
	probeMu.Lock()
	if probeCount != 0 {
		probeMu.Unlock()
		t.Fatalf("non-GitHub host unexpectedly triggered GitHub probe")
	}
	probeMu.Unlock()

	// Resolving the exact same (profile, slot) for api.github.com must NOT reuse
	// the unprobed entry; it must run the GitHub probe and reject the broad scope!
	if _, err := cm.Resolve(context.Background(), "work", "api.github.com", sharedCfg); err == nil {
		t.Fatal("expected GitHub probe to reject broad scope even when slot was cached for non-GitHub host")
	}
	probeMu.Lock()
	if probeCount != 1 {
		probeMu.Unlock()
		t.Fatalf("expected 1 GitHub probe call, got %d", probeCount)
	}
	probeScopes = ""
	probeMu.Unlock()

	// Now with clean scopes, GitHub resolve succeeds and marks githubProbed=true.
	if _, err := cm.Resolve(context.Background(), "work", "api.github.com", sharedCfg); err != nil {
		t.Fatalf("clean GitHub probe failed: %v", err)
	}

	// 2. Changing credential_cmd args on the same slot bypasses cache via cmdFingerprint.
	newTok := "ghp_updatedCmdToken0123456789abcdef"
	updatedCfg := sharedCfg
	updatedCfg.CredentialCmd = helperCmdArgs("print-token", "-", newTok)
	got, err = cm.Resolve(context.Background(), "work", "api.github.com", updatedCfg)
	if err != nil || got != newTok {
		t.Fatalf("cmdFingerprint mismatch did not refresh: tok=%q err=%v", got, err)
	}

	// 3. InvalidateAll clears cache AND prevents in-flight pre-reload singleflight
	//    results from polluting the post-reload cache.
	dir := t.TempDir()
	startedFile := filepath.Join(dir, "started")
	releaseFile := filepath.Join(dir, "release")
	tokenFile := filepath.Join(dir, "tok.txt")
	if err := os.WriteFile(tokenFile, []byte("post_reload_fresh_token_0123456789\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	inflightCfg := policy.HostConfig{
		Slot:          "reload_slot",
		CacheTTL:      5 * time.Minute,
		CredentialCmd: helperCmdArgs("wait-file-then-token", startedFile, releaseFile, "pre_reload_stale_token_0123456789"),
	}
	resCh := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		tok, err := cm.Resolve(context.Background(), "work", "api.other.local", inflightCfg)
		resCh <- tok
		errCh <- err
	}()

	waitForCondition(t, 2*time.Second, func() bool {
		_, err := os.Stat(startedFile)
		return err == nil
	})
	cm.InvalidateAll()
	if err := os.WriteFile(releaseFile, []byte("go"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("in-flight Resolve failed: %v", err)
	}
	_ = <-resCh

	// Because InvalidateAll bumped gen before the in-flight load finished,
	// the cache MUST be empty and a subsequent lookup must execute fresh!
	cm.mu.Lock()
	_, cached := cm.cache[credCacheKey{profile: "work", slot: "reload_slot"}]
	cm.mu.Unlock()
	if cached {
		t.Fatal("pre-reload in-flight singleflight result polluted post-reload cache")
	}

	// Normal InvalidateAll clears cached token and forces re-read.
	fileCfg := policy.HostConfig{
		Slot:          "file_slot",
		CacheTTL:      5 * time.Minute,
		CredentialCmd: helperCmdArgs("read-token-file", "-", tokenFile),
	}
	got, err = cm.Resolve(context.Background(), "work", "api.other.local", fileCfg)
	if err != nil || got != "post_reload_fresh_token_0123456789" {
		t.Fatalf("initial file resolve failed: tok=%q err=%v", got, err)
	}
	if err := os.WriteFile(tokenFile, []byte("after_invalidate_token_9876543210\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cm.InvalidateAll()
	got, err = cm.Resolve(context.Background(), "work", "api.other.local", fileCfg)
	if err != nil || got != "after_invalidate_token_9876543210" {
		t.Fatalf("post-InvalidateAll resolve failed: tok=%q err=%v", got, err)
	}

	// 4. Reject whitespace-only, embedded spaces, and ASCII control bytes.
	for i, badTok := range []string{
		"                ",
		"tok with space 12345",
		"tok\twith_tab_123456",
		"tok\x07with_bell_12345",
	} {
		badCfg := policy.HostConfig{
			Slot:          fmt.Sprintf("bad_tok_%d", i),
			CredentialCmd: helperCmdArgs("print-token", "-", badTok),
		}
		if _, err := cm.Resolve(context.Background(), "work", "bad.example.local", badCfg); err == nil {
			t.Fatalf("expected rejection for invalid token %q", badTok)
		}
	}
}

func TestUplinkManager_ConcurrentAttachDetach_And_SessionCtxCancel(t *testing.T) {
	brokerPub, brokerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	workerPub, workerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Concurrent AttachWorkspace + DetachWorkspace must strictly serialize per wsID
	//    with zero overlapping runners.
	wsRace := "m3n4p5q6r7s8"
	var activeConns atomic.Int32
	var maxActive atomic.Int32

	raceMgr := NewUplinkManager(UplinkManagerOptions{
		BrokerPrivKey: brokerPriv,
		DialUplinkFunc: func(ctx context.Context, _, _, _ string) (net.Conn, error) {
			cur := activeConns.Add(1)
			for {
				prev := maxActive.Load()
				if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
					break
				}
			}
			defer activeConns.Add(-1)
			<-ctx.Done()
			return nil, ctx.Err()
		},
		BaseBackoff: 5 * time.Millisecond,
		MaxBackoff:  10 * time.Millisecond,
	})

	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			_ = raceMgr.AttachWorkspace(wsRace, "local", "", workerPub)
		}()
		go func() {
			defer wg.Done()
			raceMgr.DetachWorkspace(wsRace)
		}()
	}
	wg.Wait()
	raceMgr.DetachWorkspace(wsRace)
	_ = raceMgr.Close()

	if maxActive.Load() > 1 {
		t.Fatalf("concurrent Attach/Detach overlapped %d runners for same ws_id", maxActive.Load())
	}
	if activeConns.Load() != 0 {
		t.Fatalf("leaked %d active uplink connections after Detach/Close", activeConns.Load())
	}

	// 2. Per-session sessCtx cancellation releases signSem immediately on uplink drop
	//    (and detached session rejects 0x03 audit events).
	rtDir := shortTestRuntimeDir(t)
	hangAgentSock := filepath.Join(rtDir, "hang-agent.sock")
	hangLn, err := net.Listen("unix", hangAgentSock)
	if err != nil {
		t.Fatalf("listen hanging agent socket: %v", err)
	}
	defer hangLn.Close()

	_, signKeyPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signKeySSH, err := ssh.NewSignerFromKey(signKeyPriv)
	if err != nil {
		t.Fatal(err)
	}
	signPubStr := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signKeySSH.PublicKey())))

	// First connection to hangAgentSock blocks until closed (simulating a hung
	// hardware key touch); second connection serves real agent cleanly.
	kr := agent.NewKeyring()
	if err := kr.Add(agent.AddedKey{PrivateKey: signKeyPriv, Comment: "test"}); err != nil {
		t.Fatal(err)
	}
	hangEntered := make(chan struct{}, 2)
	var agentConnCount atomic.Int32
	go func() {
		for {
			c, err := hangLn.Accept()
			if err != nil {
				return
			}
			n := agentConnCount.Add(1)
			go func(conn net.Conn, idx int32) {
				defer conn.Close()
				if idx == 1 {
					select {
					case hangEntered <- struct{}{}:
					default:
					}
					_, _ = io.Copy(io.Discard, conn)
					return
				}
				_ = agent.ServeAgent(kr, conn)
			}(c, n)
		}
	}()

	var (
		auditMu      sync.Mutex
		auditEntries []store.AuditEntry
	)
	memAudit := funcAuditSink(func(e store.AuditEntry) {
		auditMu.Lock()
		auditEntries = append(auditEntries, e)
		auditMu.Unlock()
	})

	var sessActive atomic.Bool
	sessActive.Store(true)

	now := time.Date(2026, 6, 15, 18, 0, 0, 0, time.UTC)
	signer := NewCommitSigner(CommitSignerOptions{
		SSHAgentSock: hangAgentSock,
		Audit:        memAudit,
		NowFunc:      func() time.Time { return now },
	})
	signProf := policy.Profile{
		Git: policy.GitConfig{
			Name:           "Dev",
			Email:          "dev@example.local",
			SignCommits:    true,
			SSHAgentPubKey: signPubStr,
			SignRPM:        20,
		},
	}

	wsID := "k7m2p9q4r8x1"
	c1Client, c1Server := net.Pipe()
	c2Client, c2Server := net.Pipe()
	var dialAttempt atomic.Int32

	mgr := NewUplinkManager(UplinkManagerOptions{
		BrokerPrivKey: brokerPriv,
		Signer:        signer,
		Audit:         memAudit,
		GetSignProfile: func(id string) (string, policy.Profile, bool) {
			if id == wsID && sessActive.Load() {
				return "work", signProf, true
			}
			return "", policy.Profile{}, false
		},
		GetWorkspaceProf: func(string) string { return "work" },
		IsSessionActive:  func(string) bool { return sessActive.Load() },
		DialUplinkFunc: func(ctx context.Context, _, _, _ string) (net.Conn, error) {
			switch dialAttempt.Add(1) {
			case 1:
				return c1Server, nil
			case 2:
				return c2Server, nil
			default:
				<-ctx.Done()
				return nil, ctx.Err()
			}
		},
		BaseBackoff: 15 * time.Millisecond,
		MaxBackoff:  30 * time.Millisecond,
		NowFunc:     func() time.Time { return now },
	})
	defer mgr.Close()

	if err := mgr.AttachWorkspace(wsID, "local", "", workerPub); err != nil {
		t.Fatalf("AttachWorkspace: %v", err)
	}

	if err := l3net.WorkerUplinkHandshake(c1Client, wsID, 1, brokerPub, workerPriv); err != nil {
		t.Fatalf("handshake 1: %v", err)
	}
	sessOne, err := l3net.OpenUplinkYamuxClient(c1Client)
	if err != nil {
		t.Fatalf("yamux 1: %v", err)
	}

	payload := makeValidCommitPayload("Dev", "dev@example.local", now, now, strings.Repeat("b", 40), nil, "test\n")
	hangStream, err := sessOne.OpenStream()
	if err != nil {
		t.Fatalf("open hang sign stream: %v", err)
	}
	if err := l3net.WriteStreamPreamble(hangStream, l3net.StreamTypeSignRPC, l3net.SignRPCHeader{
		Op:         "sign",
		PayloadLen: len(payload),
	}); err != nil {
		t.Fatalf("write hang sign preamble: %v", err)
	}
	if _, err := hangStream.Write(payload); err != nil {
		t.Fatalf("write hang sign payload: %v", err)
	}

	// Wait until CommitSigner is blocked on the hanging ssh-agent.
	select {
	case <-hangEntered:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for CommitSigner to enter hanging ssh-agent")
	}

	// Abruptly drop uplink connection 1! sessCtx cancellation must unblock
	// CommitSigner and release signSem well under 2 seconds (not 60s).
	_ = hangStream.Close()
	_ = sessOne.Close()
	_ = c1Client.Close()

	// Reconnect on uplink connection 2 and verify 0x02 SignRPC immediately succeeds (NOT busy!).
	if err := l3net.WorkerUplinkHandshake(c2Client, wsID, 2, brokerPub, workerPriv); err != nil {
		t.Fatalf("handshake 2: %v", err)
	}
	sessTwo, err := l3net.OpenUplinkYamuxClient(c2Client)
	if err != nil {
		t.Fatalf("yamux 2: %v", err)
	}
	defer sessTwo.Close()

	waitForCondition(t, 2*time.Second, func() bool {
		mgr.mu.Lock()
		r := mgr.runners[wsID]
		mgr.mu.Unlock()
		return r != nil && len(r.signSem) == 0
	})

	stTwo, err := sessTwo.OpenStream()
	if err != nil {
		t.Fatalf("open second sign stream: %v", err)
	}
	if err := l3net.WriteStreamPreamble(stTwo, l3net.StreamTypeSignRPC, l3net.SignRPCHeader{
		Op:         "sign",
		PayloadLen: len(payload),
	}); err != nil {
		t.Fatalf("write second sign preamble: %v", err)
	}
	if _, err := stTwo.Write(payload); err != nil {
		t.Fatalf("write second sign payload: %v", err)
	}
	_ = stTwo.SetReadDeadline(time.Now().Add(3 * time.Second))
	respRaw, err := l3net.ReadLengthPrefixed4(stTwo, l3net.MaxSignRespFrameBytes)
	_ = stTwo.Close()
	if err != nil {
		t.Fatalf("read second sign response: %v", err)
	}
	var signResp l3net.SignRPCResponse
	if err := json.Unmarshal(respRaw, &signResp); err != nil {
		t.Fatalf("unmarshal second sign response: %v", err)
	}
	if !signResp.OK {
		t.Fatalf("expected signing to succeed after reconnect, got %+v", signResp)
	}
	if err := verifySSHSigArmorIndependent(signResp.Signature, "git", payload, signKeySSH.PublicKey()); err != nil {
		t.Fatalf("verify reconnected SSHSIG: %v", err)
	}

	// 3. Detached/inactive session must reject 0x03 audit events.
	sessActive.Store(false)
	auditMu.Lock()
	beforeAudit := len(auditEntries)
	auditMu.Unlock()

	audStream, err := sessTwo.OpenStream()
	if err != nil {
		t.Fatalf("open audit stream: %v", err)
	}
	if err := l3net.WriteStreamPreamble(audStream, l3net.StreamTypeAuditEvent, l3net.AuditEventHeader{
		Event: "should_be_ignored_detached",
		Host:  "example.com",
	}); err != nil {
		t.Fatalf("write audit preamble: %v", err)
	}
	_ = audStream.Close()
	time.Sleep(80 * time.Millisecond)

	auditMu.Lock()
	afterAudit := len(auditEntries)
	auditMu.Unlock()
	if afterAudit != beforeAudit {
		t.Fatalf("detached session accepted 0x03 audit stream (%d -> %d)", beforeAudit, afterAudit)
	}
}

func TestBroker_LiveReloadNarrowsOpenKeepAliveConnection(t *testing.T) {
	homeDir := t.TempDir()
	rtBase := shortTestRuntimeDir(t)
	paths, err := store.ResolvePathsWithBase(homeDir, rtBase)
	if err != nil {
		t.Fatalf("ResolvePathsWithBase: %v", err)
	}

	const realTok = "ghs_keepAliveLiveReloadToken0123456789"
	upstreamSrv, upstreamPool := startMultiHostTLSServer(t, []string{"api.github.com"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead && r.URL.Path == "/" {
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+realTok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer upstreamSrv.Close()

	upstreamDial := func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, upstreamSrv.Listener.Addr().String())
	}
	probeClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: upstreamDial,
			TLSClientConfig: &tls.Config{
				RootCAs:    upstreamPool,
				MinVersion: tls.VersionTLS12,
			},
		},
	}

	writeProfile := func(allowedRepo string) {
		t.Helper()
		cmdJSON, _ := json.Marshal(helperCmdArgs("print-token", "-", realTok))
		yamlContent := fmt.Sprintf(`default_profile: work
profiles:
  work:
    git:
      name: "Work Dev"
      email: "dev@company.local"
    policy:
      allowed_repos: [%q]
      allow_push_refs: ["refs/heads/work/**"]
      deny_push_refs: ["refs/heads/main"]
      deny_delete_refs: true
    hosts:
      api.github.com:
        slot: gh_api
        auth_type: bearer
        accept_schemes: ["Bearer", "token"]
        credential_cmd: %s
        api_policy:
          mode: allowlist
          allow:
            - "GET /repos/{allowed_repo}/**"
          graphql: deny
`, allowedRepo, string(cmdJSON))
		if err := store.WriteFileAtomic(paths.ProfilesPath(), []byte(yamlContent), 0o600); err != nil {
			t.Fatalf("write profiles.yaml: %v", err)
		}
	}
	writeProfile("myorg/*")

	var (
		hubMu sync.Mutex
		hub   *l3net.UplinkHub
	)
	b, err := NewBroker(BrokerConfig{
		Paths:          paths,
		GitHubProbeURL: "https://api.github.com/",
		HTTPClient:     probeClient,
		DialUplinkFunc: func(_ context.Context, _, _, _ string) (net.Conn, error) {
			hubMu.Lock()
			h := hub
			hubMu.Unlock()
			if h == nil {
				return nil, errors.New("hub not ready")
			}
			wSide, bSide := net.Pipe()
			go func() { _ = h.AcceptConn(wSide) }()
			return bSide, nil
		},
		BaseBackoff: 20 * time.Millisecond,
		MITMOptions: []proxy.ServerOption{
			proxy.WithUpstreamDialContext(upstreamDial),
			proxy.WithUpstreamTLSConfig(&tls.Config{
				RootCAs:    upstreamPool,
				MinVersion: tls.VersionTLS12,
			}),
		},
	})
	if err != nil {
		t.Fatalf("NewBroker: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- b.Serve(ctx) }()
	defer func() {
		cancel()
		_ = b.Close()
		<-errCh
	}()

	ipcClient := store.HTTPClientForIPC(paths.BrokerAddr, 5*time.Second)
	waitForCondition(t, 3*time.Second, func() bool {
		resp, err := ipcClient.Get("http://broker/health")
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	})

	wsID := "k7m2p9q4r8x1"
	var prep PrepareResponse
	doBrokerJSON(t, ipcClient, http.MethodPost, "http://broker/sessions/prepare", PrepareRequest{
		ProtoVersion: ProtoVersion,
		WSID:         wsID,
		Target:       "local",
		Profile:      "work",
	}, http.StatusOK, &prep)

	brokerPub, err := l3net.ParseEd25519PubKey(prep.BrokerPubKey)
	if err != nil {
		t.Fatal(err)
	}
	workerPub, workerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	h := l3net.NewUplinkHub(wsID, brokerPub, workerPriv)
	defer h.Detach()
	hubMu.Lock()
	hub = h
	hubMu.Unlock()

	var attachResp AttachResponse
	doBrokerJSON(t, ipcClient, http.MethodPost, "http://broker/sessions/attach", AttachRequest{
		ProtoVersion: ProtoVersion,
		WSID:         wsID,
		Target:       "local",
		WorkerPubKey: l3net.FormatEd25519PubKey(workerPub),
	}, http.StatusOK, &attachResp)
	waitForCondition(t, 3*time.Second, h.IsOnline)

	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM([]byte(prep.ProfileCACRT)) {
		t.Fatal("failed parsing profile CA")
	}

	var dialCount atomic.Int32
	keepAliveClient := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			Proxy:              nil,
			DisableCompression: true,
			ForceAttemptHTTP2:  false,
			MaxIdleConns:       1,
			MaxIdleConnsPerHost: 1,
			MaxConnsPerHost:    1,
			DialTLSContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				dialCount.Add(1)
				host, _, err := net.SplitHostPort(addr)
				if err != nil {
					host = addr
				}
				stream, err := h.OpenMITMStream(ctx, host, 443, nil)
				if err != nil {
					return nil, err
				}
				tlsConn := tls.Client(stream, &tls.Config{
					ServerName: host,
					RootCAs:    caPool,
					MinVersion: tls.VersionTLS12,
					NextProtos: []string{"http/1.1"},
				})
				if err := tlsConn.HandshakeContext(ctx); err != nil {
					_ = tlsConn.Close()
					return nil, err
				}
				return tlsConn, nil
			},
		},
	}

	ph := prep.Hosts[0].Placeholder

	// Request 1: myorg/backend allowed on connection #1.
	req1, _ := http.NewRequest(http.MethodGet, "https://api.github.com/repos/myorg/backend/issues", nil)
	req1.Header.Set("Authorization", "Bearer "+ph)
	resp1, err := keepAliveClient.Do(req1)
	if err != nil {
		t.Fatalf("req1 failed: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp1.Body)
	_ = resp1.Body.Close()
	if resp1.StatusCode != http.StatusOK || dialCount.Load() != 1 {
		t.Fatalf("req1 status=%d dials=%d, want 200 and 1 dial", resp1.StatusCode, dialCount.Load())
	}

	// Narrow policy via live POST /reload while keep-alive connection #1 stays open!
	writeProfile("myorg/only-allowed")
	var reloadResp StatusResponse
	doBrokerJSON(t, ipcClient, http.MethodPost, "http://broker/reload", nil, http.StatusOK, &reloadResp)

	// Request 2 on the EXACT SAME keep-alive connection MUST now be denied (403)!
	req2, _ := http.NewRequest(http.MethodGet, "https://api.github.com/repos/myorg/backend/issues", nil)
	req2.Header.Set("Authorization", "Bearer "+ph)
	resp2, err := keepAliveClient.Do(req2)
	if err != nil {
		t.Fatalf("req2 failed: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp2.Body)
	_ = resp2.Body.Close()
	if resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("req2 on open keep-alive conn = %d, want 403 after live reload narrowing", resp2.StatusCode)
	}
	if dialCount.Load() != 1 {
		t.Fatalf("expected req2 to reuse open keep-alive connection (dials=%d, want 1)", dialCount.Load())
	}

	// Request 3 for narrowed-in repo succeeds on the same keep-alive connection!
	req3, _ := http.NewRequest(http.MethodGet, "https://api.github.com/repos/myorg/only-allowed/issues", nil)
	req3.Header.Set("Authorization", "Bearer "+ph)
	resp3, err := keepAliveClient.Do(req3)
	if err != nil {
		t.Fatalf("req3 failed: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp3.Body)
	_ = resp3.Body.Close()
	if resp3.StatusCode != http.StatusOK || dialCount.Load() != 1 {
		t.Fatalf("req3 status=%d dials=%d, want 200 and 1 dial", resp3.StatusCode, dialCount.Load())
	}
}

type legacyRSASignerOnly struct {
	pub ssh.PublicKey
}

func (s legacyRSASignerOnly) PublicKey() ssh.PublicKey { return s.pub }
func (s legacyRSASignerOnly) Sign(_ io.Reader, _ []byte) (*ssh.Signature, error) {
	return &ssh.Signature{Format: ssh.KeyAlgoRSA, Blob: []byte("legacy")}, nil
}

func TestCommitSigner_RSANonAlgorithmSignerFailsClosed_And_AuditDetailBounded(t *testing.T) {
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaPub, err := ssh.NewPublicKey(&rsaPriv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := signWithSSHSigner(legacyRSASignerOnly{pub: rsaPub}, []byte("preamble")); err == nil {
		t.Fatal("expected RSA signer without AlgorithmSigner to fail closed")
	}

	parents := make([]string, 20)
	for i := range parents {
		parents[i] = strings.Repeat("c", 40)
	}
	detail := formatCommitSignAuditDetail(strings.Repeat("b", 40), parents)
	if len(detail) > maxCommitAuditDetailBytes {
		t.Fatalf("audit detail len %d exceeds %d", len(detail), maxCommitAuditDetailBytes)
	}
	if !strings.Contains(detail, "(+16 more)") {
		t.Fatalf("expected truncated parent suffix '(+16 more)', got %q", detail)
	}

	// Verify loadPinnedCALocked path segment / caHash validation helpers.
	for _, bad := range []string{"", ".", "..", "../evil", "-leading", "a/b", "bad hash"} {
		if isValidProfilePathSegment(bad) {
			t.Errorf("isValidProfilePathSegment(%q) = true, want false", bad)
		}
	}
	for _, bad := range []string{"", "1234567", "123456789", "ABCDEF12", "gggggggg", "../01234"} {
		if isValidCAHash(bad) {
			t.Errorf("isValidCAHash(%q) = true, want false", bad)
		}
	}
	if !isValidProfilePathSegment("work-prof_2.0") || !isValidCAHash("0123beef") {
		t.Fatal("expected valid profile segment and caHash to pass")
	}
}

func TestBroker_SingletonLock(t *testing.T) {
	paths, err := store.ResolvePathsWithBase(t.TempDir(), shortTestRuntimeDir(t))
	if err != nil {
		t.Fatalf("ResolvePathsWithBase: %v", err)
	}

	b1, err := NewBroker(BrokerConfig{Paths: paths})
	if err != nil {
		t.Fatalf("NewBroker #1: %v", err)
	}

	b2, err := NewBroker(BrokerConfig{Paths: paths})
	if err == nil {
		_ = b2.Close()
		_ = b1.Close()
		t.Fatal("second NewBroker on same Paths succeeded, want store.ErrLockBusy")
	}
	if !errors.Is(err, store.ErrLockBusy) {
		_ = b1.Close()
		t.Fatalf("second NewBroker error = %v, want wrapping store.ErrLockBusy", err)
	}

	if err := b1.Close(); err != nil {
		t.Fatalf("b1.Close(): %v", err)
	}

	b3, err := NewBroker(BrokerConfig{Paths: paths})
	if err != nil {
		t.Fatalf("NewBroker #3 after b1.Close(): %v", err)
	}
	if err := b3.Close(); err != nil {
		t.Fatalf("b3.Close(): %v", err)
	}
}

func TestBroker_UnattachSession(t *testing.T) {
	paths, err := store.ResolvePathsWithBase(t.TempDir(), shortTestRuntimeDir(t))
	if err != nil {
		t.Fatalf("ResolvePathsWithBase: %v", err)
	}

	cmdJSON, _ := json.Marshal(helperCmdArgs("print-token", "-", "ghs_unattachTestToken0123456789abcdef"))
	yamlContent := fmt.Sprintf(`default_profile: work
profiles:
  work:
    git:
      name: "Work Dev"
      email: "dev@company.local"
    policy:
      allowed_repos: ["myorg/backend"]
      allow_push_refs: ["refs/heads/work/**"]
      deny_push_refs: ["refs/heads/main"]
      deny_delete_refs: true
    hosts:
      api.github.com:
        slot: gh_api
        auth_type: bearer
        credential_cmd: %s
        api_policy:
          mode: allowlist
          allow:
            - "GET /repos/{allowed_repo}/**"
`, string(cmdJSON))
	if err := store.WriteFileAtomic(paths.ProfilesPath(), []byte(yamlContent), 0o600); err != nil {
		t.Fatalf("write profiles.yaml: %v", err)
	}

	var (
		hubMu sync.Mutex
		hub   *l3net.UplinkHub
	)
	b, err := NewBroker(BrokerConfig{
		Paths:       paths,
		BaseBackoff: 20 * time.Millisecond,
		MaxBackoff:  50 * time.Millisecond,
		DialUplinkFunc: func(_ context.Context, _, _, _ string) (net.Conn, error) {
			hubMu.Lock()
			h := hub
			hubMu.Unlock()
			if h == nil {
				return nil, errors.New("hub not ready")
			}
			wSide, bSide := net.Pipe()
			go func() { _ = h.AcceptConn(wSide) }()
			return bSide, nil
		},
	})
	if err != nil {
		t.Fatalf("NewBroker: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() { errCh <- b.Serve(ctx) }()
	defer func() {
		cancel()
		_ = b.Close()
		<-errCh
	}()

	ipcClient := store.HTTPClientForIPC(paths.BrokerAddr, 5*time.Second)
	waitForCondition(t, 3*time.Second, func() bool {
		resp, err := ipcClient.Get("http://broker/health")
		if err != nil {
			return false
		}
		_ = resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	})

	wsID := "k7m2p9q4r8x1"
	var prep PrepareResponse
	doBrokerJSON(t, ipcClient, http.MethodPost, "http://broker/sessions/prepare", PrepareRequest{
		ProtoVersion: ProtoVersion,
		WSID:         wsID,
		Target:       "local",
		Profile:      "work",
	}, http.StatusOK, &prep)

	brokerPub, err := l3net.ParseEd25519PubKey(prep.BrokerPubKey)
	if err != nil {
		t.Fatal(err)
	}
	workerPub, workerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	h := l3net.NewUplinkHub(wsID, brokerPub, workerPriv)
	defer h.Detach()
	hubMu.Lock()
	hub = h
	hubMu.Unlock()

	var attachResp AttachResponse
	doBrokerJSON(t, ipcClient, http.MethodPost, "http://broker/sessions/attach", AttachRequest{
		ProtoVersion: ProtoVersion,
		WSID:         wsID,
		Target:       "local",
		WorkerPubKey: l3net.FormatEd25519PubKey(workerPub),
	}, http.StatusOK, &attachResp)
	waitForCondition(t, 3*time.Second, h.IsOnline)

	// Missing/zero proto_version -> 400.
	var errResp StatusResponse
	doBrokerJSON(t, ipcClient, http.MethodPost, "http://broker/sessions/unattach", UnattachRequest{
		ProtoVersion: 0,
		WSID:         wsID,
	}, http.StatusBadRequest, &errResp)

	// Invalid ws_id -> 400.
	doBrokerJSON(t, ipcClient, http.MethodPost, "http://broker/sessions/unattach", UnattachRequest{
		ProtoVersion: ProtoVersion,
		WSID:         "bad-id",
	}, http.StatusBadRequest, &errResp)

	// Non-existent session -> 404.
	doBrokerJSON(t, ipcClient, http.MethodPost, "http://broker/sessions/unattach", UnattachRequest{
		ProtoVersion: ProtoVersion,
		WSID:         "m3n4p5q6r7s8",
	}, http.StatusNotFound, &errResp)

	// Active session -> 200 OK, clears WorkerPubKey & PlaceholderHashes, stops
	// uplink watchdog, and keeps Detached == false && NetworkCut == false.
	var unattachResp StatusResponse
	doBrokerJSON(t, ipcClient, http.MethodPost, "http://broker/sessions/unattach", UnattachRequest{
		ProtoVersion: ProtoVersion,
		WSID:         wsID,
	}, http.StatusOK, &unattachResp)
	if !unattachResp.OK {
		t.Fatalf("unattach response OK = false: %+v", unattachResp)
	}

	// Verify watchdog runner was removed and hub went offline.
	b.uplinkMgr.mu.Lock()
	_, stillRunning := b.uplinkMgr.runners[wsID]
	b.uplinkMgr.mu.Unlock()
	if stillRunning {
		t.Fatal("expected uplink runner for wsID to be stopped after /sessions/unattach")
	}
	waitForCondition(t, 2*time.Second, func() bool { return !h.IsOnline() })

	// Verify persisted sessions.json state.
	sf, err := store.LoadSessions(paths.SessionsPath())
	if err != nil {
		t.Fatalf("LoadSessions: %v", err)
	}
	rec, ok := sf.Sessions[wsID]
	if !ok {
		t.Fatalf("session %q missing after /sessions/unattach", wsID)
	}
	if rec.WorkerPubKey != "" {
		t.Fatalf("WorkerPubKey = %q, want empty", rec.WorkerPubKey)
	}
	if len(rec.PlaceholderHashes) != 0 {
		t.Fatalf("PlaceholderHashes = %v, want empty", rec.PlaceholderHashes)
	}
	if rec.Detached || rec.NetworkCut {
		t.Fatalf("unattach must not set tombstones: detached=%v network_cut=%v", rec.Detached, rec.NetworkCut)
	}

	// Second unattach call must be idempotent (200 OK).
	var unattachAgain StatusResponse
	doBrokerJSON(t, ipcClient, http.MethodPost, "http://broker/sessions/unattach", UnattachRequest{
		ProtoVersion: ProtoVersion,
		WSID:         wsID,
	}, http.StatusOK, &unattachAgain)
	if !unattachAgain.OK {
		t.Fatalf("idempotent unattach response OK = false: %+v", unattachAgain)
	}

	// Subsequent prepare (as on workspace restart) must still succeed as non-detached.
	var prepAgain PrepareResponse
	doBrokerJSON(t, ipcClient, http.MethodPost, "http://broker/sessions/prepare", PrepareRequest{
		ProtoVersion: ProtoVersion,
		WSID:         wsID,
		Target:       "local",
		Profile:      "work",
	}, http.StatusOK, &prepAgain)
	if prepAgain.Detached || prepAgain.NetworkCut || len(prepAgain.Hosts) == 0 {
		t.Fatalf("expected non-detached re-prepare after unattach, got %+v", prepAgain)
	}
}

type funcAuditSink func(store.AuditEntry)

func (f funcAuditSink) Record(e store.AuditEntry) { f(e) }

func waitForCondition(t *testing.T, timeout time.Duration, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("condition not met within %s", timeout)
}

func doBrokerJSON(t *testing.T, client *http.Client, method, urlStr string, reqBody any, wantStatus int, out any) {
	t.Helper()
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			t.Fatalf("marshal request: %v", err)
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, urlStr, bodyReader)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s failed: %v", method, urlStr, err)
	}
	defer resp.Body.Close()

	rawResp, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read response %s %s: %v", method, urlStr, err)
	}
	if resp.StatusCode != wantStatus {
		t.Fatalf("%s %s status = %d, want %d; body=%s", method, urlStr, resp.StatusCode, wantStatus, string(rawResp))
	}
	if out != nil {
		if err := json.Unmarshal(rawResp, out); err != nil {
			t.Fatalf("decode response %s %s: %v (body=%s)", method, urlStr, err, string(rawResp))
		}
	}
}

func newGuestMITMClient(hub *l3net.UplinkHub, rootPool *x509.CertPool) *http.Client {
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			Proxy:              nil,
			DisableCompression: true,
			DialTLSContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				host, _, err := net.SplitHostPort(addr)
				if err != nil {
					host = addr
				}
				stream, err := hub.OpenMITMStream(ctx, host, 443, nil)
				if err != nil {
					return nil, err
				}
				tlsConn := tls.Client(stream, &tls.Config{
					ServerName: host,
					RootCAs:    rootPool,
					MinVersion: tls.VersionTLS12,
				})
				if err := tlsConn.HandshakeContext(ctx); err != nil {
					_ = tlsConn.Close()
					return nil, err
				}
				return tlsConn, nil
			},
		},
	}
}

func startMultiHostTLSServer(t *testing.T, dnsNames []string, handler http.Handler) (*httptest.Server, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "mock-upstream"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IsCA:         true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)

	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
			Leaf:        cert,
		}},
	}
	srv.StartTLS()
	return srv, pool
}
