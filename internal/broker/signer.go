package broker

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/gosuda/cohotfs/internal/l3net"
	"github.com/gosuda/cohotfs/internal/policy"
	"github.com/gosuda/cohotfs/internal/proxy"
	"github.com/gosuda/cohotfs/internal/store"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

const (
	sshSigMagic            = "SSHSIG"
	sshSigVersion   uint32 = 1
	sshSigNamespace        = "git"
	sshSigHashAlgo         = "sha512"

	defaultSigningKeyCmdTimeout = 10 * time.Second
	maxSigningKeyOutputBytes    = 16 << 10
	maxCommitAuditParents       = 4
	maxCommitAuditDetailBytes   = 512
)

// CommitSignerOptions configures a CommitSigner.
type CommitSignerOptions struct {
	SSHAgentSock string
	Audit        proxy.AuditSink
	SignTimeout  time.Duration
	CmdTimeout   time.Duration
	NowFunc      func() time.Time
}

// CommitSigner validates Git commit payloads and produces OpenSSH SSHSIG v1
// armored signatures using either an exact-matched ssh-agent key or a direct
// signing_key_cmd backend.
type CommitSigner struct {
	sshAgentSock string
	audit        proxy.AuditSink
	signTimeout  time.Duration
	cmdTimeout   time.Duration
	nowFunc      func() time.Time

	signSem chan struct{}

	rpmMu      sync.Mutex
	rpmWindows map[string][]time.Time
}

// NewCommitSigner constructs a CommitSigner enforcing concurrency 1, per-profile
// RPM limits, strict commit payload validation, and hardcoded "git" namespace.
func NewCommitSigner(opts CommitSignerOptions) *CommitSigner {
	signTimeout := opts.SignTimeout
	if signTimeout <= 0 {
		signTimeout = l3net.SignRPCBrokerTimeout
	}
	cmdTimeout := opts.CmdTimeout
	if cmdTimeout <= 0 {
		cmdTimeout = defaultSigningKeyCmdTimeout
	}
	nowFn := opts.NowFunc
	if nowFn == nil {
		nowFn = time.Now
	}
	return &CommitSigner{
		sshAgentSock: opts.SSHAgentSock,
		audit:        opts.Audit,
		signTimeout:  signTimeout,
		cmdTimeout:   cmdTimeout,
		nowFunc:      nowFn,
		signSem:      make(chan struct{}, 1),
		rpmWindows:   make(map[string][]time.Time),
	}
}

// DeriveSigningPubKey derives the canonical OpenSSH authorized-key public key
// string for gitCfg (used in boot.json and user.signingkey). Returns empty
// string and nil error when gitCfg.SignCommits is false.
func DeriveSigningPubKey(ctx context.Context, gitCfg policy.GitConfig) (string, error) {
	return deriveSigningPubKeyWithTimeout(ctx, gitCfg, defaultSigningKeyCmdTimeout)
}

// DeriveSigningPubKey derives the canonical OpenSSH public key using s's
// configured command timeout.
func (s *CommitSigner) DeriveSigningPubKey(ctx context.Context, gitCfg policy.GitConfig) (string, error) {
	timeout := defaultSigningKeyCmdTimeout
	if s != nil && s.cmdTimeout > 0 {
		timeout = s.cmdTimeout
	}
	return deriveSigningPubKeyWithTimeout(ctx, gitCfg, timeout)
}

func deriveSigningPubKeyWithTimeout(ctx context.Context, gitCfg policy.GitConfig, cmdTimeout time.Duration) (string, error) {
	if !gitCfg.SignCommits {
		return "", nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	if pubStr := strings.TrimSpace(gitCfg.SSHAgentPubKey); pubStr != "" {
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(pubStr))
		if err != nil {
			return "", errors.New("broker: invalid ssh_agent_pubkey format")
		}
		return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))), nil
	}

	if len(gitCfg.SigningKeyCmd) > 0 {
		signer, err := loadSigningKeyFromCmd(ctx, gitCfg.SigningKeyCmd, cmdTimeout)
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))), nil
	}

	return "", errors.New("broker: sign_commits enabled without ssh_agent_pubkey or signing_key_cmd")
}

// Sign validates payload against prof.Git, enforces per-profile sign_rpm and
// broker-wide concurrency 1 with a 60-second timeout, constructs the OpenSSH
// SSHSIG preamble with hardcoded namespace "git", signs it, and returns the
// armored SSH SIGNATURE block.
func (s *CommitSigner) Sign(ctx context.Context, wsID, profileName string, prof policy.Profile, payload []byte) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if !prof.Git.SignCommits {
		s.recordAudit(wsID, profileName, "deny", "sign_commits_disabled")
		return "", errors.New("broker: commit signing is disabled for profile")
	}

	now := s.nowFunc()
	info, err := policy.ValidateCommitPayload(payload, prof.Git.Name, prof.Git.Email, now)
	if err != nil {
		s.recordAudit(wsID, profileName, "deny", "invalid_commit_payload")
		return "", fmt.Errorf("broker: invalid commit payload: %w", err)
	}

	rpmLimit := prof.Git.SignRPM
	if rpmLimit <= 0 {
		rpmLimit = policy.DefaultSignRPM
	}
	if !s.allowRPM(profileName, rpmLimit, now) {
		s.recordAudit(wsID, profileName, "deny", "sign_rpm_exceeded")
		return "", errors.New("broker: commit signing rate limit exceeded")
	}

	signCtx, cancel := context.WithTimeout(ctx, s.signTimeout)
	defer cancel()

	select {
	case s.signSem <- struct{}{}:
		defer func() { <-s.signSem }()
	case <-signCtx.Done():
		s.recordAudit(wsID, profileName, "deny", "sign_lock_timeout")
		return "", errors.New("broker: commit signing timed out")
	}

	preamble := buildSSHSigPreamble(sshSigNamespace, payload)

	var (
		pub ssh.PublicKey
		sig *ssh.Signature
	)
	if pubStr := strings.TrimSpace(prof.Git.SSHAgentPubKey); pubStr != "" {
		pub, sig, err = s.signViaSSHAgent(signCtx, pubStr, preamble)
	} else if len(prof.Git.SigningKeyCmd) > 0 {
		pub, sig, err = s.signViaKeyCmd(signCtx, prof.Git.SigningKeyCmd, preamble)
	} else {
		err = errors.New("broker: no signing key backend configured")
	}
	if err != nil {
		s.recordAudit(wsID, profileName, "deny", "signing_backend_failed")
		return "", err
	}

	armor := encodeSSHSigArmor(pub, sshSigNamespace, sig)
	s.recordAudit(wsID, profileName, "allow", formatCommitSignAuditDetail(info.TreeOID, info.ParentOIDs))
	return armor, nil
}

func (s *CommitSigner) allowRPM(profileName string, limit int, now time.Time) bool {
	cutoff := now.Add(-time.Minute)

	s.rpmMu.Lock()
	defer s.rpmMu.Unlock()

	win := s.rpmWindows[profileName]
	idx := 0
	for idx < len(win) && !win[idx].After(cutoff) {
		idx++
	}
	if idx > 0 {
		win = append(win[:0], win[idx:]...)
	}
	if len(win) >= limit {
		s.rpmWindows[profileName] = win
		return false
	}
	s.rpmWindows[profileName] = append(win, now)
	return true
}

func (s *CommitSigner) signViaSSHAgent(ctx context.Context, authorizedPubKey string, preamble []byte) (ssh.PublicKey, *ssh.Signature, error) {
	wantPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(authorizedPubKey))
	if err != nil {
		return nil, nil, errors.New("broker: invalid ssh_agent_pubkey")
	}
	wantBlob := wantPub.Marshal()

	conn, err := dialSSHAgent(ctx, s.sshAgentSock)
	if err != nil {
		return nil, nil, err
	}
	defer conn.Close()

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.SetDeadline(time.Now())
			_ = conn.Close()
		case <-done:
		}
	}()
	defer close(done)

	client := agent.NewClient(conn)
	signers, err := client.Signers()
	if err != nil {
		return nil, nil, errors.New("broker: failed to list ssh-agent signers")
	}

	var matched ssh.Signer
	for _, candidate := range signers {
		if candidate == nil || candidate.PublicKey() == nil {
			continue
		}
		if bytes.Equal(candidate.PublicKey().Marshal(), wantBlob) {
			matched = candidate
			break
		}
	}
	if matched == nil {
		return nil, nil, errors.New("broker: configured ssh_agent_pubkey not present in ssh-agent")
	}

	sig, err := signWithSSHSigner(matched, preamble)
	if err != nil {
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return nil, nil, errors.New("broker: ssh-agent signing timed out")
		}
		return nil, nil, errors.New("broker: ssh-agent signing failed")
	}

	return matched.PublicKey(), sig, nil
}

func (s *CommitSigner) signViaKeyCmd(ctx context.Context, cmdArgs []string, preamble []byte) (ssh.PublicKey, *ssh.Signature, error) {
	signer, err := loadSigningKeyFromCmd(ctx, cmdArgs, s.cmdTimeout)
	if err != nil {
		return nil, nil, err
	}
	sig, err := signWithSSHSigner(signer, preamble)
	if err != nil {
		return nil, nil, errors.New("broker: signing_key_cmd signing failed")
	}
	return signer.PublicKey(), sig, nil
}

func loadSigningKeyFromCmd(ctx context.Context, cmdArgs []string, timeout time.Duration) (ssh.Signer, error) {
	if len(cmdArgs) == 0 || strings.TrimSpace(cmdArgs[0]) == "" {
		return nil, errors.New("broker: empty signing_key_cmd")
	}
	if timeout <= 0 {
		timeout = defaultSigningKeyCmdTimeout
	}
	cmdCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Execute signing_key_cmd directly without any shell, isolated in its own
	// process group so timeouts terminate grandchildren holding stdout.
	cmd := exec.CommandContext(cmdCtx, cmdArgs[0], cmdArgs[1:]...)
	configureIsolatedCmd(cmd)
	cmd.Stdin = nil
	cmd.Stderr = io.Discard

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, errors.New("broker: failed to attach signing_key_cmd stdout")
	}
	if err := cmd.Start(); err != nil {
		return nil, errors.New("broker: failed to start signing_key_cmd")
	}

	raw, readErr := io.ReadAll(io.LimitReader(stdout, maxSigningKeyOutputBytes+1))
	defer zeroBytes(raw)

	if len(raw) > maxSigningKeyOutputBytes {
		cancel()
		_ = stdout.Close()
		_ = cmd.Wait()
		return nil, errors.New("broker: signing_key_cmd output exceeded 16 KiB limit")
	}
	waitErr := cmd.Wait()
	if readErr != nil {
		return nil, errors.New("broker: failed to read signing_key_cmd output")
	}
	if waitErr != nil {
		if errors.Is(cmdCtx.Err(), context.DeadlineExceeded) {
			return nil, errors.New("broker: signing_key_cmd timed out")
		}
		return nil, errors.New("broker: signing_key_cmd failed")
	}

	signer, err := ssh.ParsePrivateKey(raw)
	if err != nil {
		return nil, errors.New("broker: failed to parse private key from signing_key_cmd")
	}
	return signer, nil
}

func signWithSSHSigner(signer ssh.Signer, preamble []byte) (*ssh.Signature, error) {
	keyType := signer.PublicKey().Type()
	if keyType == ssh.KeyAlgoRSA || keyType == ssh.CertAlgoRSAv01 {
		algSigner, ok := signer.(ssh.AlgorithmSigner)
		if !ok {
			return nil, errors.New("broker: RSA signer does not support rsa-sha2-512")
		}
		return algSigner.SignWithAlgorithm(rand.Reader, preamble, ssh.KeyAlgoRSASHA512)
	}
	return signer.Sign(rand.Reader, preamble)
}

func buildSSHSigPreamble(namespace string, payload []byte) []byte {
	digest := sha512.Sum512(payload)
	var buf bytes.Buffer
	buf.Grow(len(sshSigMagic) + 4 + len(namespace) + 4 + 4 + len(sshSigHashAlgo) + 4 + len(digest))
	buf.WriteString(sshSigMagic)
	writeSSHString(&buf, []byte(namespace))
	writeSSHString(&buf, nil)
	writeSSHString(&buf, []byte(sshSigHashAlgo))
	writeSSHString(&buf, digest[:])
	return buf.Bytes()
}

func encodeSSHSigArmor(pub ssh.PublicKey, namespace string, sig *ssh.Signature) string {
	pubWire := pub.Marshal()
	sigWire := ssh.Marshal(*sig)

	var blob bytes.Buffer
	blob.Grow(len(sshSigMagic) + 4 + 4 + len(pubWire) + 4 + len(namespace) + 4 + 4 + len(sshSigHashAlgo) + 4 + len(sigWire))
	blob.WriteString(sshSigMagic)
	var ver [4]byte
	binary.BigEndian.PutUint32(ver[:], sshSigVersion)
	blob.Write(ver[:])
	writeSSHString(&blob, pubWire)
	writeSSHString(&blob, []byte(namespace))
	writeSSHString(&blob, nil)
	writeSSHString(&blob, []byte(sshSigHashAlgo))
	writeSSHString(&blob, sigWire)

	return string(pem.EncodeToMemory(&pem.Block{
		Type:  "SSH SIGNATURE",
		Bytes: blob.Bytes(),
	}))
}

func writeSSHString(buf *bytes.Buffer, b []byte) {
	var lenBE [4]byte
	binary.BigEndian.PutUint32(lenBE[:], uint32(len(b)))
	buf.Write(lenBE[:])
	if len(b) > 0 {
		buf.Write(b)
	}
}

func formatCommitSignAuditDetail(treeOID string, parentOIDs []string) string {
	var parentsSummary string
	if len(parentOIDs) > maxCommitAuditParents {
		parentsSummary = fmt.Sprintf("%s (+%d more)", strings.Join(parentOIDs[:maxCommitAuditParents], ","), len(parentOIDs)-maxCommitAuditParents)
	} else {
		parentsSummary = strings.Join(parentOIDs, ",")
	}
	detail := fmt.Sprintf("tree=%s parents=%s", treeOID, parentsSummary)
	if len(detail) > maxCommitAuditDetailBytes {
		detail = detail[:maxCommitAuditDetailBytes]
	}
	return detail
}

func (s *CommitSigner) recordAudit(wsID, profileName, decision, detail string) {
	if s == nil || s.audit == nil {
		return
	}
	s.audit.Record(store.AuditEntry{
		TS:       s.nowFunc().UTC().Format(time.RFC3339Nano),
		WSID:     wsID,
		Event:    "commit_sign",
		Profile:  profileName,
		Decision: decision,
		Detail:   detail,
	})
}
