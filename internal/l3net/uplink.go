package l3net

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gosuda/cohotfs/internal/store"
	"github.com/hashicorp/yamux"
)

const (
	// UplinkProtoVersion is the wire protocol version for the uplink handshake.
	UplinkProtoVersion = 1

	// UplinkMaxFrameBytes caps handshake JSON messages and stream preambles.
	UplinkMaxFrameBytes = 4096

	// UplinkHandshakeTimeout bounds the entire 3-step Ed25519 mutual handshake.
	UplinkHandshakeTimeout = 10 * time.Second

	// UplinkPreambleTimeout bounds reading or writing a stream preamble and
	// sign payload transfer.
	UplinkPreambleTimeout = 5 * time.Second

	// StreamTypeMITMTLS identifies a bidirectional MITM TLS relay stream.
	StreamTypeMITMTLS byte = 0x01

	// StreamTypeSignRPC identifies a commit-signing RPC stream.
	StreamTypeSignRPC byte = 0x02

	// StreamTypeAuditEvent identifies a best-effort one-way audit event stream.
	StreamTypeAuditEvent byte = 0x03

	// MaxSignPayloadBytes is the maximum raw Git commit payload size (64 KiB).
	MaxSignPayloadBytes = 65536

	// MaxSignReqFrameBytes is the maximum length-prefixed guest Sign RPC JSON frame (96 KiB).
	MaxSignReqFrameBytes = 96 << 10

	// MaxSignRespFrameBytes is the maximum length-prefixed Sign RPC JSON response frame (16 KiB).
	MaxSignRespFrameBytes = 16 << 10

	// SignRPCBrokerTimeout bounds waiting for broker signing (e.g. hardware key touch).
	SignRPCBrokerTimeout = 60 * time.Second

	// HoldQueueMaxSlots is the maximum number of concurrent 0x01 MITM connections held
	// while the broker uplink is temporarily offline.
	HoldQueueMaxSlots = 64

	// HoldQueueMaxWait is the maximum duration a 0x01 MITM connection waits in the Hold Queue.
	HoldQueueMaxWait = 15 * time.Second

	// AuditEventRatePerMin is the per-event-type rate limit for 0x03 audit notifications.
	AuditEventRatePerMin = 10

	uplinkDomainBroker = "cohotfs-uplink-v1:broker"
	uplinkDomainWorker = "cohotfs-uplink-v1:worker"
	uplinkNonceBytes   = 32
	maxAuditEventTypes = 64
)

var (
	// ErrUplinkDetached is returned when an operation is attempted on a detached UplinkHub.
	ErrUplinkDetached = errors.New("l3net: uplink is detached")

	// ErrHoldQueueFull is returned when the 64-slot MITM Hold Queue is saturated.
	ErrHoldQueueFull = errors.New("l3net: uplink hold queue is full")

	// ErrHoldQueueTimeout is returned when a held MITM stream times out waiting for the broker.
	ErrHoldQueueTimeout = errors.New("l3net: uplink hold queue wait timed out")

	// ErrUplinkOffline is returned when the broker uplink is not currently connected.
	ErrUplinkOffline = errors.New("l3net: uplink is offline")

	// ErrFrameTooLarge is returned when a length-prefixed frame exceeds its configured cap.
	ErrFrameTooLarge = errors.New("l3net: frame exceeds maximum allowed size")
)

// MITMTLSHeader is the JSON metadata header for stream type 0x01.
type MITMTLSHeader struct {
	TargetHost string `json:"target_host"`
	TargetPort int    `json:"target_port"`
}

// SignRPCHeader is the JSON metadata header for stream type 0x02.
type SignRPCHeader struct {
	Op         string `json:"op"`
	PayloadLen int    `json:"payload_len"`
}

// SignRPCResponse is the JSON response returned by the broker for commit signing.
type SignRPCResponse struct {
	OK        bool   `json:"ok"`
	Signature string `json:"signature,omitempty"`
	Error     string `json:"error,omitempty"`
}

// AuditEventHeader is the JSON metadata header for stream type 0x03.
type AuditEventHeader struct {
	Event           string `json:"event"`
	Host            string `json:"host,omitempty"`
	Method          string `json:"method,omitempty"`
	Path            string `json:"path,omitempty"`
	Detail          string `json:"detail,omitempty"`
	SuppressedCount int    `json:"suppressed_count,omitempty"`
}

type uplinkWorkerHello struct {
	ProtoVersion int    `json:"proto_version"`
	WSID         string `json:"ws_id"`
	Gen          uint64 `json:"gen"`
	NonceW       string `json:"nonce_w"`
}

type uplinkBrokerChallenge struct {
	ProtoVersion int    `json:"proto_version"`
	NonceB       string `json:"nonce_b"`
	BrokerSig    string `json:"broker_sig"`
}

type uplinkWorkerAuth struct {
	WorkerSig string `json:"worker_sig"`
}

// FormatEd25519PubKey encodes an Ed25519 public key in the canonical
// "ed25519:<base64>" representation.
func FormatEd25519PubKey(pub ed25519.PublicKey) string {
	return "ed25519:" + base64.StdEncoding.EncodeToString(pub)
}

// ParseEd25519PubKey parses a canonical "ed25519:<base64>" public key string.
func ParseEd25519PubKey(s string) (ed25519.PublicKey, error) {
	rest, ok := strings.CutPrefix(s, "ed25519:")
	if !ok || rest == "" {
		return nil, errors.New("l3net: invalid ed25519 public key prefix")
	}
	raw, err := base64.StdEncoding.DecodeString(rest)
	if err != nil {
		return nil, fmt.Errorf("l3net: decode ed25519 public key: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("l3net: invalid ed25519 public key length %d", len(raw))
	}
	if base64.StdEncoding.EncodeToString(raw) != rest {
		return nil, errors.New("l3net: non-canonical base64 in ed25519 public key")
	}
	return ed25519.PublicKey(raw), nil
}

func buildBrokerTranscript(wsID string, gen uint64, nonceW []byte) []byte {
	var buf bytes.Buffer
	buf.Grow(len(uplinkDomainBroker) + len(wsID) + 8 + len(nonceW))
	buf.WriteString(uplinkDomainBroker)
	buf.WriteString(wsID)
	var genBE [8]byte
	binary.BigEndian.PutUint64(genBE[:], gen)
	buf.Write(genBE[:])
	buf.Write(nonceW)
	return buf.Bytes()
}

func buildWorkerTranscript(wsID string, gen uint64, nonceW, nonceB []byte) []byte {
	var buf bytes.Buffer
	buf.Grow(len(uplinkDomainWorker) + len(wsID) + 8 + len(nonceW) + len(nonceB))
	buf.WriteString(uplinkDomainWorker)
	buf.WriteString(wsID)
	var genBE [8]byte
	binary.BigEndian.PutUint64(genBE[:], gen)
	buf.Write(genBE[:])
	buf.Write(nonceW)
	buf.Write(nonceB)
	return buf.Bytes()
}

func writeFull(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func writeUplinkJSON2(w io.Writer, v any) error {
	payload, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("l3net: marshal uplink frame: %w", err)
	}
	if len(payload) == 0 || len(payload) > UplinkMaxFrameBytes {
		return fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, len(payload), UplinkMaxFrameBytes)
	}
	frame := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(payload)))
	copy(frame[2:], payload)
	return writeFull(w, frame)
}

func readUplinkJSON2(r io.Reader, dst any) error {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n == 0 || n > UplinkMaxFrameBytes {
		return fmt.Errorf("%w: %d", ErrFrameTooLarge, n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(buf))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("l3net: decode uplink JSON: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return errors.New("l3net: trailing data in uplink JSON frame")
	}
	return nil
}

func decodeExactBase64(s string, wantLen int) ([]byte, error) {
	if strings.ContainsAny(s, "\r\n") {
		return nil, errors.New("non-canonical whitespace in base64")
	}
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	if len(raw) != wantLen {
		return nil, fmt.Errorf("unexpected decoded length %d (want %d)", len(raw), wantLen)
	}
	if base64.StdEncoding.EncodeToString(raw) != s {
		return nil, errors.New("non-canonical base64 encoding")
	}
	return raw, nil
}

// WorkerUplinkHandshake executes the worker side of the 3-step mutual Ed25519
// challenge-response handshake over conn within UplinkHandshakeTimeout.
func WorkerUplinkHandshake(conn net.Conn, wsID string, gen uint64, brokerPub ed25519.PublicKey, workerPriv ed25519.PrivateKey) error {
	if err := store.ValidateWSID(wsID); err != nil {
		return fmt.Errorf("l3net: invalid ws_id: %w", err)
	}
	if len(brokerPub) != ed25519.PublicKeySize {
		return errors.New("l3net: invalid broker public key")
	}
	if len(workerPriv) != ed25519.PrivateKeySize {
		return errors.New("l3net: invalid worker private key")
	}

	if err := conn.SetDeadline(time.Now().Add(UplinkHandshakeTimeout)); err != nil {
		return fmt.Errorf("l3net: set handshake deadline: %w", err)
	}
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	nonceW := make([]byte, uplinkNonceBytes)
	if _, err := io.ReadFull(rand.Reader, nonceW); err != nil {
		return fmt.Errorf("l3net: generate worker nonce: %w", err)
	}

	// Step 1: Worker -> Broker.
	hello := uplinkWorkerHello{
		ProtoVersion: UplinkProtoVersion,
		WSID:         wsID,
		Gen:          gen,
		NonceW:       base64.StdEncoding.EncodeToString(nonceW),
	}
	if err := writeUplinkJSON2(conn, hello); err != nil {
		return fmt.Errorf("l3net: write worker hello: %w", err)
	}

	// Step 2: Broker -> Worker.
	var challenge uplinkBrokerChallenge
	if err := readUplinkJSON2(conn, &challenge); err != nil {
		return fmt.Errorf("l3net: read broker challenge: %w", err)
	}
	if challenge.ProtoVersion != UplinkProtoVersion {
		return fmt.Errorf("l3net: unsupported uplink proto_version %d", challenge.ProtoVersion)
	}
	nonceB, err := decodeExactBase64(challenge.NonceB, uplinkNonceBytes)
	if err != nil {
		return fmt.Errorf("l3net: invalid broker nonce: %w", err)
	}
	brokerSig, err := decodeExactBase64(challenge.BrokerSig, ed25519.SignatureSize)
	if err != nil {
		return fmt.Errorf("l3net: invalid broker signature encoding: %w", err)
	}

	brokerTranscript := buildBrokerTranscript(wsID, gen, nonceW)
	if !ed25519.Verify(brokerPub, brokerTranscript, brokerSig) {
		return errors.New("l3net: broker signature verification failed")
	}

	// Step 3: Worker -> Broker.
	workerTranscript := buildWorkerTranscript(wsID, gen, nonceW, nonceB)
	workerSig := ed25519.Sign(workerPriv, workerTranscript)
	auth := uplinkWorkerAuth{
		WorkerSig: base64.StdEncoding.EncodeToString(workerSig),
	}
	if err := writeUplinkJSON2(conn, auth); err != nil {
		return fmt.Errorf("l3net: write worker auth: %w", err)
	}

	return nil
}

// BrokerUplinkHandshake executes the broker side of the 3-step mutual Ed25519
// challenge-response handshake over conn and returns the authenticated worker
// generation number.
func BrokerUplinkHandshake(conn net.Conn, expectedWSID string, expectedWorkerPub ed25519.PublicKey, brokerPriv ed25519.PrivateKey) (uint64, error) {
	if err := store.ValidateWSID(expectedWSID); err != nil {
		return 0, fmt.Errorf("l3net: invalid expected ws_id: %w", err)
	}
	if len(expectedWorkerPub) != ed25519.PublicKeySize {
		return 0, errors.New("l3net: invalid expected worker public key")
	}
	if len(brokerPriv) != ed25519.PrivateKeySize {
		return 0, errors.New("l3net: invalid broker private key")
	}

	if err := conn.SetDeadline(time.Now().Add(UplinkHandshakeTimeout)); err != nil {
		return 0, fmt.Errorf("l3net: set handshake deadline: %w", err)
	}
	defer func() { _ = conn.SetDeadline(time.Time{}) }()

	// Step 1: Worker -> Broker.
	var hello uplinkWorkerHello
	if err := readUplinkJSON2(conn, &hello); err != nil {
		return 0, fmt.Errorf("l3net: read worker hello: %w", err)
	}
	if hello.ProtoVersion != UplinkProtoVersion {
		return 0, fmt.Errorf("l3net: unsupported uplink proto_version %d", hello.ProtoVersion)
	}
	if err := store.ValidateWSID(hello.WSID); err != nil {
		return 0, fmt.Errorf("l3net: invalid worker ws_id: %w", err)
	}
	if hello.WSID != expectedWSID {
		return 0, fmt.Errorf("l3net: ws_id mismatch: got %q, want %q", hello.WSID, expectedWSID)
	}
	if hello.Gen == 0 {
		return 0, errors.New("l3net: worker generation must be positive")
	}
	nonceW, err := decodeExactBase64(hello.NonceW, uplinkNonceBytes)
	if err != nil {
		return 0, fmt.Errorf("l3net: invalid worker nonce: %w", err)
	}

	// Step 2: Broker -> Worker.
	nonceB := make([]byte, uplinkNonceBytes)
	if _, err := io.ReadFull(rand.Reader, nonceB); err != nil {
		return 0, fmt.Errorf("l3net: generate broker nonce: %w", err)
	}
	brokerTranscript := buildBrokerTranscript(hello.WSID, hello.Gen, nonceW)
	brokerSig := ed25519.Sign(brokerPriv, brokerTranscript)

	challenge := uplinkBrokerChallenge{
		ProtoVersion: UplinkProtoVersion,
		NonceB:       base64.StdEncoding.EncodeToString(nonceB),
		BrokerSig:    base64.StdEncoding.EncodeToString(brokerSig),
	}
	if err := writeUplinkJSON2(conn, challenge); err != nil {
		return 0, fmt.Errorf("l3net: write broker challenge: %w", err)
	}

	// Step 3: Worker -> Broker.
	var auth uplinkWorkerAuth
	if err := readUplinkJSON2(conn, &auth); err != nil {
		return 0, fmt.Errorf("l3net: read worker auth: %w", err)
	}
	workerSig, err := decodeExactBase64(auth.WorkerSig, ed25519.SignatureSize)
	if err != nil {
		return 0, fmt.Errorf("l3net: invalid worker signature encoding: %w", err)
	}

	workerTranscript := buildWorkerTranscript(hello.WSID, hello.Gen, nonceW, nonceB)
	if !ed25519.Verify(expectedWorkerPub, workerTranscript, workerSig) {
		return 0, errors.New("l3net: worker signature verification failed")
	}

	return hello.Gen, nil
}

func uplinkYamuxConfig() *yamux.Config {
	cfg := yamux.DefaultConfig()
	cfg.LogOutput = io.Discard
	cfg.EnableKeepAlive = true
	cfg.KeepAliveInterval = 10 * time.Second
	cfg.ConnectionWriteTimeout = 10 * time.Second
	cfg.StreamOpenTimeout = 15 * time.Second
	cfg.StreamCloseTimeout = 1 * time.Minute
	cfg.MaxStreamWindowSize = 256 << 10
	return cfg
}

// OpenUplinkYamuxClient initializes the worker-side yamux client session.
func OpenUplinkYamuxClient(conn net.Conn) (*yamux.Session, error) {
	return yamux.Client(conn, uplinkYamuxConfig())
}

// OpenUplinkYamuxServer initializes the broker-side yamux server session.
func OpenUplinkYamuxServer(conn net.Conn) (*yamux.Session, error) {
	return yamux.Server(conn, uplinkYamuxConfig())
}

// WriteStreamPreamble writes a 1-byte stream type, 2-byte big-endian length
// (<= 4096), and JSON metadata header.
func WriteStreamPreamble(w io.Writer, streamType byte, meta any) error {
	var raw []byte
	var err error
	if meta == nil {
		raw = []byte("{}")
	} else {
		raw, err = json.Marshal(meta)
		if err != nil {
			return fmt.Errorf("l3net: marshal stream preamble: %w", err)
		}
	}
	if len(raw) == 0 || len(raw) > UplinkMaxFrameBytes {
		return fmt.Errorf("%w: preamble %d > %d", ErrFrameTooLarge, len(raw), UplinkMaxFrameBytes)
	}
	frame := make([]byte, 3+len(raw))
	frame[0] = streamType
	binary.BigEndian.PutUint16(frame[1:3], uint16(len(raw)))
	copy(frame[3:], raw)
	return writeFull(w, frame)
}

// ReadStreamPreamble reads a 1-byte stream type, 2-byte big-endian length
// (<= 4096), and raw JSON metadata bytes from conn within UplinkPreambleTimeout.
func ReadStreamPreamble(conn net.Conn) (byte, []byte, error) {
	if err := conn.SetReadDeadline(time.Now().Add(UplinkPreambleTimeout)); err != nil {
		return 0, nil, fmt.Errorf("l3net: set preamble read deadline: %w", err)
	}
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	var hdr [3]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return 0, nil, err
	}
	streamType := hdr[0]
	metaLen := int(binary.BigEndian.Uint16(hdr[1:3]))
	if metaLen == 0 || metaLen > UplinkMaxFrameBytes {
		return 0, nil, fmt.Errorf("%w: preamble %d", ErrFrameTooLarge, metaLen)
	}
	buf := make([]byte, metaLen)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return 0, nil, err
	}
	return streamType, buf, nil
}

// WriteLengthPrefixed4 writes a 4-byte big-endian length prefix followed by payload.
func WriteLengthPrefixed4(w io.Writer, payload []byte, maxBytes int) error {
	if maxBytes < 0 || (maxBytes > 0 && len(payload) > maxBytes) || uint64(len(payload)) > math.MaxUint32 {
		return fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, len(payload), maxBytes)
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
	if err := writeFull(w, hdr[:]); err != nil {
		return err
	}
	if len(payload) == 0 {
		return nil
	}
	return writeFull(w, payload)
}

// ReadLengthPrefixed4 reads a 4-byte big-endian length prefix, validates it
// against maxBytes BEFORE allocating, and reads the payload bytes.
func ReadLengthPrefixed4(r io.Reader, maxBytes int) ([]byte, error) {
	if maxBytes < 0 {
		return nil, fmt.Errorf("%w: negative maxBytes %d", ErrFrameTooLarge, maxBytes)
	}
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if uint64(n) > uint64(maxBytes) {
		return nil, fmt.Errorf("%w: %d > %d", ErrFrameTooLarge, n, maxBytes)
	}
	if n == 0 {
		return []byte{}, nil
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

type holdWaiter struct {
	abortOnce sync.Once
	abortFn   func()
}

func (w *holdWaiter) abort() {
	if w.abortFn != nil {
		w.abortOnce.Do(w.abortFn)
	}
}

type trackedUplinkStream struct {
	net.Conn
	hub       *UplinkHub
	abortOnce sync.Once
	abortFn   func()
	closeOnce sync.Once
}

// Read translates non-temporary timeout errors (such as yamux.ErrTimeout) to
// os.ErrDeadlineExceeded so crypto/tls does not permanently poison the stream
// on deadline aborts.
func (t *trackedUplinkStream) Read(p []byte) (int, error) {
	n, err := t.Conn.Read(p)
	if err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() && !ne.Temporary() {
			return n, os.ErrDeadlineExceeded
		}
	}
	return n, err
}

// Write translates non-temporary timeout errors to os.ErrDeadlineExceeded.
func (t *trackedUplinkStream) Write(p []byte) (int, error) {
	n, err := t.Conn.Write(p)
	if err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() && !ne.Temporary() {
			return n, os.ErrDeadlineExceeded
		}
	}
	return n, err
}

// CloseWrite signals EOF to the broker's stream reader by sending yamux FIN
// while keeping the stream tracked for Detach and keeping the server-to-guest
// read direction open until Close runs.
func (t *trackedUplinkStream) CloseWrite() error {
	return t.Conn.Close()
}

func (t *trackedUplinkStream) Close() error {
	var err error
	t.closeOnce.Do(func() {
		t.hub.untrackStream(t)
		err = t.Conn.Close()
	})
	return err
}

func (t *trackedUplinkStream) forceAbort() {
	_ = t.Conn.SetDeadline(time.Now())
	_ = t.Close()
	if t.abortFn != nil {
		t.abortOnce.Do(t.abortFn)
	}
}

type auditBucket struct {
	windowStart time.Time
	sent        int
	suppressed  int
}

// UplinkHub manages the worker side of uplink.sock including mutual Ed25519
// authentication, monotonic generation replacement, active stream tracking for
// immediate Detach teardown, the 15s / 64-slot MITM Hold Queue, serialized
// commit signing RPCs, and rate-limited 0x03 audit events.
type UplinkHub struct {
	wsID       string
	brokerPub  ed25519.PublicKey
	workerPriv ed25519.PrivateKey

	genCounter atomic.Uint64

	// Configurable for unit tests; default to HoldQueueMaxWait / HoldQueueMaxSlots.
	holdMaxWait  time.Duration
	holdMaxSlots int
	nowFunc      func() time.Time

	mu            sync.Mutex
	detached      bool
	activeGen     uint64
	session       *yamux.Session
	notifyCh      chan struct{}
	holdWaiters   map[*holdWaiter]struct{}
	activeStreams map[*trackedUplinkStream]struct{}

	signSem chan struct{}

	auditMu      sync.Mutex
	auditBuckets map[string]*auditBucket
	auditQueue   []AuditEventHeader
	auditRunning bool
}

// NewUplinkHub creates a worker-side UplinkHub for wsID.
func NewUplinkHub(wsID string, brokerPub ed25519.PublicKey, workerPriv ed25519.PrivateKey) *UplinkHub {
	pubCopy := append(ed25519.PublicKey(nil), brokerPub...)
	privCopy := append(ed25519.PrivateKey(nil), workerPriv...)
	return &UplinkHub{
		wsID:          wsID,
		brokerPub:     pubCopy,
		workerPriv:    privCopy,
		holdMaxWait:   HoldQueueMaxWait,
		holdMaxSlots:  HoldQueueMaxSlots,
		nowFunc:       time.Now,
		notifyCh:      make(chan struct{}),
		holdWaiters:   make(map[*holdWaiter]struct{}),
		activeStreams: make(map[*trackedUplinkStream]struct{}),
		signSem:       make(chan struct{}, 1),
		auditBuckets:  make(map[string]*auditBucket),
	}
}

// IsDetached reports whether Detach has been invoked.
func (h *UplinkHub) IsDetached() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.detached
}

// IsOnline reports whether a non-closed yamux session is currently active.
func (h *UplinkHub) IsOnline() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return !h.detached && h.session != nil && !h.session.IsClosed()
}

// ActiveGen returns the generation number of the currently installed session.
func (h *UplinkHub) ActiveGen() uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.activeGen
}

// AcceptConn authenticates an incoming broker connection using a monotonically
// increasing generation number, opens a yamux client session, and atomically
// replaces the active session iff connGen > activeGen.
func (h *UplinkHub) AcceptConn(conn net.Conn) error {
	if conn == nil {
		return errors.New("l3net: nil uplink connection")
	}

	h.mu.Lock()
	if h.detached {
		h.mu.Unlock()
		_ = conn.Close()
		return ErrUplinkDetached
	}
	h.mu.Unlock()

	connGen := h.genCounter.Add(1)
	if err := WorkerUplinkHandshake(conn, h.wsID, connGen, h.brokerPub, h.workerPriv); err != nil {
		_ = conn.Close()
		return err
	}

	sess, err := OpenUplinkYamuxClient(conn)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("l3net: open yamux client: %w", err)
	}

	h.mu.Lock()
	if h.detached {
		h.mu.Unlock()
		_ = sess.Close()
		return ErrUplinkDetached
	}
	if connGen <= h.activeGen {
		active := h.activeGen
		h.mu.Unlock()
		_ = sess.Close()
		return fmt.Errorf("l3net: stale uplink generation %d <= %d", connGen, active)
	}

	oldSess := h.session
	h.session = sess
	h.activeGen = connGen
	h.broadcastLocked()
	h.mu.Unlock()

	if oldSess != nil {
		_ = oldSess.Close()
	}
	return nil
}

func (h *UplinkHub) broadcastLocked() {
	close(h.notifyCh)
	h.notifyCh = make(chan struct{})
}

func (h *UplinkHub) untrackStream(ts *trackedUplinkStream) {
	h.mu.Lock()
	delete(h.activeStreams, ts)
	h.mu.Unlock()
}

func (h *UplinkHub) invalidateSession(sess *yamux.Session) {
	if sess == nil {
		return
	}
	h.mu.Lock()
	cleared := false
	if h.session == sess {
		h.session = nil
		cleared = true
	}
	h.mu.Unlock()
	if cleared {
		_ = sess.Close()
	}
}

func (h *UplinkHub) tryOpenMITMOnSession(sess *yamux.Session, targetHost string, targetPort int, abortFn func()) (*trackedUplinkStream, error) {
	stream, err := sess.OpenStream()
	if err != nil {
		h.invalidateSession(sess)
		return nil, err
	}

	_ = stream.SetWriteDeadline(time.Now().Add(UplinkPreambleTimeout))
	hdr := MITMTLSHeader{
		TargetHost: targetHost,
		TargetPort: targetPort,
	}
	if err := WriteStreamPreamble(stream, StreamTypeMITMTLS, hdr); err != nil {
		_ = stream.SetDeadline(time.Now())
		_ = stream.Close()
		h.invalidateSession(sess)
		return nil, err
	}
	_ = stream.SetWriteDeadline(time.Time{})

	ts := &trackedUplinkStream{
		Conn:    stream,
		hub:     h,
		abortFn: abortFn,
	}

	h.mu.Lock()
	if h.detached {
		h.mu.Unlock()
		_ = stream.SetDeadline(time.Now())
		_ = stream.Close()
		return nil, ErrUplinkDetached
	}
	h.activeStreams[ts] = struct{}{}
	h.mu.Unlock()

	return ts, nil
}

// OpenMITMStream opens a 0x01 MITM TLS stream to the broker. If the uplink is
// offline, the call enters the Hold Queue (at most 64 slots, 65th tail-drops
// immediately, max 15s wait). On detach, timeout, or saturation, abortFn (if
// non-nil) is called and an error is returned.
func (h *UplinkHub) OpenMITMStream(ctx context.Context, targetHost string, targetPort int, abortFn func()) (net.Conn, error) {
	w := &holdWaiter{abortFn: abortFn}
	var lastTriedGen uint64

	if err := ctx.Err(); err != nil {
		w.abort()
		return nil, err
	}

	// Fast path: check detached or immediately usable session.
	h.mu.Lock()
	if h.detached {
		h.mu.Unlock()
		w.abort()
		return nil, ErrUplinkDetached
	}
	sess := h.session
	sessGen := h.activeGen
	if sess != nil && sess.IsClosed() {
		h.session = nil
		sess = nil
	}
	h.mu.Unlock()

	if sess != nil {
		lastTriedGen = sessGen
		if ts, err := h.tryOpenMITMOnSession(sess, targetHost, targetPort, abortFn); err == nil {
			return ts, nil
		} else if errors.Is(err, ErrUplinkDetached) {
			w.abort()
			return nil, ErrUplinkDetached
		}
	}

	if err := ctx.Err(); err != nil {
		w.abort()
		return nil, err
	}

	// Slow path: enter the bounded Hold Queue. Enforce the slot cap
	// unconditionally whenever parking in holdWaiters.
	h.mu.Lock()
	if h.detached {
		h.mu.Unlock()
		w.abort()
		return nil, ErrUplinkDetached
	}
	if len(h.holdWaiters) >= h.holdMaxSlots {
		h.mu.Unlock()
		w.abort()
		return nil, ErrHoldQueueFull
	}
	h.holdWaiters[w] = struct{}{}
	notifyCh := h.notifyCh
	sess = h.session
	sessGen = h.activeGen
	if sess != nil && sess.IsClosed() {
		h.session = nil
		sess = nil
	}
	h.mu.Unlock()

	defer func() {
		h.mu.Lock()
		delete(h.holdWaiters, w)
		h.mu.Unlock()
	}()

	timer := time.NewTimer(h.holdMaxWait)
	defer timer.Stop()

	for {
		if err := ctx.Err(); err != nil {
			w.abort()
			return nil, err
		}
		select {
		case <-timer.C:
			w.abort()
			return nil, ErrHoldQueueTimeout
		default:
		}

		if sess != nil && sessGen > lastTriedGen {
			lastTriedGen = sessGen
			if ts, err := h.tryOpenMITMOnSession(sess, targetHost, targetPort, abortFn); err == nil {
				return ts, nil
			} else if errors.Is(err, ErrUplinkDetached) {
				w.abort()
				return nil, ErrUplinkDetached
			}

			// Re-check context, hold timer, and whether a newer generation arrived.
			if err := ctx.Err(); err != nil {
				w.abort()
				return nil, err
			}
			select {
			case <-timer.C:
				w.abort()
				return nil, ErrHoldQueueTimeout
			default:
			}

			h.mu.Lock()
			if h.detached {
				h.mu.Unlock()
				w.abort()
				return nil, ErrUplinkDetached
			}
			notifyCh = h.notifyCh
			sess = h.session
			sessGen = h.activeGen
			if sess != nil && sess.IsClosed() {
				h.session = nil
				sess = nil
			}
			h.mu.Unlock()
			if sess != nil && sessGen > lastTriedGen {
				continue
			}
		}

		select {
		case <-ctx.Done():
			w.abort()
			return nil, ctx.Err()
		case <-timer.C:
			w.abort()
			return nil, ErrHoldQueueTimeout
		case <-notifyCh:
			h.mu.Lock()
			if h.detached {
				h.mu.Unlock()
				w.abort()
				return nil, ErrUplinkDetached
			}
			notifyCh = h.notifyCh
			sess = h.session
			sessGen = h.activeGen
			if sess != nil && sess.IsClosed() {
				h.session = nil
				sess = nil
			}
			h.mu.Unlock()
		}
	}
}

// SignCommit sends a raw Git commit payload to the broker over stream type 0x02.
// It NEVER enters the Hold Queue, enforces concurrency 1, and returns
// SignRPCResponse{OK: false, Error: "broker_offline"} when detached or offline.
func (h *UplinkHub) SignCommit(ctx context.Context, payload []byte) (SignRPCResponse, error) {
	if len(payload) == 0 || len(payload) > MaxSignPayloadBytes {
		return SignRPCResponse{OK: false, Error: "invalid_payload"}, fmt.Errorf("l3net: invalid sign payload size %d", len(payload))
	}

	// Enforce concurrency 1 without queuing.
	select {
	case h.signSem <- struct{}{}:
		defer func() { <-h.signSem }()
	default:
		return SignRPCResponse{OK: false, Error: "busy"}, nil
	}

	h.mu.Lock()
	if h.detached || h.session == nil || h.session.IsClosed() {
		h.mu.Unlock()
		return SignRPCResponse{OK: false, Error: "broker_offline"}, nil
	}
	sess := h.session
	h.mu.Unlock()

	stream, err := sess.OpenStream()
	if err != nil {
		h.mu.Lock()
		if h.session == sess {
			h.session = nil
		}
		h.mu.Unlock()
		return SignRPCResponse{OK: false, Error: "broker_offline"}, nil
	}

	ts := &trackedUplinkStream{
		Conn: stream,
		hub:  h,
	}

	h.mu.Lock()
	if h.detached {
		h.mu.Unlock()
		_ = stream.SetDeadline(time.Now())
		_ = stream.Close()
		return SignRPCResponse{OK: false, Error: "broker_offline"}, nil
	}
	h.activeStreams[ts] = struct{}{}
	h.mu.Unlock()
	defer ts.Close()

	// Cancel stream if caller ctx finishes while waiting on broker touch.
	doneWatch := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = ts.SetDeadline(time.Now())
			_ = ts.Close()
		case <-doneWatch:
		}
	}()
	defer close(doneWatch)

	// Send 0x02 preamble + raw commit payload within UplinkPreambleTimeout.
	_ = ts.SetWriteDeadline(time.Now().Add(UplinkPreambleTimeout))
	hdr := SignRPCHeader{
		Op:         "sign",
		PayloadLen: len(payload),
	}
	if err := WriteStreamPreamble(ts, StreamTypeSignRPC, hdr); err != nil {
		return SignRPCResponse{OK: false, Error: "broker_offline"}, nil
	}
	if err := writeFull(ts, payload); err != nil {
		return SignRPCResponse{OK: false, Error: "broker_offline"}, nil
	}
	_ = ts.SetWriteDeadline(time.Time{})

	// Read 4-byte length-prefixed JSON response within SignRPCBrokerTimeout.
	readDeadline := time.Now().Add(SignRPCBrokerTimeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(readDeadline) {
		readDeadline = ctxDeadline
	}
	_ = ts.SetReadDeadline(readDeadline)
	respBytes, err := ReadLengthPrefixed4(ts, MaxSignRespFrameBytes)
	if err != nil {
		if h.IsDetached() {
			return SignRPCResponse{OK: false, Error: "broker_offline"}, nil
		}
		if ctx.Err() != nil {
			return SignRPCResponse{OK: false, Error: "timeout"}, ctx.Err()
		}
		return SignRPCResponse{OK: false, Error: "broker_offline"}, nil
	}

	var resp SignRPCResponse
	if err := json.Unmarshal(respBytes, &resp); err != nil {
		return SignRPCResponse{OK: false, Error: "invalid_broker_response"}, fmt.Errorf("l3net: decode sign response: %w", err)
	}
	return resp, nil
}

// SendAuditEvent sends a best-effort non-blocking 0x03 audit notification to
// the broker. It NEVER enters the Hold Queue and applies a per-event 10/min
// rate limit with suppressed_count aggregation.
func (h *UplinkHub) SendAuditEvent(ev AuditEventHeader) {
	if ev.Event == "" {
		return
	}

	h.mu.Lock()
	if h.detached || h.session == nil || h.session.IsClosed() {
		h.mu.Unlock()
		return
	}
	h.mu.Unlock()

	now := h.nowFunc()
	h.auditMu.Lock()
	b, ok := h.auditBuckets[ev.Event]
	if !ok {
		if len(h.auditBuckets) >= maxAuditEventTypes {
			h.auditMu.Unlock()
			return
		}
		b = &auditBucket{windowStart: now}
		h.auditBuckets[ev.Event] = b
	}
	if now.Sub(b.windowStart) >= time.Minute {
		b.windowStart = now
		b.sent = 0
	}
	const maxAuditQueueLen = 32
	if len(h.auditQueue) >= maxAuditQueueLen {
		b.suppressed++
		h.auditMu.Unlock()
		return
	}
	if b.sent >= AuditEventRatePerMin {
		b.suppressed++
		h.auditMu.Unlock()
		return
	}
	b.sent++
	ev.SuppressedCount += b.suppressed
	b.suppressed = 0
	h.auditQueue = append(h.auditQueue, ev)
	startWorker := !h.auditRunning
	if startWorker {
		h.auditRunning = true
	}
	h.auditMu.Unlock()

	if startWorker {
		go h.drainAuditQueue()
	}
}

func (h *UplinkHub) drainAuditQueue() {
	for {
		h.auditMu.Lock()
		if len(h.auditQueue) == 0 {
			h.auditRunning = false
			h.auditMu.Unlock()
			return
		}
		ev := h.auditQueue[0]
		copy(h.auditQueue, h.auditQueue[1:])
		h.auditQueue = h.auditQueue[:len(h.auditQueue)-1]
		h.auditMu.Unlock()

		h.mu.Lock()
		if h.detached || h.session == nil || h.session.IsClosed() {
			h.mu.Unlock()
			continue
		}
		sess := h.session
		h.mu.Unlock()

		stream, err := sess.OpenStream()
		if err != nil {
			continue
		}
		_ = stream.SetWriteDeadline(time.Now().Add(UplinkPreambleTimeout))
		_ = WriteStreamPreamble(stream, StreamTypeAuditEvent, ev)
		_ = stream.Close()
	}
}

// Detach irreversibly detaches the UplinkHub, immediately waking and failing
// all Hold Queue waiters, closing the active yamux session, and aborting all
// tracked 0x01 and 0x02 streams.
func (h *UplinkHub) Detach() {
	h.mu.Lock()
	h.detached = true
	sess := h.session
	h.session = nil

	waiters := make([]*holdWaiter, 0, len(h.holdWaiters))
	for w := range h.holdWaiters {
		waiters = append(waiters, w)
	}
	clear(h.holdWaiters)

	streams := make([]*trackedUplinkStream, 0, len(h.activeStreams))
	for ts := range h.activeStreams {
		streams = append(streams, ts)
	}
	clear(h.activeStreams)

	h.broadcastLocked()
	h.mu.Unlock()

	for _, ts := range streams {
		ts.forceAbort()
	}
	for _, w := range waiters {
		w.abort()
	}
	if sess != nil {
		_ = sess.Close()
	}
}
