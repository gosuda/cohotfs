package integration_test

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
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
	"net/netip"
	"os"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gosuda/cohotfs/internal/broker"
	"github.com/gosuda/cohotfs/internal/l3net"
	"github.com/gosuda/cohotfs/internal/policy"
	"github.com/gosuda/cohotfs/internal/proxy"
	"github.com/gosuda/cohotfs/internal/shim"
	"github.com/gosuda/cohotfs/internal/store"
	"github.com/gosuda/cohotfs/internal/worker"
	"github.com/miekg/dns"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
	"gopkg.in/yaml.v3"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

const (
	publicExampleIP   = "93.184.216.34"
	realGitHubToken   = "ghs_RealGitHubSecretToken_9876543210"
	realAnthropicKey  = "sk-ant-RealAnthropicSecretKey_55667788"
	realOpenAIKey     = "sk-proj-RealOpenAISecretKey_66778899"
	realNPMCorpToken  = "npm_RealCorpRegistrySecret_44332211"
	validTreeOIDHex   = "1111111111111111111111111111111111111111"
	validParentOIDHex = "2222222222222222222222222222222222222222"
	validOldOIDHex    = "3333333333333333333333333333333333333333"
	validNewOIDHex    = "4444444444444444444444444444444444444444"
	zeroLegacyOIDHex    = "0000000000000000000000000000000000000000"
)

// TestIntegrationHelperProcess serves as a shell-free cross-platform helper
// subprocess invoked by broker CredManager's credential_cmd.
func TestIntegrationHelperProcess(t *testing.T) {
	args := flag.Args()
	if len(args) < 3 || args[0] != "e2e-helper" {
		return
	}
	switch args[1] {
	case "print-token":
		_, _ = os.Stdout.WriteString(args[2] + "\n")
		os.Exit(0)
	}
	os.Exit(2)
}

func credCmdForToken(token string) []string {
	return []string{os.Args[0], "-test.run=^TestIntegrationHelperProcess$", "--", "e2e-helper", "print-token", token}
}

func shortRuntimeBase(t *testing.T) string {
	t.Helper()
	base := "/tmp"
	if goruntime.GOOS == "windows" {
		base = ""
	}
	dir, err := os.MkdirTemp(base, "ch-")
	if err != nil {
		t.Fatalf("create short runtime base: %v", err)
	}
	if goruntime.GOOS != "windows" {
		if err := os.Chmod(dir, 0o700); err != nil {
			_ = os.RemoveAll(dir)
			t.Fatalf("chmod short runtime base: %v", err)
		}
	}
	t.Cleanup(func() {
		_ = os.RemoveAll(dir)
	})
	return dir
}

func clearProxyEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
		"http_proxy", "https_proxy", "all_proxy", "no_proxy",
		"NODE_USE_ENV_PROXY",
	} {
		t.Setenv(k, "")
	}
}

// --- Hermetic Mock Upstream PKI & TLS Servers ---

type testUpstreamPKI struct {
	rootCert   *x509.Certificate
	rootPEM    []byte
	rootPool   *x509.CertPool
	serverCert tls.Certificate
}

func newTestUpstreamPKI(t *testing.T, dnsNames ...string) *testUpstreamPKI {
	t.Helper()

	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate mock system root key: %v", err)
	}
	now := time.Now().UTC()
	rootTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1001),
		Subject:               pkix.Name{CommonName: "cohotfs-test-system-root"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("sign mock system root cert: %v", err)
	}
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatalf("parse mock system root cert: %v", err)
	}
	rootPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(rootPEM) {
		t.Fatal("append mock system root cert failed")
	}

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate mock upstream server key: %v", err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2002),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		DNSNames:     dnsNames,
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, rootCert, &srvKey.PublicKey, rootKey)
	if err != nil {
		t.Fatalf("sign mock upstream server cert: %v", err)
	}

	return &testUpstreamPKI{
		rootCert: rootCert,
		rootPEM:  rootPEM,
		rootPool: pool,
		serverCert: tls.Certificate{
			Certificate: [][]byte{srvDER},
			PrivateKey:  srvKey,
		},
	}
}

func (p *testUpstreamPKI) newTLSServer(t *testing.T, handler http.Handler) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(handler)
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{p.serverCert},
		MinVersion:   tls.VersionTLS12,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// --- Real Guest-Side gVisor Netstack (10.0.2.15/24, MTU 1500) ---

type testGuestNet struct {
	s           *stack.Stack
	linkEP      *channel.Endpoint
	cancel      context.CancelFunc
	wg          sync.WaitGroup
	linkEOF     chan struct{}
	icmpCh      chan []byte
	tcpRSTCount atomic.Int32
}

func newTestGuestNet(t *testing.T, l3GuestConn net.Conn) *testGuestNet {
	t.Helper()

	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{icmp.NewProtocol4, tcp.NewProtocol, udp.NewProtocol},
	})
	ep := channel.New(2048, l3net.LinkMTU, "")
	if terr := s.CreateNIC(1, ep); terr != nil {
		s.Destroy()
		t.Fatalf("guest CreateNIC: %s", terr)
	}
	if terr := s.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: netip.PrefixFrom(l3net.GuestIPv4, 24),
	}, stack.AddressProperties{}); terr != nil {
		s.Destroy()
		t.Fatalf("guest AddProtocolAddress: %s", terr)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})

	ctx, cancel := context.WithCancel(context.Background())
	g := &testGuestNet{
		s:       s,
		linkEP:  ep,
		cancel:  cancel,
		linkEOF: make(chan struct{}),
		icmpCh:  make(chan []byte, 64),
	}

	// Outbound pump: guest stack -> 4-byte BE L3 frames onto l3GuestConn.
	g.wg.Add(1)
	go func() {
		defer g.wg.Done()
		for {
			pkt := ep.ReadContext(ctx)
			if pkt == nil {
				return
			}
			v := pkt.ToView()
			raw := append([]byte(nil), v.AsSlice()...)
			v.Release()
			pkt.DecRef()
			if err := l3net.WriteL3Frame(l3GuestConn, raw); err != nil {
				return
			}
		}
	}()

	// Inbound pump: 4-byte BE L3 frames from l3GuestConn -> guest stack.
	g.wg.Add(1)
	go func() {
		defer g.wg.Done()
		defer close(g.linkEOF)
		for {
			raw, err := l3net.ReadL3Frame(l3GuestConn)
			if err != nil {
				return
			}
			// Capture raw ICMPv4 packets for RFC 792 inspection before injecting.
			if len(raw) >= 28 && raw[0]>>4 == 4 && raw[9] == 1 {
				cp := append([]byte(nil), raw...)
				select {
				case g.icmpCh <- cp:
				default:
				}
			}
			// Track inbound IPv4 TCP RST packets (flags byte bit 0x04).
			if len(raw) >= 40 && raw[0]>>4 == 4 && raw[9] == 6 {
				ihl := int(raw[0]&0x0f) * 4
				if ihl >= 20 && len(raw) >= ihl+20 && raw[ihl+13]&0x04 != 0 {
					g.tcpRSTCount.Add(1)
				}
			}
			pb := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: buffer.MakeWithData(raw),
			})
			ep.InjectInbound(header.IPv4ProtocolNumber, pb)
			pb.DecRef()
		}
	}()

	t.Cleanup(func() {
		cancel()
		_ = l3GuestConn.Close()
		s.Destroy()
		g.wg.Wait()
		tcpip.ReleaseDanglingEndpoints()
	})
	return g
}

func (g *testGuestNet) dialTCP(ctx context.Context, ip string, port uint16) (*gonet.TCPConn, error) {
	return gonet.DialContextTCP(ctx, g.s, tcpip.FullAddress{
		NIC:  1,
		Addr: netip.MustParseAddr(ip),
		Port: port,
	}, ipv4.ProtocolNumber)
}

func (g *testGuestNet) queryDNSUDP(ctx context.Context, qname string, qtype uint16) (*dns.Msg, error) {
	udpConn, err := gonet.DialUDP(
		g.s,
		&tcpip.FullAddress{NIC: 1, Addr: l3net.GuestIPv4, Port: 0},
		&tcpip.FullAddress{NIC: 1, Addr: l3net.DNSIPv4, Port: 53},
		ipv4.ProtocolNumber,
	)
	if err != nil {
		return nil, fmt.Errorf("guest DialUDP DNS: %w", err)
	}
	defer udpConn.Close()

	req := new(dns.Msg)
	req.SetQuestion(dns.Fqdn(qname), qtype)
	req.RecursionDesired = true
	reqWire, err := req.Pack()
	if err != nil {
		return nil, err
	}

	deadline := time.Now().Add(3 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	_ = udpConn.SetDeadline(deadline)

	if _, err := udpConn.Write(reqWire); err != nil {
		return nil, err
	}
	buf := make([]byte, 1500)
	n, err := udpConn.Read(buf)
	if err != nil {
		return nil, err
	}
	reply := new(dns.Msg)
	if err := reply.Unpack(buf[:n]); err != nil {
		return nil, err
	}
	return reply, nil
}

func (g *testGuestNet) resolveA(ctx context.Context, host string) (string, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.String(), nil
	}
	reply, err := g.queryDNSUDP(ctx, host, dns.TypeA)
	if err != nil {
		return "", err
	}
	if reply.Rcode != dns.RcodeSuccess {
		return "", fmt.Errorf("dns lookup %q failed: rcode=%d", host, reply.Rcode)
	}
	for _, rr := range reply.Answer {
		if a, ok := rr.(*dns.A); ok {
			return a.A.String(), nil
		}
	}
	return "", fmt.Errorf("dns lookup %q returned no A record", host)
}

func (g *testGuestNet) sendRawUDP(dstIP string, dstPort uint16, payload []byte) (uint16, error) {
	udpConn, err := gonet.DialUDP(
		g.s,
		&tcpip.FullAddress{NIC: 1, Addr: l3net.GuestIPv4, Port: 0},
		&tcpip.FullAddress{NIC: 1, Addr: netip.MustParseAddr(dstIP), Port: dstPort},
		ipv4.ProtocolNumber,
	)
	if err != nil {
		return 0, err
	}
	defer udpConn.Close()

	localAddr := udpConn.LocalAddr().(*net.UDPAddr)
	if _, err := udpConn.Write(payload); err != nil {
		return 0, err
	}
	return uint16(localAddr.Port), nil
}

// newHTTPClient returns a transparent HTTP/HTTPS client with Proxy=nil that
// resolves every hostname over guest UDP DNS (10.0.2.3:53) and dials TCP
// directly over the guest gVisor stack.
func (g *testGuestNet) newHTTPClient(t *testing.T, caPool *x509.CertPool, forceH2 bool) *http.Client {
	t.Helper()
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, portStr, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ipStr, err := g.resolveA(ctx, host)
			if err != nil {
				return nil, err
			}
			var portNum uint16
			if _, err := fmt.Sscanf(portStr, "%d", &portNum); err != nil {
				return nil, err
			}
			return g.dialTCP(ctx, ipStr, portNum)
		},
		TLSClientConfig: &tls.Config{
			RootCAs:    caPool,
			MinVersion: tls.VersionTLS12,
		},
		TLSHandshakeTimeout: 15 * time.Second,
		ForceAttemptHTTP2:   forceH2,
		DisableCompression:  true,
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// --- IPC & Config Helpers ---

func writeProfilesYAML(t *testing.T, path string, cfg policy.ProfilesConfig) {
	t.Helper()
	raw, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal profiles.yaml: %v", err)
	}
	if err := store.WriteFileAtomic(path, raw, 0o600); err != nil {
		t.Fatalf("write profiles.yaml: %v", err)
	}
}

func waitForBrokerHealth(t *testing.T, brokerAddr string) broker.HealthResponse {
	t.Helper()
	client := store.HTTPClientForIPC(brokerAddr, 3*time.Second)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := client.Get("http://broker/health")
		if err == nil {
			var hr broker.HealthResponse
			decErr := json.NewDecoder(resp.Body).Decode(&hr)
			_ = resp.Body.Close()
			if decErr == nil && resp.StatusCode == http.StatusOK && hr.OK {
				return hr
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for broker health on %s", brokerAddr)
	return broker.HealthResponse{}
}

func ipcPostJSON[Req any, Resp any](t *testing.T, addr, path string, req Req) (int, Resp) {
	t.Helper()
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshal %s request: %v", path, err)
	}
	client := store.HTTPClientForIPC(addr, 10*time.Second)
	resp, err := client.Post("http://ipc"+path, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST %s failed: %v", path, err)
	}
	defer resp.Body.Close()
	var out Resp
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode %s response (status %d): %v", path, resp.StatusCode, err)
	}
	return resp.StatusCode, out
}

func ipcGetJSON[Resp any](t *testing.T, addr, path string) (int, Resp) {
	t.Helper()
	client := store.HTTPClientForIPC(addr, 10*time.Second)
	resp, err := client.Get("http://ipc" + path)
	if err != nil {
		t.Fatalf("GET %s failed: %v", path, err)
	}
	defer resp.Body.Close()
	var out Resp
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode %s response (status %d): %v", path, resp.StatusCode, err)
	}
	return resp.StatusCode, out
}

func runShimInitForTest(t *testing.T, bootCfg store.BootConfig, profileCAPEM, systemCAPEM []byte) (runDir, resolvPath, bootJSONPath string) {
	t.Helper()

	guestFS := t.TempDir()
	runDir = filepath.Join(guestFS, "run", "cohotfs")
	etcDir := filepath.Join(guestFS, "etc")
	sslDir := filepath.Join(etcDir, "ssl", "certs")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatalf("mkdir runDir: %v", err)
	}
	if err := os.MkdirAll(sslDir, 0o755); err != nil {
		t.Fatalf("mkdir sslDir: %v", err)
	}

	bootJSONPath = filepath.Join(runDir, "boot.json")
	bootBytes, err := json.Marshal(bootCfg)
	if err != nil {
		t.Fatalf("marshal boot.json: %v", err)
	}
	if err := os.WriteFile(bootJSONPath, bootBytes, 0o644); err != nil {
		t.Fatalf("write boot.json: %v", err)
	}

	profileCAPath := filepath.Join(runDir, "profile-ca.crt")
	if len(profileCAPEM) > 0 {
		if err := os.WriteFile(profileCAPath, profileCAPEM, 0o644); err != nil {
			t.Fatalf("write profile-ca.crt: %v", err)
		}
	}

	sysCAPath := filepath.Join(sslDir, "ca-certificates.crt")
	if len(systemCAPEM) > 0 {
		if err := os.WriteFile(sysCAPath, systemCAPEM, 0o644); err != nil {
			t.Fatalf("write ca-certificates.crt: %v", err)
		}
	}

	resolvPath = filepath.Join(etcDir, "resolv.conf")
	if err := os.WriteFile(resolvPath, []byte("nameserver 9.9.9.9\n"), 0o644); err != nil {
		t.Fatalf("seed resolv.conf: %v", err)
	}

	pr, pw := io.Pipe()
	initCtx, initCancel := context.WithCancel(context.Background())
	initDone := make(chan error, 1)
	go func() {
		err := shim.RunInit(initCtx, shim.InitOptions{
			BootJSONPath:       bootJSONPath,
			ProfileCAPath:      profileCAPath,
			SystemCABundlePath: sysCAPath,
			ResolvConfPath:     resolvPath,
			RuntimeRunDir:      runDir,
			Stdout:             pw,
			SkipChown:          true,
		})
		_ = pw.Close()
		initDone <- err
	}()

	lineCh := make(chan string, 1)
	readErrCh := make(chan error, 1)
	go func() {
		br := bufio.NewReader(pr)
		line, rerr := br.ReadString('\n')
		if rerr != nil {
			readErrCh <- rerr
			return
		}
		lineCh <- line
	}()

	select {
	case line := <-lineCh:
		var ev shim.ReadyEvent
		if err := json.Unmarshal([]byte(strings.TrimSpace(line)), &ev); err != nil {
			initCancel()
			t.Fatalf("decode shim ready marker %q: %v", line, err)
		}
		if ev.Event != "ready" || ev.BootNonce != bootCfg.BootNonce {
			initCancel()
			t.Fatalf("unexpected shim ready marker: %+v (want nonce %q)", ev, bootCfg.BootNonce)
		}
	case err := <-readErrCh:
		initCancel()
		t.Fatalf("read shim ready marker: %v", err)
	case <-time.After(5 * time.Second):
		initCancel()
		t.Fatal("timed out waiting for shim.RunInit ready marker")
	}

	initCancel()
	_ = pr.Close()
	select {
	case err := <-initDone:
		if err != nil {
			t.Fatalf("shim.RunInit exited with error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for shim.RunInit shutdown")
	}

	return runDir, resolvPath, bootJSONPath
}

func loadCertPoolFromFile(t *testing.T, path string) *x509.CertPool {
	t.Helper()
	pemBytes, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read CA bundle %q: %v", path, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		t.Fatalf("failed to parse certs in %q", path)
	}
	return pool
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

func buildReceivePackBody(oldOID, newOID, refname string, packPayload []byte) []byte {
	var buf bytes.Buffer
	cmd := fmt.Sprintf("%s %s %s\x00report-status side-band-64k\n", oldOID, newOID, refname)
	buf.WriteString(pktLine(cmd))
	buf.WriteString("0000")
	buf.Write(packPayload)
	return buf.Bytes()
}

func internetChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// verifySSHSigArmor independently parses an OpenSSH SSHSIG v1 armored signature
// and verifies it cryptographically using ssh.PublicKey.Verify.
func verifySSHSigArmor(armor, wantNamespace string, payload []byte, wantPub ssh.PublicKey) error {
	block, rest := pem.Decode([]byte(armor))
	if block == nil {
		return errors.New("failed to decode SSHSIG PEM block")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return errors.New("unexpected trailing data after SSHSIG PEM")
	}
	if block.Type != "SSH SIGNATURE" {
		return fmt.Errorf("unexpected PEM type %q", block.Type)
	}

	r := bytes.NewReader(block.Bytes)
	magic := make([]byte, 6)
	if _, err := io.ReadFull(r, magic); err != nil {
		return fmt.Errorf("read SSHSIG magic: %w", err)
	}
	if string(magic) != "SSHSIG" {
		return fmt.Errorf("unexpected magic %q", string(magic))
	}
	var ver uint32
	if err := binary.Read(r, binary.BigEndian, &ver); err != nil {
		return fmt.Errorf("read SSHSIG version: %w", err)
	}
	if ver != 1 {
		return fmt.Errorf("unexpected SSHSIG version %d", ver)
	}

	readSSHStr := func() ([]byte, error) {
		var n uint32
		if err := binary.Read(r, binary.BigEndian, &n); err != nil {
			return nil, err
		}
		if n > 64*1024 {
			return nil, fmt.Errorf("ssh string too large: %d", n)
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		return buf, nil
	}

	pubWire, err := readSSHStr()
	if err != nil {
		return fmt.Errorf("read pubkey: %w", err)
	}
	nsWire, err := readSSHStr()
	if err != nil {
		return fmt.Errorf("read namespace: %w", err)
	}
	reservedWire, err := readSSHStr()
	if err != nil {
		return fmt.Errorf("read reserved: %w", err)
	}
	hashAlgoWire, err := readSSHStr()
	if err != nil {
		return fmt.Errorf("read hash_algo: %w", err)
	}
	sigWire, err := readSSHStr()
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
		return fmt.Errorf("expected empty reserved field, got %d bytes", len(reservedWire))
	}
	if string(hashAlgoWire) != "sha512" {
		return fmt.Errorf("hash algorithm = %q, want sha512", string(hashAlgoWire))
	}

	pub, err := ssh.ParsePublicKey(pubWire)
	if err != nil {
		return fmt.Errorf("parse embedded pubkey: %w", err)
	}
	if wantPub != nil && !bytes.Equal(pub.Marshal(), wantPub.Marshal()) {
		return errors.New("embedded public key mismatch")
	}

	var sig ssh.Signature
	if err := ssh.Unmarshal(sigWire, &sig); err != nil {
		return fmt.Errorf("unmarshal ssh.Signature: %w", err)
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

func makeCommitPayload(name, email string, authorTime, committerTime time.Time, treeOID string, parents []string, msg string) []byte {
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

// buildStandardProfile creates the work profile covering github.com,
// api.github.com, api.anthropic.com, and npm.internal.local.
func buildStandardProfile(allowedRepos []string, signCommits bool, sshAgentPub string, anthropicUnlimited bool) policy.ProfilesConfig {
	var anthropicLimits policy.LimitsConfig
	if !anthropicUnlimited {
		anthropicLimits = policy.LimitsConfig{RPM: 60, DailyRequests: 2000}
	}
	return policy.ProfilesConfig{
		DefaultProfile: "work",
		Profiles: map[string]policy.Profile{
			"work": {
				Git: policy.GitConfig{
					Name:           "work-dev",
					Email:          "dev@company.local",
					SignCommits:    signCommits,
					SSHAgentPubKey: sshAgentPub,
					SignRPM:        20,
				},
				Policy: policy.RepoPolicy{
					AllowedRepos:   allowedRepos,
					AllowPushRefs:  []string{"refs/heads/work/**", "refs/heads/feat/**"},
					DenyPushRefs:   []string{"refs/heads/main", "refs/heads/release/**", "refs/tags/**"},
					DenyDeleteRefs: true,
				},
				Hosts: map[string]policy.HostConfig{
					"github.com": {
						Slot:          "gh_git",
						AuthType:      "basic",
						BasicUsername: "x-access-token",
						CredentialCmd: credCmdForToken(realGitHubToken),
						CacheTTL:      5 * time.Minute,
						AllowLFS:      true,
						Inject: policy.InjectConfig{
							GitCredential: true,
						},
					},
					"api.github.com": {
						Slot:          "gh_api",
						AuthType:      "bearer",
						AcceptSchemes: []string{"Bearer", "token"},
						CredentialCmd: credCmdForToken(realGitHubToken),
						CacheTTL:      5 * time.Minute,
						Inject: policy.InjectConfig{
							Env:    "GH_TOKEN",
							GHHost: "github.com",
							GHUser: "work-dev",
						},
						APIPolicy: &policy.APIPolicy{
							Mode: "allowlist",
							Allow: []string{
								"GET /user",
								"GET /repos/{allowed_repo}",
								"GET /repos/{allowed_repo}/**",
								"POST /repos/{allowed_repo}/pulls",
							},
							GraphQL: "deny",
						},
					},
					"api.anthropic.com": {
						Slot:          "anthropic",
						AuthType:      "header",
						HeaderName:    "x-api-key",
						CredentialCmd: credCmdForToken(realAnthropicKey),
						CacheTTL:      5 * time.Minute,
						Inject: policy.InjectConfig{
							Env: "ANTHROPIC_API_KEY",
						},
						APIPolicy: &policy.APIPolicy{
							Mode: "allowlist",
							Allow: []string{
								"POST /v1/messages",
								"POST /v1/messages/count_tokens",
								"GET /v1/models",
							},
							GraphQL: "deny",
						},
						Limits: anthropicLimits,
					},
					"npm.internal.local": {
						Slot:                  "npm_corp",
						AuthType:              "bearer",
						AllowPrivateIP:        true,
						AllowEncodedScopedPkg: true,
						CredentialCmd:         credCmdForToken(realNPMCorpToken),
						CacheTTL:              5 * time.Minute,
						Inject: policy.InjectConfig{
							NPMRCRegistry: "https://npm.internal.local/",
						},
						APIPolicy: &policy.APIPolicy{
							Mode: "allowlist",
							Allow: []string{
								"GET /**",
								"HEAD /**",
							},
							GraphQL: "deny",
						},
					},
				},
			},
		},
	}
}

func startBrokerForTest(t *testing.T, cfg broker.BrokerConfig) (*broker.Broker, func()) {
	t.Helper()
	b, err := broker.NewBroker(cfg)
	if err != nil {
		t.Fatalf("broker.NewBroker: %v", err)
	}
	serveCtx, serveCancel := context.WithCancel(context.Background())
	serveErrCh := make(chan error, 1)
	go func() {
		serveErrCh <- b.Serve(serveCtx)
	}()
	waitForBrokerHealth(t, cfg.Paths.BrokerAddr)

	var once sync.Once
	stop := func() {
		once.Do(func() {
			serveCancel()
			_ = b.Close()
			select {
			case err := <-serveErrCh:
				if err != nil {
					t.Errorf("broker.Serve returned error: %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Errorf("timed out waiting for broker.Serve shutdown")
			}
		})
	}
	t.Cleanup(stop)
	return b, stop
}

func waitForUplinkOnline(t *testing.T, hub *l3net.UplinkHub, minGen uint64) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if hub.IsOnline() && hub.ActiveGen() >= minGen {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for UplinkHub online (online=%v, gen=%d, want >= %d)", hub.IsOnline(), hub.ActiveGen(), minGen)
}

func hostPlaceholderMap(hosts []store.BootHostEntry) map[string]string {
	m := make(map[string]string, len(hosts))
	for _, h := range hosts {
		m[h.Slot] = h.Placeholder
	}
	return m
}

func dialLocalAddr(targetAddr string) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", targetAddr)
	}
}

// --- Test 1: Full L3 Guest-to-Host-to-Broker-to-MockUpstream E2E ---

func TestE2E_FullL3Stack_Broker_MITM_SplitEgress(t *testing.T) {
	clearProxyEnv(t)

	wsID := "k7m2p9q4r8x2"
	pki := newTestUpstreamPKI(t, "github.com", "api.github.com", "api.anthropic.com", "npm.internal.local", "public.example")

	// Mock GitHub OAuth scope probe (HEAD / -> 200 OK without dangerous X-OAuth-Scopes).
	ghProbeSrv := pki.newTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+realGitHubToken {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))

	// Mock MITM TLS upstreams routed by r.Host.
	var (
		gitDeniedHits     atomic.Int32
		graphqlHits       atomic.Int32
		brokerPublicHits  atomic.Int32
		sseChunk1Received = make(chan struct{})
		sseChunk1Once     sync.Once
		lastPushMu        sync.Mutex
		lastPushBody      []byte
		lastPushEncoding  string
	)
	mitmUpstreamSrv := pki.newTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Host {
		case "github.com":
			if strings.Contains(r.URL.Path, "/archive/") || strings.Contains(r.URL.Path, "otherorg") {
				gitDeniedHits.Add(1)
				w.WriteHeader(http.StatusOK)
				return
			}
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/myorg/backend.git/info/refs":
				w.Header().Set("X-Seen-Auth", r.Header.Get("Authorization"))
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, "001e# service=git-upload-pack\n0000")
			case r.Method == http.MethodPost && r.URL.Path == "/myorg/backend.git/git-upload-pack":
				if r.Header.Get("Authorization") != "Basic "+base64.StdEncoding.EncodeToString([]byte("x-access-token:"+realGitHubToken)) {
					http.Error(w, "bad basic auth", http.StatusUnauthorized)
					return
				}
				w.Header().Set("Content-Type", "application/x-git-upload-pack-result")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("PACK\x00\x00\x00\x02MOCK_BINARY_PACK"))
			case r.Method == http.MethodPost && r.URL.Path == "/myorg/backend.git/git-receive-pack":
				if r.Header.Get("Authorization") != "Basic "+base64.StdEncoding.EncodeToString([]byte("x-access-token:"+realGitHubToken)) {
					http.Error(w, "bad basic auth", http.StatusUnauthorized)
					return
				}
				body, _ := io.ReadAll(r.Body)
				if bytes.Contains(body, []byte("refs/heads/main")) || bytes.Contains(body, []byte(zeroLegacyOIDHex)) {
					gitDeniedHits.Add(1)
				}
				lastPushMu.Lock()
				lastPushBody = body
				lastPushEncoding = r.Header.Get("Content-Encoding")
				lastPushMu.Unlock()
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, "000eunpack ok\n0000")
			default:
				gitDeniedHits.Add(1)
				http.NotFound(w, r)
			}

		case "api.github.com":
			if r.URL.Path == "/graphql" {
				graphqlHits.Add(1)
				w.WriteHeader(http.StatusOK)
				return
			}
			if r.Header.Get("Authorization") != "Bearer "+realGitHubToken {
				http.Error(w, "expected normalized Bearer real token", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprintf(w, `{"path":%q,"ok":true}`, r.URL.Path)

		case "api.anthropic.com":
			if r.Header.Get("x-api-key") != realAnthropicKey {
				http.Error(w, "expected real anthropic api key", http.StatusUnauthorized)
				return
			}
			if r.URL.Path == "/v1/messages" {
				w.Header().Set("Content-Type", "text/event-stream")
				w.Header().Set("Cache-Control", "no-cache")
				w.WriteHeader(http.StatusOK)
				fl, _ := w.(http.Flusher)
				_, _ = io.WriteString(w, "event: delta\ndata: chunk-one\n\n")
				if fl != nil {
					fl.Flush()
				}
				select {
				case <-sseChunk1Received:
				case <-r.Context().Done():
					return
				}
				_, _ = io.WriteString(w, "event: delta\ndata: chunk-two\n\n")
				if fl != nil {
					fl.Flush()
				}
				return
			}
			http.NotFound(w, r)

		case "npm.internal.local":
			if r.Header.Get("Authorization") != "Bearer "+realNPMCorpToken {
				http.Error(w, "expected real npm token", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprintf(w, `{"escaped_path":%q}`, r.URL.EscapedPath())

		case "public.example":
			brokerPublicHits.Add(1)
			http.Error(w, "public.example must not traverse local broker", http.StatusBadGateway)

		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(func() { sseChunk1Once.Do(func() { close(sseChunk1Received) }) })

	// Mock Split Egress direct upstreams for public.example (:443 TLS and :80 HTTP).
	var publicTLS443Hits atomic.Int32
	publicTLSSrv := pki.newTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		publicTLS443Hits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "DIRECT_SPLIT_EGRESS_443:"+r.URL.Path)
	}))

	var (
		publicHTTP80Mu    sync.Mutex
		publicHTTP80Seen  []byte
		publicHTTP80Clean atomic.Int32
		publicHTTP80Hits  atomic.Int32
	)
	publicHTTP80Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		publicHTTP80Hits.Add(1)
		body, _ := io.ReadAll(r.Body)
		publicHTTP80Mu.Lock()
		publicHTTP80Seen = append(publicHTTP80Seen, body...)
		publicHTTP80Mu.Unlock()
		if r.URL.Path == "/clean" {
			publicHTTP80Clean.Add(1)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "DIRECT_HTTP80_OK:"+string(body))
	}))
	t.Cleanup(publicHTTP80Srv.Close)

	// Setup paths and profiles.yaml.
	paths, err := store.ResolvePathsWithBase(t.TempDir(), shortRuntimeBase(t))
	if err != nil {
		t.Fatalf("ResolvePathsWithBase: %v", err)
	}
	writeProfilesYAML(t, paths.ProfilesPath(), buildStandardProfile([]string{"myorg/backend"}, false, "", false))

	// Start real broker.Broker.
	startBrokerForTest(t, broker.BrokerConfig{
		Paths:          paths,
		GitHubProbeURL: ghProbeSrv.URL,
		HTTPClient: &http.Client{
			Transport: &http.Transport{
				Proxy:           nil,
				TLSClientConfig: &tls.Config{RootCAs: pki.rootPool, MinVersion: tls.VersionTLS12},
			},
		},
		MITMOptions: []proxy.ServerOption{
			proxy.WithUpstreamDialContext(dialLocalAddr(mitmUpstreamSrv.Listener.Addr().String())),
			proxy.WithUpstreamTLSConfig(&tls.Config{RootCAs: pki.rootPool, MinVersion: tls.VersionTLS12}),
		},
		BaseBackoff: 40 * time.Millisecond,
		MaxBackoff:  150 * time.Millisecond,
	})

	// Prepare session on real broker.sock.
	status, prep := ipcPostJSON[broker.PrepareRequest, broker.PrepareResponse](t, paths.BrokerAddr, "/sessions/prepare", broker.PrepareRequest{
		ProtoVersion: broker.ProtoVersion,
		WSID:         wsID,
		Target:       "local",
		Profile:      "work",
	})
	if status != http.StatusOK || prep.Error != "" {
		t.Fatalf("POST /sessions/prepare failed: status=%d resp=%+v", status, prep)
	}

	// Prove ZERO HTTP_PROXY / HTTPS_PROXY env vars are injected by broker.
	for _, line := range prep.EnvLines {
		upper := strings.ToUpper(line)
		for _, forbidden := range []string{"HTTP_PROXY=", "HTTPS_PROXY=", "ALL_PROXY=", "NO_PROXY=", "NODE_USE_ENV_PROXY="} {
			if strings.HasPrefix(upper, forbidden) {
				t.Fatalf("unexpected proxy env var in broker EnvLines: %q", line)
			}
		}
	}

	// Run real shim.RunInit to generate merged /run/cohotfs/ca-bundle.crt, resolv.conf, gh/hosts.yml, npmrc, apt-ca.conf.
	bootCfg := store.BootConfig{
		WSID:      wsID,
		BootNonce: "e2e-nonce-7788990022",
		AuthMode:  "broker",
		Profile:   "work",
		Git:       prep.Git,
		Hosts:     prep.Hosts,
	}
	guestRunDir, guestResolvPath, guestBootPath := runShimInitForTest(t, bootCfg, []byte(prep.ProfileCACRT), pki.rootPEM)

	resolvData, err := os.ReadFile(guestResolvPath)
	if err != nil || string(resolvData) != shim.BrokerResolvConfContent {
		t.Fatalf("resolv.conf = %q (err=%v), want %q", string(resolvData), err, shim.BrokerResolvConfContent)
	}

	// Verify shim credential-helper returns the github.com placeholder from boot.json.
	var credOut bytes.Buffer
	if err := shim.RunCredentialHelper(guestBootPath, "get", strings.NewReader("protocol=https\nhost=github.com\n\n"), &credOut); err != nil {
		t.Fatalf("shim.RunCredentialHelper: %v", err)
	}
	phs := hostPlaceholderMap(prep.Hosts)
	if !strings.Contains(credOut.String(), "username=x-access-token\npassword="+phs["gh_git"]+"\n") {
		t.Fatalf("unexpected credential-helper output: %q", credOut.String())
	}

	// Load guest trust store strictly from shim.RunInit's merged ca-bundle.crt.
	guestCAPool := loadCertPoolFromFile(t, filepath.Join(guestRunDir, "ca-bundle.crt"))

	// Wire worker UplinkHub + uplink.sock + host l3net.Stack + guest gVisor stack.
	rtDir, err := paths.EnsureWorkspaceRuntimeDir(wsID)
	if err != nil {
		t.Fatalf("EnsureWorkspaceRuntimeDir: %v", err)
	}
	brokerPub, err := l3net.ParseEd25519PubKey(prep.BrokerPubKey)
	if err != nil {
		t.Fatalf("ParseEd25519PubKey: %v", err)
	}
	workerPub, workerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate worker key: %v", err)
	}
	hub := l3net.NewUplinkHub(wsID, brokerPub, workerPriv)
	t.Cleanup(hub.Detach)

	uplinkLn, err := store.ListenLocalIPC(paths.UplinkIPCAddr(rtDir, wsID))
	if err != nil {
		t.Fatalf("listen uplink.sock: %v", err)
	}
	t.Cleanup(func() { _ = uplinkLn.Close() })
	go func() {
		for {
			c, aerr := uplinkLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				_ = hub.AcceptConn(conn)
			}(c)
		}
	}()

	// Mock upstream DNS with CNAME chain + private IP mixed with public IP for CNAME flattening verification.
	var upstreamDNSForMITM atomic.Int32
	mockDNS := func(ctx context.Context, req *dns.Msg, server string) (*dns.Msg, error) {
		qname := strings.ToLower(req.Question[0].Name)
		for _, md := range prep.MITMDomains {
			if qname == md+"." {
				upstreamDNSForMITM.Add(1)
			}
		}
		resp := new(dns.Msg)
		resp.SetReply(req)
		if qname == "public.example." {
			resp.Answer = []dns.RR{
				&dns.CNAME{
					Hdr:    dns.RR_Header{Name: "public.example.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 120},
					Target: "edge.cdn.public.example.",
				},
				&dns.A{
					Hdr: dns.RR_Header{Name: "edge.cdn.public.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.ParseIP("10.0.0.5"),
				},
				&dns.A{
					Hdr: dns.RR_Header{Name: "edge.cdn.public.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.ParseIP(publicExampleIP),
				},
			}
			resp.Ns = []dns.RR{
				&dns.NS{Hdr: dns.RR_Header{Name: "public.example.", Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 60}, Ns: "ns1.public.example."},
			}
			return resp, nil
		}
		resp.Rcode = dns.RcodeNameError
		return resp, nil
	}

	// Host Split Egress dialer routes publicExampleIP:443 and :80 to our local mock servers.
	splitEgressDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		if host != publicExampleIP {
			return nil, fmt.Errorf("unexpected split egress dial target %q", addr)
		}
		var d net.Dialer
		switch port {
		case "443":
			return d.DialContext(ctx, "tcp", publicTLSSrv.Listener.Addr().String())
		case "80":
			return d.DialContext(ctx, "tcp", publicHTTP80Srv.Listener.Addr().String())
		default:
			return nil, fmt.Errorf("unexpected split egress port %q", port)
		}
	}

	hostStack, err := l3net.NewStack(l3net.StackConfig{
		WSID:        wsID,
		MITMDomains: prep.MITMDomains,
		UpstreamDNS: []string{"1.1.1.1"},
		Uplink:      hub,
		DialContext: splitEgressDial,
		DNSExchange: mockDNS,
	})
	if err != nil {
		t.Fatalf("l3net.NewStack: %v", err)
	}

	l3Guest, l3Host := net.Pipe()
	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		_ = hostStack.ServeL3Conn(context.Background(), l3Host)
	}()
	t.Cleanup(func() {
		hostStack.CutNetwork()
		<-serveDone
		tcpip.ReleaseDanglingEndpoints()
	})

	guest := newTestGuestNet(t, l3Guest)

	// Attach worker pubkey on real broker.sock and wait for Ed25519 + yamux uplink.
	attStatus, attResp := ipcPostJSON[broker.AttachRequest, broker.AttachResponse](t, paths.BrokerAddr, "/sessions/attach", broker.AttachRequest{
		ProtoVersion: broker.ProtoVersion,
		WSID:         wsID,
		Target:       "local",
		RuntimeDir:   rtDir,
		WorkerPubKey: l3net.FormatEd25519PubKey(workerPub),
	})
	if attStatus != http.StatusOK || !attResp.OK {
		t.Fatalf("POST /sessions/attach failed: status=%d resp=%+v", attStatus, attResp)
	}
	waitForUplinkOnline(t, hub, 1)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// 1. Verify DNS via 10.0.2.3:53: MITM VIP A records, empty NOERROR for AAAA/HTTPS/SVCB, CNAME flattening for public.example.
	wantVIPs := map[string]string{
		"api.anthropic.com":  "198.18.0.1",
		"api.github.com":     "198.18.0.2",
		"github.com":         "198.18.0.3",
		"npm.internal.local": "198.18.0.4",
	}
	for domain, wantIP := range wantVIPs {
		gotIP, err := guest.resolveA(ctx, domain)
		if err != nil || gotIP != wantIP {
			t.Fatalf("DNS A %q = (%q, %v), want %q", domain, gotIP, err, wantIP)
		}
		for _, qt := range []uint16{dns.TypeAAAA, dns.TypeHTTPS, dns.TypeSVCB} {
			rep, err := guest.queryDNSUDP(ctx, domain, qt)
			if err != nil {
				t.Fatalf("DNS qtype=%d %q: %v", qt, domain, err)
			}
			if rep.Rcode != dns.RcodeSuccess || len(rep.Answer) != 0 {
				t.Fatalf("MITM DNS qtype=%d %q: expected empty NOERROR, got rcode=%d ans=%d", qt, domain, rep.Rcode, len(rep.Answer))
			}
		}
	}
	if upstreamDNSForMITM.Load() != 0 {
		t.Fatalf("MITM domains leaked %d queries to upstream DNS", upstreamDNSForMITM.Load())
	}

	pubDNS, err := guest.queryDNSUDP(ctx, "Public.Example.", dns.TypeA)
	if err != nil {
		t.Fatalf("DNS A public.example: %v", err)
	}
	if pubDNS.Rcode != dns.RcodeSuccess || len(pubDNS.Answer) != 1 || len(pubDNS.Ns) != 0 || len(pubDNS.Extra) != 0 {
		t.Fatalf("expected CNAME-flattened single public A record with empty Ns/Extra, got %+v", pubDNS)
	}
	pubA, ok := pubDNS.Answer[0].(*dns.A)
	if !ok || pubA.Hdr.Name != "Public.Example." || pubA.A.String() != publicExampleIP {
		t.Fatalf("unexpected flattened public.example A record: %+v", pubDNS.Answer[0])
	}
	for _, qt := range []uint16{dns.TypeAAAA, dns.TypeHTTPS, dns.TypeSVCB} {
		rep, err := guest.queryDNSUDP(ctx, "public.example", qt)
		if err != nil || rep.Rcode != dns.RcodeSuccess || len(rep.Answer) != 0 {
			t.Fatalf("public.example qtype=%d: expected empty NOERROR, got err=%v rep=%+v", qt, err, rep)
		}
	}

	guestClient := guest.newHTTPClient(t, guestCAPool, true)

	// 2. Git Smart-HTTP over transparent VIP :443.
	// 2a. Unauthenticated GET /info/refs passes without credential injection.
	resp, err := guestClient.Get("https://github.com/myorg/backend.git/info/refs?service=git-upload-pack")
	if err != nil {
		t.Fatalf("GET info/refs: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("X-Seen-Auth") != "" || !strings.Contains(string(body), "git-upload-pack") {
		t.Fatalf("unexpected unauth info/refs response: status=%d auth=%q body=%q", resp.StatusCode, resp.Header.Get("X-Seen-Auth"), string(body))
	}

	// 2b. Authenticated POST /git-upload-pack returns binary pack stream.
	upReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://github.com/myorg/backend.git/git-upload-pack", strings.NewReader("0032want "+validNewOIDHex+"\n00000009done\n"))
	upReq.SetBasicAuth("x-access-token", phs["gh_git"])
	resp, err = guestClient.Do(upReq)
	if err != nil {
		t.Fatalf("POST git-upload-pack: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !bytes.Contains(body, []byte("MOCK_BINARY_PACK")) {
		t.Fatalf("unexpected git-upload-pack response: status=%d body=%q", resp.StatusCode, string(body))
	}

	// 2c. Allowed gzipped POST /git-receive-pack to refs/heads/work/feature succeeds and upstream receives decompressed bytes.
	allowedPushRaw := buildReceivePackBody(validOldOIDHex, validNewOIDHex, "refs/heads/work/feature", []byte("PACK_DATA_FEATURE"))
	pushReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://github.com/myorg/backend.git/git-receive-pack", bytes.NewReader(gzipBytes(t, allowedPushRaw)))
	pushReq.Header.Set("Content-Encoding", "gzip")
	pushReq.SetBasicAuth("x-access-token", phs["gh_git"])
	resp, err = guestClient.Do(pushReq)
	if err != nil {
		t.Fatalf("POST allowed git-receive-pack: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("allowed git-receive-pack status=%d, want 200", resp.StatusCode)
	}
	lastPushMu.Lock()
	if !bytes.Equal(lastPushBody, allowedPushRaw) || lastPushEncoding != "" {
		lastPushMu.Unlock()
		t.Fatalf("expected decompressed push bytes and stripped Content-Encoding, got enc=%q len=%d", lastPushEncoding, len(lastPushBody))
	}
	lastPushMu.Unlock()

	// 2d. Denied push to refs/heads/main -> 403.
	denyMainBody := buildReceivePackBody(validOldOIDHex, validNewOIDHex, "refs/heads/main", []byte("PACK"))
	denyMainReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://github.com/myorg/backend.git/git-receive-pack", bytes.NewReader(denyMainBody))
	denyMainReq.SetBasicAuth("x-access-token", phs["gh_git"])
	resp, err = guestClient.Do(denyMainReq)
	if err != nil {
		t.Fatalf("POST denied main push: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("push refs/heads/main status=%d, want 403", resp.StatusCode)
	}

	// 2e. Denied zero-OID delete -> 403.
	denyDelBody := buildReceivePackBody(validOldOIDHex, zeroLegacyOIDHex, "refs/heads/work/feature", nil)
	denyDelReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://github.com/myorg/backend.git/git-receive-pack", bytes.NewReader(denyDelBody))
	denyDelReq.SetBasicAuth("x-access-token", phs["gh_git"])
	resp, err = guestClient.Do(denyDelReq)
	if err != nil {
		t.Fatalf("POST zero-OID delete: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("zero-OID delete status=%d, want 403", resp.StatusCode)
	}

	// 2f. Denied /archive/ path -> 403.
	archReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://github.com/myorg/backend/archive/refs/heads/main.tar.gz", nil)
	archReq.SetBasicAuth("x-access-token", phs["gh_git"])
	resp, err = guestClient.Do(archReq)
	if err != nil {
		t.Fatalf("GET /archive/: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("/archive/ status=%d, want 403", resp.StatusCode)
	}
	if gitDeniedHits.Load() != 0 {
		t.Fatalf("denied git requests leaked %d hits to upstream", gitDeniedHits.Load())
	}

	// 3. GitHub API: both "token <ph>" and "Bearer <ph>" normalize to "Bearer <real>"; /graphql -> 403.
	for _, tc := range []struct {
		url    string
		header string
	}{
		{"https://api.github.com/repos/myorg/backend", "token " + phs["gh_api"]},
		{"https://api.github.com/user", "Bearer " + phs["gh_api"]},
	} {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, tc.url, nil)
		req.Header.Set("Authorization", tc.header)
		r, err := guestClient.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", tc.url, err)
		}
		_, _ = io.ReadAll(r.Body)
		_ = r.Body.Close()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("GET %s status=%d, want 200", tc.url, r.StatusCode)
		}
	}

	gqlReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.github.com/graphql", strings.NewReader(`{"query":"{ viewer { login } }"}`))
	gqlReq.Header.Set("Authorization", "Bearer "+phs["gh_api"])
	gqlReq.Header.Set("Content-Type", "application/json")
	resp, err = guestClient.Do(gqlReq)
	if err != nil {
		t.Fatalf("POST /graphql: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || graphqlHits.Load() != 0 {
		t.Fatalf("POST /graphql: status=%d hits=%d, want 403 and 0 hits", resp.StatusCode, graphqlHits.Load())
	}

	// 4. Anthropic SSE streaming: chunk 1 arrives before upstream sends chunk 2.
	sseReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://api.anthropic.com/v1/messages", strings.NewReader(`{"model":"test","stream":true}`))
	sseReq.Header.Set("x-api-key", phs["anthropic"])
	sseReq.Header.Set("Content-Type", "application/json")
	sseResp, err := guestClient.Do(sseReq)
	if err != nil {
		t.Fatalf("POST /v1/messages SSE: %v", err)
	}
	if sseResp.StatusCode != http.StatusOK {
		_ = sseResp.Body.Close()
		t.Fatalf("SSE status=%d, want 200", sseResp.StatusCode)
	}
	sseReader := bufio.NewReader(sseResp.Body)
	var chunk1 bytes.Buffer
	for !bytes.Contains(chunk1.Bytes(), []byte("data: chunk-one\n\n")) {
		line, rerr := sseReader.ReadString('\n')
		if rerr != nil {
			_ = sseResp.Body.Close()
			t.Fatalf("read SSE chunk 1: %v (got %q)", rerr, chunk1.String())
		}
		chunk1.WriteString(line)
	}
	// Release chunk 2 ONLY after guest proved unbuffered receipt of chunk 1.
	sseChunk1Once.Do(func() { close(sseChunk1Received) })
	restSSE, err := io.ReadAll(sseReader)
	_ = sseResp.Body.Close()
	if err != nil || !bytes.Contains(restSSE, []byte("data: chunk-two\n\n")) {
		t.Fatalf("SSE chunk 2 failed: err=%v body=%q", err, string(restSSE))
	}

	// 5. Scoped npm: GET /@corp%2fwidget succeeds.
	npmReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://npm.internal.local/@corp%2fwidget", nil)
	npmReq.Header.Set("Authorization", "Bearer "+phs["npm_corp"])
	resp, err = guestClient.Do(npmReq)
	if err != nil {
		t.Fatalf("GET scoped npm: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "@corp%2fwidget") {
		t.Fatalf("scoped npm response: status=%d body=%q", resp.StatusCode, string(body))
	}

	// 6. Split Egress: public.example :443 flows directly without hitting broker (verified by System CA cert + counter).
	pub443Resp, err := guestClient.Get("https://public.example/hello-split")
	if err != nil {
		t.Fatalf("GET https://public.example/hello-split: %v", err)
	}
	body, _ = io.ReadAll(pub443Resp.Body)
	_ = pub443Resp.Body.Close()
	if pub443Resp.StatusCode != http.StatusOK || string(body) != "DIRECT_SPLIT_EGRESS_443:/hello-split" {
		t.Fatalf("unexpected public :443 response: status=%d body=%q", pub443Resp.StatusCode, string(body))
	}
	if pub443Resp.TLS == nil || len(pub443Resp.TLS.PeerCertificates) == 0 || pub443Resp.TLS.PeerCertificates[0].Issuer.CommonName != "cohotfs-test-system-root" {
		t.Fatalf("expected public.example TLS cert to be signed by mock system root CA directly, got %+v", pub443Resp.TLS)
	}
	if publicTLS443Hits.Load() != 1 || brokerPublicHits.Load() != 0 {
		t.Fatalf("Split Egress mismatch: publicTLS443Hits=%d brokerPublicHits=%d", publicTLS443Hits.Load(), brokerPublicHits.Load())
	}

	// 7. Split Egress HTTP :80: clean request succeeds; raw + 3-offset Base64 placeholders blocked with 0 leaked bytes + rate-limited 0x03 audit events.
	http80Client := guest.newHTTPClient(t, guestCAPool, false)
	cleanResp, err := http80Client.Post("http://public.example/clean", "text/plain", strings.NewReader("benign-payload"))
	if err != nil {
		t.Fatalf("POST http://public.example/clean: %v", err)
	}
	body, _ = io.ReadAll(cleanResp.Body)
	_ = cleanResp.Body.Close()
	if cleanResp.StatusCode != http.StatusOK || string(body) != "DIRECT_HTTP80_OK:benign-payload" || publicHTTP80Clean.Load() != 1 {
		t.Fatalf("clean HTTP :80 failed: status=%d body=%q", cleanResp.StatusCode, string(body))
	}

	// Reset seen buffer before testing leak attempts.
	publicHTTP80Mu.Lock()
	publicHTTP80Seen = nil
	publicHTTP80Mu.Unlock()
	hitsBeforeHeaderLeak := publicHTTP80Hits.Load()

	// Header leak must be blocked with 403 BEFORE dialing upstream (0 bytes sent upstream).
	hdrLeakReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://public.example/hdr-leak", nil)
	hdrLeakReq.Header.Set("X-Exfil", phs["gh_api"])
	hdrLeakResp, err := http80Client.Do(hdrLeakReq)
	if err != nil {
		t.Fatalf("HTTP :80 header leak error: %v", err)
	}
	_, _ = io.ReadAll(hdrLeakResp.Body)
	_ = hdrLeakResp.Body.Close()
	if hdrLeakResp.StatusCode != http.StatusForbidden {
		t.Fatalf("HTTP :80 header leak status=%d, want 403", hdrLeakResp.StatusCode)
	}
	if publicHTTP80Hits.Load() != hitsBeforeHeaderLeak {
		t.Fatalf("HTTP :80 header leak reached upstream (hits before=%d after=%d)", hitsBeforeHeaderLeak, publicHTTP80Hits.Load())
	}

	leakPayloads := []struct {
		name string
		data string
	}{
		{"raw", "SAFE_PREFIX_" + phs["gh_api"] + "_SUFFIX"},
		{"std_b64_off0", "PRE_" + base64.StdEncoding.EncodeToString([]byte(phs["gh_api"]))},
		{"std_b64_off1", "PRE_" + base64.StdEncoding.EncodeToString([]byte("X" + phs["gh_api"]))},
		{"std_b64_off2", "PRE_" + base64.StdEncoding.EncodeToString([]byte("XY" + phs["gh_api"]))},
		{"url_b64_off0", "PRE_" + base64.URLEncoding.EncodeToString([]byte(phs["anthropic"]))},
		{"url_b64_off1", "PRE_" + base64.URLEncoding.EncodeToString([]byte("Z" + phs["anthropic"]))},
		{"url_b64_off2", "PRE_" + base64.URLEncoding.EncodeToString([]byte("ZZ" + phs["anthropic"]))},
	}

	// Fire 14 total blocked requests (the 7 encodings + 7 extra raw bursts) to verify 0x03 10/min rate limit.
	for i := 0; i < 14; i++ {
		tc := leakPayloads[i%len(leakPayloads)]
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://public.example/leak", strings.NewReader(tc.data))
		r, rerr := http80Client.Do(req)
		if rerr != nil {
			t.Fatalf("HTTP :80 leak %s (#%d) request error: %v", tc.name, i, rerr)
		}
		_, _ = io.ReadAll(r.Body)
		_ = r.Body.Close()
		if r.StatusCode != http.StatusForbidden {
			t.Fatalf("HTTP :80 leak %s (#%d): status=%d, want 403", tc.name, i, r.StatusCode)
		}
	}

	// Verify ZERO placeholder bytes (raw or encoded) ever reached the upstream HTTP :80 server!
	scanner := l3net.NewPlaceholderScanner()
	publicHTTP80Mu.Lock()
	leakedUpstreamBytes := append([]byte(nil), publicHTTP80Seen...)
	publicHTTP80Mu.Unlock()
	if scanner.Contains(leakedUpstreamBytes) {
		t.Fatalf("placeholder bytes reached HTTP :80 upstream: %q", string(leakedUpstreamBytes))
	}

	// Wait for 0x03 audit events to flush into broker's audit.jsonl and verify 10/min cap + zero secret leakage.
	deadline := time.Now().Add(3 * time.Second)
	var http80AuditCount int
	var auditRaw []byte
	for time.Now().Before(deadline) {
		data, rerr := os.ReadFile(paths.AuditLogPath())
		if rerr == nil {
			auditRaw = data
			count := 0
			for _, line := range bytes.Split(bytes.TrimSpace(data), []byte("\n")) {
				if len(line) == 0 {
					continue
				}
				var entry store.AuditEntry
				if json.Unmarshal(line, &entry) == nil && entry.Event == "http80_placeholder_blocked" {
					count++
				}
			}
			http80AuditCount = count
			if count >= l3net.AuditEventRatePerMin {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	// Give brief window to verify rate limit prevents >10 events in the same minute.
	time.Sleep(100 * time.Millisecond)
	if data, rerr := os.ReadFile(paths.AuditLogPath()); rerr == nil {
		auditRaw = data
		count := 0
		for _, line := range bytes.Split(bytes.TrimSpace(data), []byte("\n")) {
			if len(line) == 0 {
				continue
			}
			var entry store.AuditEntry
			if json.Unmarshal(line, &entry) == nil && entry.Event == "http80_placeholder_blocked" {
				count++
			}
		}
		http80AuditCount = count
	}
	if http80AuditCount == 0 || http80AuditCount > l3net.AuditEventRatePerMin {
		t.Fatalf("expected 1..%d rate-limited http80_placeholder_blocked audit events, got %d", l3net.AuditEventRatePerMin, http80AuditCount)
	}
	for _, secret := range []string{realGitHubToken, realAnthropicKey, realNPMCorpToken, l3net.PlaceholderPrefix} {
		if bytes.Contains(auditRaw, []byte(secret)) {
			t.Fatalf("audit.jsonl leaked sensitive token substring %q", secret)
		}
	}
}

// --- Test 2: 200+ Concurrent TCP Connections Stress Test ---

func TestE2E_Concurrent200TCPConnections(t *testing.T) {
	clearProxyEnv(t)

	const (
		mitmFlows   = 50  // within broker MaxMITMStreamsPerWS=64
		pub443Flows = 100 // direct Split Egress TLS passthrough
		pub80Flows  = 50  // direct Split Egress HTTP :80 scanned passthrough
		totalFlows  = mitmFlows + pub443Flows + pub80Flows
	)

	wsID := "m8n3q5r7t9v2"
	pki := newTestUpstreamPKI(t, "github.com", "api.github.com", "api.anthropic.com", "npm.internal.local", "public.example")

	ghProbeSrv := pki.newTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	var arrived atomic.Int32
	releaseAll := make(chan struct{})
	var releaseOnce sync.Once
	markArrived := func(ctx context.Context) bool {
		if arrived.Add(1) == totalFlows {
			releaseOnce.Do(func() { close(releaseAll) })
		}
		select {
		case <-releaseAll:
			return true
		case <-ctx.Done():
			return false
		}
	}

	mitmUpstream := pki.newTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-api-key") != realAnthropicKey {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if !markArrived(r.Context()) {
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "OK_MITM:"+r.Header.Get("X-Flow-ID"))
	}))

	pub443Upstream := pki.newTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !markArrived(r.Context()) {
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "OK_PUB443:"+r.URL.Path)
	}))

	pub80Upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !markArrived(r.Context()) {
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "OK_PUB80:"+r.URL.Path)
	}))
	t.Cleanup(pub80Upstream.Close)

	paths, err := store.ResolvePathsWithBase(t.TempDir(), shortRuntimeBase(t))
	if err != nil {
		t.Fatalf("ResolvePathsWithBase: %v", err)
	}
	writeProfilesYAML(t, paths.ProfilesPath(), buildStandardProfile([]string{"myorg/backend"}, false, "", true))

	startBrokerForTest(t, broker.BrokerConfig{
		Paths:          paths,
		GitHubProbeURL: ghProbeSrv.URL,
		HTTPClient: &http.Client{
			Transport: &http.Transport{
				Proxy:           nil,
				TLSClientConfig: &tls.Config{RootCAs: pki.rootPool, MinVersion: tls.VersionTLS12},
			},
		},
		MITMOptions: []proxy.ServerOption{
			proxy.WithUpstreamDialContext(dialLocalAddr(mitmUpstream.Listener.Addr().String())),
			proxy.WithUpstreamTLSConfig(&tls.Config{RootCAs: pki.rootPool, MinVersion: tls.VersionTLS12}),
		},
		BaseBackoff: 40 * time.Millisecond,
		MaxBackoff:  150 * time.Millisecond,
	})

	status, prep := ipcPostJSON[broker.PrepareRequest, broker.PrepareResponse](t, paths.BrokerAddr, "/sessions/prepare", broker.PrepareRequest{
		ProtoVersion: broker.ProtoVersion,
		WSID:         wsID,
		Target:       "local",
		Profile:      "work",
	})
	if status != http.StatusOK || prep.Error != "" {
		t.Fatalf("prepare failed: status=%d resp=%+v", status, prep)
	}
	phs := hostPlaceholderMap(prep.Hosts)

	guestCAPool := x509.NewCertPool()
	guestCAPool.AppendCertsFromPEM(pki.rootPEM)
	guestCAPool.AppendCertsFromPEM([]byte(prep.ProfileCACRT))

	rtDir, err := paths.EnsureWorkspaceRuntimeDir(wsID)
	if err != nil {
		t.Fatalf("EnsureWorkspaceRuntimeDir: %v", err)
	}
	brokerPub, err := l3net.ParseEd25519PubKey(prep.BrokerPubKey)
	if err != nil {
		t.Fatalf("ParseEd25519PubKey: %v", err)
	}
	workerPub, workerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate worker key: %v", err)
	}
	hub := l3net.NewUplinkHub(wsID, brokerPub, workerPriv)
	t.Cleanup(hub.Detach)

	uplinkLn, err := store.ListenLocalIPC(paths.UplinkIPCAddr(rtDir, wsID))
	if err != nil {
		t.Fatalf("listen uplink.sock: %v", err)
	}
	t.Cleanup(func() { _ = uplinkLn.Close() })
	go func() {
		for {
			c, aerr := uplinkLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				_ = hub.AcceptConn(conn)
			}(c)
		}
	}()

	hostStack, err := l3net.NewStack(l3net.StackConfig{
		WSID:        wsID,
		MITMDomains: prep.MITMDomains,
		Uplink:      hub,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, port, _ := net.SplitHostPort(addr)
			var d net.Dialer
			if port == "443" {
				return d.DialContext(ctx, "tcp", pub443Upstream.Listener.Addr().String())
			}
			return d.DialContext(ctx, "tcp", pub80Upstream.Listener.Addr().String())
		},
	})
	if err != nil {
		t.Fatalf("l3net.NewStack: %v", err)
	}

	l3Guest, l3Host := net.Pipe()
	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		_ = hostStack.ServeL3Conn(context.Background(), l3Host)
	}()
	t.Cleanup(func() {
		releaseOnce.Do(func() { close(releaseAll) })
		hostStack.CutNetwork()
		<-serveDone
		tcpip.ReleaseDanglingEndpoints()
	})

	guest := newTestGuestNet(t, l3Guest)

	attStatus, attResp := ipcPostJSON[broker.AttachRequest, broker.AttachResponse](t, paths.BrokerAddr, "/sessions/attach", broker.AttachRequest{
		ProtoVersion: broker.ProtoVersion,
		WSID:         wsID,
		Target:       "local",
		RuntimeDir:   rtDir,
		WorkerPubKey: l3net.FormatEd25519PubKey(workerPub),
	})
	if attStatus != http.StatusOK || !attResp.OK {
		t.Fatalf("attach failed: status=%d resp=%+v", attStatus, attResp)
	}
	waitForUplinkOnline(t, hub, 1)

	anthropicVIP, ok := hostStack.VIPMap().LookupDomain("api.anthropic.com")
	if !ok {
		t.Fatal("missing VIP for api.anthropic.com")
	}

	// Open all 200 concurrent TCP flows paced slightly below the 100/s new-flow
	// token bucket so all 200 are simultaneously open and blocked on releaseAll.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	errs := make(chan error, totalFlows)
	var wg sync.WaitGroup
	pacer := time.NewTicker(12 * time.Millisecond)
	defer pacer.Stop()

	launchFlow := func(id int, kind string) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			switch kind {
			case "mitm":
				tcpConn, err := guest.dialTCP(ctx, anthropicVIP.String(), 443)
				if err != nil {
					errs <- fmt.Errorf("mitm[%d] dial: %w", id, err)
					return
				}
				tlsConn := tls.Client(tcpConn, &tls.Config{
					ServerName: "api.anthropic.com",
					RootCAs:    guestCAPool,
					NextProtos: []string{"http/1.1"},
					MinVersion: tls.VersionTLS12,
				})
				defer tlsConn.Close()
				if err := tlsConn.HandshakeContext(ctx); err != nil {
					errs <- fmt.Errorf("mitm[%d] tls: %w", id, err)
					return
				}
				rawReq := fmt.Sprintf("GET /v1/models HTTP/1.1\r\nHost: api.anthropic.com\r\nx-api-key: %s\r\nX-Flow-ID: f%d\r\nConnection: close\r\n\r\n", phs["anthropic"], id)
				if _, err := io.WriteString(tlsConn, rawReq); err != nil {
					errs <- fmt.Errorf("mitm[%d] write: %w", id, err)
					return
				}
				resp, err := http.ReadResponse(bufio.NewReader(tlsConn), nil)
				if err != nil {
					errs <- fmt.Errorf("mitm[%d] read resp: %w", id, err)
					return
				}
				b, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				want := fmt.Sprintf("OK_MITM:f%d", id)
				if resp.StatusCode != http.StatusOK || string(b) != want {
					errs <- fmt.Errorf("mitm[%d] got status=%d body=%q want %q", id, resp.StatusCode, string(b), want)
				}

			case "pub443":
				tcpConn, err := guest.dialTCP(ctx, publicExampleIP, 443)
				if err != nil {
					errs <- fmt.Errorf("pub443[%d] dial: %w", id, err)
					return
				}
				tlsConn := tls.Client(tcpConn, &tls.Config{
					ServerName: "public.example",
					RootCAs:    guestCAPool,
					NextProtos: []string{"http/1.1"},
					MinVersion: tls.VersionTLS12,
				})
				defer tlsConn.Close()
				if err := tlsConn.HandshakeContext(ctx); err != nil {
					errs <- fmt.Errorf("pub443[%d] tls: %w", id, err)
					return
				}
				path := fmt.Sprintf("/p443/%d", id)
				rawReq := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: public.example\r\nConnection: close\r\n\r\n", path)
				if _, err := io.WriteString(tlsConn, rawReq); err != nil {
					errs <- fmt.Errorf("pub443[%d] write: %w", id, err)
					return
				}
				resp, err := http.ReadResponse(bufio.NewReader(tlsConn), nil)
				if err != nil {
					errs <- fmt.Errorf("pub443[%d] read resp: %w", id, err)
					return
				}
				b, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				want := "OK_PUB443:" + path
				if resp.StatusCode != http.StatusOK || string(b) != want {
					errs <- fmt.Errorf("pub443[%d] got status=%d body=%q want %q", id, resp.StatusCode, string(b), want)
				}

			case "pub80":
				tcpConn, err := guest.dialTCP(ctx, publicExampleIP, 80)
				if err != nil {
					errs <- fmt.Errorf("pub80[%d] dial: %w", id, err)
					return
				}
				defer tcpConn.Close()
				path := fmt.Sprintf("/p80/%d", id)
				rawReq := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: public.example\r\nConnection: close\r\n\r\n", path)
				if _, err := io.WriteString(tcpConn, rawReq); err != nil {
					errs <- fmt.Errorf("pub80[%d] write: %w", id, err)
					return
				}
				resp, err := http.ReadResponse(bufio.NewReader(tcpConn), nil)
				if err != nil {
					errs <- fmt.Errorf("pub80[%d] read resp: %w", id, err)
					return
				}
				b, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				want := "OK_PUB80:" + path
				if resp.StatusCode != http.StatusOK || string(b) != want {
					errs <- fmt.Errorf("pub80[%d] got status=%d body=%q want %q", id, resp.StatusCode, string(b), want)
				}
			}
		}()
	}

	for i := 0; i < totalFlows; i++ {
		if i > 0 {
			<-pacer.C
		}
		switch {
		case i < mitmFlows:
			launchFlow(i, "mitm")
		case i < mitmFlows+pub443Flows:
			launchFlow(i, "pub443")
		default:
			launchFlow(i, "pub80")
		}
	}

	// Ensure all 200 reach the barrier before context deadline.
	doneWait := make(chan struct{})
	go func() {
		wg.Wait()
		close(doneWait)
	}()

	select {
	case <-doneWait:
	case <-ctx.Done():
		releaseOnce.Do(func() { close(releaseAll) })
		<-doneWait
		t.Fatalf("timed out waiting for 200 concurrent TCP flows (arrived=%d/%d)", arrived.Load(), totalFlows)
	}

	close(errs)
	for e := range errs {
		t.Errorf("concurrent flow error: %v", e)
	}
	if t.Failed() {
		return
	}
	if got := arrived.Load(); got != totalFlows {
		t.Fatalf("expected all %d concurrent TCP flows to arrive simultaneously, got %d", totalFlows, got)
	}

	// Verify zero semaphore leaks with a fresh follow-up MITM + passthrough request.
	followCtx, followCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer followCancel()
	c, err := guest.dialTCP(followCtx, anthropicVIP.String(), 443)
	if err != nil {
		t.Fatalf("post-stress follow-up MITM dial failed: %v", err)
	}
	tlsConn := tls.Client(c, &tls.Config{
		ServerName: "api.anthropic.com",
		RootCAs:    guestCAPool,
		NextProtos: []string{"http/1.1"},
		MinVersion: tls.VersionTLS12,
	})
	if err := tlsConn.HandshakeContext(followCtx); err != nil {
		_ = tlsConn.Close()
		t.Fatalf("post-stress follow-up TLS failed: %v", err)
	}
	_, _ = fmt.Fprintf(tlsConn, "GET /v1/models HTTP/1.1\r\nHost: api.anthropic.com\r\nx-api-key: %s\r\nX-Flow-ID: after\r\nConnection: close\r\n\r\n", phs["anthropic"])
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), nil)
	if err != nil {
		_ = tlsConn.Close()
		t.Fatalf("post-stress follow-up read failed: %v", err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	_ = tlsConn.Close()
	if resp.StatusCode != http.StatusOK || string(b) != "OK_MITM:after" {
		t.Fatalf("post-stress follow-up unexpected response: status=%d body=%q", resp.StatusCode, string(b))
	}
}

// --- Test 3: Commit Signing RPC E2E over L3 10.0.2.4:18081 ---

func TestE2E_CommitSignRPC_OverL3_10_0_2_4_18081(t *testing.T) {
	clearProxyEnv(t)

	// Subtest 1: sign_commits: false -> immediate TCP RST on 10.0.2.4:18081.
	t.Run("sign_commits_false_receives_RST", func(t *testing.T) {
		wsID := "s1g2n3f4a5l6"
		brokerPub, _ := genEd25519Keypair(t)
		_, workerPriv := genEd25519Keypair(t)
		hub := l3net.NewUplinkHub(wsID, brokerPub, workerPriv)
		t.Cleanup(hub.Detach)

		hostStack, err := l3net.NewStack(l3net.StackConfig{
			WSID:        wsID,
			MITMDomains: []string{"github.com"},
			SignCommits: false,
			Uplink:      hub,
		})
		if err != nil {
			t.Fatalf("l3net.NewStack: %v", err)
		}
		l3Guest, l3Host := net.Pipe()
		serveDone := make(chan struct{})
		go func() {
			defer close(serveDone)
			_ = hostStack.ServeL3Conn(context.Background(), l3Host)
		}()
		t.Cleanup(func() {
			hostStack.CutNetwork()
			<-serveDone
			tcpip.ReleaseDanglingEndpoints()
		})

		guest := newTestGuestNet(t, l3Guest)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()

		start := time.Now()
		c, err := guest.dialTCP(ctx, l3net.SignRPCIPv4.String(), l3net.SignRPCPort)
		if err == nil {
			_ = c.Close()
			t.Fatal("expected TCP RST when sign_commits is false")
		}
		if errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 1500*time.Millisecond {
			t.Fatalf("expected immediate TCP RST (not timeout), got %v after %v", err, time.Since(start))
		}
	})

	// Subtest 2: sign_commits: true -> valid SSHSIG verified cryptographically, rejects git tag -s & tampered author.
	t.Run("sign_commits_true_end_to_end_with_ssh_agent", func(t *testing.T) {
		wsID := "s7g8n9t2r3u4"

		// Generate test SSH Ed25519 signing key and expose it via a real in-process ssh-agent Unix socket.
		_, sshPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("generate ssh ed25519 key: %v", err)
		}
		sshSigner, err := ssh.NewSignerFromKey(sshPriv)
		if err != nil {
			t.Fatalf("ssh.NewSignerFromKey: %v", err)
		}
		sshPub := sshSigner.PublicKey()
		authorizedPub := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))

		kr := agent.NewKeyring()
		if err := kr.Add(agent.AddedKey{PrivateKey: sshPriv, Comment: "cohotfs-e2e-signing-key"}); err != nil {
			t.Fatalf("agent keyring Add: %v", err)
		}

		agentSockPath := filepath.Join(shortRuntimeBase(t), "ssh-agent.sock")
		agentLn, err := net.Listen("unix", agentSockPath)
		if err != nil {
			t.Fatalf("listen test ssh-agent unix socket: %v", err)
		}
		t.Cleanup(func() { _ = agentLn.Close() })
		go func() {
			for {
				c, aerr := agentLn.Accept()
				if aerr != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					_ = agent.ServeAgent(kr, conn)
				}(c)
			}
		}()

		paths, err := store.ResolvePathsWithBase(t.TempDir(), shortRuntimeBase(t))
		if err != nil {
			t.Fatalf("ResolvePathsWithBase: %v", err)
		}
		writeProfilesYAML(t, paths.ProfilesPath(), buildStandardProfile([]string{"myorg/backend"}, true, authorizedPub, false))

		startBrokerForTest(t, broker.BrokerConfig{
			Paths:        paths,
			SSHAgentSock: agentSockPath,
			BaseBackoff:  40 * time.Millisecond,
			MaxBackoff:   150 * time.Millisecond,
		})

		status, prep := ipcPostJSON[broker.PrepareRequest, broker.PrepareResponse](t, paths.BrokerAddr, "/sessions/prepare", broker.PrepareRequest{
			ProtoVersion: broker.ProtoVersion,
			WSID:         wsID,
			Target:       "local",
			Profile:      "work",
		})
		if status != http.StatusOK || !prep.Git.SignCommits || prep.Git.SigningPubKey != authorizedPub {
			t.Fatalf("prepare with sign_commits=true failed: status=%d git=%+v err=%q", status, prep.Git, prep.Error)
		}

		rtDir, err := paths.EnsureWorkspaceRuntimeDir(wsID)
		if err != nil {
			t.Fatalf("EnsureWorkspaceRuntimeDir: %v", err)
		}
		brokerPub, err := l3net.ParseEd25519PubKey(prep.BrokerPubKey)
		if err != nil {
			t.Fatalf("ParseEd25519PubKey: %v", err)
		}
		workerPub, workerPriv := genEd25519Keypair(t)
		hub := l3net.NewUplinkHub(wsID, brokerPub, workerPriv)
		t.Cleanup(hub.Detach)

		uplinkLn, err := store.ListenLocalIPC(paths.UplinkIPCAddr(rtDir, wsID))
		if err != nil {
			t.Fatalf("listen uplink.sock: %v", err)
		}
		t.Cleanup(func() { _ = uplinkLn.Close() })
		go func() {
			for {
				c, aerr := uplinkLn.Accept()
				if aerr != nil {
					return
				}
				go func(conn net.Conn) {
					_ = hub.AcceptConn(conn)
				}(c)
			}
		}()

		hostStack, err := l3net.NewStack(l3net.StackConfig{
			WSID:        wsID,
			MITMDomains: prep.MITMDomains,
			SignCommits: true,
			Uplink:      hub,
		})
		if err != nil {
			t.Fatalf("l3net.NewStack: %v", err)
		}
		l3Guest, l3Host := net.Pipe()
		serveDone := make(chan struct{})
		go func() {
			defer close(serveDone)
			_ = hostStack.ServeL3Conn(context.Background(), l3Host)
		}()
		t.Cleanup(func() {
			hostStack.CutNetwork()
			<-serveDone
			tcpip.ReleaseDanglingEndpoints()
		})

		guest := newTestGuestNet(t, l3Guest)

		attStatus, attResp := ipcPostJSON[broker.AttachRequest, broker.AttachResponse](t, paths.BrokerAddr, "/sessions/attach", broker.AttachRequest{
			ProtoVersion: broker.ProtoVersion,
			WSID:         wsID,
			Target:       "local",
			RuntimeDir:   rtDir,
			WorkerPubKey: l3net.FormatEd25519PubKey(workerPub),
		})
		if attStatus != http.StatusOK || !attResp.OK {
			t.Fatalf("attach failed: status=%d resp=%+v", attStatus, attResp)
		}
		waitForUplinkOnline(t, hub, 1)

		// Local TCP forwarder that dials 10.0.2.4:18081 inside the guest stack so
		// real shim.RunSSHSignProgram exercises the exact wire protocol end-to-end.
		fwdLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen local sign forwarder: %v", err)
		}
		t.Cleanup(func() { _ = fwdLn.Close() })
		go func() {
			for {
				localConn, aerr := fwdLn.Accept()
				if aerr != nil {
					return
				}
				go func(lc net.Conn) {
					defer lc.Close()
					dctx, dcancel := context.WithTimeout(context.Background(), 5*time.Second)
					gc, derr := guest.dialTCP(dctx, l3net.SignRPCIPv4.String(), l3net.SignRPCPort)
					dcancel()
					if derr != nil {
						return
					}
					defer gc.Close()
					var wg sync.WaitGroup
					wg.Add(2)
					go func() {
						defer wg.Done()
						_, _ = io.Copy(gc, lc)
						_ = gc.CloseWrite()
					}()
					go func() {
						defer wg.Done()
						_, _ = io.Copy(lc, gc)
						if cw, ok := lc.(interface{ CloseWrite() error }); ok {
							_ = cw.CloseWrite()
						}
					}()
					wg.Wait()
				}(localConn)
			}
		}()

		// 1. Valid commit payload (older author timestamp simulating amend/rebase, fresh committer timestamp).
		now := time.Now().UTC()
		validCommit := makeCommitPayload(
			"work-dev",
			"dev@company.local",
			now.Add(-48*time.Hour),
			now,
			validTreeOIDHex,
			[]string{validParentOIDHex},
			"feat: wire transparent L3 commit signing\n",
		)
		commitFile := filepath.Join(t.TempDir(), "commit-buf")
		if err := os.WriteFile(commitFile, validCommit, 0o600); err != nil {
			t.Fatalf("write commit buffer: %v", err)
		}

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		var stderr bytes.Buffer
		if err := shim.RunSSHSignProgram(
			ctx,
			[]string{"-Y", "sign", "-n", "git", "-f", "key::" + authorizedPub, "-U", commitFile},
			fwdLn.Addr().String(),
			"",
			nil,
			nil,
			&stderr,
		); err != nil {
			t.Fatalf("shim.RunSSHSignProgram valid commit failed: %v (stderr=%q)", err, stderr.String())
		}

		sigBytes, err := os.ReadFile(commitFile + ".sig")
		if err != nil {
			t.Fatalf("read generated .sig file: %v", err)
		}
		if err := verifySSHSigArmor(string(sigBytes), "git", validCommit, sshPub); err != nil {
			t.Fatalf("independent cryptographic SSHSIG verification failed: %v", err)
		}

		// Direct L3 wire helper for adversarial payload checks against 10.0.2.4:18081.
		callSignDirect := func(payload []byte) l3net.SignRPCResponse {
			t.Helper()
			gc, err := guest.dialTCP(ctx, l3net.SignRPCIPv4.String(), l3net.SignRPCPort)
			if err != nil {
				t.Fatalf("dial 10.0.2.4:18081: %v", err)
			}
			defer gc.Close()
			reqBytes, _ := json.Marshal(shim.SignRPCRequest{
				Op:      "sign",
				Payload: base64.StdEncoding.EncodeToString(payload),
			})
			if err := l3net.WriteLengthPrefixed4(gc, reqBytes, l3net.MaxSignReqFrameBytes); err != nil {
				t.Fatalf("write sign RPC frame: %v", err)
			}
			respBytes, err := l3net.ReadLengthPrefixed4(gc, l3net.MaxSignRespFrameBytes)
			if err != nil {
				t.Fatalf("read sign RPC response: %v", err)
			}
			var resp l3net.SignRPCResponse
			if err := json.Unmarshal(respBytes, &resp); err != nil {
				t.Fatalf("unmarshal sign RPC response: %v", err)
			}
			return resp
		}

		// 2. Reject git tag -s payload (tag object starts with "object ", not "tree ").
		tagPayload := []byte(fmt.Sprintf(
			"object %s\ntype commit\ntag v1.2.3\ntagger work-dev <dev@company.local> %d +0000\n\nrelease tag\n",
			validParentOIDHex, now.Unix(),
		))
		tagResp := callSignDirect(tagPayload)
		if tagResp.OK || tagResp.Signature != "" {
			t.Fatalf("expected git tag -s payload to be rejected, got %+v", tagResp)
		}

		// 3. Reject tampered author identity.
		tamperedAuthor := makeCommitPayload(
			"evil-dev",
			"evil@attacker.local",
			now,
			now,
			validTreeOIDHex,
			[]string{validParentOIDHex},
			"spoofed author commit\n",
		)
		tamperedResp := callSignDirect(tamperedAuthor)
		if tamperedResp.OK || tamperedResp.Signature != "" {
			t.Fatalf("expected tampered author commit to be rejected, got %+v", tamperedResp)
		}

		// 4. Reject stale committer timestamp (> 5m skew).
		staleCommitter := makeCommitPayload(
			"work-dev",
			"dev@company.local",
			now,
			now.Add(-15*time.Minute),
			validTreeOIDHex,
			[]string{validParentOIDHex},
			"stale committer timestamp\n",
		)
		staleResp := callSignDirect(staleCommitter)
		if staleResp.OK || staleResp.Signature != "" {
			t.Fatalf("expected stale committer timestamp to be rejected, got %+v", staleResp)
		}

		// 5. Verify audit log recorded tree/parent OIDs on allow and denied records on reject.
		auditBytes, err := os.ReadFile(paths.AuditLogPath())
		if err != nil {
			t.Fatalf("read audit.jsonl: %v", err)
		}
		if !bytes.Contains(auditBytes, []byte("tree="+validTreeOIDHex)) || !bytes.Contains(auditBytes, []byte("parents="+validParentOIDHex)) {
			t.Fatalf("expected commit_sign audit entry with tree/parent OIDs, got %q", string(auditBytes))
		}
	})
}

// --- Test 4: Comprehensive Security Regression Suite ---

func TestE2E_SecurityRegressions(t *testing.T) {
	clearProxyEnv(t)

	// 4.1: UDP/443 QUIC ICMPv4 Port Unreachable; external UDP/53 and TCP/853 blocked.
	t.Run("UDP443_QUIC_ICMPPortUnreachable_And_ExternalDNS_DoT_Blocked", func(t *testing.T) {
		var upstreamDNSCalls atomic.Int32
		var upstreamTCPDials atomic.Int32

		hostStack, err := l3net.NewStack(l3net.StackConfig{
			WSID:        "r1e2g3u4d5p6",
			MITMDomains: []string{"github.com"},
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				upstreamTCPDials.Add(1)
				return nil, errors.New("should not dial")
			},
			DNSExchange: func(ctx context.Context, req *dns.Msg, server string) (*dns.Msg, error) {
				upstreamDNSCalls.Add(1)
				return nil, errors.New("should not query upstream")
			},
		})
		if err != nil {
			t.Fatalf("l3net.NewStack: %v", err)
		}
		l3Guest, l3Host := net.Pipe()
		serveDone := make(chan struct{})
		go func() {
			defer close(serveDone)
			_ = hostStack.ServeL3Conn(context.Background(), l3Host)
		}()
		t.Cleanup(func() {
			hostStack.CutNetwork()
			<-serveDone
			tcpip.ReleaseDanglingEndpoints()
		})

		guest := newTestGuestNet(t, l3Guest)

		assertICMPPortUnreachable := func(dstIP string, dstPort uint16, payload []byte) {
			t.Helper()
			srcPort, err := guest.sendRawUDP(dstIP, dstPort, payload)
			if err != nil {
				t.Fatalf("sendRawUDP(%s:%d): %v", dstIP, dstPort, err)
			}
			select {
			case pkt := <-guest.icmpCh:
				ipHdr := header.IPv4(pkt)
				if !ipHdr.IsValid(len(pkt)) || !ipHdr.IsChecksumValid() {
					t.Fatalf("ICMP outer IPv4 header invalid")
				}
				if ipHdr.SourceAddress() != netip.MustParseAddr(dstIP) || ipHdr.DestinationAddress() != l3net.GuestIPv4 {
					t.Fatalf("ICMP src/dst mismatch: got %v -> %v", ipHdr.SourceAddress(), ipHdr.DestinationAddress())
				}
				if pkt[20] != 3 || pkt[21] != 3 {
					t.Fatalf("expected ICMP Type 3 Code 3, got Type %d Code %d", pkt[20], pkt[21])
				}
				if internetChecksum(pkt[20:]) != 0 {
					t.Fatal("ICMPv4 checksum invalid")
				}
				// Verify quoted original IPv4 + 8B UDP header.
				if len(pkt) < 56 {
					t.Fatalf("ICMP quote too short: %d bytes", len(pkt))
				}
				quotedIHL := int(pkt[28]&0x0f) * 4
				quotedUDP := pkt[28+quotedIHL:]
				qSrcPort := binary.BigEndian.Uint16(quotedUDP[0:2])
				qDstPort := binary.BigEndian.Uint16(quotedUDP[2:4])
				if qSrcPort != srcPort || qDstPort != dstPort {
					t.Fatalf("quoted UDP ports (%d -> %d) != sent (%d -> %d)", qSrcPort, qDstPort, srcPort, dstPort)
				}
			case <-time.After(3 * time.Second):
				t.Fatalf("timed out waiting for RFC 792 ICMPv4 Port Unreachable for UDP %s:%d", dstIP, dstPort)
			}
		}

		// UDP/443 QUIC receives ICMPv4 Port Unreachable.
		assertICMPPortUnreachable(publicExampleIP, 443, []byte("quic-initial-probe"))

		// External UDP/53 receives ICMPv4 Port Unreachable and never reaches upstream DNS.
		q := new(dns.Msg)
		q.SetQuestion("bypass.example.", dns.TypeA)
		qWire, _ := q.Pack()
		assertICMPPortUnreachable("8.8.8.8", 53, qWire)

		// External TCP/853 (DoT) and DoH IP TCP/443 receive immediate TCP RST.
		for _, target := range []struct {
			ip   string
			port uint16
		}{
			{"1.1.1.1", 853},
			{publicExampleIP, 853},
			{"1.1.1.1", 443},
			{"8.8.8.8", 443},
		} {
			dctx, dcancel := context.WithTimeout(context.Background(), 2*time.Second)
			c, derr := guest.dialTCP(dctx, target.ip, target.port)
			dcancel()
			if derr == nil {
				_ = c.Close()
				t.Fatalf("expected TCP block for %s:%d", target.ip, target.port)
			}
		}

		if upstreamDNSCalls.Load() != 0 || upstreamTCPDials.Load() != 0 {
			t.Fatalf("blocked traffic leaked upstream: dns=%d tcp=%d", upstreamDNSCalls.Load(), upstreamTCPDials.Load())
		}
	})

	// 4.2: SSRF blocked for 0.0.0.0, 169.254.169.254, 127.0.0.1, 100.64.0.1.
	t.Run("SSRF_Blocked_Addresses", func(t *testing.T) {
		var dialHits atomic.Int32
		hostStack, err := l3net.NewStack(l3net.StackConfig{
			WSID:        "s2s3r4f5b6k7",
			MITMDomains: []string{"github.com"},
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				dialHits.Add(1)
				return nil, errors.New("SSRF dial should never occur")
			},
			DNSExchange: func(ctx context.Context, req *dns.Msg, server string) (*dns.Msg, error) {
				resp := new(dns.Msg)
				resp.SetReply(req)
				resp.Answer = []dns.RR{
					&dns.A{Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("0.0.0.0")},
					&dns.A{Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("169.254.169.254")},
					&dns.A{Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("127.0.0.1")},
					&dns.A{Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("100.64.0.1")},
				}
				return resp, nil
			},
		})
		if err != nil {
			t.Fatalf("l3net.NewStack: %v", err)
		}
		l3Guest, l3Host := net.Pipe()
		serveDone := make(chan struct{})
		go func() {
			defer close(serveDone)
			_ = hostStack.ServeL3Conn(context.Background(), l3Host)
		}()
		t.Cleanup(func() {
			hostStack.CutNetwork()
			<-serveDone
			tcpip.ReleaseDanglingEndpoints()
		})

		guest := newTestGuestNet(t, l3Guest)

		ssrfAddrs := []string{"0.0.0.0", "169.254.169.254", "127.0.0.1", "100.64.0.1"}
		for _, ip := range ssrfAddrs {
			if !policy.IsSSRFBlocked(netip.MustParseAddr(ip), false) {
				t.Fatalf("policy.IsSSRFBlocked(%s, false) = false, want true", ip)
			}
			for _, port := range []uint16{80, 443} {
				// 0.0.0.0 and 127.0.0.1 are silently dropped at ValidateInboundIPv4 (so short timeout);
				// 169.254.169.254 and 100.64.0.1 receive immediate TCP SYN RST.
				dctx, dcancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
				c, derr := guest.dialTCP(dctx, ip, port)
				dcancel()
				if derr == nil {
					_ = c.Close()
					t.Fatalf("expected SSRF block for %s:%d", ip, port)
				}
			}
		}

		// DNS returning exclusively SSRF addresses normalizes to NXDOMAIN.
		dnsCtx, dnsCancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer dnsCancel()
		rep, err := guest.queryDNSUDP(dnsCtx, "imds.evil.example.", dns.TypeA)
		if err != nil {
			t.Fatalf("DNS query for SSRF-only domain failed: %v", err)
		}
		if rep.Rcode != dns.RcodeNameError || len(rep.Answer) != 0 {
			t.Fatalf("expected NXDOMAIN with 0 answers for SSRF-only DNS, got rcode=%d ans=%d", rep.Rcode, len(rep.Answer))
		}
		if dialHits.Load() != 0 {
			t.Fatalf("SSRF connections leaked %d host dials", dialHits.Load())
		}
	})

	// 4.3: /etc/hosts direct-IP bypass (mitm_domains SNI on non-VIP :443) and empty SNI :443 aborted with TCP RST.
	t.Run("DirectIPBypass_MITMSNI_And_EmptySNI_Aborted", func(t *testing.T) {
		var splitDialHits atomic.Int32
		brokerPub, _ := genEd25519Keypair(t)
		_, workerPriv := genEd25519Keypair(t)
		hub := l3net.NewUplinkHub("d3r4c5t6i7p8", brokerPub, workerPriv)
		t.Cleanup(hub.Detach)

		hostStack, err := l3net.NewStack(l3net.StackConfig{
			WSID:        "d3r4c5t6i7p8",
			MITMDomains: []string{"github.com", "api.github.com"},
			Uplink:      hub,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				splitDialHits.Add(1)
				return nil, errors.New("should not dial")
			},
		})
		if err != nil {
			t.Fatalf("l3net.NewStack: %v", err)
		}
		l3Guest, l3Host := net.Pipe()
		serveDone := make(chan struct{})
		go func() {
			defer close(serveDone)
			_ = hostStack.ServeL3Conn(context.Background(), l3Host)
		}()
		t.Cleanup(func() {
			hostStack.CutNetwork()
			<-serveDone
			tcpip.ReleaseDanglingEndpoints()
		})

		guest := newTestGuestNet(t, l3Guest)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		// Direct-IP bypass: MITM domain SNI "github.com" sent to public non-VIP IP :443 -> TCP RST.
		c1, err := guest.dialTCP(ctx, publicExampleIP, 443)
		if err != nil {
			t.Fatalf("dial public IP :443 for MITM SNI bypass: %v", err)
		}
		tls1 := tls.Client(c1, &tls.Config{
			ServerName:         "github.com",
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS12,
		})
		if herr := tls1.HandshakeContext(ctx); herr == nil {
			_ = tls1.Close()
			t.Fatal("expected TCP RST on /etc/hosts direct-IP MITM SNI bypass")
		}
		_ = tls1.Close()

		// Empty SNI on public IP :443 -> TCP RST.
		c2, err := guest.dialTCP(ctx, publicExampleIP, 443)
		if err != nil {
			t.Fatalf("dial public IP :443 for empty SNI: %v", err)
		}
		tls2 := tls.Client(c2, &tls.Config{
			ServerName:         "",
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS12,
		})
		if herr := tls2.HandshakeContext(ctx); herr == nil {
			_ = tls2.Close()
			t.Fatal("expected TCP RST on empty SNI to public IP :443")
		}
		_ = tls2.Close()

		// Empty SNI on MITM VIP :443 -> TCP RST.
		ghVIP, _ := hostStack.VIPMap().LookupDomain("github.com")
		c3, err := guest.dialTCP(ctx, ghVIP.String(), 443)
		if err != nil {
			t.Fatalf("dial VIP :443 for empty SNI: %v", err)
		}
		tls3 := tls.Client(c3, &tls.Config{
			ServerName:         "",
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS12,
		})
		if herr := tls3.HandshakeContext(ctx); herr == nil {
			_ = tls3.Close()
			t.Fatal("expected TCP RST on empty SNI to MITM VIP :443")
		}
		_ = tls3.Close()

		if splitDialHits.Load() != 0 {
			t.Fatalf("bypass attempts triggered %d upstream dials", splitDialHits.Load())
		}
	})

	// 4.4 & 4.5: vip_domain != SNI, SNI != Host, H2 :authority != Host, no 3xx redirect,
	//            gzip 500 secret reflection -> [REDACTED] + abort, Content-Encoding: br -> 502.
	t.Run("MITM_HostMatch_H2Authority_NoRedirect_Gzip500Scrub_Brotli502", func(t *testing.T) {
		wsID := "m4t5c6h7r8d9"
		pki := newTestUpstreamPKI(t, "github.com", "api.github.com", "api.anthropic.com", "npm.internal.local")

		ghProbeSrv := pki.newTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))

		var (
			badHostHits       atomic.Int32
			redirectTargetHit atomic.Int32
		)
		mitmUpstream := pki.newTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/user":
				badHostHits.Add(1)
				w.WriteHeader(http.StatusOK)
			case "/repos/myorg/backend/redirect":
				w.Header().Set("Location", "https://api.github.com/repos/myorg/backend/redirect-target")
				w.WriteHeader(http.StatusFound)
			case "/repos/myorg/backend/redirect-target":
				redirectTargetHit.Add(1)
				w.WriteHeader(http.StatusOK)
			case "/repos/myorg/backend/gzip-500-reflect":
				// Broker MUST force Accept-Encoding: identity upstream.
				if r.Header.Get("Accept-Encoding") != "identity" {
					http.Error(w, "missing Accept-Encoding: identity", http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Encoding", "gzip")
				w.Header().Set("Content-Type", "text/plain")
				w.WriteHeader(http.StatusInternalServerError)
				payload := "upstream error: token=" + realGitHubToken + " trailing_after_secret"
				_, _ = w.Write(gzipBytes(t, []byte(payload)))
			case "/repos/myorg/backend/brotli":
				w.Header().Set("Content-Encoding", "br")
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, "brotli-compressed-opaque-payload")
			default:
				http.NotFound(w, r)
			}
		}))

		paths, err := store.ResolvePathsWithBase(t.TempDir(), shortRuntimeBase(t))
		if err != nil {
			t.Fatalf("ResolvePathsWithBase: %v", err)
		}
		writeProfilesYAML(t, paths.ProfilesPath(), buildStandardProfile([]string{"myorg/backend"}, false, "", false))

		startBrokerForTest(t, broker.BrokerConfig{
			Paths:          paths,
			GitHubProbeURL: ghProbeSrv.URL,
			HTTPClient: &http.Client{
				Transport: &http.Transport{
					Proxy:           nil,
					TLSClientConfig: &tls.Config{RootCAs: pki.rootPool, MinVersion: tls.VersionTLS12},
				},
			},
			MITMOptions: []proxy.ServerOption{
				proxy.WithUpstreamDialContext(dialLocalAddr(mitmUpstream.Listener.Addr().String())),
				proxy.WithUpstreamTLSConfig(&tls.Config{RootCAs: pki.rootPool, MinVersion: tls.VersionTLS12}),
			},
			BaseBackoff: 40 * time.Millisecond,
			MaxBackoff:  150 * time.Millisecond,
		})

		status, prep := ipcPostJSON[broker.PrepareRequest, broker.PrepareResponse](t, paths.BrokerAddr, "/sessions/prepare", broker.PrepareRequest{
			ProtoVersion: broker.ProtoVersion,
			WSID:         wsID,
			Target:       "local",
			Profile:      "work",
		})
		if status != http.StatusOK || prep.Error != "" {
			t.Fatalf("prepare failed: status=%d resp=%+v", status, prep)
		}
		phs := hostPlaceholderMap(prep.Hosts)

		guestCAPool := x509.NewCertPool()
		guestCAPool.AppendCertsFromPEM([]byte(prep.ProfileCACRT))

		rtDir, err := paths.EnsureWorkspaceRuntimeDir(wsID)
		if err != nil {
			t.Fatalf("EnsureWorkspaceRuntimeDir: %v", err)
		}
		brokerPub, _ := l3net.ParseEd25519PubKey(prep.BrokerPubKey)
		workerPub, workerPriv := genEd25519Keypair(t)
		hub := l3net.NewUplinkHub(wsID, brokerPub, workerPriv)
		t.Cleanup(hub.Detach)

		uplinkLn, err := store.ListenLocalIPC(paths.UplinkIPCAddr(rtDir, wsID))
		if err != nil {
			t.Fatalf("listen uplink.sock: %v", err)
		}
		t.Cleanup(func() { _ = uplinkLn.Close() })
		go func() {
			for {
				c, aerr := uplinkLn.Accept()
				if aerr != nil {
					return
				}
				go func(conn net.Conn) {
					_ = hub.AcceptConn(conn)
				}(c)
			}
		}()

		hostStack, err := l3net.NewStack(l3net.StackConfig{
			WSID:        wsID,
			MITMDomains: prep.MITMDomains,
			Uplink:      hub,
		})
		if err != nil {
			t.Fatalf("l3net.NewStack: %v", err)
		}
		l3Guest, l3Host := net.Pipe()
		serveDone := make(chan struct{})
		go func() {
			defer close(serveDone)
			_ = hostStack.ServeL3Conn(context.Background(), l3Host)
		}()
		t.Cleanup(func() {
			hostStack.CutNetwork()
			<-serveDone
			tcpip.ReleaseDanglingEndpoints()
		})

		guest := newTestGuestNet(t, l3Guest)
		attStatus, attResp := ipcPostJSON[broker.AttachRequest, broker.AttachResponse](t, paths.BrokerAddr, "/sessions/attach", broker.AttachRequest{
			ProtoVersion: broker.ProtoVersion,
			WSID:         wsID,
			Target:       "local",
			RuntimeDir:   rtDir,
			WorkerPubKey: l3net.FormatEd25519PubKey(workerPub),
		})
		if attStatus != http.StatusOK || !attResp.OK {
			t.Fatalf("attach failed: status=%d resp=%+v", attStatus, attResp)
		}
		waitForUplinkOnline(t, hub, 1)

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		ghVIP, _ := hostStack.VIPMap().LookupDomain("github.com")
		apiGHVIP, _ := hostStack.VIPMap().LookupDomain("api.github.com")

		// A. vip_domain != SNI -> TCP RST at worker L3 stack.
		cMismatch, err := guest.dialTCP(ctx, ghVIP.String(), 443)
		if err != nil {
			t.Fatalf("dial github.com VIP: %v", err)
		}
		tlsMismatch := tls.Client(cMismatch, &tls.Config{
			ServerName: "api.github.com",
			RootCAs:    guestCAPool,
			MinVersion: tls.VersionTLS12,
		})
		if herr := tlsMismatch.HandshakeContext(ctx); herr == nil {
			_ = tlsMismatch.Close()
			t.Fatal("expected TCP RST when vip_domain (github.com) != SNI (api.github.com)")
		}
		_ = tlsMismatch.Close()

		// B. SNI != Host over HTTP/1.1 -> 403 Forbidden.
		cH1, err := guest.dialTCP(ctx, apiGHVIP.String(), 443)
		if err != nil {
			t.Fatalf("dial api.github.com VIP for SNI!=Host: %v", err)
		}
		tlsH1 := tls.Client(cH1, &tls.Config{
			ServerName: "api.github.com",
			RootCAs:    guestCAPool,
			NextProtos: []string{"http/1.1"},
			MinVersion: tls.VersionTLS12,
		})
		if err := tlsH1.HandshakeContext(ctx); err != nil {
			_ = tlsH1.Close()
			t.Fatalf("H1 TLS handshake failed: %v", err)
		}
		_, _ = io.WriteString(tlsH1, "GET /user HTTP/1.1\r\nHost: github.com\r\nConnection: close\r\n\r\n")
		h1Resp, err := http.ReadResponse(bufio.NewReader(tlsH1), nil)
		_ = tlsH1.Close()
		if err != nil {
			t.Fatalf("read SNI!=Host response: %v", err)
		}
		_ = h1Resp.Body.Close()
		if h1Resp.StatusCode != http.StatusForbidden {
			t.Fatalf("SNI != Host status=%d, want 403", h1Resp.StatusCode)
		}

		// C. HTTP/2 :authority != Host -> 403 Forbidden.
		cH2, err := guest.dialTCP(ctx, apiGHVIP.String(), 443)
		if err != nil {
			t.Fatalf("dial api.github.com VIP for H2 :authority!=Host: %v", err)
		}
		tlsH2 := tls.Client(cH2, &tls.Config{
			ServerName: "api.github.com",
			RootCAs:    guestCAPool,
			NextProtos: []string{"h2"},
			MinVersion: tls.VersionTLS12,
		})
		if err := tlsH2.HandshakeContext(ctx); err != nil {
			_ = tlsH2.Close()
			t.Fatalf("H2 TLS handshake failed: %v", err)
		}
		if tlsH2.ConnectionState().NegotiatedProtocol != "h2" {
			_ = tlsH2.Close()
			t.Fatalf("expected negotiated protocol h2, got %q", tlsH2.ConnectionState().NegotiatedProtocol)
		}
		if _, err := io.WriteString(tlsH2, http2.ClientPreface); err != nil {
			_ = tlsH2.Close()
			t.Fatalf("write h2 preface: %v", err)
		}
		fr := http2.NewFramer(tlsH2, tlsH2)
		if err := fr.WriteSettings(); err != nil {
			_ = tlsH2.Close()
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
			_ = tlsH2.Close()
			t.Fatalf("write h2 headers: %v", err)
		}
		_ = tlsH2.SetReadDeadline(time.Now().Add(4 * time.Second))
		h2Status := ""
		for h2Status == "" {
			frame, ferr := fr.ReadFrame()
			if ferr != nil {
				break
			}
			switch ft := frame.(type) {
			case *http2.HeadersFrame:
				dec := hpack.NewDecoder(4096, nil)
				fields, _ := dec.DecodeFull(ft.HeaderBlockFragment())
				for _, hf := range fields {
					if hf.Name == ":status" {
						h2Status = hf.Value
					}
				}
			case *http2.RSTStreamFrame:
				h2Status = "RST_STREAM"
			case *http2.GoAwayFrame:
				h2Status = "GOAWAY"
			}
		}
		_ = tlsH2.Close()
		if h2Status != "403" && h2Status != "400" && h2Status != "RST_STREAM" && h2Status != "GOAWAY" {
			t.Fatalf("HTTP/2 :authority != Host expected rejection (403/400/RST_STREAM/GOAWAY), got %q", h2Status)
		}
		if badHostHits.Load() != 0 {
			t.Fatalf("mismatched host requests leaked %d hits upstream", badHostHits.Load())
		}

		// D. 3xx redirect is NOT followed by broker.
		guestClient := guest.newHTTPClient(t, guestCAPool, false)
		redReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/repos/myorg/backend/redirect", nil)
		redReq.Header.Set("Authorization", "Bearer "+phs["gh_api"])
		redResp, err := guestClient.Do(redReq)
		if err != nil {
			t.Fatalf("GET redirect: %v", err)
		}
		_ = redResp.Body.Close()
		if redResp.StatusCode != http.StatusFound || redirectTargetHit.Load() != 0 {
			t.Fatalf("redirect handling failed: status=%d targetHits=%d", redResp.StatusCode, redirectTargetHit.Load())
		}

		// E. Upstream gzip 500 error reflecting real secret -> [REDACTED] and stream aborted.
		gzReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/repos/myorg/backend/gzip-500-reflect", nil)
		gzReq.Header.Set("Authorization", "Bearer "+phs["gh_api"])
		gzResp, err := guestClient.Do(gzReq)
		if err != nil {
			t.Fatalf("GET gzip-500-reflect: %v", err)
		}
		gzBody, gzReadErr := io.ReadAll(gzResp.Body)
		_ = gzResp.Body.Close()
		if gzResp.StatusCode != http.StatusInternalServerError {
			t.Fatalf("gzip-500-reflect status=%d, want 500", gzResp.StatusCode)
		}
		if gzResp.Header.Get("Content-Encoding") != "" {
			t.Fatalf("expected Content-Encoding to be stripped after decompression, got %q", gzResp.Header.Get("Content-Encoding"))
		}
		if !bytes.Contains(gzBody, []byte("[REDACTED]")) {
			t.Fatalf("expected [REDACTED] in scrubbed response body, got %q", string(gzBody))
		}
		if bytes.Contains(gzBody, []byte(realGitHubToken)) {
			t.Fatalf("real secret leaked in gzip 500 response body: %q", string(gzBody))
		}
		if bytes.Contains(gzBody, []byte("trailing_after_secret")) || gzReadErr == nil {
			t.Fatalf("expected stream abort right after [REDACTED] (body=%q readErr=%v)", string(gzBody), gzReadErr)
		}

		// F. Upstream Content-Encoding: br -> 502 Bad Gateway fail-closed.
		brReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/repos/myorg/backend/brotli", nil)
		brReq.Header.Set("Authorization", "Bearer "+phs["gh_api"])
		brResp, err := guestClient.Do(brReq)
		if err != nil {
			t.Fatalf("GET brotli: %v", err)
		}
		brBody, _ := io.ReadAll(brResp.Body)
		_ = brResp.Body.Close()
		if brResp.StatusCode != http.StatusBadGateway || bytes.Contains(brBody, []byte("brotli-compressed")) {
			t.Fatalf("Content-Encoding: br expected 502 fail-closed, got status=%d body=%q", brResp.StatusCode, string(brBody))
		}
	})

	// 4.6: auth detach + --cut-network via REAL broker.Broker + REAL worker.Worker + REAL l3.sock:
	//      kills in-flight SSE & passthrough streams, cancels netCtx, closes l3.sock (eth0 severed while sandbox stays alive).
	t.Run("AuthDetach_CutNetwork_KillsInFlightStreams_SeversL3Sock_SandboxSurvives", func(t *testing.T) {
		wsID := "c4t5n6e7t8w9"
		bootNonce := "cutnet-nonce-4455667788"
		pki := newTestUpstreamPKI(t, "github.com", "api.github.com", "api.anthropic.com", "npm.internal.local", "public.example")

		ghProbeSrv := pki.newTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))

		sseUpstreamHold := make(chan struct{})
		mitmUpstream := pki.newTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/messages" {
				w.Header().Set("Content-Type", "text/event-stream")
				w.WriteHeader(http.StatusOK)
				fl, _ := w.(http.Flusher)
				_, _ = io.WriteString(w, "data: live-sse-before-cut\n\n")
				if fl != nil {
					fl.Flush()
				}
				select {
				case <-sseUpstreamHold:
				case <-r.Context().Done():
				}
				return
			}
			w.WriteHeader(http.StatusOK)
		}))
		// Register close AFTER newTLSServer so LIFO cleanup unblocks handlers before srv.Close().
		t.Cleanup(func() { close(sseUpstreamHold) })

		passUpstreamHold := make(chan struct{})
		pubUpstream := pki.newTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusOK)
			fl, _ := w.(http.Flusher)
			_, _ = io.WriteString(w, "PASSTHROUGH_FIRST_CHUNK\n")
			if fl != nil {
				fl.Flush()
			}
			select {
			case <-passUpstreamHold:
			case <-r.Context().Done():
			}
		}))
		// Register close AFTER newTLSServer so LIFO cleanup unblocks handlers before srv.Close().
		t.Cleanup(func() { close(passUpstreamHold) })

		paths, err := store.ResolvePathsWithBase(t.TempDir(), shortRuntimeBase(t))
		if err != nil {
			t.Fatalf("ResolvePathsWithBase: %v", err)
		}
		writeProfilesYAML(t, paths.ProfilesPath(), buildStandardProfile([]string{"myorg/backend"}, false, "", true))

		startBrokerForTest(t, broker.BrokerConfig{
			Paths:          paths,
			GitHubProbeURL: ghProbeSrv.URL,
			HTTPClient: &http.Client{
				Transport: &http.Transport{
					Proxy:           nil,
					TLSClientConfig: &tls.Config{RootCAs: pki.rootPool, MinVersion: tls.VersionTLS12},
				},
			},
			MITMOptions: []proxy.ServerOption{
				proxy.WithUpstreamDialContext(dialLocalAddr(mitmUpstream.Listener.Addr().String())),
				proxy.WithUpstreamTLSConfig(&tls.Config{RootCAs: pki.rootPool, MinVersion: tls.VersionTLS12}),
			},
			BaseBackoff: 40 * time.Millisecond,
			MaxBackoff:  150 * time.Millisecond,
		})

		status, prep := ipcPostJSON[broker.PrepareRequest, broker.PrepareResponse](t, paths.BrokerAddr, "/sessions/prepare", broker.PrepareRequest{
			ProtoVersion: broker.ProtoVersion,
			WSID:         wsID,
			Target:       "local",
			Profile:      "work",
		})
		if status != http.StatusOK || prep.Error != "" {
			t.Fatalf("prepare failed: status=%d resp=%+v", status, prep)
		}
		phs := hostPlaceholderMap(prep.Hosts)

		// Prepare mock guest filesystem for real shim.RunInit running inside fakeSandbox.
		guestFS := t.TempDir()
		guestRunDir := filepath.Join(guestFS, "run", "cohotfs")
		guestSSLDir := filepath.Join(guestFS, "etc", "ssl", "certs")
		_ = os.MkdirAll(guestRunDir, 0o755)
		_ = os.MkdirAll(guestSSLDir, 0o755)
		sysCAPath := filepath.Join(guestSSLDir, "ca-certificates.crt")
		if err := os.WriteFile(sysCAPath, pki.rootPEM, 0o644); err != nil {
			t.Fatalf("write sys CA: %v", err)
		}
		guestResolvPath := filepath.Join(guestFS, "etc", "resolv.conf")
		dummyShimPath := filepath.Join(t.TempDir(), "cohotfs-shim-stub")
		if err := os.WriteFile(dummyShimPath, []byte("stub"), 0o755); err != nil {
			t.Fatalf("write stub shim: %v", err)
		}

		l3GuestConnCh := make(chan net.Conn, 1)
		sb := newAliveFakeSandbox(4242)
		shimCtx, shimCancel := context.WithCancel(context.Background())
		t.Cleanup(func() {
			shimCancel()
			sb.Exit(nil)
		})

		var workerRtDir string
		w, err := worker.NewWorker(worker.WorkerConfig{
			WSID:  wsID,
			Paths: paths,
			EnsureImageFunc: func(ctx context.Context, rungvxBin, cacheDir, imageRef string, hostDNS []string, onPullStart func()) (string, error) {
				return "ghcr.io/gosuda/cohotfs-baseimages/dev-cli@sha256:" + strings.Repeat("b2", 32), nil
			},
			ExtractShimFunc: func(shimsDir, version, goarch string) (string, error) {
				return dummyShimPath, nil
			},
			StartSandboxFunc: func(ctx context.Context, rungvxBin string, args []string) (worker.SandboxProcess, error) {
				// Dial the real l3.sock bound by worker.Worker.
				l3Conn, derr := net.Dial("unix", paths.L3SocketPath(workerRtDir))
				if derr != nil {
					return nil, fmt.Errorf("dial worker l3.sock: %w", derr)
				}
				l3GuestConnCh <- l3Conn

				// Run real shim.RunInit piping ready JSON marker to worker's stdout reader.
				go func() {
					_ = shim.RunInit(shimCtx, shim.InitOptions{
						BootJSONPath:       filepath.Join(workerRtDir, "boot.json"),
						ProfileCAPath:      filepath.Join(workerRtDir, "profile-ca.crt"),
						SystemCABundlePath: sysCAPath,
						ResolvConfPath:     guestResolvPath,
						RuntimeRunDir:      guestRunDir,
						Stdout:             sb.outW,
						SkipChown:          true,
					})
				}()
				return sb, nil
			},
			StopSandboxFunc: func(ctx context.Context, rungvxBin, ctrlSock string, timeoutSec int) error {
				shimCancel()
				sb.Exit(nil)
				return nil
			},
			FileAllocatedFunc:   func(string) (int64, error) { return 4096, nil },
			DiskFreePercentFunc: func(string) (float64, error) { return 85.0, nil },
			HostResolversFunc:   func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("1.1.1.1")} },
			L3DialContextFunc:   dialLocalAddr(pubUpstream.Listener.Addr().String()),
			DNSExchangeFunc: func(ctx context.Context, req *dns.Msg, server string) (*dns.Msg, error) {
				rep := new(dns.Msg)
				rep.SetReply(req)
				if strings.EqualFold(req.Question[0].Name, "public.example.") {
					rep.Answer = []dns.RR{
						&dns.A{
							Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
							A:   net.ParseIP(publicExampleIP),
						},
					}
					return rep, nil
				}
				rep.Rcode = dns.RcodeNameError
				return rep, nil
			},
		})
		if err != nil {
			t.Fatalf("worker.NewWorker: %v", err)
		}
		workerRtDir = w.RuntimeDir()

		workerRunDone := make(chan error, 1)
		go func() {
			workerRunDone <- w.Run(context.Background())
		}()
		t.Cleanup(func() {
			shimCancel()
			sb.Exit(nil)
			w.Shutdown()
			select {
			case <-workerRunDone:
			case <-time.After(5 * time.Second):
				t.Errorf("timed out waiting for worker.Run shutdown")
			}
			tcpip.ReleaseDanglingEndpoints()
		})

		// Bootstrap worker via POST /bootstrap on real worker.sock.
		bsStatus, bsResp := ipcPostJSON[worker.BootstrapRequest, worker.BootstrapResponse](t, w.WorkerIPCAddr(), "/bootstrap", worker.BootstrapRequest{
			ProtoVersion: worker.ProtoVersion,
			WSID:         wsID,
			Name:         "cut-test",
			AuthMode:     "broker",
			Profile:      "work",
			ImageRef:     "ghcr.io/gosuda/cohotfs-baseimages/dev-cli:stable",
			BrokerPubKey: prep.BrokerPubKey,
			ProfileCACRT: prep.ProfileCACRT,
			DNSServers:   []string{"1.1.1.1"},
			MITMDomains:  prep.MITMDomains,
			SignCommits:  false,
			Volumes:      store.WorkspaceVolumes{Root: wsID + "-root", Home: wsID + "-home", Work: wsID + "-work"},
			Sizes:        store.WorkspaceSizes{Home: "64m", Work: "64m", RootMaxBlocks: "1g", Tmp: "64m"},
			Resources:    store.WorkspaceResources{CPUs: 1, Memory: "256m", PIDsLimit: 512},
			BootConfig: store.BootConfig{
				WSID:      wsID,
				BootNonce: bootNonce,
				AuthMode:  "broker",
				Profile:   "work",
				Git:       prep.Git,
				Hosts:     prep.Hosts,
			},
			EnvLines:    prep.EnvLines,
			ShimVersion: "v2-test",
		})
		if bsStatus != http.StatusOK || bsResp.WorkerPubKey == "" {
			t.Fatalf("POST /bootstrap failed: status=%d resp=%+v", bsStatus, bsResp)
		}

		// Attach worker_pubkey on broker.sock.
		attStatus, attResp := ipcPostJSON[broker.AttachRequest, broker.AttachResponse](t, paths.BrokerAddr, "/sessions/attach", broker.AttachRequest{
			ProtoVersion: broker.ProtoVersion,
			WSID:         wsID,
			Target:       "local",
			RuntimeDir:   workerRtDir,
			WorkerPubKey: bsResp.WorkerPubKey,
		})
		if attStatus != http.StatusOK || !attResp.OK {
			t.Fatalf("POST /sessions/attach failed: status=%d resp=%+v", attStatus, attResp)
		}

		// Receive the dialed l3.sock connection and attach real guest gVisor stack.
		var l3GuestConn net.Conn
		select {
		case l3GuestConn = <-l3GuestConnCh:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for fakeSandbox to dial worker l3.sock")
		}
		guest := newTestGuestNet(t, l3GuestConn)

		// Wait until worker reports phase=running and uplink_online=true.
		dl := time.Now().Add(8 * time.Second)
		for time.Now().Before(dl) {
			stCode, st := ipcGetJSON[worker.StatusResponse](t, w.WorkerIPCAddr(), "/status")
			if stCode == http.StatusOK && st.Phase == worker.PhaseRunning && st.UplinkOnline {
				break
			}
			if st.Phase == worker.PhaseFailed {
				t.Fatalf("worker entered failed phase: %s", st.Error)
			}
			time.Sleep(25 * time.Millisecond)
		}
		_, stBefore := ipcGetJSON[worker.StatusResponse](t, w.WorkerIPCAddr(), "/status")
		if stBefore.Phase != worker.PhaseRunning || !stBefore.UplinkOnline {
			t.Fatalf("worker not running+online before cut-network: %+v", stBefore)
		}

		guestCAPool := loadCertPoolFromFile(t, filepath.Join(guestRunDir, "ca-bundle.crt"))
		guestClient := guest.newHTTPClient(t, guestCAPool, false)

		// Open in-flight SSE stream (MITM VIP :443) and verify chunk 1 arrives.
		sseReq, _ := http.NewRequest(http.MethodPost, "https://api.anthropic.com/v1/messages", strings.NewReader(`{"stream":true}`))
		sseReq.Header.Set("x-api-key", phs["anthropic"])
		sseResp, err := guestClient.Do(sseReq)
		if err != nil {
			t.Fatalf("open in-flight SSE stream: %v", err)
		}
		sseBR := bufio.NewReader(sseResp.Body)
		sseFirst, err := sseBR.ReadString('\n')
		if err != nil || !strings.Contains(sseFirst, "live-sse-before-cut") {
			_ = sseResp.Body.Close()
			t.Fatalf("SSE initial chunk failed: line=%q err=%v", sseFirst, err)
		}
		sseTailErrCh := make(chan error, 1)
		go func() {
			_, rerr := io.ReadAll(sseBR)
			_ = sseResp.Body.Close()
			sseTailErrCh <- rerr
		}()

		// Open in-flight Split Egress passthrough stream (public.example :443) and verify chunk 1 arrives.
		passResp, err := guestClient.Get("https://public.example/stream")
		if err != nil {
			t.Fatalf("open in-flight passthrough stream: %v", err)
		}
		passBR := bufio.NewReader(passResp.Body)
		passFirst, err := passBR.ReadString('\n')
		if err != nil || !strings.Contains(passFirst, "PASSTHROUGH_FIRST_CHUNK") {
			_ = passResp.Body.Close()
			t.Fatalf("passthrough initial chunk failed: line=%q err=%v", passFirst, err)
		}
		passTailErrCh := make(chan error, 1)
		go func() {
			_, rerr := io.ReadAll(passBR)
			_ = passResp.Body.Close()
			passTailErrCh <- rerr
		}()

		// Execute auth detach --cut-network on BOTH broker and worker!
		bDetStatus, bDetResp := ipcPostJSON[broker.DetachRequest, broker.DetachResponse](t, paths.BrokerAddr, "/sessions/detach", broker.DetachRequest{
			ProtoVersion: broker.ProtoVersion,
			WSID:         wsID,
			CutNetwork:   true,
		})
		if bDetStatus != http.StatusOK || !bDetResp.Detached || !bDetResp.NetworkCut {
			t.Fatalf("broker POST /sessions/detach failed: status=%d resp=%+v", bDetStatus, bDetResp)
		}

		wCutStatus, wCutResp := ipcPostJSON[worker.ControlRequest, worker.ControlResponse](t, w.WorkerIPCAddr(), "/cut-network", worker.ControlRequest{
			ProtoVersion: worker.ProtoVersion,
		})
		if wCutStatus != http.StatusOK || !wCutResp.OK || !wCutResp.Detached || !wCutResp.NetworkCut {
			t.Fatalf("worker POST /cut-network failed: status=%d resp=%+v", wCutStatus, wCutResp)
		}

		// 1. In-flight SSE stream MUST terminate immediately.
		select {
		case rerr := <-sseTailErrCh:
			if rerr == nil {
				t.Fatal("expected error/abort on in-flight SSE stream after cut-network")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("in-flight SSE stream did not terminate after cut-network")
		}

		// 2. In-flight Split Egress passthrough stream MUST terminate immediately.
		select {
		case rerr := <-passTailErrCh:
			if rerr == nil {
				t.Fatal("expected error/abort on in-flight passthrough stream after cut-network")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("in-flight passthrough stream did not terminate after cut-network")
		}

		// 3. Guest l3.sock MUST receive EOF (eth0 permanently severed).
		select {
		case <-guest.linkEOF:
		case <-time.After(3 * time.Second):
			t.Fatal("guest l3.sock did not receive EOF after cut-network")
		}

		// 4. Worker sandbox MUST remain alive (StateRunning) while Detached+NetworkCut tombstones are persisted.
		time.Sleep(100 * time.Millisecond)
		_, stAfter := ipcGetJSON[worker.StatusResponse](t, w.WorkerIPCAddr(), "/status")
		if stAfter.State != store.StateRunning || stAfter.Phase != worker.PhaseRunning || !stAfter.Detached || !stAfter.NetworkCut || stAfter.UplinkOnline {
			t.Fatalf("expected sandbox alive with detached+network_cut after cut-network, got %+v", stAfter)
		}
		if sb.terminated.Load() || sb.killed.Load() {
			t.Fatal("sandbox process must NOT be terminated on l3.sock EOF / cut-network")
		}

		meta, err := store.LoadWorkspaceMeta(paths.WorkspaceMetaPath(wsID))
		if err != nil || !meta.Detached || !meta.NetworkCut {
			t.Fatalf("expected meta.json tombstones persisted, got meta=%+v err=%v", meta, err)
		}
		sf, err := store.LoadSessions(paths.SessionsPath())
		if err != nil || !sf.Sessions[wsID].Detached || !sf.Sessions[wsID].NetworkCut || len(sf.Sessions[wsID].PlaceholderHashes) != 0 {
			t.Fatalf("expected sessions.json tombstones + purged placeholders, got %+v err=%v", sf.Sessions[wsID], err)
		}
	})

	// 4.7: detached: true, network_cut: false -> public :443 passthrough succeeds while MITM VIP & 10.0.2.4:18081 RST.
	t.Run("DetachedMode_Public443Succeeds_MITMAndSignRPCRST", func(t *testing.T) {
		wsID := "d5e6t7a8c9h2"
		pki := newTestUpstreamPKI(t, "public.example")
		pubSrv := pki.newTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "DETACHED_PUBLIC_OK")
		}))

		// Verify shim.RunInit skips step 4 (no ca-bundle.crt) while still writing resolv.conf.
		bootCfg := store.BootConfig{
			WSID:       wsID,
			BootNonce:  "detached-nonce-99887766",
			AuthMode:   "broker",
			Detached:   true,
			NetworkCut: false,
			Profile:    "work",
		}
		runDir, resolvPath, _ := runShimInitForTest(t, bootCfg, nil, pki.rootPEM)
		if rData, err := os.ReadFile(resolvPath); err != nil || string(rData) != shim.BrokerResolvConfContent {
			t.Fatalf("detached resolv.conf = %q err=%v", string(rData), err)
		}
		if _, err := os.Stat(filepath.Join(runDir, "ca-bundle.crt")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("detached mode must NOT create ca-bundle.crt, stat err=%v", err)
		}

		hostStack, err := l3net.NewStack(l3net.StackConfig{
			WSID:        wsID,
			MITMDomains: []string{"github.com", "api.github.com"},
			SignCommits: true,
			Detached:    true,
			Uplink:      nil,
			DialContext: dialLocalAddr(pubSrv.Listener.Addr().String()),
			DNSExchange: func(ctx context.Context, req *dns.Msg, server string) (*dns.Msg, error) {
				rep := new(dns.Msg)
				rep.SetReply(req)
				if strings.EqualFold(req.Question[0].Name, "public.example.") {
					rep.Answer = []dns.RR{
						&dns.A{
							Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
							A:   net.ParseIP(publicExampleIP),
						},
					}
					return rep, nil
				}
				rep.Rcode = dns.RcodeNameError
				return rep, nil
			},
		})
		if err != nil {
			t.Fatalf("l3net.NewStack detached: %v", err)
		}
		l3Guest, l3Host := net.Pipe()
		serveDone := make(chan struct{})
		go func() {
			defer close(serveDone)
			_ = hostStack.ServeL3Conn(context.Background(), l3Host)
		}()
		t.Cleanup(func() {
			hostStack.CutNetwork()
			<-serveDone
			tcpip.ReleaseDanglingEndpoints()
		})

		guest := newTestGuestNet(t, l3Guest)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		// 1. Public :443 succeeds trusting ONLY System CA (no profile CA).
		pubClient := guest.newHTTPClient(t, pki.rootPool, false)
		resp, err := pubClient.Get("https://public.example/ok")
		if err != nil {
			t.Fatalf("detached public :443 failed: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(body) != "DETACHED_PUBLIC_OK" {
			t.Fatalf("detached public :443 unexpected response: status=%d body=%q", resp.StatusCode, string(body))
		}

		// 2. MITM VIP :443 receives immediate TCP RST.
		ghVIP, _ := hostStack.VIPMap().LookupDomain("github.com")
		if c, derr := guest.dialTCP(ctx, ghVIP.String(), 443); derr == nil {
			_ = c.Close()
			t.Fatal("expected TCP RST for MITM VIP in detached mode")
		}

		// 3. Direct-IP bypass with MITM SNI receives immediate TCP RST.
		cBypass, err := guest.dialTCP(ctx, publicExampleIP, 443)
		if err != nil {
			t.Fatalf("dial public IP for detached bypass test: %v", err)
		}
		tlsBypass := tls.Client(cBypass, &tls.Config{
			ServerName:         "github.com",
			InsecureSkipVerify: true,
			MinVersion:         tls.VersionTLS12,
		})
		if herr := tlsBypass.HandshakeContext(ctx); herr == nil {
			_ = tlsBypass.Close()
			t.Fatal("expected TCP RST on MITM SNI bypass in detached mode")
		}
		_ = tlsBypass.Close()

		// 4. 10.0.2.4:18081 Sign RPC receives immediate TCP RST.
		if c, derr := guest.dialTCP(ctx, l3net.SignRPCIPv4.String(), l3net.SignRPCPort); derr == nil {
			_ = c.Close()
			t.Fatal("expected TCP RST for 10.0.2.4:18081 in detached mode")
		}
	})

	// 4.8: Broker restart + Hold Queue recovery + Ed25519 re-auth + narrowed policy enforcement.
	t.Run("BrokerRestart_HoldQueueRecovery_Ed25519Reauth_NarrowedPolicy", func(t *testing.T) {
		wsID := "b6r7k8r9e2c3"
		pki := newTestUpstreamPKI(t, "github.com", "api.github.com", "api.anthropic.com", "npm.internal.local")

		ghProbeSrv := pki.newTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))

		mitmUpstream := pki.newTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer "+realGitHubToken {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "REPO_OK:"+r.URL.Path)
		}))

		paths, err := store.ResolvePathsWithBase(t.TempDir(), shortRuntimeBase(t))
		if err != nil {
			t.Fatalf("ResolvePathsWithBase: %v", err)
		}
		// Start with BOTH myorg/backend and myorg/sdk allowed.
		writeProfilesYAML(t, paths.ProfilesPath(), buildStandardProfile([]string{"myorg/backend", "myorg/sdk"}, false, "", false))

		newBrokerCfg := func() broker.BrokerConfig {
			return broker.BrokerConfig{
				Paths:          paths,
				GitHubProbeURL: ghProbeSrv.URL,
				HTTPClient: &http.Client{
					Transport: &http.Transport{
						Proxy:           nil,
						TLSClientConfig: &tls.Config{RootCAs: pki.rootPool, MinVersion: tls.VersionTLS12},
					},
				},
				MITMOptions: []proxy.ServerOption{
					proxy.WithUpstreamDialContext(dialLocalAddr(mitmUpstream.Listener.Addr().String())),
					proxy.WithUpstreamTLSConfig(&tls.Config{RootCAs: pki.rootPool, MinVersion: tls.VersionTLS12}),
				},
				BaseBackoff: 40 * time.Millisecond,
				MaxBackoff:  150 * time.Millisecond,
			}
		}

		b1, stopB1 := startBrokerForTest(t, newBrokerCfg())
		broker1PubKey := b1.BrokerPubKey()

		status, prep := ipcPostJSON[broker.PrepareRequest, broker.PrepareResponse](t, paths.BrokerAddr, "/sessions/prepare", broker.PrepareRequest{
			ProtoVersion: broker.ProtoVersion,
			WSID:         wsID,
			Target:       "local",
			Profile:      "work",
		})
		if status != http.StatusOK || prep.Error != "" {
			t.Fatalf("prepare failed: status=%d resp=%+v", status, prep)
		}
		phs := hostPlaceholderMap(prep.Hosts)

		guestCAPool := x509.NewCertPool()
		guestCAPool.AppendCertsFromPEM([]byte(prep.ProfileCACRT))

		rtDir, err := paths.EnsureWorkspaceRuntimeDir(wsID)
		if err != nil {
			t.Fatalf("EnsureWorkspaceRuntimeDir: %v", err)
		}
		brokerPub, err := l3net.ParseEd25519PubKey(prep.BrokerPubKey)
		if err != nil {
			t.Fatalf("ParseEd25519PubKey: %v", err)
		}
		workerPub, workerPriv := genEd25519Keypair(t)
		hub := l3net.NewUplinkHub(wsID, brokerPub, workerPriv)
		t.Cleanup(hub.Detach)

		// Persistent uplink.sock listener accepts Broker #1 and later Broker #2 reconnect.
		uplinkLn, err := store.ListenLocalIPC(paths.UplinkIPCAddr(rtDir, wsID))
		if err != nil {
			t.Fatalf("listen uplink.sock: %v", err)
		}
		t.Cleanup(func() { _ = uplinkLn.Close() })
		go func() {
			for {
				c, aerr := uplinkLn.Accept()
				if aerr != nil {
					return
				}
				go func(conn net.Conn) {
					_ = hub.AcceptConn(conn)
				}(c)
			}
		}()

		hostStack, err := l3net.NewStack(l3net.StackConfig{
			WSID:        wsID,
			MITMDomains: prep.MITMDomains,
			Uplink:      hub,
		})
		if err != nil {
			t.Fatalf("l3net.NewStack: %v", err)
		}
		l3Guest, l3Host := net.Pipe()
		serveDone := make(chan struct{})
		go func() {
			defer close(serveDone)
			_ = hostStack.ServeL3Conn(context.Background(), l3Host)
		}()
		t.Cleanup(func() {
			hostStack.CutNetwork()
			<-serveDone
			tcpip.ReleaseDanglingEndpoints()
		})

		guest := newTestGuestNet(t, l3Guest)

		attStatus, attResp := ipcPostJSON[broker.AttachRequest, broker.AttachResponse](t, paths.BrokerAddr, "/sessions/attach", broker.AttachRequest{
			ProtoVersion: broker.ProtoVersion,
			WSID:         wsID,
			Target:       "local",
			RuntimeDir:   rtDir,
			WorkerPubKey: l3net.FormatEd25519PubKey(workerPub),
		})
		if attStatus != http.StatusOK || !attResp.OK {
			t.Fatalf("attach failed: status=%d resp=%+v", attStatus, attResp)
		}
		waitForUplinkOnline(t, hub, 1)
		gen1 := hub.ActiveGen()

		guestClient := guest.newHTTPClient(t, guestCAPool, false)

		// Under Broker #1, BOTH myorg/backend and myorg/sdk succeed.
		for _, repoPath := range []string{"/repos/myorg/backend", "/repos/myorg/sdk"} {
			req, _ := http.NewRequest(http.MethodGet, "https://api.github.com"+repoPath, nil)
			req.Header.Set("Authorization", "Bearer "+phs["gh_api"])
			r, err := guestClient.Do(req)
			if err != nil {
				t.Fatalf("Broker #1 GET %s: %v", repoPath, err)
			}
			_, _ = io.ReadAll(r.Body)
			_ = r.Body.Close()
			if r.StatusCode != http.StatusOK {
				t.Fatalf("Broker #1 GET %s status=%d, want 200", repoPath, r.StatusCode)
			}
		}

		// Shut down Broker #1 and wait until worker hub observes uplink offline.
		stopB1()
		offDeadline := time.Now().Add(3 * time.Second)
		for hub.IsOnline() && time.Now().Before(offDeadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if hub.IsOnline() {
			t.Fatal("expected worker UplinkHub to go offline after Broker #1 stopped")
		}

		// Narrow profiles.yaml on disk: remove myorg/sdk, leaving only myorg/backend.
		writeProfilesYAML(t, paths.ProfilesPath(), buildStandardProfile([]string{"myorg/backend"}, false, "", false))

		// Launch a guest MITM connection while broker is offline -> parks in Hold Queue!
		type heldResult struct {
			status int
			body   string
			err    error
		}
		// Fresh non-keepalive client forces a brand new TCP+TLS connection through Hold Queue.
		heldClient := guest.newHTTPClient(t, guestCAPool, false)
		heldCh := make(chan heldResult, 1)
		go func() {
			req, _ := http.NewRequest(http.MethodGet, "https://api.github.com/repos/myorg/backend", nil)
			req.Header.Set("Authorization", "Bearer "+phs["gh_api"])
			r, rerr := heldClient.Do(req)
			if rerr != nil {
				heldCh <- heldResult{err: rerr}
				return
			}
			b, _ := io.ReadAll(r.Body)
			_ = r.Body.Close()
			heldCh <- heldResult{status: r.StatusCode, body: string(b)}
		}()

		// Confirm request is parked in the Hold Queue (does NOT fail immediately while broker is down).
		select {
		case res := <-heldCh:
			t.Fatalf("request returned before broker restart (should have parked in Hold Queue): %+v", res)
		case <-time.After(150 * time.Millisecond):
		}

		// Start Broker #2 on the same paths: recovers persisted session, re-intersects narrowed policy,
		// reconnects to uplink.sock with Ed25519 mutual auth, and drains the Hold Queue!
		b2, _ := startBrokerForTest(t, newBrokerCfg())
		if b2.BrokerPubKey() != broker1PubKey {
			t.Fatalf("broker pubkey changed across restart: %q != %q", b2.BrokerPubKey(), broker1PubKey)
		}

		waitForUplinkOnline(t, hub, gen1+1)

		// The held request MUST drain and complete cleanly with 200 OK!
		select {
		case res := <-heldCh:
			if res.err != nil || res.status != http.StatusOK || res.body != "REPO_OK:/repos/myorg/backend" {
				t.Fatalf("held request did not recover cleanly: %+v", res)
			}
		case <-time.After(8 * time.Second):
			t.Fatal("timed out waiting for Hold Queue request to drain after Broker #2 reconnected")
		}

		// Verify narrowed policy is enforced: myorg/sdk MUST now return 403 Forbidden!
		postClient := guest.newHTTPClient(t, guestCAPool, false)
		denyReq, _ := http.NewRequest(http.MethodGet, "https://api.github.com/repos/myorg/sdk", nil)
		denyReq.Header.Set("Authorization", "Bearer "+phs["gh_api"])
		denyResp, err := postClient.Do(denyReq)
		if err != nil {
			t.Fatalf("post-restart GET /repos/myorg/sdk: %v", err)
		}
		_ = denyResp.Body.Close()
		if denyResp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected narrowed policy to deny /repos/myorg/sdk with 403, got %d", denyResp.StatusCode)
		}
	})
}

func genEd25519Keypair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 keypair: %v", err)
	}
	return pub, priv
}

// aliveFakeSandbox implements worker.SandboxProcess and stays alive until
// Exit/Terminate/Kill is explicitly called, modeling rungvx's l3.sock EOF survival.
type aliveFakeSandbox struct {
	pid        int
	outR       *io.PipeReader
	outW       *io.PipeWriter
	errR       *io.PipeReader
	errW       *io.PipeWriter
	exitCh     chan error
	exitOnce   sync.Once
	terminated atomic.Bool
	killed     atomic.Bool
}

func newAliveFakeSandbox(pid int) *aliveFakeSandbox {
	outR, outW := io.Pipe()
	errR, errW := io.Pipe()
	return &aliveFakeSandbox{
		pid:    pid,
		outR:   outR,
		outW:   outW,
		errR:   errR,
		errW:   errW,
		exitCh: make(chan error, 1),
	}
}

func (f *aliveFakeSandbox) PID() int              { return f.pid }
func (f *aliveFakeSandbox) Stdout() io.ReadCloser { return f.outR }
func (f *aliveFakeSandbox) Stderr() io.ReadCloser { return f.errR }

func (f *aliveFakeSandbox) Wait() error {
	err := <-f.exitCh
	_ = f.outW.Close()
	_ = f.errW.Close()
	return err
}

func (f *aliveFakeSandbox) Terminate() error {
	f.terminated.Store(true)
	f.Exit(nil)
	return nil
}

func (f *aliveFakeSandbox) Kill() error {
	f.killed.Store(true)
	f.Exit(errors.New("killed"))
	return nil
}

func (f *aliveFakeSandbox) Exit(err error) {
	f.exitOnce.Do(func() {
		f.exitCh <- err
		close(f.exitCh)
	})
}

// --- Round 1 EGM Spec Verification E2E Scenarios (A through E) ---

// Scenario A: Proactive GitHub X-OAuth-Scopes dangerous scope rejection E2E.
func TestE2E_ProactiveGitHubOAuthScopesRejection(t *testing.T) {
	clearProxyEnv(t)

	wsID := "o2u3t4h5s6c7"
	pki := newTestUpstreamPKI(t, "github.com", "api.github.com", "api.anthropic.com", "npm.internal.local")

	var (
		scopeMu       sync.Mutex
		currentScopes = "repo, workflow"
		probeHits     atomic.Int32
		apiHits       atomic.Int32
	)
	setScopes := func(s string) {
		scopeMu.Lock()
		currentScopes = s
		scopeMu.Unlock()
	}

	// Mock GitHub /user probe server returning configurable X-OAuth-Scopes.
	ghProbeSrv := pki.newTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead || r.URL.Path != "/user" {
			http.Error(w, "unexpected probe request", http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("User-Agent") == "" || r.Header.Get("Authorization") != "Bearer "+realGitHubToken {
			http.Error(w, "unauthorized probe", http.StatusUnauthorized)
			return
		}
		probeHits.Add(1)
		scopeMu.Lock()
		sc := currentScopes
		scopeMu.Unlock()
		if sc != "" {
			w.Header().Set("X-OAuth-Scopes", sc)
		}
		w.WriteHeader(http.StatusOK)
	}))

	mitmUpstream := pki.newTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+realGitHubToken {
			http.Error(w, "expected real token", http.StatusUnauthorized)
			return
		}
		apiHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"login":"work-dev"}`)
	}))

	probeClient := &http.Client{
		Transport: &http.Transport{
			Proxy:           nil,
			TLSClientConfig: &tls.Config{RootCAs: pki.rootPool, MinVersion: tls.VersionTLS12},
		},
	}

	// 1. Direct CredManager verification: all 3 dangerous scopes return a clear
	//    forbidden-OAuth-scope error when allow_broad_oauth is false.
	cm := broker.NewCredManager(broker.CredManagerOptions{
		GitHubProbeURL:  ghProbeSrv.URL + "/user",
		HTTPClient:      probeClient,
		AllowBroadOAuth: func(string) bool { return false },
	})
	ghHostCfg := policy.HostConfig{
		Slot:          "gh_api",
		AuthType:      "bearer",
		AcceptSchemes: []string{"Bearer", "token"},
		CredentialCmd: credCmdForToken(realGitHubToken),
		CacheTTL:      5 * time.Minute,
	}
	for _, tc := range []struct {
		headerVal string
		wantScope string
	}{
		{"repo, workflow", "workflow"},
		{"read:org, admin:public_key", "admin:public_key"},
		{"repo, delete_repo", "delete_repo"},
	} {
		setScopes(tc.headerVal)
		_, err := cm.Resolve(context.Background(), "work", "api.github.com", ghHostCfg)
		if err == nil {
			t.Fatalf("expected CredManager.Resolve to reject dangerous scope %q", tc.headerVal)
		}
		if !strings.Contains(err.Error(), "forbidden OAuth scope") || !strings.Contains(err.Error(), tc.wantScope) {
			t.Fatalf("expected clear dangerous-scope error naming %q, got %v", tc.wantScope, err)
		}
	}

	// 2. Full L3 guest -> worker -> broker E2E with allow_broad_oauth: false.
	paths, err := store.ResolvePathsWithBase(t.TempDir(), shortRuntimeBase(t))
	if err != nil {
		t.Fatalf("ResolvePathsWithBase: %v", err)
	}
	writeProfilesYAML(t, paths.ProfilesPath(), buildStandardProfile([]string{"myorg/backend"}, false, "", false))

	startBrokerForTest(t, broker.BrokerConfig{
		Paths:          paths,
		GitHubProbeURL: ghProbeSrv.URL + "/user",
		HTTPClient:     probeClient,
		MITMOptions: []proxy.ServerOption{
			proxy.WithUpstreamDialContext(dialLocalAddr(mitmUpstream.Listener.Addr().String())),
			proxy.WithUpstreamTLSConfig(&tls.Config{RootCAs: pki.rootPool, MinVersion: tls.VersionTLS12}),
		},
		BaseBackoff: 40 * time.Millisecond,
		MaxBackoff:  150 * time.Millisecond,
	})

	status, prep := ipcPostJSON[broker.PrepareRequest, broker.PrepareResponse](t, paths.BrokerAddr, "/sessions/prepare", broker.PrepareRequest{
		ProtoVersion: broker.ProtoVersion,
		WSID:         wsID,
		Target:       "local",
		Profile:      "work",
	})
	if status != http.StatusOK || prep.Error != "" {
		t.Fatalf("prepare failed: status=%d resp=%+v", status, prep)
	}
	phs := hostPlaceholderMap(prep.Hosts)
	guestCAPool := x509.NewCertPool()
	guestCAPool.AppendCertsFromPEM([]byte(prep.ProfileCACRT))

	rtDir, err := paths.EnsureWorkspaceRuntimeDir(wsID)
	if err != nil {
		t.Fatalf("EnsureWorkspaceRuntimeDir: %v", err)
	}
	brokerPub, _ := l3net.ParseEd25519PubKey(prep.BrokerPubKey)
	workerPub, workerPriv := genEd25519Keypair(t)
	hub := l3net.NewUplinkHub(wsID, brokerPub, workerPriv)
	t.Cleanup(hub.Detach)

	uplinkLn, err := store.ListenLocalIPC(paths.UplinkIPCAddr(rtDir, wsID))
	if err != nil {
		t.Fatalf("listen uplink.sock: %v", err)
	}
	t.Cleanup(func() { _ = uplinkLn.Close() })
	go func() {
		for {
			c, aerr := uplinkLn.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) { _ = hub.AcceptConn(conn) }(c)
		}
	}()

	hostStack, err := l3net.NewStack(l3net.StackConfig{
		WSID:        wsID,
		MITMDomains: prep.MITMDomains,
		Uplink:      hub,
	})
	if err != nil {
		t.Fatalf("l3net.NewStack: %v", err)
	}
	l3Guest, l3Host := net.Pipe()
	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		_ = hostStack.ServeL3Conn(context.Background(), l3Host)
	}()
	t.Cleanup(func() {
		hostStack.CutNetwork()
		<-serveDone
		tcpip.ReleaseDanglingEndpoints()
	})

	guest := newTestGuestNet(t, l3Guest)
	attStatus, attResp := ipcPostJSON[broker.AttachRequest, broker.AttachResponse](t, paths.BrokerAddr, "/sessions/attach", broker.AttachRequest{
		ProtoVersion: broker.ProtoVersion,
		WSID:         wsID,
		Target:       "local",
		RuntimeDir:   rtDir,
		WorkerPubKey: l3net.FormatEd25519PubKey(workerPub),
	})
	if attStatus != http.StatusOK || !attResp.OK {
		t.Fatalf("attach failed: status=%d resp=%+v", attStatus, attResp)
	}
	waitForUplinkOnline(t, hub, 1)

	guestClient := guest.newHTTPClient(t, guestCAPool, false)
	doUserReq := func() int {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, "https://api.github.com/user", nil)
		req.Header.Set("Authorization", "Bearer "+phs["gh_api"])
		resp, rerr := guestClient.Do(req)
		if rerr != nil {
			t.Fatalf("GET https://api.github.com/user: %v", rerr)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	// Each dangerous scope must be proactively rejected BEFORE contacting upstream API.
	for _, dangerous := range []string{"repo, workflow", "admin:public_key", "delete_repo"} {
		beforeProbe := probeHits.Load()
		setScopes(dangerous)
		if code := doUserReq(); code != http.StatusBadGateway {
			t.Fatalf("dangerous X-OAuth-Scopes %q: got status %d, want 502 fail-closed", dangerous, code)
		}
		if probeHits.Load() <= beforeProbe {
			t.Fatalf("expected proactive GitHub probe to run for %q", dangerous)
		}
		if apiHits.Load() != 0 {
			t.Fatalf("dangerous scope %q leaked %d hits to api.github.com upstream", dangerous, apiHits.Load())
		}
	}

	// Safe scope ("repo") succeeds cleanly.
	setScopes("repo")
	if code := doUserReq(); code != http.StatusOK || apiHits.Load() != 1 {
		t.Fatalf("safe scope 'repo': got status=%d apiHits=%d, want 200 and 1 hit", code, apiHits.Load())
	}

	// Broad scope ("repo, workflow") succeeds ONLY once allow_broad_oauth: true + POST /reload.
	setScopes("repo, workflow")
	broadCfg := buildStandardProfile([]string{"myorg/backend"}, false, "", false)
	prof := broadCfg.Profiles["work"]
	prof.Policy.AllowBroadOAuth = true
	broadCfg.Profiles["work"] = prof
	writeProfilesYAML(t, paths.ProfilesPath(), broadCfg)

	relStatus, relResp := ipcPostJSON[map[string]int, broker.StatusResponse](t, paths.BrokerAddr, "/reload", map[string]int{"proto_version": broker.ProtoVersion})
	if relStatus != http.StatusOK || !relResp.OK {
		t.Fatalf("POST /reload failed: status=%d resp=%+v", relStatus, relResp)
	}

	beforeBroadProbe := probeHits.Load()
	if code := doUserReq(); code != http.StatusOK || apiHits.Load() != 2 {
		t.Fatalf("allow_broad_oauth=true with 'repo, workflow': got status=%d apiHits=%d, want 200 and 2 hits", code, apiHits.Load())
	}
	if probeHits.Load() <= beforeBroadProbe {
		t.Fatal("expected fresh probe after POST /reload invalidated credential cache")
	}

	// Verify audit.jsonl recorded credential_error denials without leaking real token.
	auditBytes, err := os.ReadFile(paths.AuditLogPath())
	if err != nil {
		t.Fatalf("read audit.jsonl: %v", err)
	}
	if !bytes.Contains(auditBytes, []byte("credential_error")) {
		t.Fatalf("expected credential_error entries in audit.jsonl, got %q", string(auditBytes))
	}
	if bytes.Contains(auditBytes, []byte(realGitHubToken)) {
		t.Fatal("audit.jsonl leaked real GitHub token")
	}
}

// Scenario B: Live profiles.yaml hosts domain change + POST /reload CA generation continuity.
func TestE2E_LiveReload_CAGenerationContinuity(t *testing.T) {
	clearProxyEnv(t)

	ws1 := "c2g3e4n5w6s7"
	ws2 := "c8g9e2n3w4s5"
	pki := newTestUpstreamPKI(t, "api.anthropic.com", "api.openai.com")

	mitmUpstream := pki.newTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Host {
		case "api.anthropic.com":
			if r.Header.Get("x-api-key") != realAnthropicKey {
				http.Error(w, "bad anthropic key", http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "ANTHROPIC_OK")
		case "api.openai.com":
			if r.Header.Get("Authorization") != "Bearer "+realOpenAIKey {
				http.Error(w, "bad openai key", http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "OPENAI_OK")
		default:
			http.NotFound(w, r)
		}
	}))

	makeHostsProfile := func(includeOpenAI bool) policy.ProfilesConfig {
		hosts := map[string]policy.HostConfig{
			"api.anthropic.com": {
				Slot:          "anthropic",
				AuthType:      "header",
				HeaderName:    "x-api-key",
				CredentialCmd: credCmdForToken(realAnthropicKey),
				CacheTTL:      5 * time.Minute,
				Inject:        policy.InjectConfig{Env: "ANTHROPIC_API_KEY"},
				APIPolicy: &policy.APIPolicy{
					Mode:    "allowlist",
					Allow:   []string{"GET /v1/models"},
					GraphQL: "deny",
				},
			},
		}
		if includeOpenAI {
			hosts["api.openai.com"] = policy.HostConfig{
				Slot:          "openai",
				AuthType:      "bearer",
				CredentialCmd: credCmdForToken(realOpenAIKey),
				CacheTTL:      5 * time.Minute,
				Inject:        policy.InjectConfig{Env: "OPENAI_API_KEY"},
				APIPolicy: &policy.APIPolicy{
					Mode:    "allowlist",
					Allow:   []string{"GET /v1/models"},
					GraphQL: "deny",
				},
			}
		}
		return policy.ProfilesConfig{
			DefaultProfile: "work",
			Profiles: map[string]policy.Profile{
				"work": {
					Git:    policy.GitConfig{Name: "work-dev", Email: "dev@company.local"},
					Policy: policy.RepoPolicy{DenyDeleteRefs: true},
					Hosts:  hosts,
				},
			},
		}
	}

	paths, err := store.ResolvePathsWithBase(t.TempDir(), shortRuntimeBase(t))
	if err != nil {
		t.Fatalf("ResolvePathsWithBase: %v", err)
	}
	// Generation 1: ONLY api.anthropic.com in hosts.
	writeProfilesYAML(t, paths.ProfilesPath(), makeHostsProfile(false))

	startBrokerForTest(t, broker.BrokerConfig{
		Paths: paths,
		MITMOptions: []proxy.ServerOption{
			proxy.WithUpstreamDialContext(dialLocalAddr(mitmUpstream.Listener.Addr().String())),
			proxy.WithUpstreamTLSConfig(&tls.Config{RootCAs: pki.rootPool, MinVersion: tls.VersionTLS12}),
		},
		BaseBackoff: 40 * time.Millisecond,
		MaxBackoff:  150 * time.Millisecond,
	})

	attachWorkspace := func(wsID string) (broker.PrepareResponse, *testGuestNet, *x509.CertPool) {
		t.Helper()
		st, prep := ipcPostJSON[broker.PrepareRequest, broker.PrepareResponse](t, paths.BrokerAddr, "/sessions/prepare", broker.PrepareRequest{
			ProtoVersion: broker.ProtoVersion,
			WSID:         wsID,
			Target:       "local",
			Profile:      "work",
		})
		if st != http.StatusOK || prep.Error != "" {
			t.Fatalf("prepare %s failed: status=%d resp=%+v", wsID, st, prep)
		}
		caPool := x509.NewCertPool()
		if !caPool.AppendCertsFromPEM([]byte(prep.ProfileCACRT)) {
			t.Fatalf("parse profile CA for %s failed", wsID)
		}

		rtDir, err := paths.EnsureWorkspaceRuntimeDir(wsID)
		if err != nil {
			t.Fatalf("EnsureWorkspaceRuntimeDir(%s): %v", wsID, err)
		}
		brokerPub, _ := l3net.ParseEd25519PubKey(prep.BrokerPubKey)
		wPub, wPriv := genEd25519Keypair(t)
		hub := l3net.NewUplinkHub(wsID, brokerPub, wPriv)
		t.Cleanup(hub.Detach)

		ln, err := store.ListenLocalIPC(paths.UplinkIPCAddr(rtDir, wsID))
		if err != nil {
			t.Fatalf("listen uplink %s: %v", wsID, err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		go func() {
			for {
				c, aerr := ln.Accept()
				if aerr != nil {
					return
				}
				go func(conn net.Conn) { _ = hub.AcceptConn(conn) }(c)
			}
		}()

		hs, err := l3net.NewStack(l3net.StackConfig{
			WSID:        wsID,
			MITMDomains: prep.MITMDomains,
			Uplink:      hub,
		})
		if err != nil {
			t.Fatalf("NewStack(%s): %v", wsID, err)
		}
		l3G, l3H := net.Pipe()
		sd := make(chan struct{})
		go func() {
			defer close(sd)
			_ = hs.ServeL3Conn(context.Background(), l3H)
		}()
		t.Cleanup(func() {
			hs.CutNetwork()
			<-sd
			tcpip.ReleaseDanglingEndpoints()
		})
		guest := newTestGuestNet(t, l3G)

		ast, aresp := ipcPostJSON[broker.AttachRequest, broker.AttachResponse](t, paths.BrokerAddr, "/sessions/attach", broker.AttachRequest{
			ProtoVersion: broker.ProtoVersion,
			WSID:         wsID,
			Target:       "local",
			RuntimeDir:   rtDir,
			WorkerPubKey: l3net.FormatEd25519PubKey(wPub),
		})
		if ast != http.StatusOK || !aresp.OK {
			t.Fatalf("attach %s failed: status=%d resp=%+v", wsID, ast, aresp)
		}
		waitForUplinkOnline(t, hub, 1)
		return prep, guest, caPool
	}

	// Start ws1 pinned to generation-1 CA.
	prep1, guest1, caPool1 := attachWorkspace(ws1)
	gen1Hash := prep1.CAGenerationHash
	phs1 := hostPlaceholderMap(prep1.Hosts)

	freshGet := func(g *testGuestNet, pool *x509.CertPool, rawURL, hdrKey, hdrVal string) (int, string, error) {
		cl := g.newHTTPClient(t, pool, false)
		req, _ := http.NewRequest(http.MethodGet, rawURL, nil)
		if hdrKey != "" {
			req.Header.Set(hdrKey, hdrVal)
		}
		resp, err := cl.Do(req)
		if err != nil {
			return 0, "", err
		}
		b, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode, string(b), nil
	}

	// Before reload: ws1 serves api.anthropic.com under gen-1 CA.
	code, body, err := freshGet(guest1, caPool1, "https://api.anthropic.com/v1/models", "x-api-key", phs1["anthropic"])
	if err != nil || code != http.StatusOK || body != "ANTHROPIC_OK" {
		t.Fatalf("ws1 pre-reload request failed: code=%d body=%q err=%v", code, body, err)
	}

	// Rewrite profiles.yaml adding api.openai.com (generation 2) and invoke POST /reload.
	writeProfilesYAML(t, paths.ProfilesPath(), makeHostsProfile(true))
	relSt, relResp := ipcPostJSON[map[string]int, broker.StatusResponse](t, paths.BrokerAddr, "/reload", map[string]int{"proto_version": broker.ProtoVersion})
	if relSt != http.StatusOK || !relResp.OK {
		t.Fatalf("POST /reload failed: status=%d resp=%+v", relSt, relResp)
	}

	// Confirm ws1's persisted session still pins gen1Hash.
	_, sessResp := ipcGetJSON[broker.SessionsResponse](t, paths.BrokerAddr, "/sessions")
	foundWS1 := false
	for _, rec := range sessResp.Sessions {
		if rec.WSID == ws1 {
			foundWS1 = true
			if rec.CAGenerationHash != gen1Hash {
				t.Fatalf("running ws1 ca_generation_hash changed after /reload: got %q, want %q", rec.CAGenerationHash, gen1Hash)
			}
		}
	}
	if !foundWS1 {
		t.Fatalf("ws1 missing from GET /sessions after /reload")
	}

	// Already-running ws1 MUST continue serving fresh TLS connections under gen-1 CA without error!
	code, body, err = freshGet(guest1, caPool1, "https://api.anthropic.com/v1/models", "x-api-key", phs1["anthropic"])
	if err != nil || code != http.StatusOK || body != "ANTHROPIC_OK" {
		t.Fatalf("running ws1 failed after /reload with gen-1 CA: code=%d body=%q err=%v", code, body, err)
	}

	// New workspace ws2 MUST receive generation-2 CA and both domains (api.anthropic.com + api.openai.com).
	prep2, guest2, caPool2 := attachWorkspace(ws2)
	if prep2.CAGenerationHash == gen1Hash {
		t.Fatalf("expected new ws2 to get a new CA generation hash, still got %q", prep2.CAGenerationHash)
	}
	if prep2.ProfileCACRT == prep1.ProfileCACRT {
		t.Fatal("expected gen-2 ProfileCACRT to differ cryptographically from gen-1")
	}
	if !slices.Contains(prep2.MITMDomains, "api.anthropic.com") || !slices.Contains(prep2.MITMDomains, "api.openai.com") {
		t.Fatalf("expected ws2 MITMDomains to include both anthropic and openai, got %v", prep2.MITMDomains)
	}
	phs2 := hostPlaceholderMap(prep2.Hosts)

	code, body, err = freshGet(guest2, caPool2, "https://api.anthropic.com/v1/models", "x-api-key", phs2["anthropic"])
	if err != nil || code != http.StatusOK || body != "ANTHROPIC_OK" {
		t.Fatalf("ws2 anthropic under gen-2 CA failed: code=%d body=%q err=%v", code, body, err)
	}
	code, body, err = freshGet(guest2, caPool2, "https://api.openai.com/v1/models", "Authorization", "Bearer "+phs2["openai"])
	if err != nil || code != http.StatusOK || body != "OPENAI_OK" {
		t.Fatalf("ws2 openai under gen-2 CA failed: code=%d body=%q err=%v", code, body, err)
	}

	// Cross-generation TLS verification must fail (gen-1 CA does not validate ws2, gen-2 CA does not validate ws1).
	if _, _, crossErr := freshGet(guest2, caPool1, "https://api.anthropic.com/v1/models", "x-api-key", phs2["anthropic"]); crossErr == nil {
		t.Fatal("expected ws2 TLS handshake to fail when client trusts only gen-1 CA")
	}
	if _, _, crossErr := freshGet(guest1, caPool2, "https://api.anthropic.com/v1/models", "x-api-key", phs1["anthropic"]); crossErr == nil {
		t.Fatal("expected ws1 TLS handshake to fail when client trusts only gen-2 CA")
	}
}

// Scenario C: self-mode isolation E2E (nat-policy.json, zero broker files/sockets, -net=nat args).
func TestE2E_SelfMode_Isolation(t *testing.T) {
	clearProxyEnv(t)

	wsID := "s3l4f5m6o7d8"
	bootNonce := "selfmode-nonce-1122334455"

	paths, err := store.ResolvePathsWithBase(t.TempDir(), shortRuntimeBase(t))
	if err != nil {
		t.Fatalf("ResolvePathsWithBase: %v", err)
	}

	guestFS := t.TempDir()
	guestRunDir := filepath.Join(guestFS, "run", "cohotfs")
	guestEtcDir := filepath.Join(guestFS, "etc")
	_ = os.MkdirAll(guestRunDir, 0o755)
	_ = os.MkdirAll(guestEtcDir, 0o755)
	guestResolvPath := filepath.Join(guestEtcDir, "resolv.conf")
	const origResolv = "nameserver 8.8.8.8\n"
	if err := os.WriteFile(guestResolvPath, []byte(origResolv), 0o644); err != nil {
		t.Fatalf("seed guest resolv.conf: %v", err)
	}

	dummyShimPath := filepath.Join(t.TempDir(), "cohotfs-shim-stub")
	if err := os.WriteFile(dummyShimPath, []byte("stub"), 0o755); err != nil {
		t.Fatalf("write stub shim: %v", err)
	}

	sb := newAliveFakeSandbox(5151)
	shimCtx, shimCancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		shimCancel()
		sb.Exit(nil)
	})

	var (
		argsMu       sync.Mutex
		capturedArgs []string
		workerRtDir  string
	)
	w, err := worker.NewWorker(worker.WorkerConfig{
		WSID:  wsID,
		Paths: paths,
		EnsureImageFunc: func(ctx context.Context, rungvxBin, cacheDir, imageRef string, hostDNS []string, onPullStart func()) (string, error) {
			return "ghcr.io/gosuda/cohotfs-baseimages/dev-cli@sha256:" + strings.Repeat("c3", 32), nil
		},
		ExtractShimFunc: func(shimsDir, version, goarch string) (string, error) {
			return dummyShimPath, nil
		},
		StartSandboxFunc: func(ctx context.Context, rungvxBin string, args []string) (worker.SandboxProcess, error) {
			argsMu.Lock()
			capturedArgs = slices.Clone(args)
			argsMu.Unlock()

			go func() {
				_ = shim.RunInit(shimCtx, shim.InitOptions{
					BootJSONPath:   filepath.Join(workerRtDir, "boot.json"),
					ResolvConfPath: guestResolvPath,
					RuntimeRunDir:  guestRunDir,
					Stdout:         sb.outW,
					SkipChown:      true,
				})
			}()
			return sb, nil
		},
		StopSandboxFunc: func(ctx context.Context, rungvxBin, ctrlSock string, timeoutSec int) error {
			shimCancel()
			sb.Exit(nil)
			return nil
		},
		FileAllocatedFunc:   func(string) (int64, error) { return 4096, nil },
		DiskFreePercentFunc: func(string) (float64, error) { return 85.0, nil },
		// Simulate host resolver pointing at Tailscale MagicDNS (100.100.100.100)
		// to verify fallback --host-dns is injected cleanly.
		HostResolversFunc: func() []netip.Addr {
			return []netip.Addr{netip.MustParseAddr("100.100.100.100")}
		},
	})
	if err != nil {
		t.Fatalf("worker.NewWorker(self): %v", err)
	}
	workerRtDir = w.RuntimeDir()

	runDone := make(chan error, 1)
	go func() { runDone <- w.Run(context.Background()) }()
	t.Cleanup(func() {
		shimCancel()
		sb.Exit(nil)
		w.Shutdown()
		select {
		case <-runDone:
		case <-time.After(5 * time.Second):
			t.Errorf("timed out waiting for self-mode worker shutdown")
		}
	})

	bsStatus, bsResp := ipcPostJSON[worker.BootstrapRequest, worker.BootstrapResponse](t, w.WorkerIPCAddr(), "/bootstrap", worker.BootstrapRequest{
		ProtoVersion: worker.ProtoVersion,
		WSID:         wsID,
		Name:         "self-iso",
		AuthMode:     "self",
		ImageRef:     "ghcr.io/gosuda/cohotfs-baseimages/dev-cli:stable",
		DNSServers:   []string{"1.1.1.1", "8.8.8.8"},
		NetOptions:   store.NetOptions{AllowLAN: false},
		Volumes:      store.WorkspaceVolumes{Root: wsID + "-root", Home: wsID + "-home", Work: wsID + "-work"},
		Sizes:        store.WorkspaceSizes{Home: "64m", Work: "64m", RootMaxBlocks: "1g", Tmp: "64m"},
		Resources:    store.WorkspaceResources{CPUs: 1, Memory: "256m", PIDsLimit: 512},
		BootConfig: store.BootConfig{
			WSID:      wsID,
			BootNonce: bootNonce,
			AuthMode:  "self",
		},
		ShimVersion: "v2-test",
	})
	if bsStatus != http.StatusOK || bsResp.Error != "" {
		t.Fatalf("self-mode POST /bootstrap failed: status=%d resp=%+v", bsStatus, bsResp)
	}

	dl := time.Now().Add(8 * time.Second)
	var lastSt worker.StatusResponse
	for time.Now().Before(dl) {
		code, st := ipcGetJSON[worker.StatusResponse](t, w.WorkerIPCAddr(), "/status")
		lastSt = st
		if code == http.StatusOK && st.Phase == worker.PhaseRunning {
			if st.UplinkOnline || st.Detached || st.NetworkCut {
				t.Fatalf("unexpected self-mode status flags: %+v", st)
			}
			break
		}
		if st.Phase == worker.PhaseFailed {
			t.Fatalf("self-mode worker failed: %s", st.Error)
		}
		time.Sleep(25 * time.Millisecond)
	}
	if lastSt.Phase != worker.PhaseRunning {
		t.Fatalf("self-mode worker did not reach PhaseRunning: %+v", lastSt)
	}

	// 1. Verify <rt>/nat-policy.json exists and blocks IMDS, CGNAT, loopback, unspecified, VIPs, link-local.
	natPolicyPath := filepath.Join(workerRtDir, "nat-policy.json")
	natBytes, err := os.ReadFile(natPolicyPath)
	if err != nil {
		t.Fatalf("read <rt>/nat-policy.json: %v", err)
	}
	var natPol policy.NATPolicy
	if err := json.Unmarshal(natBytes, &natPol); err != nil {
		t.Fatalf("decode nat-policy.json: %v", err)
	}
	if natPol.Egress.Default != "allow" || natPol.Ingress.Default != "deny" {
		t.Fatalf("unexpected nat-policy defaults: egress=%q ingress=%q", natPol.Egress.Default, natPol.Ingress.Default)
	}

	natEgressDenied := func(ipStr string) bool {
		addr := netip.MustParseAddr(ipStr)
		for _, rule := range natPol.Egress.Rules {
			if rule.CIDR == "" {
				continue
			}
			pfx, perr := netip.ParsePrefix(rule.CIDR)
			if perr != nil {
				continue
			}
			if pfx.Contains(addr) {
				return rule.Action == "deny"
			}
		}
		return natPol.Egress.Default == "deny"
	}
	for _, blocked := range []string{"169.254.169.254", "100.64.0.1", "127.0.0.1", "0.0.0.0", "198.18.0.1", "::1", "fe80::1", "fd00:ec2::254"} {
		if !natEgressDenied(blocked) {
			t.Fatalf("expected nat-policy.json to explicitly deny egress to %s", blocked)
		}
	}
	if natEgressDenied(publicExampleIP) {
		t.Fatalf("expected nat-policy.json to allow public egress to %s", publicExampleIP)
	}

	// 2. Verify broker-only runtime artifacts DO NOT EXIST in self mode.
	for _, absent := range []string{
		filepath.Join(workerRtDir, "uplink.sock"),
		filepath.Join(workerRtDir, "l3.sock"),
		filepath.Join(workerRtDir, "profile-ca.crt"),
		filepath.Join(workerRtDir, "env"),
	} {
		if _, statErr := os.Lstat(absent); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("self mode must NOT create %q (lstat err=%v)", absent, statErr)
		}
	}

	// 3. Verify captured rungvx run args use -net=nat,isolate-lan,policy=<rt>/nat-policy.json (and NOT -net=link).
	argsMu.Lock()
	args := slices.Clone(capturedArgs)
	argsMu.Unlock()

	wantNetFlag := fmt.Sprintf("-net=nat,isolate-lan,policy=%s", natPolicyPath)
	if !slices.Contains(args, wantNetFlag) {
		t.Fatalf("expected captured rungvx args to contain %q (blocking RFC1918 via isolate-lan + IMDS/CGNAT/loopback via nat-policy.json), got %v", wantNetFlag, args)
	}
	for _, a := range args {
		if strings.HasPrefix(a, "-net=link") {
			t.Fatalf("self mode must NOT pass -net=link, got %v", args)
		}
		if a == "--env-file" || strings.HasPrefix(a, "--env-file=") {
			t.Fatalf("self mode must NOT pass --env-file, got %v", args)
		}
		if strings.Contains(a, "profile-ca.crt") {
			t.Fatalf("self mode must NOT mount profile-ca.crt, got %v", args)
		}
	}
	if !slices.Contains(args, "--host-dns") || !slices.Contains(args, "1.1.1.1") {
		t.Fatalf("expected fallback --host-dns 1.1.1.1 when host resolver is CGNAT MagicDNS, got %v", args)
	}

	// 4. Verify shim.RunInit in self mode left resolv.conf intact and created no ca-bundle.crt.
	gotResolv, err := os.ReadFile(guestResolvPath)
	if err != nil || string(gotResolv) != origResolv {
		t.Fatalf("self-mode shim.RunInit modified resolv.conf: got %q, want %q", string(gotResolv), origResolv)
	}
	if _, err := os.Stat(filepath.Join(guestRunDir, "ca-bundle.crt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("self-mode shim.RunInit must NOT create ca-bundle.crt (err=%v)", err)
	}
}

// Scenario D: Multi-worker isolation + worker.RunBridge stdio relay transient disconnect/reconnect within 15s.
func TestE2E_MultiWorkerIsolation_And_RunBridgeReconnect(t *testing.T) {
	clearProxyEnv(t)

	// D1: Two independent broker workspaces against one broker; killing worker #1 leaves worker #2 unaffected.
	t.Run("TwoWorkspaces_KillWorker1_Worker2ContinuesUninterrupted", func(t *testing.T) {
		ws1 := "w2r3k4r5o6n7"
		ws2 := "w8r9k2r3t4w5"
		pki := newTestUpstreamPKI(t, "github.com", "api.github.com", "api.anthropic.com", "npm.internal.local")

		// Real in-process ssh-agent for commit signing RPC verification.
		_, sshPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("generate ssh key: %v", err)
		}
		sshSigner, err := ssh.NewSignerFromKey(sshPriv)
		if err != nil {
			t.Fatalf("ssh.NewSignerFromKey: %v", err)
		}
		sshPub := sshSigner.PublicKey()
		authorizedPub := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))

		kr := agent.NewKeyring()
		if err := kr.Add(agent.AddedKey{PrivateKey: sshPriv}); err != nil {
			t.Fatalf("agent keyring Add: %v", err)
		}
		agentSock := filepath.Join(shortRuntimeBase(t), "multi-agent.sock")
		agentLn, err := net.Listen("unix", agentSock)
		if err != nil {
			t.Fatalf("listen ssh-agent: %v", err)
		}
		t.Cleanup(func() { _ = agentLn.Close() })
		go func() {
			for {
				c, aerr := agentLn.Accept()
				if aerr != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					_ = agent.ServeAgent(kr, conn)
				}(c)
			}
		}()

		ghProbeSrv := pki.newTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		mitmUpstream := pki.newTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer "+realGitHubToken {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "OK:"+r.URL.Path)
		}))

		paths, err := store.ResolvePathsWithBase(t.TempDir(), shortRuntimeBase(t))
		if err != nil {
			t.Fatalf("ResolvePathsWithBase: %v", err)
		}
		writeProfilesYAML(t, paths.ProfilesPath(), buildStandardProfile([]string{"myorg/backend"}, true, authorizedPub, false))

		startBrokerForTest(t, broker.BrokerConfig{
			Paths:          paths,
			GitHubProbeURL: ghProbeSrv.URL,
			HTTPClient: &http.Client{
				Transport: &http.Transport{
					Proxy:           nil,
					TLSClientConfig: &tls.Config{RootCAs: pki.rootPool, MinVersion: tls.VersionTLS12},
				},
			},
			SSHAgentSock: agentSock,
			MITMOptions: []proxy.ServerOption{
				proxy.WithUpstreamDialContext(dialLocalAddr(mitmUpstream.Listener.Addr().String())),
				proxy.WithUpstreamTLSConfig(&tls.Config{RootCAs: pki.rootPool, MinVersion: tls.VersionTLS12}),
			},
			BaseBackoff: 40 * time.Millisecond,
			MaxBackoff:  150 * time.Millisecond,
		})

		type wsBundle struct {
			wsID      string
			phs       map[string]string
			caPool    *x509.CertPool
			hub       *l3net.UplinkHub
			uplinkLn  net.Listener
			hostStack *l3net.Stack
			l3Guest   net.Conn
			guest     *testGuestNet
			serveDone chan struct{}
		}
		startWS := func(wsID string) *wsBundle {
			t.Helper()
			st, prep := ipcPostJSON[broker.PrepareRequest, broker.PrepareResponse](t, paths.BrokerAddr, "/sessions/prepare", broker.PrepareRequest{
				ProtoVersion: broker.ProtoVersion,
				WSID:         wsID,
				Target:       "local",
				Profile:      "work",
			})
			if st != http.StatusOK || prep.Error != "" {
				t.Fatalf("prepare %s: status=%d resp=%+v", wsID, st, prep)
			}
			caPool := x509.NewCertPool()
			caPool.AppendCertsFromPEM([]byte(prep.ProfileCACRT))

			rtDir, err := paths.EnsureWorkspaceRuntimeDir(wsID)
			if err != nil {
				t.Fatalf("EnsureWorkspaceRuntimeDir(%s): %v", wsID, err)
			}
			brokerPub, _ := l3net.ParseEd25519PubKey(prep.BrokerPubKey)
			wPub, wPriv := genEd25519Keypair(t)
			hub := l3net.NewUplinkHub(wsID, brokerPub, wPriv)
			t.Cleanup(hub.Detach)

			ln, err := store.ListenLocalIPC(paths.UplinkIPCAddr(rtDir, wsID))
			if err != nil {
				t.Fatalf("listen uplink %s: %v", wsID, err)
			}
			t.Cleanup(func() { _ = ln.Close() })
			go func() {
				for {
					c, aerr := ln.Accept()
					if aerr != nil {
						return
					}
					go func(conn net.Conn) { _ = hub.AcceptConn(conn) }(c)
				}
			}()

			hs, err := l3net.NewStack(l3net.StackConfig{
				WSID:        wsID,
				MITMDomains: prep.MITMDomains,
				SignCommits: true,
				Uplink:      hub,
			})
			if err != nil {
				t.Fatalf("NewStack(%s): %v", wsID, err)
			}
			l3G, l3H := net.Pipe()
			sd := make(chan struct{})
			go func() {
				defer close(sd)
				_ = hs.ServeL3Conn(context.Background(), l3H)
			}()
			t.Cleanup(func() {
				hs.CutNetwork()
				<-sd
				tcpip.ReleaseDanglingEndpoints()
			})
			guest := newTestGuestNet(t, l3G)

			ast, aresp := ipcPostJSON[broker.AttachRequest, broker.AttachResponse](t, paths.BrokerAddr, "/sessions/attach", broker.AttachRequest{
				ProtoVersion: broker.ProtoVersion,
				WSID:         wsID,
				Target:       "local",
				RuntimeDir:   rtDir,
				WorkerPubKey: l3net.FormatEd25519PubKey(wPub),
			})
			if ast != http.StatusOK || !aresp.OK {
				t.Fatalf("attach %s: status=%d resp=%+v", wsID, ast, aresp)
			}
			waitForUplinkOnline(t, hub, 1)

			return &wsBundle{
				wsID:      wsID,
				phs:       hostPlaceholderMap(prep.Hosts),
				caPool:    caPool,
				hub:       hub,
				uplinkLn:  ln,
				hostStack: hs,
				l3Guest:   l3G,
				guest:     guest,
				serveDone: sd,
			}
		}

		verifyWSWorks := func(b *wsBundle, path string) {
			t.Helper()
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()

			cl := b.guest.newHTTPClient(t, b.caPool, false)
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com"+path, nil)
			req.Header.Set("Authorization", "Bearer "+b.phs["gh_api"])
			resp, err := cl.Do(req)
			if err != nil {
				t.Fatalf("%s MITM HTTPS %s failed: %v", b.wsID, path, err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK || string(body) != "OK:"+path {
				t.Fatalf("%s MITM HTTPS %s got status=%d body=%q", b.wsID, path, resp.StatusCode, string(body))
			}

			// Verify commit signing RPC over 10.0.2.4:18081.
			now := time.Now().UTC()
			commit := makeCommitPayload("work-dev", "dev@company.local", now, now, validTreeOIDHex, []string{validParentOIDHex}, "multi-worker sign check\n")
			gc, err := b.guest.dialTCP(ctx, l3net.SignRPCIPv4.String(), l3net.SignRPCPort)
			if err != nil {
				t.Fatalf("%s dial 10.0.2.4:18081 failed: %v", b.wsID, err)
			}
			defer gc.Close()
			reqBytes, _ := json.Marshal(shim.SignRPCRequest{
				Op:      "sign",
				Payload: base64.StdEncoding.EncodeToString(commit),
			})
			if err := l3net.WriteLengthPrefixed4(gc, reqBytes, l3net.MaxSignReqFrameBytes); err != nil {
				t.Fatalf("%s write sign RPC: %v", b.wsID, err)
			}
			respBytes, err := l3net.ReadLengthPrefixed4(gc, l3net.MaxSignRespFrameBytes)
			if err != nil {
				t.Fatalf("%s read sign RPC: %v", b.wsID, err)
			}
			var sresp l3net.SignRPCResponse
			if err := json.Unmarshal(respBytes, &sresp); err != nil || !sresp.OK {
				t.Fatalf("%s sign RPC failed: err=%v resp=%+v", b.wsID, err, sresp)
			}
			if err := verifySSHSigArmor(sresp.Signature, "git", commit, sshPub); err != nil {
				t.Fatalf("%s SSHSIG verify failed: %v", b.wsID, err)
			}
		}

		b1 := startWS(ws1)
		b2 := startWS(ws2)

		verifyWSWorks(b1, "/user")
		verifyWSWorks(b2, "/user")

		gen2Before := b2.hub.ActiveGen()

		// Abruptly kill worker #1 (close uplink listener, detach hub, destroy L3 stack, close link).
		_ = b1.uplinkLn.Close()
		b1.hub.Detach()
		b1.hostStack.CutNetwork()
		_ = b1.l3Guest.Close()
		<-b1.serveDone

		// Worker #2 MUST continue serving MITM HTTPS and commit signing RPCs completely uninterrupted.
		if !b2.hub.IsOnline() || b2.hub.ActiveGen() != gen2Before {
			t.Fatalf("worker #2 uplink was disturbed by worker #1 crash: online=%v gen=%d want=%d", b2.hub.IsOnline(), b2.hub.ActiveGen(), gen2Before)
		}
		verifyWSWorks(b2, "/repos/myorg/backend")
	})

	// D2: worker.RunBridge stdio relay over io.Pipe -> abrupt pipe drop -> reconnect within 15s.
	t.Run("RunBridge_StdioRelay_TransientDisconnect_ReconnectWithin15s", func(t *testing.T) {
		wsID := "b3r4d5g6r7c8"
		pki := newTestUpstreamPKI(t, "github.com", "api.github.com", "api.anthropic.com", "npm.internal.local")

		ghProbeSrv := pki.newTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		mitmUpstream := pki.newTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer "+realGitHubToken {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "BRIDGE_OK:"+r.URL.Path)
		}))

		paths, err := store.ResolvePathsWithBase(t.TempDir(), shortRuntimeBase(t))
		if err != nil {
			t.Fatalf("ResolvePathsWithBase: %v", err)
		}
		writeProfilesYAML(t, paths.ProfilesPath(), buildStandardProfile([]string{"myorg/backend"}, false, "", false))

		rtDir, err := paths.EnsureWorkspaceRuntimeDir(wsID)
		if err != nil {
			t.Fatalf("EnsureWorkspaceRuntimeDir: %v", err)
		}

		// Persist workspace meta.json so worker.RunBridge resolves RuntimeDir from trusted meta.json.
		lock, err := store.AcquireFileLock(paths.WorkspaceLockPath(wsID))
		if err != nil {
			t.Fatalf("AcquireFileLock: %v", err)
		}
		_, err = store.SaveWorkspaceMetaLocked(lock, paths.WorkspaceMetaPath(wsID), store.WorkspaceMeta{
			WSID:       wsID,
			Name:       "bridge-test",
			AuthMode:   "broker",
			Profile:    "work",
			RuntimeDir: rtDir,
			State:      store.StateRunning,
		})
		_ = lock.Release()
		if err != nil {
			t.Fatalf("SaveWorkspaceMetaLocked: %v", err)
		}

		var (
			allowDial       atomic.Bool
			bridgeCount     atomic.Int32
			activeBridgeMu  sync.Mutex
			activeBridgeCxl func()
			bridgeWG        sync.WaitGroup
			bridgeErrBuf    bytes.Buffer
			bridgeErrMu     sync.Mutex
		)
		allowDial.Store(true)

		// DialUplinkFunc spawns real worker.RunBridge over an in-memory io.Pipe pair.
		dialViaRunBridge := func(ctx context.Context, target, targetWSID, _ string) (net.Conn, error) {
			if !allowDial.Load() {
				return nil, errors.New("simulated transient SSH outage")
			}
			brokerToBridgeR, brokerToBridgeW := io.Pipe()
			bridgeToBrokerR, bridgeToBrokerW := io.Pipe()
			bridgeCtx, bridgeCancel := context.WithCancel(ctx)

			drop := func() {
				bridgeCancel()
				_ = brokerToBridgeW.Close()
				_ = brokerToBridgeR.Close()
				_ = bridgeToBrokerW.Close()
				_ = bridgeToBrokerR.Close()
			}

			activeBridgeMu.Lock()
			activeBridgeCxl = drop
			activeBridgeMu.Unlock()

			bridgeCount.Add(1)
			bridgeWG.Add(1)
			go func() {
				defer bridgeWG.Done()
				defer func() {
					_ = bridgeToBrokerW.Close()
					_ = brokerToBridgeR.Close()
				}()
				var stderrBuf bytes.Buffer
				_ = worker.RunBridge(bridgeCtx, paths, targetWSID, brokerToBridgeR, bridgeToBrokerW, &stderrBuf)
				if stderrBuf.Len() > 0 {
					bridgeErrMu.Lock()
					bridgeErrBuf.Write(stderrBuf.Bytes())
					bridgeErrMu.Unlock()
				}
			}()

			return &bridgePipeConn{
				r:      bridgeToBrokerR,
				w:      brokerToBridgeW,
				onDrop: drop,
			}, nil
		}

		_, stopBroker := startBrokerForTest(t, broker.BrokerConfig{
			Paths:          paths,
			GitHubProbeURL: ghProbeSrv.URL,
			HTTPClient: &http.Client{
				Transport: &http.Transport{
					Proxy:           nil,
					TLSClientConfig: &tls.Config{RootCAs: pki.rootPool, MinVersion: tls.VersionTLS12},
				},
			},
			MITMOptions: []proxy.ServerOption{
				proxy.WithUpstreamDialContext(dialLocalAddr(mitmUpstream.Listener.Addr().String())),
				proxy.WithUpstreamTLSConfig(&tls.Config{RootCAs: pki.rootPool, MinVersion: tls.VersionTLS12}),
			},
			DialUplinkFunc: dialViaRunBridge,
			BaseBackoff:    35 * time.Millisecond,
			MaxBackoff:     120 * time.Millisecond,
		})
		t.Cleanup(func() {
			stopBroker()
			bridgeWG.Wait()
		})

		status, prep := ipcPostJSON[broker.PrepareRequest, broker.PrepareResponse](t, paths.BrokerAddr, "/sessions/prepare", broker.PrepareRequest{
			ProtoVersion: broker.ProtoVersion,
			WSID:         wsID,
			Target:       "local",
			Profile:      "work",
		})
		if status != http.StatusOK || prep.Error != "" {
			t.Fatalf("prepare failed: status=%d resp=%+v", status, prep)
		}
		phs := hostPlaceholderMap(prep.Hosts)
		guestCAPool := x509.NewCertPool()
		guestCAPool.AppendCertsFromPEM([]byte(prep.ProfileCACRT))

		brokerPub, _ := l3net.ParseEd25519PubKey(prep.BrokerPubKey)
		wPub, wPriv := genEd25519Keypair(t)
		hub := l3net.NewUplinkHub(wsID, brokerPub, wPriv)
		t.Cleanup(hub.Detach)

		uplinkLn, err := store.ListenLocalIPC(paths.UplinkIPCAddr(rtDir, wsID))
		if err != nil {
			t.Fatalf("listen uplink.sock: %v", err)
		}
		t.Cleanup(func() { _ = uplinkLn.Close() })
		go func() {
			for {
				c, aerr := uplinkLn.Accept()
				if aerr != nil {
					return
				}
				go func(conn net.Conn) { _ = hub.AcceptConn(conn) }(c)
			}
		}()

		hostStack, err := l3net.NewStack(l3net.StackConfig{
			WSID:        wsID,
			MITMDomains: prep.MITMDomains,
			Uplink:      hub,
		})
		if err != nil {
			t.Fatalf("l3net.NewStack: %v", err)
		}
		l3Guest, l3Host := net.Pipe()
		serveDone := make(chan struct{})
		go func() {
			defer close(serveDone)
			_ = hostStack.ServeL3Conn(context.Background(), l3Host)
		}()
		t.Cleanup(func() {
			hostStack.CutNetwork()
			<-serveDone
			tcpip.ReleaseDanglingEndpoints()
		})
		guest := newTestGuestNet(t, l3Guest)

		attStatus, attResp := ipcPostJSON[broker.AttachRequest, broker.AttachResponse](t, paths.BrokerAddr, "/sessions/attach", broker.AttachRequest{
			ProtoVersion: broker.ProtoVersion,
			WSID:         wsID,
			Target:       "local",
			RuntimeDir:   rtDir,
			WorkerPubKey: l3net.FormatEd25519PubKey(wPub),
		})
		if attStatus != http.StatusOK || !attResp.OK {
			t.Fatalf("attach failed: status=%d resp=%+v", attStatus, attResp)
		}
		waitForUplinkOnline(t, hub, 1)
		gen1 := hub.ActiveGen()

		// 1. Verify MITM HTTPS succeeds over Bridge #1.
		c1 := guest.newHTTPClient(t, guestCAPool, false)
		req1, _ := http.NewRequest(http.MethodGet, "https://api.github.com/user", nil)
		req1.Header.Set("Authorization", "Bearer "+phs["gh_api"])
		resp1, err := c1.Do(req1)
		if err != nil {
			t.Fatalf("Bridge #1 MITM request failed: %v", err)
		}
		b1Body, _ := io.ReadAll(resp1.Body)
		_ = resp1.Body.Close()
		if resp1.StatusCode != http.StatusOK || string(b1Body) != "BRIDGE_OK:/user" {
			t.Fatalf("Bridge #1 unexpected response: status=%d body=%q", resp1.StatusCode, string(b1Body))
		}

		// 2. Simulate abrupt SSH disconnect on Bridge #1 and wait for uplink to drop offline.
		allowDial.Store(false)
		activeBridgeMu.Lock()
		dropFirst := activeBridgeCxl
		activeBridgeMu.Unlock()
		if dropFirst != nil {
			dropFirst()
		}

		offDL := time.Now().Add(3 * time.Second)
		for hub.IsOnline() && time.Now().Before(offDL) {
			time.Sleep(10 * time.Millisecond)
		}
		if hub.IsOnline() {
			t.Fatal("expected UplinkHub offline after Bridge #1 pipe closed")
		}

		// 3. Launch guest MITM request while disconnected -> parks in Hold Queue (<15s window).
		type bridgeHeldRes struct {
			status int
			body   string
			err    error
		}
		heldClient := guest.newHTTPClient(t, guestCAPool, false)
		heldCh := make(chan bridgeHeldRes, 1)
		go func() {
			req, _ := http.NewRequest(http.MethodGet, "https://api.github.com/repos/myorg/backend", nil)
			req.Header.Set("Authorization", "Bearer "+phs["gh_api"])
			r, rerr := heldClient.Do(req)
			if rerr != nil {
				heldCh <- bridgeHeldRes{err: rerr}
				return
			}
			body, _ := io.ReadAll(r.Body)
			_ = r.Body.Close()
			heldCh <- bridgeHeldRes{status: r.StatusCode, body: string(body)}
		}()

		select {
		case res := <-heldCh:
			t.Fatalf("expected request to park in Hold Queue during transient bridge drop, got %+v", res)
		case <-time.After(150 * time.Millisecond):
		}

		// 4. Restore Bridge #2 well within 15s and verify seamless Ed25519 reconnect + Hold Queue drain.
		allowDial.Store(true)
		waitForUplinkOnline(t, hub, gen1+1)
		if bridgeCount.Load() < 2 {
			t.Fatalf("expected at least 2 RunBridge invocations, got %d", bridgeCount.Load())
		}

		select {
		case res := <-heldCh:
			if res.err != nil || res.status != http.StatusOK || res.body != "BRIDGE_OK:/repos/myorg/backend" {
				t.Fatalf("held request did not recover over Bridge #2: %+v", res)
			}
		case <-time.After(8 * time.Second):
			t.Fatal("timed out waiting for held MITM request to complete after Bridge #2 connected")
		}

		// 5. Verify subsequent request succeeds without losing session state.
		c2 := guest.newHTTPClient(t, guestCAPool, false)
		req2, _ := http.NewRequest(http.MethodGet, "https://api.github.com/user", nil)
		req2.Header.Set("Authorization", "Bearer "+phs["gh_api"])
		resp2, err := c2.Do(req2)
		if err != nil {
			t.Fatalf("Bridge #2 follow-up MITM request failed: %v", err)
		}
		b2Body, _ := io.ReadAll(resp2.Body)
		_ = resp2.Body.Close()
		if resp2.StatusCode != http.StatusOK || string(b2Body) != "BRIDGE_OK:/user" {
			t.Fatalf("Bridge #2 follow-up unexpected response: status=%d body=%q", resp2.StatusCode, string(b2Body))
		}
	})
}

// Scenario E: Broker-only active flow CutNetwork() TCP RST flush (ZERO passthrough flows).
func TestE2E_BrokerOnlyFlow_CutNetwork_FlushesTCPRST(t *testing.T) {
	clearProxyEnv(t)

	wsID := "b5r6o7k8r9t2"
	bootNonce := "broker-only-rst-nonce-9988"
	pki := newTestUpstreamPKI(t, "github.com", "api.github.com", "api.anthropic.com", "npm.internal.local")

	ghProbeSrv := pki.newTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	sseHold := make(chan struct{})
	mitmUpstream := pki.newTLSServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/messages" {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			fl, _ := w.(http.Flusher)
			_, _ = io.WriteString(w, "data: broker-only-active\n\n")
			if fl != nil {
				fl.Flush()
			}
			select {
			case <-sseHold:
			case <-r.Context().Done():
			}
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(func() { close(sseHold) })

	paths, err := store.ResolvePathsWithBase(t.TempDir(), shortRuntimeBase(t))
	if err != nil {
		t.Fatalf("ResolvePathsWithBase: %v", err)
	}
	writeProfilesYAML(t, paths.ProfilesPath(), buildStandardProfile([]string{"myorg/backend"}, false, "", true))

	startBrokerForTest(t, broker.BrokerConfig{
		Paths:          paths,
		GitHubProbeURL: ghProbeSrv.URL,
		HTTPClient: &http.Client{
			Transport: &http.Transport{
				Proxy:           nil,
				TLSClientConfig: &tls.Config{RootCAs: pki.rootPool, MinVersion: tls.VersionTLS12},
			},
		},
		MITMOptions: []proxy.ServerOption{
			proxy.WithUpstreamDialContext(dialLocalAddr(mitmUpstream.Listener.Addr().String())),
			proxy.WithUpstreamTLSConfig(&tls.Config{RootCAs: pki.rootPool, MinVersion: tls.VersionTLS12}),
		},
		BaseBackoff: 40 * time.Millisecond,
		MaxBackoff:  150 * time.Millisecond,
	})

	status, prep := ipcPostJSON[broker.PrepareRequest, broker.PrepareResponse](t, paths.BrokerAddr, "/sessions/prepare", broker.PrepareRequest{
		ProtoVersion: broker.ProtoVersion,
		WSID:         wsID,
		Target:       "local",
		Profile:      "work",
	})
	if status != http.StatusOK || prep.Error != "" {
		t.Fatalf("prepare failed: status=%d resp=%+v", status, prep)
	}
	phs := hostPlaceholderMap(prep.Hosts)

	guestFS := t.TempDir()
	guestRunDir := filepath.Join(guestFS, "run", "cohotfs")
	guestSSLDir := filepath.Join(guestFS, "etc", "ssl", "certs")
	_ = os.MkdirAll(guestRunDir, 0o755)
	_ = os.MkdirAll(guestSSLDir, 0o755)
	sysCAPath := filepath.Join(guestSSLDir, "ca-certificates.crt")
	if err := os.WriteFile(sysCAPath, pki.rootPEM, 0o644); err != nil {
		t.Fatalf("write sys CA: %v", err)
	}
	guestResolvPath := filepath.Join(guestFS, "etc", "resolv.conf")
	dummyShimPath := filepath.Join(t.TempDir(), "cohotfs-shim-stub")
	if err := os.WriteFile(dummyShimPath, []byte("stub"), 0o755); err != nil {
		t.Fatalf("write stub shim: %v", err)
	}

	l3GuestConnCh := make(chan net.Conn, 1)
	sb := newAliveFakeSandbox(6262)
	shimCtx, shimCancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		shimCancel()
		sb.Exit(nil)
	})

	var workerRtDir string
	w, err := worker.NewWorker(worker.WorkerConfig{
		WSID:  wsID,
		Paths: paths,
		EnsureImageFunc: func(ctx context.Context, rungvxBin, cacheDir, imageRef string, hostDNS []string, onPullStart func()) (string, error) {
			return "ghcr.io/gosuda/cohotfs-baseimages/dev-cli@sha256:" + strings.Repeat("d4", 32), nil
		},
		ExtractShimFunc: func(shimsDir, version, goarch string) (string, error) {
			return dummyShimPath, nil
		},
		StartSandboxFunc: func(ctx context.Context, rungvxBin string, args []string) (worker.SandboxProcess, error) {
			l3Conn, derr := net.Dial("unix", paths.L3SocketPath(workerRtDir))
			if derr != nil {
				return nil, fmt.Errorf("dial worker l3.sock: %w", derr)
			}
			l3GuestConnCh <- l3Conn

			go func() {
				_ = shim.RunInit(shimCtx, shim.InitOptions{
					BootJSONPath:       filepath.Join(workerRtDir, "boot.json"),
					ProfileCAPath:      filepath.Join(workerRtDir, "profile-ca.crt"),
					SystemCABundlePath: sysCAPath,
					ResolvConfPath:     guestResolvPath,
					RuntimeRunDir:      guestRunDir,
					Stdout:             sb.outW,
					SkipChown:          true,
				})
			}()
			return sb, nil
		},
		StopSandboxFunc: func(ctx context.Context, rungvxBin, ctrlSock string, timeoutSec int) error {
			shimCancel()
			sb.Exit(nil)
			return nil
		},
		FileAllocatedFunc:   func(string) (int64, error) { return 4096, nil },
		DiskFreePercentFunc: func(string) (float64, error) { return 85.0, nil },
		HostResolversFunc:   func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("1.1.1.1")} },
	})
	if err != nil {
		t.Fatalf("worker.NewWorker: %v", err)
	}
	workerRtDir = w.RuntimeDir()

	workerRunDone := make(chan error, 1)
	go func() { workerRunDone <- w.Run(context.Background()) }()
	t.Cleanup(func() {
		shimCancel()
		sb.Exit(nil)
		w.Shutdown()
		select {
		case <-workerRunDone:
		case <-time.After(5 * time.Second):
			t.Errorf("timed out waiting for worker shutdown")
		}
		tcpip.ReleaseDanglingEndpoints()
	})

	bsStatus, bsResp := ipcPostJSON[worker.BootstrapRequest, worker.BootstrapResponse](t, w.WorkerIPCAddr(), "/bootstrap", worker.BootstrapRequest{
		ProtoVersion: worker.ProtoVersion,
		WSID:         wsID,
		Name:         "broker-only-rst",
		AuthMode:     "broker",
		Profile:      "work",
		ImageRef:     "ghcr.io/gosuda/cohotfs-baseimages/dev-cli:stable",
		BrokerPubKey: prep.BrokerPubKey,
		ProfileCACRT: prep.ProfileCACRT,
		DNSServers:   []string{"1.1.1.1"},
		MITMDomains:  prep.MITMDomains,
		Volumes:      store.WorkspaceVolumes{Root: wsID + "-root", Home: wsID + "-home", Work: wsID + "-work"},
		Sizes:        store.WorkspaceSizes{Home: "64m", Work: "64m", RootMaxBlocks: "1g", Tmp: "64m"},
		Resources:    store.WorkspaceResources{CPUs: 1, Memory: "256m", PIDsLimit: 512},
		BootConfig: store.BootConfig{
			WSID:      wsID,
			BootNonce: bootNonce,
			AuthMode:  "broker",
			Profile:   "work",
			Git:       prep.Git,
			Hosts:     prep.Hosts,
		},
		EnvLines:    prep.EnvLines,
		ShimVersion: "v2-test",
	})
	if bsStatus != http.StatusOK || bsResp.WorkerPubKey == "" {
		t.Fatalf("POST /bootstrap failed: status=%d resp=%+v", bsStatus, bsResp)
	}

	attStatus, attResp := ipcPostJSON[broker.AttachRequest, broker.AttachResponse](t, paths.BrokerAddr, "/sessions/attach", broker.AttachRequest{
		ProtoVersion: broker.ProtoVersion,
		WSID:         wsID,
		Target:       "local",
		RuntimeDir:   workerRtDir,
		WorkerPubKey: bsResp.WorkerPubKey,
	})
	if attStatus != http.StatusOK || !attResp.OK {
		t.Fatalf("POST /sessions/attach failed: status=%d resp=%+v", attStatus, attResp)
	}

	var l3GuestConn net.Conn
	select {
	case l3GuestConn = <-l3GuestConnCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for worker l3.sock dial")
	}
	guest := newTestGuestNet(t, l3GuestConn)

	dl := time.Now().Add(8 * time.Second)
	for time.Now().Before(dl) {
		stCode, st := ipcGetJSON[worker.StatusResponse](t, w.WorkerIPCAddr(), "/status")
		if stCode == http.StatusOK && st.Phase == worker.PhaseRunning && st.UplinkOnline {
			break
		}
		if st.Phase == worker.PhaseFailed {
			t.Fatalf("worker entered failed phase: %s", st.Error)
		}
		time.Sleep(25 * time.Millisecond)
	}

	guestCAPool := loadCertPoolFromFile(t, filepath.Join(guestRunDir, "ca-bundle.crt"))

	// Resolve api.anthropic.com VIP via 10.0.2.3:53 and open ONLY ONE broker MITM
	// HTTPS flow (ZERO passthrough flows exist on the worker L3 stack).
	dialCtx, dialCancel := context.WithTimeout(context.Background(), 5*time.Second)
	vipStr, err := guest.resolveA(dialCtx, "api.anthropic.com")
	if err != nil {
		dialCancel()
		t.Fatalf("resolve api.anthropic.com VIP: %v", err)
	}
	tcpConn, err := guest.dialTCP(dialCtx, vipStr, 443)
	if err != nil {
		dialCancel()
		t.Fatalf("dial broker-only VIP %s:443: %v", vipStr, err)
	}
	tlsConn := tls.Client(tcpConn, &tls.Config{
		ServerName: "api.anthropic.com",
		RootCAs:    guestCAPool,
		NextProtos: []string{"http/1.1"},
		MinVersion: tls.VersionTLS12,
	})
	t.Cleanup(func() { _ = tlsConn.Close() })
	if err := tlsConn.HandshakeContext(dialCtx); err != nil {
		dialCancel()
		t.Fatalf("broker-only TLS handshake: %v", err)
	}
	dialCancel()

	rawSSE := fmt.Sprintf("POST /v1/messages HTTP/1.1\r\nHost: api.anthropic.com\r\nx-api-key: %s\r\nContent-Length: 2\r\n\r\n{}", phs["anthropic"])
	if _, err := io.WriteString(tlsConn, rawSSE); err != nil {
		t.Fatalf("write broker-only SSE request: %v", err)
	}

	br := bufio.NewReader(tlsConn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodPost})
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("broker-only SSE headers failed: err=%v resp=%+v", err, resp)
	}
	bodyBR := bufio.NewReader(resp.Body)
	firstLine, err := bodyBR.ReadString('\n')
	if err != nil || !strings.Contains(firstLine, "broker-only-active") {
		_ = resp.Body.Close()
		t.Fatalf("broker-only SSE first chunk failed: line=%q err=%v", firstLine, err)
	}
	// Drain the terminating blank line of the first SSE event so bodyBR is empty
	// and the subsequent read blocks cleanly on the live TCP/TLS socket.
	if sepLine, err := bodyBR.ReadString('\n'); err != nil || sepLine != "\n" {
		_ = resp.Body.Close()
		t.Fatalf("broker-only SSE event separator failed: line=%q err=%v", sepLine, err)
	}

	// Reset RST counter right before POST /cut-network and park reader with a long 15s deadline
	// so any missing RST flush would visibly hang instead of failing fast.
	guest.tcpRSTCount.Store(0)
	_ = tlsConn.SetReadDeadline(time.Now().Add(15 * time.Second))
	readErrCh := make(chan error, 1)
	go func() {
		_, rerr := io.ReadAll(bodyBR)
		_ = resp.Body.Close()
		readErrCh <- rerr
	}()

	// Trigger POST /cut-network directly on worker.sock (ONLY broker flow active, zero passthrough flows).
	cutStatus, cutResp := ipcPostJSON[worker.ControlRequest, worker.ControlResponse](t, w.WorkerIPCAddr(), "/cut-network", worker.ControlRequest{
		ProtoVersion: worker.ProtoVersion,
	})
	if cutStatus != http.StatusOK || !cutResp.OK || !cutResp.Detached || !cutResp.NetworkCut {
		t.Fatalf("worker POST /cut-network failed: status=%d resp=%+v", cutStatus, cutResp)
	}

	// 1. Guest TCP/TLS read MUST immediately observe connection reset (well before 15s deadline).
	select {
	case rerr := <-readErrCh:
		if rerr == nil {
			t.Fatal("expected connection reset error on broker-only flow after POST /cut-network, got nil")
		}
		if errors.Is(rerr, os.ErrDeadlineExceeded) {
			t.Fatalf("broker-only flow hung until read deadline instead of receiving TCP RST: %v", rerr)
		}
		if ne, ok := rerr.(net.Error); ok && ne.Timeout() {
			t.Fatalf("broker-only flow timed out instead of receiving TCP RST: %v", rerr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("broker-only guest TCP connection hung instead of receiving immediate TCP RST from CutNetwork()")
	}

	// 2. Verify an actual IPv4 TCP RST packet was flushed across l3.sock before l3.sock EOF.
	if guest.tcpRSTCount.Load() < 1 {
		t.Fatalf("expected >= 1 flushed IPv4 TCP RST packet on guest L3 link before l3.sock EOF, got %d", guest.tcpRSTCount.Load())
	}

	// 3. Verify l3.sock subsequently closed (EOF) while sandbox stays alive.
	select {
	case <-guest.linkEOF:
	case <-time.After(3 * time.Second):
		t.Fatal("expected guest l3.sock EOF after CutNetwork()")
	}
	_, stAfter := ipcGetJSON[worker.StatusResponse](t, w.WorkerIPCAddr(), "/status")
	if stAfter.State != store.StateRunning || !stAfter.Detached || !stAfter.NetworkCut {
		t.Fatalf("expected sandbox alive with detached+network_cut after cut-network, got %+v", stAfter)
	}
}

type bridgePipeAddr string

func (a bridgePipeAddr) Network() string { return "pipe" }
func (a bridgePipeAddr) String() string  { return string(a) }

// bridgePipeConn adapts a bidirectional io.Pipe pair to net.Conn for driving
// broker.UplinkManager through worker.RunBridge in hermetic E2E tests.
type bridgePipeConn struct {
	r         *io.PipeReader
	w         *io.PipeWriter
	onDrop    func()
	closeOnce sync.Once
}

func (c *bridgePipeConn) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c *bridgePipeConn) Write(p []byte) (int, error) { return c.w.Write(p) }
func (c *bridgePipeConn) Close() error {
	c.closeOnce.Do(func() {
		if c.onDrop != nil {
			c.onDrop()
		}
		_ = c.w.Close()
		_ = c.r.Close()
	})
	return nil
}
func (c *bridgePipeConn) LocalAddr() net.Addr  { return bridgePipeAddr("broker-bridge") }
func (c *bridgePipeConn) RemoteAddr() net.Addr { return bridgePipeAddr("worker-bridge") }
func (c *bridgePipeConn) SetDeadline(t time.Time) error {
	if !t.IsZero() && !t.After(time.Now()) {
		_ = c.Close()
	}
	return nil
}
func (c *bridgePipeConn) SetReadDeadline(t time.Time) error {
	return c.SetDeadline(t)
}
func (c *bridgePipeConn) SetWriteDeadline(t time.Time) error {
	return c.SetDeadline(t)
}
