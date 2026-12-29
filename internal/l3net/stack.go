package l3net

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gosuda/cohotfs/internal/policy"
	"golang.org/x/time/rate"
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
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	hostNICID tcpip.NICID = 1

	// LinkChannelQueueSize is the outbound packet channel capacity on the gVisor link endpoint.
	LinkChannelQueueSize = 512

	// LinkMTU is the guest/host L3 interface MTU (1500 bytes).
	LinkMTU uint32 = 1500

	// TCPForwarderRcvWnd MUST be 64 KiB (never 0, which gVisor replaces with 1 MiB).
	TCPForwarderRcvWnd = 64 << 10

	// TCPBufferMaxBytes caps TCP send/receive buffer growth per endpoint (256 KiB).
	TCPBufferMaxBytes = 256 << 10

	// MaxConcurrentTCPFlows bounds active guest TCP flows across all routes.
	MaxConcurrentTCPFlows = 512

	// DefaultDialTimeout bounds outbound host DialContext attempts.
	DefaultDialTimeout = 10 * time.Second

	// OutboundConnRatePerSec limits new outbound TCP flows per second.
	OutboundConnRatePerSec = 100

	// OutboundConnBurst allows short bursts of new outbound TCP flows.
	OutboundConnBurst = 100

	icmpUnreachRatePerSec = 50
	icmpUnreachBurst      = 20
	synthOutboundCap      = 256
	maxUDPHandlers        = 128
)

var (
	// ErrNetworkCut is returned when ServeL3Conn or an operation runs after CutNetwork.
	ErrNetworkCut = errors.New("l3net: network has been permanently cut")

	blockedDoHIPs = map[netip.Addr]struct{}{
		netip.MustParseAddr("1.1.1.1"):         {},
		netip.MustParseAddr("1.0.0.1"):         {},
		netip.MustParseAddr("8.8.8.8"):         {},
		netip.MustParseAddr("8.8.4.4"):         {},
		netip.MustParseAddr("9.9.9.9"):         {},
		netip.MustParseAddr("149.112.112.112"): {},
	}

	blockedDoHDomains = map[string]struct{}{
		"dns.google":                 {},
		"cloudflare-dns.com":         {},
		"mozilla.cloudflare-dns.com": {},
		"dns.quad9.net":              {},
	}
)

// IsBlockedDoH reports whether dstIP or sni matches a known public DoH endpoint.
func IsBlockedDoH(dstIP netip.Addr, sni string) bool {
	if dstIP.IsValid() {
		if _, ok := blockedDoHIPs[dstIP.Unmap()]; ok {
			return true
		}
	}
	if sni != "" {
		norm := strings.ToLower(strings.TrimSuffix(sni, "."))
		if _, ok := blockedDoHDomains[norm]; ok {
			return true
		}
	}
	return false
}

// StackConfig configures the host-side worker gVisor L3 netstack.
type StackConfig struct {
	WSID        string
	MITMDomains []string
	UpstreamDNS []string
	SignCommits bool
	Detached    bool
	Uplink      *UplinkHub

	// Optional seams for unit tests and platform clock injection.
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	DNSExchange DNSExchangeFunc
	Clock       tcpip.Clock
}

type guestSignRPCRequest struct {
	Op      string `json:"op"`
	Payload string `json:"payload"`
}

// Stack hosts the per-workspace pure-Go gVisor L3 netstack, synthetic VIP DNS,
// commit-signing RPC endpoint, MITM TLS relay, Split Egress passthrough, and
// Detach / CutNetwork teardown controls.
type Stack struct {
	wsID        string
	signCommits bool
	vipMap      *VIPMap
	dns         *DNSResolver
	scanner     *PlaceholderScanner
	uplink      *UplinkHub
	dialContext func(ctx context.Context, network, addr string) (net.Conn, error)

	stack  *stack.Stack
	linkEP *channel.Endpoint

	netCtx    context.Context
	netCancel context.CancelFunc

	detached atomic.Bool
	cut      atomic.Bool

	activeTCPFlows atomic.Int32
	maxTCPFlows    int32

	connLimiter *rate.Limiter
	icmpLimiter *rate.Limiter
	udpSem      chan struct{}
	synthOut    chan []byte

	injectMu    sync.RWMutex
	destroyOnce sync.Once
	cutMu       sync.Mutex
	cutDone     bool

	netOutWriting  atomic.Bool
	netOutInFlight atomic.Int32

	mu              sync.Mutex
	l3Conn          net.Conn
	brokerEndpoints map[tcpip.Endpoint]struct{}
	otherEndpoints  map[tcpip.Endpoint]struct{}
	upstreamConns   map[net.Conn]struct{}
}

// NewStack initializes the host-side gVisor IPv4/ICMPv4/TCP/UDP netstack with
// strict buffer caps, promiscuous/spoofing mode, no permanent NIC IP, TCP
// forwarder (64 KiB rcvWnd, 512 max in-flight), and UDP DNS/ICMP handler.
func NewStack(cfg StackConfig) (*Stack, error) {
	vipMap, err := NewVIPMap(cfg.MITMDomains)
	if err != nil {
		return nil, err
	}

	var dnsResolver *DNSResolver
	if cfg.DNSExchange != nil {
		dnsResolver = NewDNSResolver(vipMap, cfg.UpstreamDNS, cfg.DNSExchange)
	} else {
		dnsResolver = NewDNSResolver(vipMap, cfg.UpstreamDNS)
	}

	dialFn := cfg.DialContext
	if dialFn == nil {
		d := &net.Dialer{Timeout: DefaultDialTimeout}
		dialFn = d.DialContext
	}

	netCtx, netCancel := context.WithCancel(context.Background())

	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			icmp.NewProtocol4,
			tcp.NewProtocol,
			udp.NewProtocol,
		},
		HandleLocal: false,
		Clock:       cfg.Clock,
	})

	cleanup := func(e error) (*Stack, error) {
		netCancel()
		s.Destroy()
		return nil, e
	}

	sack := tcpip.TCPSACKEnabled(true)
	if terr := s.SetTransportProtocolOption(tcp.ProtocolNumber, &sack); terr != nil {
		return cleanup(fmt.Errorf("l3net: enable TCP SACK: %s", terr))
	}

	modRecv := tcpip.TCPModerateReceiveBufferOption(true)
	if terr := s.SetTransportProtocolOption(tcp.ProtocolNumber, &modRecv); terr != nil {
		return cleanup(fmt.Errorf("l3net: enable TCP receive buffer moderation: %s", terr))
	}

	rcvRange := tcpip.TCPReceiveBufferSizeRangeOption{
		Min:     tcp.MinBufferSize,
		Default: TCPForwarderRcvWnd,
		Max:     TCPBufferMaxBytes,
	}
	if terr := s.SetTransportProtocolOption(tcp.ProtocolNumber, &rcvRange); terr != nil {
		return cleanup(fmt.Errorf("l3net: set TCP receive buffer range: %s", terr))
	}

	sndRange := tcpip.TCPSendBufferSizeRangeOption{
		Min:     tcp.MinBufferSize,
		Default: TCPForwarderRcvWnd,
		Max:     TCPBufferMaxBytes,
	}
	if terr := s.SetTransportProtocolOption(tcp.ProtocolNumber, &sndRange); terr != nil {
		return cleanup(fmt.Errorf("l3net: set TCP send buffer range: %s", terr))
	}

	// MTU=1500, Capabilities=CapabilityNone (no checksum offload).
	linkEP := channel.New(LinkChannelQueueSize, LinkMTU, "")
	if terr := s.CreateNIC(hostNICID, linkEP); terr != nil {
		return cleanup(fmt.Errorf("l3net: create NIC: %s", terr))
	}

	// No permanent NIC IP is added so arbitrary non-local destinations and
	// 10.0.2.2 do not receive automatic ICMP echo replies.
	if terr := s.SetPromiscuousMode(hostNICID, true); terr != nil {
		return cleanup(fmt.Errorf("l3net: set promiscuous mode: %s", terr))
	}
	if terr := s.SetSpoofing(hostNICID, true); terr != nil {
		return cleanup(fmt.Errorf("l3net: set spoofing: %s", terr))
	}

	s.SetRouteTable([]tcpip.Route{
		{
			Destination: header.IPv4EmptySubnet,
			NIC:         hostNICID,
		},
	})

	st := &Stack{
		wsID:            cfg.WSID,
		signCommits:     cfg.SignCommits,
		vipMap:          vipMap,
		dns:             dnsResolver,
		scanner:         NewPlaceholderScanner(),
		uplink:          cfg.Uplink,
		dialContext:     dialFn,
		stack:           s,
		linkEP:          linkEP,
		netCtx:          netCtx,
		netCancel:       netCancel,
		maxTCPFlows:     MaxConcurrentTCPFlows,
		connLimiter:     rate.NewLimiter(rate.Limit(OutboundConnRatePerSec), OutboundConnBurst),
		icmpLimiter:     rate.NewLimiter(rate.Limit(icmpUnreachRatePerSec), icmpUnreachBurst),
		udpSem:          make(chan struct{}, maxUDPHandlers),
		synthOut:        make(chan []byte, synthOutboundCap),
		brokerEndpoints: make(map[tcpip.Endpoint]struct{}),
		otherEndpoints:  make(map[tcpip.Endpoint]struct{}),
		upstreamConns:   make(map[net.Conn]struct{}),
	}

	if cfg.Detached {
		st.detached.Store(true)
	}

	// Explicit 64 KiB rcvWnd (NEVER 0) keeps 512 concurrent flows within ~256 MiB.
	tcpFwd := tcp.NewForwarder(s, TCPForwarderRcvWnd, MaxConcurrentTCPFlows, st.handleTCPForwarderRequest)
	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpFwd.HandlePacket)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, st.handleUDPPacket)

	return st, nil
}

// VIPMap returns the stack's synthetic MITM VIP map.
func (s *Stack) VIPMap() *VIPMap {
	return s.vipMap
}

// DNSResolver returns the stack's 10.0.2.3:53 DNS resolver.
func (s *Stack) DNSResolver() *DNSResolver {
	return s.dns
}

// IsDetached reports whether the stack is in irreversible detached mode.
func (s *Stack) IsDetached() bool {
	return s.detached.Load()
}

// IsNetworkCut reports whether CutNetwork has permanently terminated the stack.
func (s *Stack) IsNetworkCut() bool {
	return s.cut.Load()
}

// ServeL3Conn pumps length-prefixed L3 IPv4 frames between conn (l3.sock) and
// the host gVisor netstack until conn closes, a fatal frame length error
// occurs, ctx is cancelled, or CutNetwork is invoked.
func (s *Stack) ServeL3Conn(ctx context.Context, conn net.Conn) error {
	if conn == nil {
		return errors.New("l3net: nil L3 connection")
	}

	s.mu.Lock()
	if s.cut.Load() {
		s.mu.Unlock()
		_ = conn.Close()
		return ErrNetworkCut
	}
	s.l3Conn = conn
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		if s.l3Conn == conn {
			s.l3Conn = nil
		}
		s.mu.Unlock()
		_ = conn.Close()
	}()

	serveCtx, serveCancel := context.WithCancel(ctx)
	defer serveCancel()

	// Propagate Stack.CutNetwork cancellation to serveCtx and unblock conn reads.
	stopWatch := make(chan struct{})
	var watchWG sync.WaitGroup
	watchWG.Add(1)
	go func() {
		defer watchWG.Done()
		select {
		case <-s.netCtx.Done():
			serveCancel()
			_ = conn.Close()
		case <-ctx.Done():
			serveCancel()
			_ = conn.Close()
		case <-stopWatch:
		}
	}()
	defer func() {
		close(stopWatch)
		watchWG.Wait()
	}()

	netOut := make(chan []byte, LinkChannelQueueSize)
	var outWG sync.WaitGroup

	// Pump outbound packets from gVisor channel endpoint into netOut.
	outWG.Add(1)
	go func() {
		defer outWG.Done()
		for {
			pkt := s.linkEP.ReadContext(serveCtx)
			if pkt == nil {
				return
			}
			// Mark packet in-flight immediately upon dequeuing from linkEP so
			// CutNetwork never observes NumQueued()==0 while an RST frame is
			// still sitting in netOut or being written to l3.sock.
			s.netOutInFlight.Add(1)
			v := pkt.ToView()
			raw := append([]byte(nil), v.AsSlice()...)
			v.Release()
			pkt.DecRef()
			if len(raw) == 0 || len(raw) > MaxL3FrameBytes {
				s.netOutInFlight.Add(-1)
				continue
			}
			select {
			case netOut <- raw:
			case <-serveCtx.Done():
				s.netOutInFlight.Add(-1)
				return
			}
		}
	}()

	// Single serialized writer onto l3.sock combining netstack egress and
	// synthetic UDP DNS / ICMPv4 Port Unreachable packets.
	var writeErr atomic.Value
	outWG.Add(1)
	go func() {
		defer outWG.Done()
		for {
			var pkt []byte
			fromNetOut := false
			select {
			case <-serveCtx.Done():
				return
			case pkt = <-netOut:
				fromNetOut = true
			case pkt = <-s.synthOut:
			}
			s.netOutWriting.Store(true)
			err := WriteL3Frame(conn, pkt)
			s.netOutWriting.Store(false)
			if fromNetOut {
				s.netOutInFlight.Add(-1)
			}
			if err != nil {
				writeErr.Store(err)
				serveCancel()
				_ = conn.Close()
				return
			}
		}
	}()

	// Inbound l3.sock frame reader loop.
	var readErr error
	for {
		pktBytes, err := ReadL3Frame(conn)
		if err != nil {
			readErr = err
			break
		}
		if !ValidateInboundIPv4(pktBytes) {
			// Silently drop non-IPv4, runt, spoofed srcIP, bad dstIP, or non-TCP/UDP/ICMP.
			continue
		}
		totalLen := int(binary.BigEndian.Uint16(pktBytes[2:4]))
		ipBytes := pktBytes[:totalLen]

		s.injectMu.RLock()
		if !s.cut.Load() && !s.cutDone {
			pb := stack.NewPacketBuffer(stack.PacketBufferOptions{
				Payload: buffer.MakeWithData(ipBytes),
			})
			s.linkEP.InjectInbound(header.IPv4ProtocolNumber, pb)
			pb.DecRef()
		}
		s.injectMu.RUnlock()
	}

	serveCancel()
	_ = conn.Close()
	outWG.Wait()
	s.netOutInFlight.Store(0)
	s.netOutWriting.Store(false)

	if s.cut.Load() {
		return ErrNetworkCut
	}
	if errors.Is(readErr, ErrInvalidL3FrameLength) {
		return readErr
	}
	if werr, ok := writeErr.Load().(error); ok && werr != nil {
		return werr
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return readErr
}

func (s *Stack) enqueueSyntheticOutbound(pkt []byte) {
	if s.cut.Load() || len(pkt) == 0 {
		return
	}
	select {
	case s.synthOut <- pkt:
	default:
	}
}

func (s *Stack) handleUDPPacket(id stack.TransportEndpointID, pkt *stack.PacketBuffer) bool {
	if s.cut.Load() {
		return true
	}

	hdr := header.UDP(pkt.TransportHeader().Slice())
	netHdr := pkt.Network()
	lengthValid, csumValid := header.UDPValid(
		hdr,
		func() uint16 { return pkt.Data().Checksum() },
		uint16(pkt.Data().Size()),
		pkt.NetworkProtocolNumber,
		netHdr.SourceAddress(),
		netHdr.DestinationAddress(),
		pkt.RXChecksumValidated,
	)
	if !lengthValid || !csumValid {
		return true
	}

	dstIP := id.Local.Addr().Unmap()
	dstPort := id.Local.Port()

	if dstIP == DNSIPv4 && dstPort == 53 {
		udpPayloadLen := int(hdr.Length()) - header.UDPMinimumSize
		if udpPayloadLen <= 0 {
			return true
		}
		queryBytes := pkt.Data().AsRange().Capped(udpPayloadLen).ToSlice()
		guestPort := id.Remote.Port()

		select {
		case s.udpSem <- struct{}{}:
			go func() {
				defer func() { <-s.udpSem }()
				respWire, ok := s.dns.HandleRawUDP(s.netCtx, queryBytes)
				if !ok {
					return
				}
				replyPkt, err := buildIPv4UDPPacket(DNSIPv4, GuestIPv4, 53, guestPort, respWire)
				if err != nil {
					return
				}
				s.enqueueSyntheticOutbound(replyPkt)
			}()
		default:
		}
		return true
	}

	// All non-10.0.2.3:53 UDP (QUIC UDP/443, external UDP/53, etc.): rate-limited
	// RFC 792/1812 ICMPv4 Port Unreachable so QUIC falls back promptly to TCP/443.
	if s.icmpLimiter.Allow() {
		v := stack.PayloadSince(pkt.NetworkHeader())
		if v != nil {
			rawOrig := append([]byte(nil), v.AsSlice()...)
			v.Release()
			if icmpPkt, ok := BuildICMPPortUnreachable(rawOrig); ok {
				s.enqueueSyntheticOutbound(icmpPkt)
			}
		}
	}
	return true
}

type tcpRouteKind int

const (
	tcpRouteReject tcpRouteKind = iota
	tcpRouteDNS
	tcpRouteSignRPC
	tcpRouteMITMVIP
	tcpRoutePublic443
	tcpRoutePublic80
)

func (s *Stack) classifyTCPRoute(dstIP netip.Addr, dstPort uint16) (tcpRouteKind, string) {
	if s.cut.Load() {
		return tcpRouteReject, ""
	}
	if !dstIP.IsValid() || !dstIP.Is4() {
		return tcpRouteReject, ""
	}

	if dstIP == DNSIPv4 {
		if dstPort == 53 {
			return tcpRouteDNS, ""
		}
		return tcpRouteReject, ""
	}

	if dstIP == SignRPCIPv4 {
		if dstPort == SignRPCPort && s.signCommits && !s.detached.Load() {
			return tcpRouteSignRPC, ""
		}
		return tcpRouteReject, ""
	}

	if SyntheticVIPPrefix.Contains(dstIP) {
		if dstPort != 443 || s.detached.Load() {
			return tcpRouteReject, ""
		}
		domain, ok := s.vipMap.LookupVIP(dstIP)
		if !ok {
			return tcpRouteReject, ""
		}
		return tcpRouteMITMVIP, domain
	}

	if dstPort == 443 {
		if policy.IsSSRFBlocked(dstIP, false) || IsBlockedDoH(dstIP, "") {
			return tcpRouteReject, ""
		}
		return tcpRoutePublic443, ""
	}

	if dstPort == 80 {
		if policy.IsSSRFBlocked(dstIP, false) {
			return tcpRouteReject, ""
		}
		return tcpRoutePublic80, ""
	}

	return tcpRouteReject, ""
}

func (s *Stack) tryAcquireTCPFlow() bool {
	for {
		cur := s.activeTCPFlows.Load()
		if cur >= s.maxTCPFlows {
			return false
		}
		if s.activeTCPFlows.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

func (s *Stack) trackEndpoint(ep tcpip.Endpoint, brokerFlow bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cut.Load() || (brokerFlow && s.detached.Load()) {
		return false
	}
	if brokerFlow {
		s.brokerEndpoints[ep] = struct{}{}
	} else {
		s.otherEndpoints[ep] = struct{}{}
	}
	return true
}

func (s *Stack) untrackEndpoint(ep tcpip.Endpoint, brokerFlow bool) {
	s.mu.Lock()
	if brokerFlow {
		delete(s.brokerEndpoints, ep)
	} else {
		delete(s.otherEndpoints, ep)
	}
	s.mu.Unlock()
}

func (s *Stack) trackUpstream(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cut.Load() {
		return false
	}
	s.upstreamConns[c] = struct{}{}
	return true
}

func (s *Stack) untrackUpstream(c net.Conn) {
	s.mu.Lock()
	delete(s.upstreamConns, c)
	s.mu.Unlock()
}

type trackedUpstreamConn struct {
	net.Conn
	stack *Stack
	once  sync.Once
}

func (c *trackedUpstreamConn) Close() error {
	var err error
	c.once.Do(func() {
		c.stack.untrackUpstream(c.Conn)
		err = c.Conn.Close()
	})
	return err
}

func (c *trackedUpstreamConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (s *Stack) dialTrackedUpstream(ctx context.Context, network, addr string) (net.Conn, error) {
	if s.cut.Load() {
		return nil, ErrNetworkCut
	}
	c, err := s.dialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	if !s.trackUpstream(c) {
		_ = c.Close()
		return nil, ErrNetworkCut
	}
	return &trackedUpstreamConn{Conn: c, stack: s}, nil
}

func (s *Stack) handleTCPForwarderRequest(r *tcp.ForwarderRequest) {
	s.injectMu.RLock()
	if s.cut.Load() {
		if !s.cutDone {
			r.Complete(true)
		}
		s.injectMu.RUnlock()
		return
	}

	id := r.ID()
	dstIP := id.Local.Addr().Unmap()
	dstPort := id.Local.Port()

	route, vipDomain := s.classifyTCPRoute(dstIP, dstPort)
	if route == tcpRouteReject {
		r.Complete(true)
		s.injectMu.RUnlock()
		return
	}

	// Enforce 100/s new-connection token bucket across all accepted TCP routes
	// (including TCP DNS to prevent goroutine churn).
	if !s.connLimiter.Allow() {
		r.Complete(true)
		s.injectMu.RUnlock()
		return
	}

	// Enforce 512 concurrent active TCP flow semaphore at SYN stage.
	if !s.tryAcquireTCPFlow() {
		r.Complete(true)
		s.injectMu.RUnlock()
		return
	}

	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq)
	if terr != nil {
		r.Complete(true)
		s.injectMu.RUnlock()
		s.activeTCPFlows.Add(-1)
		return
	}
	r.Complete(false)

	brokerFlow := route == tcpRouteMITMVIP || route == tcpRouteSignRPC
	if !s.trackEndpoint(ep, brokerFlow) {
		ep.Abort()
		s.injectMu.RUnlock()
		s.activeTCPFlows.Add(-1)
		return
	}
	s.injectMu.RUnlock()

	defer s.activeTCPFlows.Add(-1)
	defer s.untrackEndpoint(ep, brokerFlow)

	guestConn := gonet.NewTCPConn(&wq, ep)

	switch route {
	case tcpRouteDNS:
		s.dns.ServeTCPConn(s.netCtx, guestConn)

	case tcpRouteSignRPC:
		s.handleSignRPCFlow(guestConn, ep)

	case tcpRouteMITMVIP:
		s.handleMITMVIPFlow(guestConn, ep, vipDomain)

	case tcpRoutePublic443:
		s.handlePublic443Flow(guestConn, ep, dstIP)

	case tcpRoutePublic80:
		s.handlePublic80Flow(guestConn, dstIP)

	default:
		ep.Abort()
	}
}

func (s *Stack) handleSignRPCFlow(guestConn *gonet.TCPConn, ep tcpip.Endpoint) {
	if !s.signCommits || s.detached.Load() || s.uplink == nil {
		ep.Abort()
		return
	}

	_ = guestConn.SetReadDeadline(time.Now().Add(UplinkPreambleTimeout))
	reqBytes, err := ReadLengthPrefixed4(guestConn, MaxSignReqFrameBytes)
	if err != nil || len(reqBytes) == 0 {
		ep.Abort()
		return
	}
	_ = guestConn.SetReadDeadline(time.Time{})

	var req guestSignRPCRequest
	dec := json.NewDecoder(bytes.NewReader(reqBytes))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		s.writeSignErrorAndClose(guestConn, "invalid_request")
		return
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		s.writeSignErrorAndClose(guestConn, "invalid_request")
		return
	}
	if req.Op != "sign" || req.Payload == "" {
		s.writeSignErrorAndClose(guestConn, "invalid_request")
		return
	}

	rawPayload, err := base64.StdEncoding.DecodeString(req.Payload)
	if err != nil || len(rawPayload) == 0 || len(rawPayload) > MaxSignPayloadBytes {
		s.writeSignErrorAndClose(guestConn, "invalid_payload")
		return
	}

	resp, rpcErr := s.uplink.SignCommit(s.netCtx, rawPayload)
	if s.detached.Load() || s.cut.Load() {
		ep.Abort()
		return
	}
	if rpcErr != nil && resp.Error == "" {
		resp = SignRPCResponse{OK: false, Error: "sign_failed"}
	}

	respBytes, err := json.Marshal(resp)
	if err != nil || len(respBytes) > MaxSignRespFrameBytes {
		ep.Abort()
		return
	}
	_ = guestConn.SetWriteDeadline(time.Now().Add(UplinkPreambleTimeout))
	if err := WriteLengthPrefixed4(guestConn, respBytes, MaxSignRespFrameBytes); err != nil {
		ep.Abort()
		return
	}
	_ = guestConn.Close()
}

func (s *Stack) writeSignErrorAndClose(guestConn *gonet.TCPConn, errCode string) {
	respBytes, err := json.Marshal(SignRPCResponse{OK: false, Error: errCode})
	if err == nil && len(respBytes) <= MaxSignRespFrameBytes {
		_ = guestConn.SetWriteDeadline(time.Now().Add(UplinkPreambleTimeout))
		_ = WriteLengthPrefixed4(guestConn, respBytes, MaxSignRespFrameBytes)
	}
	_ = guestConn.Close()
}

func (s *Stack) handleMITMVIPFlow(guestConn *gonet.TCPConn, ep tcpip.Endpoint, vipDomain string) {
	sni, rawHello, err := PeekClientHelloSNI(guestConn, DefaultSNITimeout, guestConn.SetReadDeadline)
	if err != nil || sni != vipDomain {
		ep.Abort()
		return
	}
	if s.detached.Load() || s.cut.Load() || s.uplink == nil {
		ep.Abort()
		return
	}

	var abortOnce sync.Once
	abortGuest := func() {
		abortOnce.Do(func() { ep.Abort() })
	}

	upStream, err := s.uplink.OpenMITMStream(s.netCtx, vipDomain, 443, abortGuest)
	if err != nil {
		abortGuest()
		return
	}
	defer upStream.Close()

	_ = upStream.SetWriteDeadline(time.Now().Add(UplinkPreambleTimeout))
	if err := writeFull(upStream, rawHello); err != nil {
		abortGuest()
		return
	}
	_ = upStream.SetWriteDeadline(time.Time{})

	spliceTCP(guestConn, ep, upStream)
}

func (s *Stack) handlePublic443Flow(guestConn *gonet.TCPConn, ep tcpip.Endpoint, dstIP netip.Addr) {
	sni, rawHello, err := PeekClientHelloSNI(guestConn, DefaultSNITimeout, guestConn.SetReadDeadline)
	if err != nil {
		ep.Abort()
		return
	}
	// Block /etc/hosts or direct-IP bypass of MITM domains and known DoH endpoints.
	if s.vipMap.IsMITMDomain(sni) || IsBlockedDoH(dstIP, sni) || policy.IsSSRFBlocked(dstIP, false) {
		ep.Abort()
		return
	}

	dialCtx, cancel := context.WithTimeout(s.netCtx, DefaultDialTimeout)
	upConn, err := s.dialTrackedUpstream(dialCtx, "tcp", net.JoinHostPort(dstIP.String(), "443"))
	cancel()
	if err != nil {
		ep.Abort()
		return
	}
	defer upConn.Close()

	_ = upConn.SetWriteDeadline(time.Now().Add(DefaultDialTimeout))
	if err := writeFull(upConn, rawHello); err != nil {
		ep.Abort()
		return
	}
	_ = upConn.SetWriteDeadline(time.Time{})

	spliceTCP(guestConn, ep, upConn)
}

func (s *Stack) handlePublic80Flow(guestConn *gonet.TCPConn, dstIP netip.Addr) {
	var auditFn func(AuditEventHeader)
	if s.uplink != nil {
		auditFn = s.uplink.SendAuditEvent
	}
	HandleHTTP80(s.netCtx, guestConn, HTTP80Config{
		DestIP:      dstIP,
		VIPMap:      s.vipMap,
		Scanner:     s.scanner,
		DialContext: s.dialTrackedUpstream,
		AuditFunc:   auditFn,
	})
}

func spliceTCP(guest *gonet.TCPConn, guestEP tcpip.Endpoint, up net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)

	var errUp, errDown error

	go func() {
		defer wg.Done()
		_, errUp = io.Copy(up, guest)
		if errUp != nil {
			_ = up.SetDeadline(time.Now())
			_ = up.Close()
			guestEP.Abort()
			return
		}
		if cw, ok := up.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		// Both trackedUpstreamConn (OS TCP FIN) and trackedUplinkStream (yamux
		// half-close FIN that keeps the stream tracked for Detach) implement
		// CloseWrite. Do not call full up.Close() here so an active up -> guest
		// read direction finishes cleanly.
	}()

	go func() {
		defer wg.Done()
		_, errDown = io.Copy(guest, up)
		if errDown != nil {
			_ = up.SetDeadline(time.Now())
			_ = up.Close()
			guestEP.Abort()
			return
		}
		_ = guest.CloseWrite()
	}()

	wg.Wait()
	if errUp != nil || errDown != nil {
		guestEP.Abort()
	} else {
		_ = guest.Close()
	}
}

func (s *Stack) isNetOutBusy() bool {
	return s.netOutInFlight.Load() > 0 || s.netOutWriting.Load()
}

// Detach irreversibly locks out MITM VIPs, MITM SNIs, and the 10.0.2.4:18081
// Sign RPC endpoint, aborts all active broker-backed guest TCP endpoints, and
// detaches the UplinkHub (aborting Hold Queue waiters and 0x01/0x02 streams).
// Non-MITM Split Egress passthrough remains operational until CutNetwork.
// It returns the number of active broker endpoints aborted.
func (s *Stack) Detach() int {
	s.detached.Store(true)

	s.mu.Lock()
	eps := make([]tcpip.Endpoint, 0, len(s.brokerEndpoints))
	for ep := range s.brokerEndpoints {
		eps = append(eps, ep)
	}
	clear(s.brokerEndpoints)
	s.mu.Unlock()

	for _, ep := range eps {
		ep.Abort()
	}

	if s.uplink != nil {
		s.uplink.Detach()
	}
	return len(eps)
}

// CutNetwork invokes Detach, cancels netCtx (aborting in-flight dials and
// upstream DNS queries), aborts all active guest TCP endpoints, flushes queued
// TCP RST frames over l3.sock within a bounded deadline, closes all tracked
// host-side upstream connections and l3.sock, and destroys the gVisor netstack
// to release all timers and handlers. Concurrent callers block until teardown
// completes.
func (s *Stack) CutNetwork() {
	s.cutMu.Lock()
	defer s.cutMu.Unlock()

	if s.cutDone {
		return
	}

	s.cut.Store(true)
	detachedCount := s.Detach()

	s.mu.Lock()
	allEPs := make([]tcpip.Endpoint, 0, len(s.brokerEndpoints)+len(s.otherEndpoints))
	for ep := range s.brokerEndpoints {
		allEPs = append(allEPs, ep)
	}
	clear(s.brokerEndpoints)
	for ep := range s.otherEndpoints {
		allEPs = append(allEPs, ep)
	}
	clear(s.otherEndpoints)

	upConns := make([]net.Conn, 0, len(s.upstreamConns))
	for c := range s.upstreamConns {
		upConns = append(upConns, c)
	}
	clear(s.upstreamConns)

	l3Conn := s.l3Conn
	s.l3Conn = nil
	s.mu.Unlock()

	for _, c := range upConns {
		_ = c.SetDeadline(time.Now())
		_ = c.Close()
	}
	for _, ep := range allEPs {
		ep.Abort()
	}

	// Give the outbound l3.sock pump a brief bounded window to flush TCP RST
	// frames queued by ep.Abort() before severing l3.sock so active guest
	// sockets observe immediate ECONNRESET instead of hanging on a dead link.
	if l3Conn != nil && (detachedCount > 0 || len(allEPs) > 0 || s.linkEP.NumQueued() > 0 || s.isNetOutBusy()) {
		deadline := time.Now().Add(50 * time.Millisecond)
		_ = l3Conn.SetWriteDeadline(deadline)
		runtime.Gosched()
		idleChecks := 0
		for time.Now().Before(deadline) {
			if s.linkEP.NumQueued() == 0 && !s.isNetOutBusy() {
				idleChecks++
				if idleChecks >= 2 {
					break
				}
			} else {
				idleChecks = 0
			}
			time.Sleep(2 * time.Millisecond)
		}
	}

	s.netCancel()
	if l3Conn != nil {
		_ = l3Conn.Close()
	}

	s.injectMu.Lock()
	s.destroyOnce.Do(func() {
		s.stack.Destroy()
	})
	s.cutDone = true
	s.injectMu.Unlock()
}
