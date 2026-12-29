package l3net

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gosuda/cohotfs/internal/policy"
	"github.com/miekg/dns"
)

const (
	// MaxVIPDomains is the maximum number of deterministic synthetic VIPs allocated
	// in 198.18.0.1 + i within 198.18.0.0/15.
	MaxVIPDomains = 65530

	// DNSMaxInFlight caps concurrent DNS queries handled by 10.0.2.3:53.
	DNSMaxInFlight = 64

	// DNSTCPMaxMsgBytes caps each DNS-over-TCP message on 10.0.2.3:53 (4 KiB).
	DNSTCPMaxMsgBytes = 4096

	// DNSTCPIdleTimeout is the idle read/write timeout on TCP DNS connections.
	DNSTCPIdleTimeout = 10 * time.Second

	// DNSUpstreamTimeout bounds direct upstream DNS queries.
	DNSUpstreamTimeout = 3 * time.Second

	// DNSMaxCNAMEHops caps CNAME chain length during upstream resolution.
	DNSMaxCNAMEHops = 16

	// DNSVIPTTL is the TTL (seconds) returned for synthetic VIP A records.
	DNSVIPTTL uint32 = 60

	// DNSUDPMaxSize caps UDP DNS replies so responses fit comfortably under MTU 1500.
	DNSUDPMaxSize = 1232

	dnsVIPBase uint32 = 198<<24 | 18<<16 | 1 // 198.18.0.1
)

var (
	// SyntheticVIPPrefix is the RFC 2544 benchmarking subnet reserved for MITM VIPs.
	SyntheticVIPPrefix = netip.MustParsePrefix("198.18.0.0/15")

	defaultUpstreamDNS = []string{"1.1.1.1:53", "8.8.8.8:53"}
)

// VIPMap deterministically maps normalized MITM domains to synthetic IPv4 VIPs
// starting at 198.18.0.1 in lexicographic domain order.
type VIPMap struct {
	byDomain map[string]netip.Addr
	byVIP    map[netip.Addr]string
	domains  []string
}

func normalizeDomainQuery(domain string) string {
	d := strings.TrimSuffix(domain, ".")
	return strings.ToLower(d)
}

// NewVIPMap normalizes, validates, deduplicates, sorts, and assigns deterministic
// synthetic VIPs (198.18.0.1 + i) for up to MaxVIPDomains MITM domains.
func NewVIPMap(domains []string) (*VIPMap, error) {
	seen := make(map[string]struct{}, len(domains))
	normalized := make([]string, 0, len(domains))

	for _, raw := range domains {
		cand := strings.ToLower(strings.TrimSuffix(raw, "."))
		norm, err := policy.NormalizeHostKey(cand)
		if err != nil {
			return nil, fmt.Errorf("l3net: invalid MITM domain %q: %w", raw, err)
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		normalized = append(normalized, norm)
	}

	slices.Sort(normalized)
	if len(normalized) > MaxVIPDomains {
		return nil, fmt.Errorf("l3net: MITM domain count %d exceeds maximum %d", len(normalized), MaxVIPDomains)
	}

	byDomain := make(map[string]netip.Addr, len(normalized))
	byVIP := make(map[netip.Addr]string, len(normalized))
	for i, d := range normalized {
		val := dnsVIPBase + uint32(i)
		ip := netip.AddrFrom4([4]byte{
			byte(val >> 24),
			byte(val >> 16),
			byte(val >> 8),
			byte(val),
		})
		byDomain[d] = ip
		byVIP[ip] = d
	}

	return &VIPMap{
		byDomain: byDomain,
		byVIP:    byVIP,
		domains:  normalized,
	}, nil
}

// LookupDomain returns the synthetic VIP assigned to domain.
func (m *VIPMap) LookupDomain(domain string) (netip.Addr, bool) {
	if m == nil {
		return netip.Addr{}, false
	}
	ip, ok := m.byDomain[normalizeDomainQuery(domain)]
	return ip, ok
}

// LookupVIP returns the canonical MITM domain mapped to ip.
func (m *VIPMap) LookupVIP(ip netip.Addr) (string, bool) {
	if m == nil || !ip.IsValid() {
		return "", false
	}
	d, ok := m.byVIP[ip.Unmap()]
	return d, ok
}

// IsMITMDomain reports whether domain matches a configured MITM domain.
func (m *VIPMap) IsMITMDomain(domain string) bool {
	if m == nil {
		return false
	}
	_, ok := m.byDomain[normalizeDomainQuery(domain)]
	return ok
}

// Domains returns a copy of the sorted canonical MITM domain list.
func (m *VIPMap) Domains() []string {
	if m == nil || len(m.domains) == 0 {
		return nil
	}
	out := make([]string, len(m.domains))
	copy(out, m.domains)
	return out
}

// DNSExchangeFunc exchanges a single DNS query with an upstream server address
// ("ip:port"). It is injectable for deterministic unit tests.
type DNSExchangeFunc func(ctx context.Context, req *dns.Msg, server string) (*dns.Msg, error)

// DNSResolver implements the worker's 10.0.2.3:53 authoritative MITM VIP and
// SSRF-filtering non-MITM DNS resolver over UDP and TCP.
type DNSResolver struct {
	vipMap          *VIPMap
	upstreams       []string
	exchange        DNSExchangeFunc
	upstreamTimeout time.Duration
	inflight        chan struct{}
}

func normalizeUpstreamServer(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	if host, portStr, err := net.SplitHostPort(s); err == nil {
		ip, ipErr := netip.ParseAddr(host)
		if ipErr != nil || ip.Zone() != "" {
			return "", false
		}
		port, portErr := strconv.Atoi(portStr)
		if portErr != nil || port < 1 || port > 65535 {
			return "", false
		}
		return net.JoinHostPort(ip.Unmap().String(), strconv.Itoa(port)), true
	}
	if ip, err := netip.ParseAddr(s); err == nil && ip.Zone() == "" {
		return net.JoinHostPort(ip.Unmap().String(), "53"), true
	}
	return "", false
}

// NewDNSResolver creates a DNSResolver using vipMap and upstreams. If upstreams
// is empty (or contains no valid entries), it falls back to 1.1.1.1:53 and
// 8.8.8.8:53. An optional DNSExchangeFunc overrides live network DNS exchanges.
func NewDNSResolver(vipMap *VIPMap, upstreams []string, exchangeFunc ...DNSExchangeFunc) *DNSResolver {
	normalizedUpstreams := make([]string, 0, len(upstreams))
	for _, u := range upstreams {
		if addr, ok := normalizeUpstreamServer(u); ok {
			normalizedUpstreams = append(normalizedUpstreams, addr)
		}
	}
	if len(normalizedUpstreams) == 0 {
		normalizedUpstreams = append([]string(nil), defaultUpstreamDNS...)
	}

	var ex DNSExchangeFunc = defaultDNSExchange
	for _, fn := range exchangeFunc {
		if fn != nil {
			ex = fn
			break
		}
	}

	return &DNSResolver{
		vipMap:          vipMap,
		upstreams:       normalizedUpstreams,
		exchange:        ex,
		upstreamTimeout: DNSUpstreamTimeout,
		inflight:        make(chan struct{}, DNSMaxInFlight),
	}
}

func defaultDNSExchange(ctx context.Context, req *dns.Msg, server string) (*dns.Msg, error) {
	udpClient := &dns.Client{
		Net:     "udp",
		Timeout: DNSUpstreamTimeout,
		UDPSize: DNSUDPMaxSize,
	}
	resp, _, err := udpClient.ExchangeContext(ctx, req, server)
	if err != nil {
		return nil, err
	}
	if resp != nil && resp.Truncated {
		tcpClient := &dns.Client{
			Net:     "tcp",
			Timeout: DNSUpstreamTimeout,
		}
		tcpResp, _, tcpErr := tcpClient.ExchangeContext(ctx, req, server)
		if tcpErr != nil {
			return nil, fmt.Errorf("l3net: TCP fallback after truncated UDP DNS reply: %w", tcpErr)
		}
		if tcpResp == nil {
			return nil, errors.New("l3net: empty TCP fallback DNS reply")
		}
		return tcpResp, nil
	}
	return resp, nil
}

// Resolve processes a single DNS query according to the worker's authoritative
// VIP and SSRF-filtering rules.
func (r *DNSResolver) Resolve(ctx context.Context, req *dns.Msg) *dns.Msg {
	if req == nil {
		return nil
	}

	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.Compress = true
	resp.RecursionAvailable = true

	if req.Response {
		resp.Rcode = dns.RcodeFormatError
		return resp
	}
	if req.Opcode != dns.OpcodeQuery {
		resp.Rcode = dns.RcodeRefused
		return resp
	}
	if len(req.Question) != 1 {
		resp.Rcode = dns.RcodeFormatError
		return resp
	}
	q := req.Question[0]
	if q.Qclass != dns.ClassINET {
		resp.Rcode = dns.RcodeRefused
		return resp
	}

	origQName := q.Name
	normName := normalizeDomainQuery(origQName)

	// Authoritative local handling for MITM domains (zero upstream queries,
	// never starved by upstream inflight saturation).
	if r.vipMap != nil && r.vipMap.IsMITMDomain(normName) {
		resp.Authoritative = true
		resp.Rcode = dns.RcodeSuccess
		if q.Qtype == dns.TypeA {
			if vip, ok := r.vipMap.LookupDomain(normName); ok {
				resp.Answer = []dns.RR{
					&dns.A{
						Hdr: dns.RR_Header{
							Name:   origQName,
							Rrtype: dns.TypeA,
							Class:  dns.ClassINET,
							Ttl:    DNSVIPTTL,
						},
						A: net.IP(vip.AsSlice()),
					},
				}
			}
		}
		return resp
	}

	// Non-MITM domains: suppress IPv6 and HTTPS/SVCB (ECH/H3) locally with empty NOERROR.
	switch q.Qtype {
	case dns.TypeAAAA, dns.TypeHTTPS, dns.TypeSVCB:
		resp.Rcode = dns.RcodeSuccess
		return resp
	case dns.TypeA:
		// Allowed for direct upstream resolution below.
	default:
		// Default-deny all other QTYPEs (ANY, PTR, AXFR, TXT, SRV, CNAME, MX, NS, SOA, CAA, etc.).
		resp.Rcode = dns.RcodeRefused
		return resp
	}

	// Enforce 64-inflight cap for external upstream resolution across UDP and TCP.
	select {
	case r.inflight <- struct{}{}:
		defer func() { <-r.inflight }()
	default:
		resp.Rcode = dns.RcodeServerFailure
		return resp
	}

	// Construct a clean upstream A query without forwarding client extra sections.
	upReq := new(dns.Msg)
	upReq.SetQuestion(dns.Fqdn(origQName), dns.TypeA)
	upReq.RecursionDesired = true
	upReq.SetEdns0(DNSUDPMaxSize, false)

	attemptTimeout := r.upstreamTimeout
	if attemptTimeout <= 0 {
		attemptTimeout = DNSUpstreamTimeout
	}

	var upResp *dns.Msg
	for _, srv := range r.upstreams {
		if ctx.Err() != nil {
			break
		}
		qctx, cancel := context.WithTimeout(ctx, attemptTimeout)
		ans, err := r.exchange(qctx, upReq.Copy(), srv)
		cancel()
		if err != nil || ans == nil {
			continue
		}
		if !ans.Response || len(ans.Question) != 1 || !strings.EqualFold(ans.Question[0].Name, upReq.Question[0].Name) {
			continue
		}
		if ans.Rcode == dns.RcodeServerFailure {
			upResp = ans
			continue
		}
		upResp = ans
		break
	}
	if upResp == nil {
		resp.Rcode = dns.RcodeServerFailure
		return resp
	}

	if upResp.Rcode != dns.RcodeSuccess {
		switch upResp.Rcode {
		case dns.RcodeNameError:
			resp.Rcode = dns.RcodeNameError
		case dns.RcodeRefused:
			resp.Rcode = dns.RcodeRefused
		default:
			resp.Rcode = dns.RcodeServerFailure
		}
		return resp
	}

	answers, totalA, chainErr := flattenAndFilterAnswers(origQName, upResp.Answer, r.vipMap)
	if chainErr != nil {
		resp.Rcode = dns.RcodeServerFailure
		return resp
	}
	if len(answers) > 0 {
		resp.Rcode = dns.RcodeSuccess
		resp.Answer = answers
		return resp
	}
	if totalA > 0 {
		// All resolved A records were private or SSRF-blocked: normalize to NXDOMAIN.
		resp.Rcode = dns.RcodeNameError
		return resp
	}
	resp.Rcode = dns.RcodeSuccess
	return resp
}

var errInvalidCNAMEChain = errors.New("l3net: invalid or cyclic CNAME chain")

func flattenAndFilterAnswers(origQName string, answerRRs []dns.RR, vipMap *VIPMap) ([]dns.RR, int, error) {
	firstCNAME := make(map[string]string)
	cnameTTL := make(map[string]uint32)
	aByOwner := make(map[string][]*dns.A)

	for _, rr := range answerRRs {
		if rr == nil || rr.Header().Class != dns.ClassINET {
			continue
		}
		owner := strings.ToLower(dns.Fqdn(rr.Header().Name))
		switch rec := rr.(type) {
		case *dns.CNAME:
			if _, exists := firstCNAME[owner]; !exists {
				firstCNAME[owner] = strings.ToLower(dns.Fqdn(rec.Target))
				cnameTTL[owner] = rec.Hdr.Ttl
			}
		case *dns.A:
			aByOwner[owner] = append(aByOwner[owner], rec)
		}
	}

	cur := strings.ToLower(dns.Fqdn(origQName))
	visited := map[string]bool{cur: true}
	minTTL := uint32(math.MaxUint32)
	hops := 0

	for {
		next, hasCNAME := firstCNAME[cur]
		if !hasCNAME {
			break
		}
		if hops >= DNSMaxCNAMEHops || visited[next] {
			return nil, 0, errInvalidCNAMEChain
		}
		if vipMap != nil && vipMap.IsMITMDomain(next) {
			return nil, 0, errInvalidCNAMEChain
		}
		if ttl := cnameTTL[cur]; ttl < minTTL {
			minTTL = ttl
		}
		visited[next] = true
		hops++
		cur = next
	}

	records := aByOwner[cur]
	if len(records) == 0 {
		return nil, 0, nil
	}

	seenIP := make(map[netip.Addr]struct{}, len(records))
	out := make([]dns.RR, 0, len(records))
	totalA := 0

	for _, rec := range records {
		ip4 := rec.A.To4()
		if ip4 == nil {
			continue
		}
		addr, ok := netip.AddrFromSlice(ip4)
		if !ok || !addr.Is4() {
			continue
		}
		totalA++
		if policy.IsSSRFBlocked(addr, false) {
			continue
		}
		if _, dup := seenIP[addr]; dup {
			continue
		}
		seenIP[addr] = struct{}{}

		ttl := rec.Hdr.Ttl
		if minTTL < ttl {
			ttl = minTTL
		}
		out = append(out, &dns.A{
			Hdr: dns.RR_Header{
				Name:   origQName,
				Rrtype: dns.TypeA,
				Class:  dns.ClassINET,
				Ttl:    ttl,
			},
			A: net.IP(addr.AsSlice()),
		})
	}

	return out, totalA, nil
}

// HandleRawUDP unpacks a raw DNS UDP payload, resolves it, enforces UDP message
// sizing with TC truncation when needed, and returns the packed DNS reply.
func (r *DNSResolver) HandleRawUDP(ctx context.Context, raw []byte) ([]byte, bool) {
	req := new(dns.Msg)
	if err := req.Unpack(raw); err != nil {
		return nil, false
	}

	resp := r.Resolve(ctx, req)
	if resp == nil {
		return nil, false
	}

	maxUDP := 512
	clientEDNS := req.IsEdns0()
	if clientEDNS != nil {
		if sz := int(clientEDNS.UDPSize()); sz > maxUDP {
			maxUDP = sz
		}
		if maxUDP > DNSUDPMaxSize {
			maxUDP = DNSUDPMaxSize
		}
		resp.SetEdns0(uint16(maxUDP), false)
	}

	packed, err := resp.Pack()
	if err != nil {
		return nil, false
	}
	if len(packed) > maxUDP {
		resp.Truncated = true
		resp.Answer = nil
		resp.Ns = nil
		resp.Extra = nil
		if clientEDNS != nil {
			resp.SetEdns0(uint16(maxUDP), false)
		}
		packed, err = resp.Pack()
		if err != nil || len(packed) > maxUDP {
			return nil, false
		}
	}
	return packed, true
}

// ServeTCPConn serves DNS-over-TCP (RFC 1035 Section 4.2.2) on conn with a
// 4 KiB per-message cap and 10s idle timeout.
func (r *DNSResolver) ServeTCPConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()

	for {
		if ctx.Err() != nil {
			return
		}
		if err := conn.SetReadDeadline(time.Now().Add(DNSTCPIdleTimeout)); err != nil {
			return
		}

		var lenBuf [2]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return
		}
		msgLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if msgLen == 0 || msgLen > DNSTCPMaxMsgBytes {
			return
		}

		reqBuf := make([]byte, msgLen)
		if _, err := io.ReadFull(conn, reqBuf); err != nil {
			return
		}

		req := new(dns.Msg)
		if err := req.Unpack(reqBuf); err != nil {
			return
		}

		resp := r.Resolve(ctx, req)
		if resp == nil {
			return
		}
		wire, err := resp.Pack()
		if err != nil {
			return
		}
		if len(wire) > math.MaxUint16 {
			resp.Truncated = true
			resp.Answer = nil
			wire, err = resp.Pack()
			if err != nil || len(wire) > math.MaxUint16 {
				return
			}
		}

		if err := conn.SetWriteDeadline(time.Now().Add(DNSTCPIdleTimeout)); err != nil {
			return
		}
		frame := make([]byte, 2+len(wire))
		binary.BigEndian.PutUint16(frame[:2], uint16(len(wire)))
		copy(frame[2:], wire)
		if err := writeFull(conn, frame); err != nil {
			return
		}
	}
}
