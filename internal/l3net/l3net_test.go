package l3net

import (
	"bufio"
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
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/miekg/dns"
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

const testWSID = "k7m2p9q4r8x5"

// --- Test Packet / ClientHello Builders ---

func makeTestIPv4Packet(src, dst string, proto byte, payload []byte, opts []byte, fragField uint16) []byte {
	ihl := 20 + len(opts)
	total := ihl + len(payload)
	pkt := make([]byte, total)
	pkt[0] = byte(4<<4 | (ihl / 4))
	binary.BigEndian.PutUint16(pkt[2:4], uint16(total))
	binary.BigEndian.PutUint16(pkt[6:8], fragField)
	pkt[8] = 64
	pkt[9] = proto
	src4 := netip.MustParseAddr(src).As4()
	dst4 := netip.MustParseAddr(dst).As4()
	copy(pkt[12:16], src4[:])
	copy(pkt[16:20], dst4[:])
	copy(pkt[20:ihl], opts)
	copy(pkt[ihl:], payload)
	binary.BigEndian.PutUint16(pkt[10:12], internetChecksum(pkt[:ihl]))
	return pkt
}

func makeTestUDPPacket(src, dst string, srcPort, dstPort uint16, payload []byte, opts []byte, fragField uint16) []byte {
	udpLen := 8 + len(payload)
	udpSeg := make([]byte, udpLen)
	binary.BigEndian.PutUint16(udpSeg[0:2], srcPort)
	binary.BigEndian.PutUint16(udpSeg[2:4], dstPort)
	binary.BigEndian.PutUint16(udpSeg[4:6], uint16(udpLen))
	copy(udpSeg[8:], payload)
	src4 := netip.MustParseAddr(src).As4()
	dst4 := netip.MustParseAddr(dst).As4()
	csum := ipv4UDPChecksum(src4, dst4, udpSeg)
	if csum == 0 {
		csum = 0xffff
	}
	binary.BigEndian.PutUint16(udpSeg[6:8], csum)
	return makeTestIPv4Packet(src, dst, ipProtoUDP, udpSeg, opts, fragField)
}

func buildTestClientHelloBody(extensions []byte) []byte {
	var body bytes.Buffer
	// Legacy version TLS 1.2 (0x0303) + 32-byte random.
	body.Write([]byte{0x03, 0x03})
	body.Write(make([]byte, 32))
	// Session ID len = 0.
	body.WriteByte(0)
	// Cipher suites: 1 suite (0x1301).
	body.Write([]byte{0x00, 0x02, 0x13, 0x01})
	// Compression methods: 1 method (0x00).
	body.Write([]byte{0x01, 0x00})
	if extensions != nil {
		var extLen [2]byte
		binary.BigEndian.PutUint16(extLen[:], uint16(len(extensions)))
		body.Write(extLen[:])
		body.Write(extensions)
	}
	return body.Bytes()
}

func buildSNIExtension(names ...struct {
	typ  byte
	name string
}) []byte {
	var list bytes.Buffer
	for _, n := range names {
		list.WriteByte(n.typ)
		var nl [2]byte
		binary.BigEndian.PutUint16(nl[:], uint16(len(n.name)))
		list.Write(nl[:])
		list.WriteString(n.name)
	}
	var ext bytes.Buffer
	// Extension type = 0x0000 (server_name).
	ext.Write([]byte{0x00, 0x00})
	var extLen [2]byte
	binary.BigEndian.PutUint16(extLen[:], uint16(2+list.Len()))
	ext.Write(extLen[:])
	var listLen [2]byte
	binary.BigEndian.PutUint16(listLen[:], uint16(list.Len()))
	ext.Write(listLen[:])
	ext.Write(list.Bytes())
	return ext.Bytes()
}

func wrapTLSHandshake(hsType byte, body []byte, chunkSizes ...int) []byte {
	hs := make([]byte, 4+len(body))
	hs[0] = hsType
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)

	var out bytes.Buffer
	if len(chunkSizes) == 0 {
		chunkSizes = []int{len(hs)}
	}
	rem := hs
	for i := 0; len(rem) > 0; i++ {
		sz := len(rem)
		if i < len(chunkSizes) && chunkSizes[i] < sz {
			sz = chunkSizes[i]
		}
		chunk := rem[:sz]
		rem = rem[sz:]
		out.WriteByte(tlsRecordTypeHandshake)
		out.Write([]byte{0x03, 0x01})
		var rl [2]byte
		binary.BigEndian.PutUint16(rl[:], uint16(len(chunk)))
		out.Write(rl[:])
		out.Write(chunk)
	}
	return out.Bytes()
}

func buildSimpleClientHello(host string, chunkSizes ...int) []byte {
	ext := buildSNIExtension(struct {
		typ  byte
		name string
	}{typ: 0, name: host})
	body := buildTestClientHelloBody(ext)
	return wrapTLSHandshake(tlsHandshakeClientHello, body, chunkSizes...)
}

func genTestKeypair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	return pub, priv
}

// --- Frame & ICMPv4 Tests ---

func TestReadWriteL3Frame(t *testing.T) {
	for _, size := range []int{1, 20, 1500, 65535} {
		payload := bytes.Repeat([]byte{0x45}, size)
		var buf bytes.Buffer
		if err := WriteL3Frame(&buf, payload); err != nil {
			t.Fatalf("WriteL3Frame(len=%d): %v", size, err)
		}
		got, err := ReadL3Frame(&buf)
		if err != nil {
			t.Fatalf("ReadL3Frame(len=%d): %v", size, err)
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("ReadL3Frame(len=%d) mismatch", size)
		}
	}

	if err := WriteL3Frame(io.Discard, nil); !errors.Is(err, ErrInvalidL3FrameLength) {
		t.Fatalf("expected ErrInvalidL3FrameLength for empty frame, got %v", err)
	}
	if err := WriteL3Frame(io.Discard, make([]byte, 65536)); !errors.Is(err, ErrInvalidL3FrameLength) {
		t.Fatalf("expected ErrInvalidL3FrameLength for 65536 frame, got %v", err)
	}

	for _, badLen := range []uint32{0, 65536, 0xffffffff} {
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], badLen)
		if _, err := ReadL3Frame(bytes.NewReader(hdr[:])); !errors.Is(err, ErrInvalidL3FrameLength) {
			t.Fatalf("ReadL3Frame(len=%d): expected ErrInvalidL3FrameLength, got %v", badLen, err)
		}
	}
}

func TestValidateInboundIPv4(t *testing.T) {
	validTCP := makeTestIPv4Packet("10.0.2.15", "93.184.216.34", ipProtoTCP, make([]byte, 20), nil, 0)
	validUDP := makeTestIPv4Packet("10.0.2.15", "10.0.2.3", ipProtoUDP, make([]byte, 8), nil, 0)
	validICMP := makeTestIPv4Packet("10.0.2.15", "198.18.0.1", ipProtoICMP, make([]byte, 8), nil, 0)
	validWithOpts := makeTestIPv4Packet("10.0.2.15", "10.0.2.4", ipProtoTCP, make([]byte, 20), []byte{1, 1, 1, 0}, 0)

	for name, pkt := range map[string][]byte{
		"tcp":      validTCP,
		"udp":      validUDP,
		"icmp":     validICMP,
		"withOpts": validWithOpts,
	} {
		if !ValidateInboundIPv4(pkt) {
			t.Fatalf("expected %s packet to pass ValidateInboundIPv4", name)
		}
	}

	// Build IPv6 packet (Router Solicitation).
	ipv6Pkt := make([]byte, 40)
	ipv6Pkt[0] = 0x60

	// Bad IHL (<5).
	badIHLLow := append([]byte(nil), validTCP...)
	badIHLLow[0] = 0x44

	// Bad IHL (>len).
	badIHLHigh := append([]byte(nil), validTCP[:20]...)
	badIHLHigh[0] = 0x4f

	// Bad totalLen (< IHL).
	badTotalLow := append([]byte(nil), validTCP...)
	binary.BigEndian.PutUint16(badTotalLow[2:4], 10)

	// Bad totalLen (> len).
	badTotalHigh := append([]byte(nil), validTCP...)
	binary.BigEndian.PutUint16(badTotalHigh[2:4], 500)

	rejected := map[string][]byte{
		"empty":           nil,
		"runt_19b":        make([]byte, 19),
		"ipv6":            ipv6Pkt,
		"bad_ihl_low":     badIHLLow,
		"bad_ihl_high":    badIHLHigh,
		"bad_total_low":   badTotalLow,
		"bad_total_high":  badTotalHigh,
		"spoofed_src":     makeTestIPv4Packet("10.0.2.14", "93.184.216.34", ipProtoTCP, make([]byte, 20), nil, 0),
		"dst_self":        makeTestIPv4Packet("10.0.2.15", "10.0.2.15", ipProtoTCP, make([]byte, 20), nil, 0),
		"dst_loopback":    makeTestIPv4Packet("10.0.2.15", "127.0.0.1", ipProtoTCP, make([]byte, 20), nil, 0),
		"dst_unspec":      makeTestIPv4Packet("10.0.2.15", "0.0.0.0", ipProtoTCP, make([]byte, 20), nil, 0),
		"dst_zero_net":    makeTestIPv4Packet("10.0.2.15", "0.2.3.4", ipProtoTCP, make([]byte, 20), nil, 0),
		"dst_multicast":   makeTestIPv4Packet("10.0.2.15", "224.0.0.251", ipProtoUDP, make([]byte, 8), nil, 0),
		"dst_sub_bcast":   makeTestIPv4Packet("10.0.2.15", "10.0.2.255", ipProtoUDP, make([]byte, 8), nil, 0),
		"dst_glob_bcast":  makeTestIPv4Packet("10.0.2.15", "255.255.255.255", ipProtoUDP, make([]byte, 8), nil, 0),
		"proto_gre":       makeTestIPv4Packet("10.0.2.15", "93.184.216.34", 47, make([]byte, 20), nil, 0),
		"proto_igmp":      makeTestIPv4Packet("10.0.2.15", "93.184.216.34", 2, make([]byte, 8), nil, 0),
	}

	for name, pkt := range rejected {
		if ValidateInboundIPv4(pkt) {
			t.Fatalf("expected %s packet to be dropped by ValidateInboundIPv4", name)
		}
	}
}

func TestBuildICMPPortUnreachable(t *testing.T) {
	// Standard 20-byte IPv4 header + UDP packet.
	orig := makeTestUDPPacket("10.0.2.15", "93.184.216.34", 45000, 443, []byte("quic-initial"), nil, 0)
	icmpPkt, ok := BuildICMPPortUnreachable(orig)
	if !ok {
		t.Fatal("expected BuildICMPPortUnreachable to succeed")
	}

	// Verify with gVisor header parser + independent checksum verification.
	ipHdr := header.IPv4(icmpPkt)
	if !ipHdr.IsValid(len(icmpPkt)) || !ipHdr.IsChecksumValid() {
		t.Fatal("outer IPv4 header or checksum invalid")
	}
	if ipHdr.SourceAddress() != netip.MustParseAddr("93.184.216.34") {
		t.Fatalf("unexpected ICMP src IP: %v", ipHdr.SourceAddress())
	}
	if ipHdr.DestinationAddress() != GuestIPv4 {
		t.Fatalf("unexpected ICMP dst IP: %v", ipHdr.DestinationAddress())
	}
	if ipHdr.Protocol() != ipProtoICMP {
		t.Fatalf("unexpected protocol %d", ipHdr.Protocol())
	}
	if icmpPkt[20] != 3 || icmpPkt[21] != 3 {
		t.Fatalf("expected Type 3 Code 3, got Type %d Code %d", icmpPkt[20], icmpPkt[21])
	}
	if internetChecksum(icmpPkt[20:]) != 0 {
		t.Fatal("ICMPv4 checksum verification failed")
	}
	if !bytes.Equal(icmpPkt[28:], orig[:28]) {
		t.Fatal("quoted IPv4 + 8B UDP header mismatch")
	}

	// Verify IPv4 options (IHL=24) are quoted in full.
	origWithOpts := makeTestUDPPacket("10.0.2.15", "93.184.216.34", 45001, 443, []byte("data"), []byte{1, 1, 1, 0}, 0)
	icmpOpts, ok := BuildICMPPortUnreachable(origWithOpts)
	if !ok {
		t.Fatal("expected BuildICMPPortUnreachable with IPv4 options to succeed")
	}
	if len(icmpOpts) != 20+8+24+8 {
		t.Fatalf("unexpected length %d", len(icmpOpts))
	}
	if !bytes.Equal(icmpOpts[28:], origWithOpts[:32]) {
		t.Fatal("quoted IPv4 options + 8B UDP header mismatch")
	}

	// Non-first fragment (fragOffset = 8 -> field 8) MUST be skipped.
	nonFirstFrag := makeTestUDPPacket("10.0.2.15", "93.184.216.34", 45000, 443, []byte("frag"), nil, 8)
	if _, ok := BuildICMPPortUnreachable(nonFirstFrag); ok {
		t.Fatal("expected non-first fragment to be skipped")
	}

	// UDP payload < 8 bytes MUST be skipped.
	shortUDP := makeTestIPv4Packet("10.0.2.15", "93.184.216.34", ipProtoUDP, []byte{1, 2, 3, 4, 5, 6, 7}, nil, 0)
	if _, ok := BuildICMPPortUnreachable(shortUDP); ok {
		t.Fatal("expected <8B UDP payload to be skipped")
	}

	// Non-UDP (TCP) MUST be skipped.
	tcpPkt := makeTestIPv4Packet("10.0.2.15", "93.184.216.34", ipProtoTCP, make([]byte, 20), nil, 0)
	if _, ok := BuildICMPPortUnreachable(tcpPkt); ok {
		t.Fatal("expected TCP packet to be skipped")
	}
}

// --- VIPMap & DNS Tests ---

func TestVIPMapDeterministic(t *testing.T) {
	vm, err := NewVIPMap([]string{"GitHub.com.", "api.github.com", "github.com", "api.anthropic.com"})
	if err != nil {
		t.Fatalf("NewVIPMap: %v", err)
	}
	wantOrder := []string{"api.anthropic.com", "api.github.com", "github.com"}
	gotDomains := vm.Domains()
	if len(gotDomains) != len(wantOrder) {
		t.Fatalf("got %v, want %v", gotDomains, wantOrder)
	}
	for i, d := range wantOrder {
		if gotDomains[i] != d {
			t.Fatalf("domain[%d] = %q, want %q", i, gotDomains[i], d)
		}
		vip, ok := vm.LookupDomain(strings.ToUpper(d) + ".")
		if !ok {
			t.Fatalf("LookupDomain(%q) failed", d)
		}
		wantVIP := netip.MustParseAddr(fmt.Sprintf("198.18.0.%d", i+1))
		if vip != wantVIP {
			t.Fatalf("VIP for %q = %v, want %v", d, vip, wantVIP)
		}
		back, ok := vm.LookupVIP(vip)
		if !ok || back != d {
			t.Fatalf("LookupVIP(%v) = %q, %v; want %q", vip, back, ok, d)
		}
	}

	for _, bad := range []string{"github.com:443", "*.github.com", "1.2.3.4", ""} {
		if _, err := NewVIPMap([]string{bad}); err == nil {
			t.Fatalf("expected NewVIPMap(%q) to fail", bad)
		}
	}
}

func TestDNSResolverAuthoritativeAndFiltering(t *testing.T) {
	vm, err := NewVIPMap([]string{"github.com", "api.github.com"})
	if err != nil {
		t.Fatalf("NewVIPMap: %v", err)
	}

	var upstreamCalls atomic.Int32
	mockExchange := func(ctx context.Context, req *dns.Msg, server string) (*dns.Msg, error) {
		upstreamCalls.Add(1)
		qname := strings.ToLower(req.Question[0].Name)
		resp := new(dns.Msg)
		resp.SetReply(req)
		switch qname {
		case "example.com.":
			// CNAME chain with mixed public + private + unrelated glue + Authority/Additional.
			resp.Answer = []dns.RR{
				&dns.CNAME{
					Hdr:    dns.RR_Header{Name: "EXAMPLE.COM.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 120},
					Target: "c1.cdn.example.net.",
				},
				&dns.CNAME{
					Hdr:    dns.RR_Header{Name: "C1.CDN.EXAMPLE.NET.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 90},
					Target: "edge.example.net.",
				},
				&dns.A{
					Hdr: dns.RR_Header{Name: "edge.example.net.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
					A:   net.ParseIP("10.0.0.5"),
				},
				&dns.A{
					Hdr: dns.RR_Header{Name: "edge.example.net.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
					A:   net.ParseIP("169.254.169.254"),
				},
				&dns.A{
					Hdr: dns.RR_Header{Name: "edge.example.net.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
					A:   net.ParseIP("100.64.0.9"),
				},
				&dns.A{
					Hdr: dns.RR_Header{Name: "edge.example.net.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
					A:   net.ParseIP("93.184.216.34"),
				},
				&dns.A{
					Hdr: dns.RR_Header{Name: "unrelated.evil.test.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
					A:   net.ParseIP("8.8.4.4"),
				},
			}
			resp.Ns = []dns.RR{
				&dns.NS{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 60}, Ns: "ns1.example.com."},
			}
			resp.Extra = []dns.RR{
				&dns.A{Hdr: dns.RR_Header{Name: "ns1.example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("93.184.216.1")},
			}
		case "private.example.org.":
			resp.Answer = []dns.RR{
				&dns.A{Hdr: dns.RR_Header{Name: "private.example.org.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("10.1.2.3")},
				&dns.A{Hdr: dns.RR_Header{Name: "private.example.org.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("198.18.0.5")},
				&dns.A{Hdr: dns.RR_Header{Name: "private.example.org.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("127.0.0.1")},
			}
		case "cycle.example.org.":
			resp.Answer = []dns.RR{
				&dns.CNAME{Hdr: dns.RR_Header{Name: "cycle.example.org.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: "b.cycle.example.org."},
				&dns.CNAME{Hdr: dns.RR_Header{Name: "b.cycle.example.org.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: "cycle.example.org."},
				&dns.A{Hdr: dns.RR_Header{Name: "cycle.example.org.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("93.184.216.34")},
			}
		case "deep17.example.org.":
			cur := "deep17.example.org."
			for i := 1; i <= 17; i++ {
				next := fmt.Sprintf("h%d.deep17.example.org.", i)
				resp.Answer = append(resp.Answer, &dns.CNAME{
					Hdr:    dns.RR_Header{Name: cur, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
					Target: next,
				})
				cur = next
			}
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: cur, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("93.184.216.34"),
			})
		case "deep16.example.org.":
			cur := "deep16.example.org."
			for i := 1; i <= 16; i++ {
				next := fmt.Sprintf("h%d.deep16.example.org.", i)
				resp.Answer = append(resp.Answer, &dns.CNAME{
					Hdr:    dns.RR_Header{Name: cur, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
					Target: next,
				})
				cur = next
			}
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: cur, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("93.184.216.34"),
			})
		}
		return resp, nil
	}

	resolver := NewDNSResolver(vm, []string{"1.1.1.1"}, mockExchange)
	ctx := context.Background()

	// 1. MITM domain A -> synthetic VIP, zero upstream calls.
	q := new(dns.Msg)
	q.SetQuestion("GiThUb.CoM.", dns.TypeA)
	ans := resolver.Resolve(ctx, q)
	if ans.Rcode != dns.RcodeSuccess || !ans.Authoritative || len(ans.Answer) != 1 {
		t.Fatalf("unexpected MITM A response: %+v", ans)
	}
	aRec := ans.Answer[0].(*dns.A)
	if aRec.Hdr.Name != "GiThUb.CoM." || aRec.Hdr.Ttl != DNSVIPTTL || aRec.A.String() != "198.18.0.2" {
		t.Fatalf("unexpected MITM A record: %+v", aRec)
	}

	// 2. MITM domain non-A -> empty NOERROR, zero upstream calls.
	for _, qt := range []uint16{dns.TypeAAAA, dns.TypeHTTPS, dns.TypeSVCB, dns.TypeTXT, dns.TypeCNAME, dns.TypeANY, dns.TypeMX} {
		qm := new(dns.Msg)
		qm.SetQuestion("github.com.", qt)
		rm := resolver.Resolve(ctx, qm)
		if rm.Rcode != dns.RcodeSuccess || len(rm.Answer) != 0 || len(rm.Ns) != 0 || len(rm.Extra) != 0 {
			t.Fatalf("MITM qtype %d: expected empty NOERROR, got rcode=%d ans=%d", qt, rm.Rcode, len(rm.Answer))
		}
	}

	// 3. Non-MITM AAAA/HTTPS/SVCB -> local empty NOERROR, zero upstream calls.
	for _, qt := range []uint16{dns.TypeAAAA, dns.TypeHTTPS, dns.TypeSVCB} {
		qn := new(dns.Msg)
		qn.SetQuestion("example.com.", qt)
		rn := resolver.Resolve(ctx, qn)
		if rn.Rcode != dns.RcodeSuccess || len(rn.Answer) != 0 {
			t.Fatalf("non-MITM qtype %d: expected empty NOERROR, got rcode=%d", qt, rn.Rcode)
		}
	}

	// 4. Non-MITM ANY/TXT/PTR/CNAME/MX/NS/SOA -> REFUSED, zero upstream calls.
	for _, qt := range []uint16{dns.TypeANY, dns.TypeTXT, dns.TypePTR, dns.TypeCNAME, dns.TypeMX, dns.TypeNS, dns.TypeSOA} {
		qn := new(dns.Msg)
		qn.SetQuestion("example.com.", qt)
		rn := resolver.Resolve(ctx, qn)
		if rn.Rcode != dns.RcodeRefused {
			t.Fatalf("non-MITM qtype %d: expected REFUSED, got %d", qt, rn.Rcode)
		}
	}

	// 5. Header validations: OPCODE != QUERY, QDCOUNT != 1, QCLASS != IN.
	badOp := new(dns.Msg)
	badOp.SetQuestion("example.com.", dns.TypeA)
	badOp.Opcode = dns.OpcodeUpdate
	if r := resolver.Resolve(ctx, badOp); r.Rcode != dns.RcodeRefused {
		t.Fatalf("expected REFUSED for OPCODE!=QUERY, got %d", r.Rcode)
	}

	badQD := new(dns.Msg)
	badQD.Question = []dns.Question{
		{Name: "example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET},
		{Name: "other.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET},
	}
	if r := resolver.Resolve(ctx, badQD); r.Rcode != dns.RcodeFormatError {
		t.Fatalf("expected FORMERR for QDCOUNT!=1, got %d", r.Rcode)
	}

	badClass := new(dns.Msg)
	badClass.Question = []dns.Question{{Name: "example.com.", Qtype: dns.TypeA, Qclass: dns.ClassCHAOS}}
	if r := resolver.Resolve(ctx, badClass); r.Rcode != dns.RcodeRefused {
		t.Fatalf("expected REFUSED for QCLASS!=IN, got %d", r.Rcode)
	}

	if upstreamCalls.Load() != 0 {
		t.Fatalf("expected 0 upstream calls so far, got %d", upstreamCalls.Load())
	}

	// 6. Non-MITM A with CNAME flattening + SSRF filter + exact case preservation.
	qFlat := new(dns.Msg)
	qFlat.SetQuestion("ExAmPlE.CoM.", dns.TypeA)
	rFlat := resolver.Resolve(ctx, qFlat)
	if rFlat.Rcode != dns.RcodeSuccess || len(rFlat.Answer) != 1 || len(rFlat.Ns) != 0 || len(rFlat.Extra) != 0 {
		t.Fatalf("unexpected flattened response: %+v", rFlat)
	}
	flatA, ok := rFlat.Answer[0].(*dns.A)
	if !ok || flatA.Hdr.Name != "ExAmPlE.CoM." || flatA.A.String() != "93.184.216.34" || flatA.Hdr.Ttl != 90 {
		t.Fatalf("unexpected flattened A record: %+v", rFlat.Answer[0])
	}

	// 7. All-private A records normalized to NXDOMAIN.
	qPriv := new(dns.Msg)
	qPriv.SetQuestion("private.example.org.", dns.TypeA)
	if rPriv := resolver.Resolve(ctx, qPriv); rPriv.Rcode != dns.RcodeNameError || len(rPriv.Answer) != 0 {
		t.Fatalf("expected NXDOMAIN for private-only A records, got rcode=%d ans=%d", rPriv.Rcode, len(rPriv.Answer))
	}

	// 8. CNAME cycle -> SERVFAIL.
	qCycle := new(dns.Msg)
	qCycle.SetQuestion("cycle.example.org.", dns.TypeA)
	if rCycle := resolver.Resolve(ctx, qCycle); rCycle.Rcode != dns.RcodeServerFailure || len(rCycle.Answer) != 0 {
		t.Fatalf("expected SERVFAIL for CNAME cycle, got rcode=%d ans=%d", rCycle.Rcode, len(rCycle.Answer))
	}

	// 9. CNAME > 16 hops -> SERVFAIL, 16 hops -> NOERROR.
	q17 := new(dns.Msg)
	q17.SetQuestion("deep17.example.org.", dns.TypeA)
	if r17 := resolver.Resolve(ctx, q17); r17.Rcode != dns.RcodeServerFailure {
		t.Fatalf("expected SERVFAIL for 17-hop CNAME, got %d", r17.Rcode)
	}
	q16 := new(dns.Msg)
	q16.SetQuestion("deep16.example.org.", dns.TypeA)
	if r16 := resolver.Resolve(ctx, q16); r16.Rcode != dns.RcodeSuccess || len(r16.Answer) != 1 {
		t.Fatalf("expected NOERROR with 1 A for 16-hop CNAME, got rcode=%d ans=%d", r16.Rcode, len(r16.Answer))
	}
}

func TestDNSResolverInFlightCapAndTCPCap(t *testing.T) {
	started := make(chan struct{}, DNSMaxInFlight)
	release := make(chan struct{})
	resolver := NewDNSResolver(nil, []string{"1.1.1.1"}, func(ctx context.Context, req *dns.Msg, server string) (*dns.Msg, error) {
		started <- struct{}{}
		<-release
		resp := new(dns.Msg)
		resp.SetReply(req)
		return resp, nil
	})

	var wg sync.WaitGroup
	for i := 0; i < DNSMaxInFlight; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			q := new(dns.Msg)
			q.SetQuestion("slow.example.com.", dns.TypeA)
			_ = resolver.Resolve(context.Background(), q)
		}()
	}
	for i := 0; i < DNSMaxInFlight; i++ {
		<-started
	}

	q65 := new(dns.Msg)
	q65.SetQuestion("overflow.example.com.", dns.TypeA)
	r65 := resolver.Resolve(context.Background(), q65)
	if r65.Rcode != dns.RcodeServerFailure {
		t.Fatalf("expected SERVFAIL on 65th inflight DNS query, got %d", r65.Rcode)
	}
	close(release)
	wg.Wait()

	// TCP message > 4 KiB must be closed immediately without allocating/replying.
	c1, c2 := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		resolver.ServeTCPConn(context.Background(), c2)
	}()
	var badLen [2]byte
	binary.BigEndian.PutUint16(badLen[:], DNSTCPMaxMsgBytes+1)
	_, _ = c1.Write(badLen[:])
	_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	var tmp [1]byte
	if _, err := c1.Read(tmp[:]); err == nil {
		t.Fatal("expected TCP DNS conn to close on >4 KiB frame")
	}
	_ = c1.Close()
	<-done
}

// --- Multi-record SNI Tests ---

func TestPeekClientHelloSNI(t *testing.T) {
	// Single-record mixed-case SNI.
	rawSingle := buildSimpleClientHello("Api.GitHub.COM")
	sni, gotRaw, err := PeekClientHelloSNI(bytes.NewReader(rawSingle), time.Second, nil)
	if err != nil {
		t.Fatalf("single-record SNI: %v", err)
	}
	if sni != "api.github.com" {
		t.Fatalf("got sni %q, want api.github.com", sni)
	}
	if !bytes.Equal(gotRaw, rawSingle) {
		t.Fatal("raw bytes mismatch on single-record ClientHello")
	}

	// Multi-record split across 5 records (including splitting 4-byte handshake header 2+2 and mid-SNI).
	rawMulti := buildSimpleClientHello("api.anthropic.com", 2, 2, 17, 25, 100)
	sni, gotRaw, err = PeekClientHelloSNI(bytes.NewReader(rawMulti), time.Second, nil)
	if err != nil {
		t.Fatalf("multi-record SNI: %v", err)
	}
	if sni != "api.anthropic.com" {
		t.Fatalf("got sni %q, want api.anthropic.com", sni)
	}
	if !bytes.Equal(gotRaw, rawMulti) {
		t.Fatal("raw bytes mismatch on multi-record ClientHello")
	}

	// Reject zero-length TLS record fragment.
	emptyRec := append([]byte{0x16, 0x03, 0x01, 0x00, 0x00}, rawSingle...)
	if _, _, err := PeekClientHelloSNI(bytes.NewReader(emptyRec), time.Second, nil); !errors.Is(err, ErrEmptyTLSRecord) {
		t.Fatalf("expected ErrEmptyTLSRecord, got %v", err)
	}

	// Reject non-0x16 record.
	if _, _, err := PeekClientHelloSNI(strings.NewReader("GET / HTTP/1.1\r\n\r\n"), time.Second, nil); !errors.Is(err, ErrNotTLSHandshake) {
		t.Fatalf("expected ErrNotTLSHandshake, got %v", err)
	}

	// Reject non-ClientHello (ServerHello 0x02).
	sh := wrapTLSHandshake(0x02, buildTestClientHelloBody(nil))
	if _, _, err := PeekClientHelloSNI(bytes.NewReader(sh), time.Second, nil); !errors.Is(err, ErrNotClientHello) {
		t.Fatalf("expected ErrNotClientHello, got %v", err)
	}

	// Reject duplicate server_name (0x0000) extension.
	ext1 := buildSNIExtension(struct {
		typ  byte
		name string
	}{0, "example.com"})
	dupExt := wrapTLSHandshake(tlsHandshakeClientHello, buildTestClientHelloBody(append(ext1, ext1...)))
	if _, _, err := PeekClientHelloSNI(bytes.NewReader(dupExt), time.Second, nil); !errors.Is(err, ErrDuplicateSNIExtension) {
		t.Fatalf("expected ErrDuplicateSNIExtension, got %v", err)
	}

	// Reject duplicate name_type=0 inside server_name extension.
	dupName := wrapTLSHandshake(tlsHandshakeClientHello, buildTestClientHelloBody(buildSNIExtension(
		struct {
			typ  byte
			name string
		}{0, "one.example.com"},
		struct {
			typ  byte
			name string
		}{0, "two.example.com"},
	)))
	if _, _, err := PeekClientHelloSNI(bytes.NewReader(dupName), time.Second, nil); !errors.Is(err, ErrDuplicateSNIHostName) {
		t.Fatalf("expected ErrDuplicateSNIHostName, got %v", err)
	}

	// Reject empty SNI, IP literal, trailing dot, missing extensions.
	for name, raw := range map[string][]byte{
		"empty_sni":    buildSimpleClientHello(""),
		"ipv4_literal": buildSimpleClientHello("93.184.216.34"),
		"hex_ipv4":     buildSimpleClientHello("0x7f000001"),
		"trailing_dot": buildSimpleClientHello("github.com."),
		"no_exts":      wrapTLSHandshake(tlsHandshakeClientHello, buildTestClientHelloBody(nil)),
	} {
		if _, _, err := PeekClientHelloSNI(bytes.NewReader(raw), time.Second, nil); err == nil {
			t.Fatalf("expected error for %s", name)
		}
	}

	// Reject >16 KiB raw ClientHello.
	hugeHeader := []byte{0x16, 0x03, 0x01, 0x40, 0x01} // recLen = 16385
	if _, _, err := PeekClientHelloSNI(bytes.NewReader(hugeHeader), time.Second, nil); !errors.Is(err, ErrClientHelloTooLarge) {
		t.Fatalf("expected ErrClientHelloTooLarge, got %v", err)
	}
}

// --- HTTP :80 Scanner & Loop Tests ---

func TestPlaceholderScanner3OffsetBase64(t *testing.T) {
	scanner := NewPlaceholderScanner()

	if !scanner.ContainsString("prefix " + PlaceholderPrefix + "secret") {
		t.Fatal("expected raw placeholder match")
	}
	if scanner.ContainsString("almost cohotfs_ph without trailing underscore") {
		t.Fatal("unexpected false positive on partial prefix")
	}

	// Test all 3 alignment offsets (0, 1, 2) with multiple prefix/suffix byte patterns
	// for both Standard Base64 and URL-safe Base64 (padded and unpadded).
	encodings := []*base64.Encoding{
		base64.StdEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.RawURLEncoding,
	}
	prefixes := [][]byte{
		{},
		{0x00},
		{0xff},
		{0x42, 0xfe},
		[]byte("abc"),
		[]byte("abcd"),
		[]byte("abcde"),
		{0xde, 0xad, 0xbe, 0xef, 0x99},
	}
	suffixes := [][]byte{
		{},
		{0x00},
		{0xff},
		[]byte("tok_999"),
	}

	for _, enc := range encodings {
		for _, pre := range prefixes {
			for _, suf := range suffixes {
				var plain bytes.Buffer
				plain.Write(pre)
				plain.WriteString(PlaceholderPrefix)
				plain.Write(suf)
				encoded := enc.EncodeToString(plain.Bytes())
				if !scanner.ContainsString(encoded) {
					t.Fatalf("missed encoded placeholder: pre=%x suf=%x encoded=%q", pre, suf, encoded)
				}
			}
		}
	}
}

func TestScanWriterPrefixHoldZeroLeak(t *testing.T) {
	scanner := NewPlaceholderScanner()

	// Offset-1 base64 of "X" + "cohotfs_ph_tok"
	b64Off1 := base64.StdEncoding.EncodeToString([]byte("X" + PlaceholderPrefix + "tok"))
	cases := []struct {
		name    string
		payload string
		marker  string
	}{
		{"raw", "SAFE_BEFORE_" + PlaceholderPrefix + "SECRET", PlaceholderPrefix},
		{"b64_off1", "HEAD_" + b64Off1 + "_TAIL", b64Off1[2:16]},
	}

	for _, tc := range cases {
		for _, chunkSz := range []int{1, 2, 3, 7, len(tc.payload)} {
			var dst bytes.Buffer
			var matched atomic.Bool
			sw := scanner.NewScanWriter(&dst, func() { matched.Store(true) })

			var gotErr error
			for i := 0; i < len(tc.payload); i += chunkSz {
				end := i + chunkSz
				if end > len(tc.payload) {
					end = len(tc.payload)
				}
				_, err := sw.Write([]byte(tc.payload[i:end]))
				if err != nil {
					gotErr = err
					break
				}
			}
			if !errors.Is(gotErr, ErrPlaceholderDetected) {
				t.Fatalf("%s (chunk=%d): expected ErrPlaceholderDetected, got %v", tc.name, chunkSz, gotErr)
			}
			if !matched.Load() {
				t.Fatalf("%s (chunk=%d): expected onMatch callback", tc.name, chunkSz)
			}
			// Verify ZERO bytes of marker leaked to dst.
			out := dst.String()
			for prefLen := 1; prefLen <= len(tc.marker); prefLen++ {
				if strings.HasSuffix(out, tc.marker[:prefLen]) {
					t.Fatalf("%s (chunk=%d): leaked %d prefix bytes of marker into dst=%q", tc.name, chunkSz, prefLen, out)
				}
			}
		}
	}

	// Clean stream with partial prefix near end flushes losslessly.
	var cleanDst bytes.Buffer
	sw := scanner.NewScanWriter(&cleanDst, nil)
	msg := "hello cohotfs_p not a match cohotfs_ph"
	for i := 0; i < len(msg); i++ {
		if _, err := sw.Write([]byte{msg[i]}); err != nil {
			t.Fatalf("clean Write: %v", err)
		}
	}
	if err := sw.Flush(); err != nil {
		t.Fatalf("clean Flush: %v", err)
	}
	if cleanDst.String() != msg {
		t.Fatalf("got %q, want %q", cleanDst.String(), msg)
	}
}

func TestHandleHTTP80KeepAliveRejectionsAndBodyScan(t *testing.T) {
	vm, err := NewVIPMap([]string{"github.com"})
	if err != nil {
		t.Fatalf("NewVIPMap: %v", err)
	}
	scanner := NewPlaceholderScanner()
	pubIP := netip.MustParseAddr("93.184.216.34")

	// 1. Keep-alive with 2 clean requests (including Host: example.com:80 and chunked body).
	t.Run("keepalive_clean", func(t *testing.T) {
		var dialCount atomic.Int32
		guestClient, guestServer := net.Pipe()
		defer guestClient.Close()

		var upReceived bytes.Buffer
		var upMu sync.Mutex

		go HandleHTTP80(context.Background(), guestServer, HTTP80Config{
			DestIP:  pubIP,
			VIPMap:  vm,
			Scanner: scanner,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				dialCount.Add(1)
				c1, c2 := net.Pipe()
				go func() {
					defer c2.Close()
					br := bufio.NewReader(c2)
					for {
						req, err := http.ReadRequest(br)
						if err != nil {
							return
						}
						b, _ := io.ReadAll(req.Body)
						_ = req.Body.Close()
						upMu.Lock()
						upReceived.WriteString(req.Method + " " + req.Host + " " + req.URL.Path + " " + string(b) + "\n")
						upMu.Unlock()
						body := "ok:" + req.URL.Path
						_, _ = fmt.Fprintf(c2, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
					}
				}()
				return c1, nil
			},
		})

		req1 := "GET /one HTTP/1.1\r\nHost: EXAMPLE.COM:80\r\n\r\n"
		req2 := "POST /two HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
		if _, err := guestClient.Write([]byte(req1)); err != nil {
			t.Fatal(err)
		}
		br := bufio.NewReader(guestClient)
		resp1, err := http.ReadResponse(br, nil)
		if err != nil || resp1.StatusCode != 200 {
			t.Fatalf("resp1: %v %+v", err, resp1)
		}
		b1, _ := io.ReadAll(resp1.Body)
		_ = resp1.Body.Close()
		if string(b1) != "ok:/one" {
			t.Fatalf("resp1 body=%q", string(b1))
		}

		if _, err := guestClient.Write([]byte(req2)); err != nil {
			t.Fatal(err)
		}
		resp2, err := http.ReadResponse(br, nil)
		if err != nil || resp2.StatusCode != 200 {
			t.Fatalf("resp2: %v %+v", err, resp2)
		}
		b2, _ := io.ReadAll(resp2.Body)
		_ = resp2.Body.Close()
		if string(b2) != "ok:/two" {
			t.Fatalf("resp2 body=%q", string(b2))
		}
		if dialCount.Load() != 1 {
			t.Fatalf("expected 1 reused upstream connection, got %d", dialCount.Load())
		}
		upMu.Lock()
		got := upReceived.String()
		upMu.Unlock()
		if !strings.Contains(got, "GET example.com /one") || !strings.Contains(got, "POST example.com /two hello world") {
			t.Fatalf("unexpected upstream log: %q", got)
		}
	})

	// 2. Strict rejections send ZERO bytes upstream.
	rejectCases := []struct {
		name       string
		rawReq     string
		wantStatus int
	}{
		{"non_http", "SSH-2.0-OpenSSH\r\n\r\n", 400},
		{"http10_empty_host", "GET / HTTP/1.0\r\n\r\n", 400},
		{"empty_port", "GET / HTTP/1.1\r\nHost: example.com:\r\n\r\n", 400},
		{"non_80_port", "GET / HTTP/1.1\r\nHost: example.com:8080\r\n\r\n", 400},
		{"upgrade_ws", "GET /ws HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", 400},
		{"upgrade_h2c", "GET / HTTP/1.1\r\nHost: example.com\r\nUpgrade: h2c\r\n\r\n", 400},
		{"connect", "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n", 400},
		{"absolute_form", "GET http://example.com/foo HTTP/1.1\r\nHost: example.com\r\n\r\n", 400},
		{"duplicate_host", "GET / HTTP/1.1\r\nHost: example.com\r\nHost: other.com\r\n\r\n", 400},
		{"mitm_host", "GET / HTTP/1.1\r\nHost: GITHUB.COM.:80\r\n\r\n", 403},
		{"header_placeholder", "GET /leak?k=" + PlaceholderPrefix + "999 HTTP/1.1\r\nHost: example.com\r\n\r\n", 403},
		{"headers_over_16k", "GET / HTTP/1.1\r\nHost: example.com\r\nX-Big: " + strings.Repeat("B", MaxHTTP80HeaderBytes+10) + "\r\n\r\n", 431},
	}

	for _, tc := range rejectCases {
		t.Run("reject_"+tc.name, func(t *testing.T) {
			var dialed atomic.Bool
			var audited atomic.Int32
			guestClient, guestServer := net.Pipe()
			defer guestClient.Close()

			done := make(chan struct{})
			go func() {
				defer close(done)
				HandleHTTP80(context.Background(), guestServer, HTTP80Config{
					DestIP:  pubIP,
					VIPMap:  vm,
					Scanner: scanner,
					DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
						dialed.Store(true)
						return nil, errors.New("should not dial")
					},
					AuditFunc: func(ev AuditEventHeader) {
						audited.Add(1)
						if strings.Contains(ev.Path, PlaceholderPrefix) {
							t.Errorf("audit path leaked raw placeholder: %q", ev.Path)
						}
					},
				})
			}()

			writeDone := make(chan struct{})
			go func() {
				defer close(writeDone)
				_, _ = guestClient.Write([]byte(tc.rawReq))
			}()
			_ = guestClient.SetReadDeadline(time.Now().Add(3 * time.Second))
			resp, err := http.ReadResponse(bufio.NewReader(guestClient), nil)
			if err != nil {
				t.Fatalf("read response: %v", err)
			}
			_ = resp.Body.Close()
			_ = guestClient.Close()
			<-writeDone
			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("status=%d, want %d", resp.StatusCode, tc.wantStatus)
			}
			if dialed.Load() {
				t.Fatal("upstream must NOT be dialed when request is rejected")
			}
			if tc.name == "header_placeholder" && audited.Load() != 1 {
				t.Fatalf("expected 1 audit event, got %d", audited.Load())
			}
			<-done
		})
	}

	// 3. Dechunked body containing offset-1 Base64 placeholder split across 1-byte chunks:
	//    zero bytes of matched pattern reach upstream; guest receives 403 Connection: close; audit emitted.
	t.Run("dechunked_body_b64_blocked", func(t *testing.T) {
		b64Secret := base64.StdEncoding.EncodeToString([]byte("Z" + PlaceholderPrefix + "secret"))
		bodyPayload := "SAFE_" + b64Secret + "_END"
		var chunkedBody bytes.Buffer
		for i := 0; i < len(bodyPayload); i++ {
			_, _ = fmt.Fprintf(&chunkedBody, "1\r\n%c\r\n", bodyPayload[i])
		}
		chunkedBody.WriteString("0\r\n\r\n")

		var upBuf bytes.Buffer
		var upMu sync.Mutex
		var auditEv AuditEventHeader
		var auditGot atomic.Bool

		guestClient, guestServer := net.Pipe()
		defer guestClient.Close()

		done := make(chan struct{})
		go func() {
			defer close(done)
			HandleHTTP80(context.Background(), guestServer, HTTP80Config{
				DestIP:  pubIP,
				VIPMap:  vm,
				Scanner: scanner,
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					c1, c2 := net.Pipe()
					go func() {
						defer c2.Close()
						var tmp [256]byte
						for {
							n, err := c2.Read(tmp[:])
							if n > 0 {
								upMu.Lock()
								upBuf.Write(tmp[:n])
								upMu.Unlock()
							}
							if err != nil {
								return
							}
						}
					}()
					return c1, nil
				},
				AuditFunc: func(ev AuditEventHeader) {
					auditEv = ev
					auditGot.Store(true)
				},
			})
		}()

		raw := "POST /upload HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n" + chunkedBody.String()
		writeDone := make(chan struct{})
		go func() {
			defer close(writeDone)
			_, _ = guestClient.Write([]byte(raw))
		}()
		_ = guestClient.SetReadDeadline(time.Now().Add(3 * time.Second))
		resp, err := http.ReadResponse(bufio.NewReader(guestClient), nil)
		if err != nil {
			t.Fatalf("read 403 response: %v", err)
		}
		_ = resp.Body.Close()
		_ = guestClient.Close()
		<-writeDone
		if resp.StatusCode != 403 || !resp.Close {
			t.Fatalf("expected 403 Connection: close, got status=%d close=%v", resp.StatusCode, resp.Close)
		}
		<-done

		if !auditGot.Load() || auditEv.Event != "http80_placeholder_blocked" || auditEv.Detail != "request_body" {
			t.Fatalf("unexpected audit event: got=%v ev=%+v", auditGot.Load(), auditEv)
		}
		upMu.Lock()
		leaked := upBuf.String()
		upMu.Unlock()
		if strings.Contains(leaked, b64Secret[2:16]) {
			t.Fatalf("placeholder pattern leaked to upstream: %q", leaked)
		}
	})
}

// --- Uplink Handshake, Generation Replacement, Hold Queue, Sign RPC, Audit Rate Limit ---

func TestFormatParseEd25519PubKey(t *testing.T) {
	pub, _ := genTestKeypair(t)
	s := FormatEd25519PubKey(pub)
	if !strings.HasPrefix(s, "ed25519:") {
		t.Fatalf("unexpected format %q", s)
	}
	parsed, err := ParseEd25519PubKey(s)
	if err != nil || !bytes.Equal(parsed, pub) {
		t.Fatalf("ParseEd25519PubKey failed: %v", err)
	}
	for _, bad := range []string{"", "ssh-ed25519 AAA", "ed25519:notbase64!", "ed25519:AAAA"} {
		if _, err := ParseEd25519PubKey(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
}

func TestUplinkMutualHandshake(t *testing.T) {
	brokerPub, brokerPriv := genTestKeypair(t)
	workerPub, workerPriv := genTestKeypair(t)
	otherPub, _ := genTestKeypair(t)

	// Valid handshake.
	wConn, bConn := net.Pipe()
	errCh := make(chan error, 1)
	go func() {
		errCh <- WorkerUplinkHandshake(wConn, testWSID, 42, brokerPub, workerPriv)
	}()
	gen, err := BrokerUplinkHandshake(bConn, testWSID, workerPub, brokerPriv)
	wErr := <-errCh
	_ = wConn.Close()
	_ = bConn.Close()
	if err != nil || wErr != nil || gen != 42 {
		t.Fatalf("valid handshake failed: broker=%v worker=%v gen=%d", err, wErr, gen)
	}

	// Wrong broker key rejected by worker.
	w2, b2 := net.Pipe()
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		_, _ = BrokerUplinkHandshake(b2, testWSID, workerPub, brokerPriv)
		_ = b2.Close()
	}()
	if err := WorkerUplinkHandshake(w2, testWSID, 1, otherPub, workerPriv); err == nil {
		t.Fatal("expected worker to reject wrong broker pubkey")
	}
	_ = w2.Close()
	<-done2

	// Wrong worker key rejected by broker.
	w3, b3 := net.Pipe()
	done3 := make(chan struct{})
	go func() {
		defer close(done3)
		_ = WorkerUplinkHandshake(w3, testWSID, 1, brokerPub, workerPriv)
		_ = w3.Close()
	}()
	if _, err := BrokerUplinkHandshake(b3, testWSID, otherPub, brokerPriv); err == nil {
		t.Fatal("expected broker to reject wrong worker pubkey")
	}
	_ = b3.Close()
	<-done3

	// Wrong ws_id rejected by broker.
	w4, b4 := net.Pipe()
	done4 := make(chan struct{})
	go func() {
		defer close(done4)
		_ = WorkerUplinkHandshake(w4, "zzzzzzzzzzzz", 1, brokerPub, workerPriv)
		_ = w4.Close()
	}()
	if _, err := BrokerUplinkHandshake(b4, testWSID, workerPub, brokerPriv); err == nil {
		t.Fatal("expected broker to reject mismatched ws_id")
	}
	_ = b4.Close()
	<-done4
}

func TestLengthPrefixed4PreAllocCheck(t *testing.T) {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], 0xffffffff)
	if _, err := ReadLengthPrefixed4(bytes.NewReader(hdr[:]), MaxSignReqFrameBytes); !errors.Is(err, ErrFrameTooLarge) {
		t.Fatalf("expected ErrFrameTooLarge without allocating, got %v", err)
	}

	var buf bytes.Buffer
	payload := []byte(`{"ok":true}`)
	if err := WriteLengthPrefixed4(&buf, payload, MaxSignRespFrameBytes); err != nil {
		t.Fatalf("WriteLengthPrefixed4: %v", err)
	}
	got, err := ReadLengthPrefixed4(&buf, MaxSignRespFrameBytes)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("ReadLengthPrefixed4 mismatch: got=%q err=%v", got, err)
	}
}

func connectTestBrokerToHub(t *testing.T, hub *UplinkHub, wsID string, workerPub ed25519.PublicKey, brokerPriv ed25519.PrivateKey) (*yamux.Session, uint64) {
	t.Helper()
	wConn, bConn := net.Pipe()
	wErrCh := make(chan error, 1)
	go func() {
		wErrCh <- hub.AcceptConn(wConn)
	}()
	gen, err := BrokerUplinkHandshake(bConn, wsID, workerPub, brokerPriv)
	if err != nil {
		_ = bConn.Close()
		t.Fatalf("BrokerUplinkHandshake: %v", err)
	}
	bSess, err := OpenUplinkYamuxServer(bConn)
	if err != nil {
		_ = bConn.Close()
		t.Fatalf("OpenUplinkYamuxServer: %v", err)
	}
	if wErr := <-wErrCh; wErr != nil {
		_ = bSess.Close()
		t.Fatalf("hub.AcceptConn: %v", wErr)
	}
	t.Cleanup(func() { _ = bSess.Close() })
	return bSess, gen
}

func TestUplinkHubGenerationReplacementHoldQueueSignAndAudit(t *testing.T) {
	brokerPub, brokerPriv := genTestKeypair(t)
	workerPub, workerPriv := genTestKeypair(t)

	// 1. Monotonic generation replacement closes old session.
	hub := NewUplinkHub(testWSID, brokerPub, workerPriv)
	sess1, gen1 := connectTestBrokerToHub(t, hub, testWSID, workerPub, brokerPriv)
	if gen1 != 1 || hub.ActiveGen() != 1 {
		t.Fatalf("expected gen 1, got %d / %d", gen1, hub.ActiveGen())
	}
	sess2, gen2 := connectTestBrokerToHub(t, hub, testWSID, workerPub, brokerPriv)
	if gen2 != 2 || hub.ActiveGen() != 2 {
		t.Fatalf("expected gen 2, got %d / %d", gen2, hub.ActiveGen())
	}
	// Wait briefly for sess1 to observe shutdown from worker closing old session.
	deadline := time.Now().Add(2 * time.Second)
	for !sess1.IsClosed() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !sess1.IsClosed() {
		t.Fatal("expected old yamux session (gen=1) to be closed on gen=2 replacement")
	}
	_ = sess2.Close()

	// 2. Hold Queue: 64 slots filled while offline, 65th tail-drops immediately;
	//    then reconnect wakes all 64 waiters!
	hubHQ := NewUplinkHub(testWSID, brokerPub, workerPriv)
	t.Cleanup(hubHQ.Detach)
	hubHQ.holdMaxWait = 5 * time.Second
	var wg sync.WaitGroup
	openErrs := make([]error, HoldQueueMaxSlots)
	streams := make([]net.Conn, HoldQueueMaxSlots)
	for i := 0; i < HoldQueueMaxSlots; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			c, err := hubHQ.OpenMITMStream(context.Background(), "github.com", 443, nil)
			streams[idx] = c
			openErrs[idx] = err
		}(i)
	}
	// Wait until all 64 waiters are parked in the Hold Queue.
	waitDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(waitDeadline) {
		hubHQ.mu.Lock()
		n := len(hubHQ.holdWaiters)
		hubHQ.mu.Unlock()
		if n == HoldQueueMaxSlots {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	// 65th caller must tail-drop immediately with ErrHoldQueueFull and call abortFn.
	var tailAborted atomic.Bool
	if _, err := hubHQ.OpenMITMStream(context.Background(), "github.com", 443, func() { tailAborted.Store(true) }); !errors.Is(err, ErrHoldQueueFull) {
		t.Fatalf("expected ErrHoldQueueFull on 65th waiter, got %v", err)
	}
	if !tailAborted.Load() {
		t.Fatal("expected abortFn on 65th tail-dropped waiter")
	}

	// Connect broker and accept all 64 woken 0x01 streams.
	bSess, _ := connectTestBrokerToHub(t, hubHQ, testWSID, workerPub, brokerPriv)
	var accepted atomic.Int32
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		for i := 0; i < HoldQueueMaxSlots; i++ {
			st, err := bSess.AcceptStream()
			if err != nil {
				return
			}
			stType, meta, err := ReadStreamPreamble(st)
			if err == nil && stType == StreamTypeMITMTLS {
				var hdr MITMTLSHeader
				if json.Unmarshal(meta, &hdr) == nil && hdr.TargetHost == "github.com" && hdr.TargetPort == 443 {
					accepted.Add(1)
				}
			}
			_ = st.Close()
		}
	}()

	wg.Wait()
	<-acceptDone
	for i, err := range openErrs {
		if err != nil {
			t.Fatalf("held waiter %d failed: %v", i, err)
		}
		if streams[i] != nil {
			_ = streams[i].Close()
		}
	}
	if accepted.Load() != HoldQueueMaxSlots {
		t.Fatalf("accepted %d streams, want %d", accepted.Load(), HoldQueueMaxSlots)
	}

	// 3. Hold Queue expiry calls abortFn and returns ErrHoldQueueTimeout.
	hubExp := NewUplinkHub(testWSID, brokerPub, workerPriv)
	hubExp.holdMaxWait = 60 * time.Millisecond
	var expAborted atomic.Bool
	if _, err := hubExp.OpenMITMStream(context.Background(), "github.com", 443, func() { expAborted.Store(true) }); !errors.Is(err, ErrHoldQueueTimeout) {
		t.Fatalf("expected ErrHoldQueueTimeout, got %v", err)
	}
	if !expAborted.Load() {
		t.Fatal("expected abortFn on hold queue timeout")
	}

	// 4. SignCommit offline returns broker_offline immediately (never holds); online enforces concurrency 1.
	respOff, err := hubExp.SignCommit(context.Background(), []byte("commit payload"))
	if err != nil || respOff.OK || respOff.Error != "broker_offline" {
		t.Fatalf("expected broker_offline, got resp=%+v err=%v", respOff, err)
	}

	hubSign := NewUplinkHub(testWSID, brokerPub, workerPriv)
	bSignSess, _ := connectTestBrokerToHub(t, hubSign, testWSID, workerPub, brokerPriv)
	signStarted := make(chan struct{})
	signRelease := make(chan struct{})
	go func() {
		st, err := bSignSess.AcceptStream()
		if err != nil {
			return
		}
		defer st.Close()
		stType, meta, err := ReadStreamPreamble(st)
		if err != nil || stType != StreamTypeSignRPC {
			return
		}
		var hdr SignRPCHeader
		_ = json.Unmarshal(meta, &hdr)
		buf := make([]byte, hdr.PayloadLen)
		_, _ = io.ReadFull(st, buf)
		close(signStarted)
		<-signRelease
		out, _ := json.Marshal(SignRPCResponse{OK: true, Signature: "SIG:" + string(buf)})
		_ = WriteLengthPrefixed4(st, out, MaxSignRespFrameBytes)
	}()

	sign1Done := make(chan SignRPCResponse, 1)
	go func() {
		r, _ := hubSign.SignCommit(context.Background(), []byte("tree deadbeef"))
		sign1Done <- r
	}()
	<-signStarted

	// Concurrent 2nd SignCommit must fail fast with busy.
	respBusy, err := hubSign.SignCommit(context.Background(), []byte("second"))
	if err != nil || respBusy.OK || respBusy.Error != "busy" {
		t.Fatalf("expected busy on concurrent SignCommit, got resp=%+v err=%v", respBusy, err)
	}
	close(signRelease)
	resp1 := <-sign1Done
	if !resp1.OK || resp1.Signature != "SIG:tree deadbeef" {
		t.Fatalf("unexpected sign1 response: %+v", resp1)
	}

	// 5. Detach closes active 0x01 stream and invokes abortFn immediately.
	var activeAborted atomic.Bool
	go func() {
		st, err := bSignSess.AcceptStream()
		if err != nil {
			return
		}
		_, _, _ = ReadStreamPreamble(st)
		// Hold open until detach closes it.
		_, _ = io.Copy(io.Discard, st)
	}()
	activeStream, err := hubSign.OpenMITMStream(context.Background(), "github.com", 443, func() { activeAborted.Store(true) })
	if err != nil {
		t.Fatalf("OpenMITMStream: %v", err)
	}
	hubSign.Detach()
	if !activeAborted.Load() {
		t.Fatal("expected Detach to invoke active stream abortFn immediately")
	}
	var one [1]byte
	if _, err := activeStream.Read(one[:]); err == nil {
		t.Fatal("expected active stream read to fail after Detach")
	}

	// 6. SendAuditEvent 10/min rate limit + suppressed_count aggregation.
	hubAudit := NewUplinkHub(testWSID, brokerPub, workerPriv)
	fakeNow := time.Date(2026, 12, 29, 0, 0, 0, 0, time.UTC)
	var nowMu sync.Mutex
	hubAudit.nowFunc = func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return fakeNow
	}
	bAuditSess, _ := connectTestBrokerToHub(t, hubAudit, testWSID, workerPub, brokerPriv)
	auditCh := make(chan AuditEventHeader, 20)
	go func() {
		for {
			st, err := bAuditSess.AcceptStream()
			if err != nil {
				return
			}
			stType, meta, err := ReadStreamPreamble(st)
			_ = st.Close()
			if err != nil || stType != StreamTypeAuditEvent {
				continue
			}
			var ev AuditEventHeader
			if json.Unmarshal(meta, &ev) == nil {
				auditCh <- ev
			}
		}
	}()

	for i := 0; i < 15; i++ {
		hubAudit.SendAuditEvent(AuditEventHeader{Event: "http80_placeholder_blocked", Host: "example.com"})
	}
	for i := 0; i < 10; i++ {
		select {
		case ev := <-auditCh:
			if ev.SuppressedCount != 0 {
				t.Fatalf("event %d: unexpected SuppressedCount=%d", i, ev.SuppressedCount)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for audit event %d", i)
		}
	}
	select {
	case extra := <-auditCh:
		t.Fatalf("expected 11th..15th audit events to be rate-limited, got %+v", extra)
	case <-time.After(50 * time.Millisecond):
	}

	// Advance clock by 61s: next event must report SuppressedCount == 5.
	nowMu.Lock()
	fakeNow = fakeNow.Add(61 * time.Second)
	nowMu.Unlock()
	hubAudit.SendAuditEvent(AuditEventHeader{Event: "http80_placeholder_blocked", Host: "example.com"})
	select {
	case ev := <-auditCh:
		if ev.SuppressedCount != 5 {
			t.Fatalf("expected SuppressedCount=5 after window reset, got %d", ev.SuppressedCount)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for post-window audit event")
	}
	hubAudit.Detach()
}

// --- End-to-End Host gVisor Netstack Tests ---

type testGuestStack struct {
	s      *stack.Stack
	linkEP *channel.Endpoint
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func newTestGuestStack(t *testing.T, l3GuestConn net.Conn) *testGuestStack {
	t.Helper()
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{icmp.NewProtocol4, tcp.NewProtocol, udp.NewProtocol},
	})
	ep := channel.New(256, LinkMTU, "")
	if terr := s.CreateNIC(1, ep); terr != nil {
		s.Destroy()
		t.Fatalf("guest CreateNIC: %s", terr)
	}
	if terr := s.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: netip.PrefixFrom(GuestIPv4, 24),
	}, stack.AddressProperties{}); terr != nil {
		s.Destroy()
		t.Fatalf("guest AddProtocolAddress: %s", terr)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})

	ctx, cancel := context.WithCancel(context.Background())
	g := &testGuestStack{s: s, linkEP: ep, cancel: cancel}

	// Outbound pump: guest stack -> l3GuestConn.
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
			if err := WriteL3Frame(l3GuestConn, raw); err != nil {
				return
			}
		}
	}()

	// Inbound pump: l3GuestConn -> guest stack.
	g.wg.Add(1)
	go func() {
		defer g.wg.Done()
		for {
			raw, err := ReadL3Frame(l3GuestConn)
			if err != nil {
				return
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

func (g *testGuestStack) dialTCP(ctx context.Context, ip string, port uint16) (*gonet.TCPConn, error) {
	return gonet.DialContextTCP(ctx, g.s, tcpip.FullAddress{
		NIC:  1,
		Addr: netip.MustParseAddr(ip),
		Port: port,
	}, ipv4.ProtocolNumber)
}

func TestStackEndToEndRoutingDNSICMPMITMPassthroughDetachAndCut(t *testing.T) {
	brokerPub, brokerPriv := genTestKeypair(t)
	workerPub, workerPriv := genTestKeypair(t)

	hub := NewUplinkHub(testWSID, brokerPub, workerPriv)
	bSess, _ := connectTestBrokerToHub(t, hub, testWSID, workerPub, brokerPriv)

	var auditReceived atomic.Int32
	var holdMITMStream chan struct{}
	holdMITMStream = make(chan struct{})

	// Mock broker handling 0x01 (MITM TLS echo), 0x02 (Sign RPC), 0x03 (Audit).
	go func() {
		for {
			st, err := bSess.AcceptStream()
			if err != nil {
				return
			}
			go func(stream net.Conn) {
				defer stream.Close()
				stType, meta, err := ReadStreamPreamble(stream)
				if err != nil {
					return
				}
				switch stType {
				case StreamTypeMITMTLS:
					var hdr MITMTLSHeader
					if json.Unmarshal(meta, &hdr) != nil {
						return
					}
					// Read replayed ClientHello bytes and reply with marker.
					sni, raw, err := PeekClientHelloSNI(stream, 2*time.Second, stream.SetReadDeadline)
					if err != nil {
						return
					}
					if hdr.TargetHost == "hold.example.org" {
						_, _ = stream.Write([]byte("HELD:" + sni))
						select {
						case <-holdMITMStream:
						case <-bSess.CloseChan():
						}
						return
					}
					_, _ = fmt.Fprintf(stream, "MITM:%s:%d", sni, len(raw))
				case StreamTypeSignRPC:
					var hdr SignRPCHeader
					_ = json.Unmarshal(meta, &hdr)
					buf := make([]byte, hdr.PayloadLen)
					if _, err := io.ReadFull(stream, buf); err != nil {
						return
					}
					respBytes, _ := json.Marshal(SignRPCResponse{OK: true, Signature: "SSH_SIG:" + string(buf)})
					_ = WriteLengthPrefixed4(stream, respBytes, MaxSignRespFrameBytes)
				case StreamTypeAuditEvent:
					auditReceived.Add(1)
				}
			}(st)
		}
	}()

	// Mock direct upstream dialer for Split Egress (:443 passthrough and :80 HTTP).
	var upstream443Dials atomic.Int32
	mockDial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		_, port, _ := net.SplitHostPort(addr)
		c1, c2 := net.Pipe()
		if port == "443" {
			upstream443Dials.Add(1)
			go func() {
				defer c2.Close()
				sni, _, err := PeekClientHelloSNI(c2, 2*time.Second, c2.SetReadDeadline)
				if err != nil {
					return
				}
				_, _ = fmt.Fprintf(c2, "DIRECT:%s", sni)
			}()
		} else if port == "80" {
			go func() {
				defer c2.Close()
				br := bufio.NewReader(c2)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				body, _ := io.ReadAll(req.Body)
				_ = req.Body.Close()
				respBody := "HTTP80:" + req.Host + ":" + string(body)
				_, _ = fmt.Fprintf(c2, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(respBody), respBody)
			}()
		}
		return c1, nil
	}

	mockDNS := func(ctx context.Context, req *dns.Msg, server string) (*dns.Msg, error) {
		resp := new(dns.Msg)
		resp.SetReply(req)
		resp.Answer = []dns.RR{
			&dns.A{
				Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("93.184.216.34"),
			},
		}
		return resp, nil
	}

	hostStack, err := NewStack(StackConfig{
		WSID:        testWSID,
		MITMDomains: []string{"github.com", "hold.example.org"},
		UpstreamDNS: []string{"1.1.1.1"},
		SignCommits: true,
		Uplink:      hub,
		DialContext: mockDial,
		DNSExchange: mockDNS,
	})
	if err != nil {
		t.Fatalf("NewStack: %v", err)
	}
	t.Cleanup(func() {
		close(holdMITMStream)
		hostStack.CutNetwork()
		tcpip.ReleaseDanglingEndpoints()
	})

	l3Guest, l3Host := net.Pipe()
	serveErrCh := make(chan error, 1)
	go func() {
		serveErrCh <- hostStack.ServeL3Conn(context.Background(), l3Host)
	}()

	guest := newTestGuestStack(t, l3Guest)

	// 1. UDP DNS query to 10.0.2.3:53 for MITM domain -> synthetic VIP.
	udpConn, err := gonet.DialUDP(guest.s, &tcpip.FullAddress{NIC: 1, Addr: GuestIPv4, Port: 0}, &tcpip.FullAddress{NIC: 1, Addr: DNSIPv4, Port: 53}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("guest DialUDP DNS: %v", err)
	}
	q := new(dns.Msg)
	q.SetQuestion("github.com.", dns.TypeA)
	qWire, _ := q.Pack()
	if _, err := udpConn.Write(qWire); err != nil {
		t.Fatalf("write UDP DNS: %v", err)
	}
	_ = udpConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 1500)
	n, err := udpConn.Read(buf)
	_ = udpConn.Close()
	if err != nil {
		t.Fatalf("read UDP DNS reply: %v", err)
	}
	var dnsReply dns.Msg
	if err := dnsReply.Unpack(buf[:n]); err != nil {
		t.Fatalf("unpack UDP DNS reply: %v", err)
	}
	if len(dnsReply.Answer) != 1 || dnsReply.Answer[0].(*dns.A).A.String() != "198.18.0.1" {
		t.Fatalf("unexpected UDP DNS answer: %+v", dnsReply.Answer)
	}

	// 2. TCP DNS query to 10.0.2.3:53 for non-MITM domain -> 93.184.216.34.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	dnsTCP, err := guest.dialTCP(ctx, "10.0.2.3", 53)
	if err != nil {
		t.Fatalf("dial TCP DNS: %v", err)
	}
	q2 := new(dns.Msg)
	q2.SetQuestion("public.example.com.", dns.TypeA)
	q2Wire, _ := q2.Pack()
	var len2 [2]byte
	binary.BigEndian.PutUint16(len2[:], uint16(len(q2Wire)))
	_, _ = dnsTCP.Write(append(len2[:], q2Wire...))
	_ = dnsTCP.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(dnsTCP, len2[:]); err != nil {
		t.Fatalf("read TCP DNS len: %v", err)
	}
	respWire := make([]byte, binary.BigEndian.Uint16(len2[:]))
	if _, err := io.ReadFull(dnsTCP, respWire); err != nil {
		t.Fatalf("read TCP DNS body: %v", err)
	}
	_ = dnsTCP.Close()
	var dnsTCPReply dns.Msg
	if err := dnsTCPReply.Unpack(respWire); err != nil || len(dnsTCPReply.Answer) != 1 || dnsTCPReply.Answer[0].(*dns.A).A.String() != "93.184.216.34" {
		t.Fatalf("unexpected TCP DNS reply: err=%v ans=%+v", err, dnsTCPReply.Answer)
	}

	// 3. Disallowed TCP ports (VIP :80, DoT :853, SSRF IMDS :443, DoH IP 1.1.1.1:443) -> SYN RST.
	for _, target := range []struct {
		ip   string
		port uint16
	}{
		{"198.18.0.1", 80},
		{"93.184.216.34", 853},
		{"169.254.169.254", 443},
		{"1.1.1.1", 443},
	} {
		dctx, dcancel := context.WithTimeout(context.Background(), 2*time.Second)
		c, err := guest.dialTCP(dctx, target.ip, target.port)
		dcancel()
		if err == nil {
			_ = c.Close()
			t.Fatalf("expected SYN RST for %s:%d", target.ip, target.port)
		}
	}

	// 4. MITM VIP :443 matching SNI -> broker 0x01 relay succeeds; mismatched SNI -> RST.
	mitmConn, err := guest.dialTCP(ctx, "198.18.0.1", 443)
	if err != nil {
		t.Fatalf("dial VIP 443: %v", err)
	}
	hello := buildSimpleClientHello("github.com", 5, 10, 200)
	_, _ = mitmConn.Write(hello)
	_ = mitmConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	gotBytes, err := io.ReadAll(mitmConn)
	_ = mitmConn.Close()
	if err != nil || string(gotBytes) != fmt.Sprintf("MITM:github.com:%d", len(hello)) {
		t.Fatalf("unexpected MITM response: %q err=%v", string(gotBytes), err)
	}

	badMITM, err := guest.dialTCP(ctx, "198.18.0.1", 443)
	if err != nil {
		t.Fatalf("dial VIP 443 for mismatch test: %v", err)
	}
	_, _ = badMITM.Write(buildSimpleClientHello("other.example.com"))
	_ = badMITM.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := badMITM.Read(buf[:16]); err == nil {
		t.Fatal("expected RST on VIP != SNI mismatch")
	}
	_ = badMITM.Close()

	// 5. Public :443 Split Egress: valid SNI passes directly; MITM SNI and DoH SNI blocked with 0 upstream dials.
	pub443, err := guest.dialTCP(ctx, "93.184.216.34", 443)
	if err != nil {
		t.Fatalf("dial public 443: %v", err)
	}
	_, _ = pub443.Write(buildSimpleClientHello("example.com"))
	_ = pub443.SetReadDeadline(time.Now().Add(3 * time.Second))
	gotDirect, err := io.ReadAll(pub443)
	_ = pub443.Close()
	if err != nil || string(gotDirect) != "DIRECT:example.com" {
		t.Fatalf("unexpected direct 443 response: %q err=%v", string(gotDirect), err)
	}

	dialsBefore := upstream443Dials.Load()
	for _, blockedSNI := range []string{"github.com", "dns.google", "cloudflare-dns.com"} {
		c, err := guest.dialTCP(ctx, "93.184.216.34", 443)
		if err != nil {
			t.Fatalf("dial public 443 (%s): %v", blockedSNI, err)
		}
		_, _ = c.Write(buildSimpleClientHello(blockedSNI))
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Read(buf[:16]); err == nil {
			t.Fatalf("expected abort for blocked SNI %q", blockedSNI)
		}
		_ = c.Close()
	}
	if upstream443Dials.Load() != dialsBefore {
		t.Fatal("blocked SNI must not dial upstream")
	}

	// 6. Public :80 Split Egress: clean HTTP passes, placeholder blocked + 0x03 audit event emitted.
	pub80, err := guest.dialTCP(ctx, "93.184.216.34", 80)
	if err != nil {
		t.Fatalf("dial public 80: %v", err)
	}
	_, _ = pub80.Write([]byte("POST /ok HTTP/1.1\r\nHost: example.com\r\nContent-Length: 4\r\nConnection: close\r\n\r\ntest"))
	_ = pub80.SetReadDeadline(time.Now().Add(3 * time.Second))
	r80, err := http.ReadResponse(bufio.NewReader(pub80), nil)
	if err != nil || r80.StatusCode != 200 {
		t.Fatalf("public 80 clean failed: %v %+v", err, r80)
	}
	b80, _ := io.ReadAll(r80.Body)
	_ = r80.Body.Close()
	_ = pub80.Close()
	if string(b80) != "HTTP80:example.com:test" {
		t.Fatalf("unexpected HTTP80 body: %q", string(b80))
	}

	pub80Leak, err := guest.dialTCP(ctx, "93.184.216.34", 80)
	if err != nil {
		t.Fatalf("dial public 80 leak: %v", err)
	}
	leakBody := "tok=" + PlaceholderPrefix + "999"
	_, _ = fmt.Fprintf(pub80Leak, "POST /leak HTTP/1.1\r\nHost: example.com\r\nContent-Length: %d\r\n\r\n%s", len(leakBody), leakBody)
	_ = pub80Leak.SetReadDeadline(time.Now().Add(3 * time.Second))
	r80Leak, err := http.ReadResponse(bufio.NewReader(pub80Leak), nil)
	if err != nil || r80Leak.StatusCode != 403 {
		t.Fatalf("expected 403 on placeholder leak, got err=%v resp=%+v", err, r80Leak)
	}
	_ = r80Leak.Body.Close()
	_ = pub80Leak.Close()

	// Wait briefly for non-blocking 0x03 audit event.
	auditDeadline := time.Now().Add(2 * time.Second)
	for auditReceived.Load() == 0 && time.Now().Before(auditDeadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if auditReceived.Load() == 0 {
		t.Fatal("expected 0x03 audit event on broker after HTTP :80 placeholder block")
	}

	// 7. Commit Sign RPC on 10.0.2.4:18081.
	signConn, err := guest.dialTCP(ctx, "10.0.2.4", SignRPCPort)
	if err != nil {
		t.Fatalf("dial Sign RPC: %v", err)
	}
	signReqJSON, _ := json.Marshal(guestSignRPCRequest{
		Op:      "sign",
		Payload: base64.StdEncoding.EncodeToString([]byte("commit-bytes")),
	})
	if err := WriteLengthPrefixed4(signConn, signReqJSON, MaxSignReqFrameBytes); err != nil {
		t.Fatalf("write Sign RPC req: %v", err)
	}
	_ = signConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	signRespRaw, err := ReadLengthPrefixed4(signConn, MaxSignRespFrameBytes)
	_ = signConn.Close()
	if err != nil {
		t.Fatalf("read Sign RPC resp: %v", err)
	}
	var signResp SignRPCResponse
	if err := json.Unmarshal(signRespRaw, &signResp); err != nil || !signResp.OK || signResp.Signature != "SSH_SIG:commit-bytes" {
		t.Fatalf("unexpected Sign RPC resp: %+v err=%v", signResp, err)
	}

	// 8. Detach aborts active MITM stream & rejects new VIP/SignRPC, while keeping non-MITM :443 alive!
	heldConn, err := guest.dialTCP(ctx, "198.18.0.2", 443) // hold.example.org
	if err != nil {
		t.Fatalf("dial held MITM: %v", err)
	}
	_, _ = heldConn.Write(buildSimpleClientHello("hold.example.org"))
	_ = heldConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	heldPrefix := make([]byte, len("HELD:hold.example.org"))
	if _, err := io.ReadFull(heldConn, heldPrefix); err != nil {
		t.Fatalf("read held prefix: %v", err)
	}

	hostStack.Detach()

	// Active MITM stream must abort immediately.
	_ = heldConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := heldConn.Read(buf[:16]); err == nil {
		t.Fatal("expected held MITM conn to abort on Detach")
	}
	_ = heldConn.Close()

	// New VIP :443 and 10.0.2.4:18081 must RST after Detach.
	if c, err := guest.dialTCP(ctx, "198.18.0.1", 443); err == nil {
		_ = c.Close()
		t.Fatal("expected VIP 443 RST after Detach")
	}
	if c, err := guest.dialTCP(ctx, "10.0.2.4", SignRPCPort); err == nil {
		_ = c.Close()
		t.Fatal("expected Sign RPC RST after Detach")
	}

	// Non-MITM public :443 passthrough STILL works after Detach!
	pubAfterDetach, err := guest.dialTCP(ctx, "93.184.216.34", 443)
	if err != nil {
		t.Fatalf("expected non-MITM 443 passthrough to work after Detach: %v", err)
	}
	_, _ = pubAfterDetach.Write(buildSimpleClientHello("still-works.example.com"))
	_ = pubAfterDetach.SetReadDeadline(time.Now().Add(3 * time.Second))
	gotStill, err := io.ReadAll(pubAfterDetach)
	_ = pubAfterDetach.Close()
	if err != nil || string(gotStill) != "DIRECT:still-works.example.com" {
		t.Fatalf("unexpected post-detach direct response: %q err=%v", string(gotStill), err)
	}

	// 9. CutNetwork permanently closes l3.sock and tears down stack.
	hostStack.CutNetwork()
	select {
	case err := <-serveErrCh:
		if !errors.Is(err, ErrNetworkCut) {
			t.Fatalf("expected ErrNetworkCut from ServeL3Conn, got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ServeL3Conn did not exit after CutNetwork")
	}
}

func TestStackUDP443ICMPPortUnreachableAndL3FrameResilience(t *testing.T) {
	hostStack, err := NewStack(StackConfig{
		WSID:        testWSID,
		MITMDomains: []string{"github.com"},
	})
	if err != nil {
		t.Fatalf("NewStack: %v", err)
	}
	t.Cleanup(func() {
		hostStack.CutNetwork()
		tcpip.ReleaseDanglingEndpoints()
	})

	l3Guest, l3Host := net.Pipe()
	defer l3Guest.Close()
	serveErrCh := make(chan error, 1)
	go func() {
		serveErrCh <- hostStack.ServeL3Conn(context.Background(), l3Host)
	}()

	// 1. Send IPv6 packet + spoofed srcIP packet: must be silently dropped without closing l3.sock.
	ipv6 := make([]byte, 40)
	ipv6[0] = 0x60
	if err := WriteL3Frame(l3Guest, ipv6); err != nil {
		t.Fatal(err)
	}
	spoofed := makeTestUDPPacket("10.0.2.99", "93.184.216.34", 12345, 443, []byte("spoof"), nil, 0)
	if err := WriteL3Frame(l3Guest, spoofed); err != nil {
		t.Fatal(err)
	}

	// 2. Send valid UDP/443 QUIC packet from 10.0.2.15 -> must receive ICMPv4 Port Unreachable back!
	quicPkt := makeTestUDPPacket("10.0.2.15", "93.184.216.34", 54321, 443, []byte("quic-probe"), nil, 0)
	if err := WriteL3Frame(l3Guest, quicPkt); err != nil {
		t.Fatal(err)
	}

	_ = l3Guest.SetReadDeadline(time.Now().Add(3 * time.Second))
	reply, err := ReadL3Frame(l3Guest)
	if err != nil {
		t.Fatalf("expected ICMPv4 Port Unreachable over l3.sock, got %v", err)
	}
	if len(reply) < 56 || reply[9] != ipProtoICMP || reply[20] != 3 || reply[21] != 3 {
		t.Fatalf("unexpected reply packet: len=%d proto=%d type=%d code=%d", len(reply), reply[9], reply[20], reply[21])
	}
	if internetChecksum(reply[:20]) != 0 || internetChecksum(reply[20:]) != 0 {
		t.Fatal("invalid checksum on synthesized ICMPv4 Port Unreachable")
	}

	// 3. Send fatal 0-length frame -> ServeL3Conn must return ErrInvalidL3FrameLength.
	if _, err := l3Guest.Write([]byte{0, 0, 0, 0}); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-serveErrCh:
		if !errors.Is(err, ErrInvalidL3FrameLength) {
			t.Fatalf("expected ErrInvalidL3FrameLength on 0-length frame, got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ServeL3Conn did not close on 0-length frame")
	}
}

// --- Round 1 EGM Regression Tests ---

type failWriteConn struct {
	net.Conn
	failAfterWrites int32
	writes          atomic.Int32
	failWrites      atomic.Bool
}

func (c *failWriteConn) Write(p []byte) (int, error) {
	if c.failWrites.Load() {
		return 0, errors.New("injected write failure")
	}
	if c.failAfterWrites > 0 && c.writes.Add(1) > c.failAfterWrites {
		return 0, errors.New("injected write failure")
	}
	return c.Conn.Write(p)
}

func TestOpenMITMStreamPreambleFailureNoSpinAndHoldCapOnFlap(t *testing.T) {
	brokerPub, brokerPriv := genTestKeypair(t)
	workerPub, workerPriv := genTestKeypair(t)

	// 1. Preamble failure on unhealthy session invalidates session and waits cleanly
	//    without busy-spinning, then times out with ErrHoldQueueTimeout.
	hub := NewUplinkHub(testWSID, brokerPub, workerPriv)
	hub.holdMaxWait = 80 * time.Millisecond
	t.Cleanup(hub.Detach)

	wPipe, bPipe := net.Pipe()
	fwConn := &failWriteConn{Conn: wPipe}
	wErrCh := make(chan error, 1)
	go func() {
		wErrCh <- hub.AcceptConn(fwConn)
	}()
	if _, err := BrokerUplinkHandshake(bPipe, testWSID, workerPub, brokerPriv); err != nil {
		t.Fatalf("BrokerUplinkHandshake: %v", err)
	}
	bSess, err := OpenUplinkYamuxServer(bPipe)
	if err != nil {
		t.Fatalf("OpenUplinkYamuxServer: %v", err)
	}
	t.Cleanup(func() { _ = bSess.Close() })
	if err := <-wErrCh; err != nil {
		t.Fatalf("AcceptConn: %v", err)
	}

	// Inject write failure after handshake so OpenStream/WriteStreamPreamble fails.
	fwConn.failWrites.Store(true)

	var aborted atomic.Bool
	start := time.Now()
	_, err = hub.OpenMITMStream(context.Background(), "github.com", 443, func() { aborted.Store(true) })
	elapsed := time.Since(start)
	if !errors.Is(err, ErrHoldQueueTimeout) {
		t.Fatalf("expected ErrHoldQueueTimeout after preamble failure, got %v", err)
	}
	if !aborted.Load() {
		t.Fatal("expected abortFn on hold timeout after preamble failure")
	}
	if elapsed < 50*time.Millisecond {
		t.Fatalf("expected clean wait for holdMaxWait, returned too fast in %v", elapsed)
	}

	// Verify recovery when a healthy gen=2 reconnect arrives while held after gen=1 fails.
	hubRec := NewUplinkHub(testWSID, brokerPub, workerPriv)
	hubRec.holdMaxWait = 3 * time.Second
	t.Cleanup(hubRec.Detach)

	w1, b1 := net.Pipe()
	fw1 := &failWriteConn{Conn: w1}
	e1 := make(chan error, 1)
	go func() { e1 <- hubRec.AcceptConn(fw1) }()
	if _, err := BrokerUplinkHandshake(b1, testWSID, workerPub, brokerPriv); err != nil {
		t.Fatalf("handshake 1: %v", err)
	}
	bs1, err := OpenUplinkYamuxServer(b1)
	if err != nil {
		t.Fatalf("yamux 1: %v", err)
	}
	t.Cleanup(func() { _ = bs1.Close() })
	if err := <-e1; err != nil {
		t.Fatalf("AcceptConn 1: %v", err)
	}
	fw1.failWrites.Store(true)

	openRes := make(chan error, 1)
	go func() {
		c, oerr := hubRec.OpenMITMStream(context.Background(), "github.com", 443, nil)
		if c != nil {
			_ = c.Close()
		}
		openRes <- oerr
	}()

	// Wait until waiter parks in Hold Queue after failing gen=1.
	dl := time.Now().Add(2 * time.Second)
	for time.Now().Before(dl) {
		hubRec.mu.Lock()
		n := len(hubRec.holdWaiters)
		hubRec.mu.Unlock()
		if n == 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Install healthy gen=2 session and accept the woken stream.
	bs2, gen2 := connectTestBrokerToHub(t, hubRec, testWSID, workerPub, brokerPriv)
	if gen2 != 2 {
		t.Fatalf("expected gen 2, got %d", gen2)
	}
	go func() {
		st, aerr := bs2.AcceptStream()
		if aerr == nil {
			_, _, _ = ReadStreamPreamble(st)
			_ = st.Close()
		}
	}()
	select {
	case oerr := <-openRes:
		if oerr != nil {
			t.Fatalf("expected recovery on gen=2, got %v", oerr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for gen=2 recovery")
	}

	// 2. Enforce Hold Queue 64-slot cap unconditionally even during reconnect flap.
	hubCap := NewUplinkHub(testWSID, brokerPub, workerPriv)
	hubCap.holdMaxWait = 5 * time.Second
	t.Cleanup(hubCap.Detach)

	var wg sync.WaitGroup
	for i := 0; i < HoldQueueMaxSlots; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, _ := hubCap.OpenMITMStream(context.Background(), "github.com", 443, nil)
			if c != nil {
				_ = c.Close()
			}
		}()
	}
	dl = time.Now().Add(2 * time.Second)
	for time.Now().Before(dl) {
		hubCap.mu.Lock()
		n := len(hubCap.holdWaiters)
		hubCap.mu.Unlock()
		if n == HoldQueueMaxSlots {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Install a flapping session that fails all writes after the 2 handshake writes
	// so the 65th caller fails fast path and hits the slow path while 64 waiters are parked.
	wf, bf := net.Pipe()
	fwf := &failWriteConn{Conn: wf, failAfterWrites: 2}
	ef := make(chan error, 1)
	go func() { ef <- hubCap.AcceptConn(fwf) }()
	if _, err := BrokerUplinkHandshake(bf, testWSID, workerPub, brokerPriv); err != nil {
		t.Fatalf("flap handshake: %v", err)
	}
	bsf, err := OpenUplinkYamuxServer(bf)
	if err != nil {
		t.Fatalf("flap yamux: %v", err)
	}
	t.Cleanup(func() { _ = bsf.Close() })
	if err := <-ef; err != nil {
		t.Fatalf("flap AcceptConn: %v", err)
	}

	var capAborted atomic.Bool
	_, err = hubCap.OpenMITMStream(context.Background(), "github.com", 443, func() { capAborted.Store(true) })
	if !errors.Is(err, ErrHoldQueueFull) {
		t.Fatalf("expected ErrHoldQueueFull during reconnect flap, got %v", err)
	}
	if !capAborted.Load() {
		t.Fatal("expected abortFn on 65th caller during reconnect flap")
	}

	hubCap.Detach()
	wg.Wait()
}

func TestSpliceTCPHalfClosePassthroughAndMITM(t *testing.T) {
	brokerPub, brokerPriv := genTestKeypair(t)
	workerPub, workerPriv := genTestKeypair(t)

	hub := NewUplinkHub(testWSID, brokerPub, workerPriv)
	bSess, _ := connectTestBrokerToHub(t, hub, testWSID, workerPub, brokerPriv)

	// Broker MITM handler: reads ClientHello + "req-data", sleeps briefly so
	// guest->up EOF finishes first, then writes response on yamux stream.
	go func() {
		st, err := bSess.AcceptStream()
		if err != nil {
			return
		}
		defer st.Close()
		stType, _, err := ReadStreamPreamble(st)
		if err != nil || stType != StreamTypeMITMTLS {
			return
		}
		if _, _, err := PeekClientHelloSNI(st, 2*time.Second, st.SetReadDeadline); err != nil {
			return
		}
		tail := make([]byte, len("req-data"))
		if _, err := io.ReadFull(st, tail); err != nil {
			return
		}
		time.Sleep(40 * time.Millisecond)
		_, _ = st.Write([]byte("MITM_HALFCLOSE:" + string(tail)))
	}()

	// Local loopback TCP server for :443 passthrough so trackedUpstreamConn wraps
	// a real *net.TCPConn supporting OS TCP FIN CloseWrite().
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback tcp: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				if _, _, err := PeekClientHelloSNI(conn, 2*time.Second, conn.SetReadDeadline); err != nil {
					return
				}
				// Wait for genuine TCP FIN from trackedUpstreamConn.CloseWrite()!
				extra, err := io.ReadAll(conn)
				if err != nil {
					return
				}
				_, _ = conn.Write([]byte("PASSTHROUGH_HALFCLOSE:" + string(extra)))
			}(c)
		}
	}()

	hostStack, err := NewStack(StackConfig{
		WSID:        testWSID,
		MITMDomains: []string{"github.com"},
		Uplink:      hub,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", ln.Addr().String())
		},
	})
	if err != nil {
		t.Fatalf("NewStack: %v", err)
	}
	t.Cleanup(func() {
		hostStack.CutNetwork()
		tcpip.ReleaseDanglingEndpoints()
	})

	l3Guest, l3Host := net.Pipe()
	go func() {
		_ = hostStack.ServeL3Conn(context.Background(), l3Host)
	}()
	guest := newTestGuestStack(t, l3Guest)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// 1. Public :443 passthrough half-close (guest sends FIN, upstream receives EOF then responds).
	c443, err := guest.dialTCP(ctx, "93.184.216.34", 443)
	if err != nil {
		t.Fatalf("dial 443: %v", err)
	}
	_, _ = c443.Write(buildSimpleClientHello("example.com"))
	_, _ = c443.Write([]byte("client-tail"))
	if err := c443.CloseWrite(); err != nil {
		t.Fatalf("guest CloseWrite 443: %v", err)
	}
	_ = c443.SetReadDeadline(time.Now().Add(3 * time.Second))
	got443, err := io.ReadAll(c443)
	_ = c443.Close()
	if err != nil || string(got443) != "PASSTHROUGH_HALFCLOSE:client-tail" {
		t.Fatalf("passthrough half-close failed: got=%q err=%v", string(got443), err)
	}

	// 2. MITM yamux.Stream half-close (guest sends FIN before broker writes response).
	cMITM, err := guest.dialTCP(ctx, "198.18.0.1", 443)
	if err != nil {
		t.Fatalf("dial MITM 443: %v", err)
	}
	_, _ = cMITM.Write(buildSimpleClientHello("github.com"))
	_, _ = cMITM.Write([]byte("req-data"))
	if err := cMITM.CloseWrite(); err != nil {
		t.Fatalf("guest CloseWrite MITM: %v", err)
	}
	_ = cMITM.SetReadDeadline(time.Now().Add(3 * time.Second))
	gotMITM, err := io.ReadAll(cMITM)
	_ = cMITM.Close()
	if err != nil || string(gotMITM) != "MITM_HALFCLOSE:req-data" {
		t.Fatalf("MITM half-close failed: got=%q err=%v", string(gotMITM), err)
	}
}

func TestHTTP80RegressionFixes(t *testing.T) {
	vm, err := NewVIPMap([]string{"github.com"})
	if err != nil {
		t.Fatalf("NewVIPMap: %v", err)
	}
	scanner := NewPlaceholderScanner()
	pubIP := netip.MustParseAddr("93.184.216.34")

	// 1. HTTP/1.0 + Transfer-Encoding: chunked -> 400 Bad Request, 0 dials.
	//    Unsupported Expect -> 417 Expectation Failed, 0 dials.
	for _, tc := range []struct {
		name       string
		rawReq     string
		wantStatus int
	}{
		{
			name:       "http10_te_chunked",
			rawReq:     "POST /x HTTP/1.0\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
			wantStatus: 400,
		},
		{
			name:       "expect_unsupported",
			rawReq:     "POST /x HTTP/1.1\r\nHost: example.com\r\nExpect: custom-ext\r\nContent-Length: 0\r\n\r\n",
			wantStatus: 417,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var dialed atomic.Bool
			gc, gs := net.Pipe()
			defer gc.Close()
			done := make(chan struct{})
			go func() {
				defer close(done)
				HandleHTTP80(context.Background(), gs, HTTP80Config{
					DestIP:  pubIP,
					VIPMap:  vm,
					Scanner: scanner,
					DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
						dialed.Store(true)
						return nil, errors.New("should not dial")
					},
				})
			}()
			go func() { _, _ = gc.Write([]byte(tc.rawReq)) }()
			_ = gc.SetReadDeadline(time.Now().Add(2 * time.Second))
			resp, err := http.ReadResponse(bufio.NewReader(gc), nil)
			if err != nil {
				t.Fatalf("read resp: %v", err)
			}
			_ = resp.Body.Close()
			_ = gc.Close()
			<-done
			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("status=%d, want %d", resp.StatusCode, tc.wantStatus)
			}
			if dialed.Load() {
				t.Fatal("upstream must not be dialed")
			}
		})
	}

	// 2. Invalid chunked trailers rejected with 400 Bad Request.
	badTrailers := map[string]string{
		"forbidden_cl":   "Content-Length: 5\r\n",
		"forbidden_te":   "Transfer-Encoding: chunked\r\n",
		"forbidden_host": "Host: evil.example\r\n",
		"forbidden_conn": "Connection: close\r\n",
		"forbidden_upg":  "Upgrade: h2c\r\n",
		"forbidden_hdr":  "TE: trailers\r\n",
		"obs_fold":       " folded-value\r\n",
		"missing_colon":  "not-a-header\r\n",
		"nul_byte":       "X-Test: a\x00b\r\n",
	}
	for name, trailer := range badTrailers {
		t.Run("bad_trailer_"+name, func(t *testing.T) {
			gc, gs := net.Pipe()
			defer gc.Close()
			done := make(chan struct{})
			go func() {
				defer close(done)
				HandleHTTP80(context.Background(), gs, HTTP80Config{
					DestIP:  pubIP,
					VIPMap:  vm,
					Scanner: scanner,
					DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
						c1, c2 := net.Pipe()
						go func() {
							defer c2.Close()
							_, _ = io.Copy(io.Discard, c2)
						}()
						return c1, nil
					},
				})
			}()
			raw := "POST /t HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n" + trailer + "\r\n"
			go func() { _, _ = gc.Write([]byte(raw)) }()
			_ = gc.SetReadDeadline(time.Now().Add(2 * time.Second))
			resp, err := http.ReadResponse(bufio.NewReader(gc), nil)
			if err != nil {
				t.Fatalf("read resp: %v", err)
			}
			_ = resp.Body.Close()
			_ = gc.Close()
			<-done
			if resp.StatusCode != 400 {
				t.Fatalf("trailer %s: status=%d, want 400", name, resp.StatusCode)
			}
		})
	}

	// 3. 100 Continue + 103 Early Hints + 200 OK loop + Expect stripped + canonical Content-Length + keep-alive.
	t.Run("1xx_loop_expect_strip_and_canonical_cl", func(t *testing.T) {
		gc, gs := net.Pipe()
		defer gc.Close()

		var seenExpect atomic.Bool
		var seenRawCL string
		var mu sync.Mutex

		done := make(chan struct{})
		go func() {
			defer close(done)
			HandleHTTP80(context.Background(), gs, HTTP80Config{
				DestIP:  pubIP,
				VIPMap:  vm,
				Scanner: scanner,
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					c1, c2 := net.Pipe()
					go func() {
						defer c2.Close()
						br := bufio.NewReader(c2)
						// Req 1: check Expect stripped & canonical Content-Length.
						req1, err := http.ReadRequest(br)
						if err != nil {
							return
						}
						if req1.Header.Get("Expect") != "" {
							seenExpect.Store(true)
						}
						mu.Lock()
						seenRawCL = req1.Header.Get("Content-Length")
						mu.Unlock()
						_, _ = io.ReadAll(req1.Body)
						_ = req1.Body.Close()
						_, _ = c2.Write([]byte("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\none"))

						// Req 2 on same keep-alive connection.
						req2, err := http.ReadRequest(br)
						if err != nil {
							return
						}
						_ = req2.Body.Close()
						_, _ = c2.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\ntwo"))
					}()
					return c1, nil
				},
			})
		}()

		br := bufio.NewReader(gc)
		req1 := "POST /first HTTP/1.1\r\nHost: example.com\r\nExpect: 100-continue\r\nContent-Length: 0004\r\n\r\nbody"
		if _, err := gc.Write([]byte(req1)); err != nil {
			t.Fatal(err)
		}
		resp100, err := http.ReadResponse(br, nil)
		if err != nil || resp100.StatusCode != 100 {
			t.Fatalf("resp100: err=%v resp=%+v", err, resp100)
		}
		_ = resp100.Body.Close()

		resp1, err := http.ReadResponse(br, nil)
		if err != nil || resp1.StatusCode != 200 {
			t.Fatalf("resp1: err=%v resp=%+v", err, resp1)
		}
		b1, _ := io.ReadAll(resp1.Body)
		_ = resp1.Body.Close()
		if string(b1) != "one" {
			t.Fatalf("resp1 body=%q, want one", string(b1))
		}

		req2 := "GET /second HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
		if _, err := gc.Write([]byte(req2)); err != nil {
			t.Fatal(err)
		}
		resp2, err := http.ReadResponse(br, nil)
		if err != nil || resp2.StatusCode != 200 {
			t.Fatalf("resp2: err=%v resp=%+v", err, resp2)
		}
		b2, _ := io.ReadAll(resp2.Body)
		_ = resp2.Body.Close()
		if string(b2) != "two" {
			t.Fatalf("resp2 body=%q, want two", string(b2))
		}
		<-done

		if seenExpect.Load() {
			t.Fatal("Expect header should have been stripped before upstream")
		}
		mu.Lock()
		gotCL := seenRawCL
		mu.Unlock()
		if gotCL != "4" {
			t.Fatalf("expected canonical Content-Length '4', got %q", gotCL)
		}
	})

	// 4. Sliding idle-activity deadline survives multi-chunk download exceeding single IOTimeout.
	t.Run("sliding_idle_deadline", func(t *testing.T) {
		gc, gs := net.Pipe()
		defer gc.Close()
		done := make(chan struct{})
		go func() {
			defer close(done)
			HandleHTTP80(context.Background(), gs, HTTP80Config{
				DestIP:    pubIP,
				VIPMap:    vm,
				Scanner:   scanner,
				IOTimeout: 90 * time.Millisecond,
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					c1, c2 := net.Pipe()
					go func() {
						defer c2.Close()
						req, err := http.ReadRequest(bufio.NewReader(c2))
						if err != nil {
							return
						}
						_ = req.Body.Close()
						_, _ = c2.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 16\r\nConnection: close\r\n\r\n"))
						for i := 0; i < 4; i++ {
							time.Sleep(40 * time.Millisecond)
							_, _ = c2.Write([]byte("abcd"))
						}
					}()
					return c1, nil
				},
			})
		}()

		if _, err := gc.Write([]byte("GET /big HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(gc), nil)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("sliding response: err=%v resp=%+v", err, resp)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		<-done
		if err != nil || string(body) != "abcdabcdabcdabcd" {
			t.Fatalf("sliding download failed: body=%q err=%v", string(body), err)
		}
	})
}

func TestDNSRegressionFixes(t *testing.T) {
	vm, err := NewVIPMap([]string{"github.com"})
	if err != nil {
		t.Fatalf("NewVIPMap: %v", err)
	}

	// 1. Primary upstream timeout fails over cleanly to secondary with a fresh deadline.
	var primaryCalled, secondaryCalled atomic.Bool
	rFailover := NewDNSResolver(vm, []string{"1.1.1.1:53", "8.8.8.8:53"}, func(ctx context.Context, req *dns.Msg, server string) (*dns.Msg, error) {
		if server == "1.1.1.1:53" {
			primaryCalled.Store(true)
			<-ctx.Done()
			return nil, ctx.Err()
		}
		secondaryCalled.Store(true)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		resp := new(dns.Msg)
		resp.SetReply(req)
		resp.Answer = []dns.RR{
			&dns.A{
				Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("93.184.216.34"),
			},
		}
		return resp, nil
	})
	rFailover.upstreamTimeout = 40 * time.Millisecond

	q := new(dns.Msg)
	q.SetQuestion("failover.example.com.", dns.TypeA)
	ans := rFailover.Resolve(context.Background(), q)
	if !primaryCalled.Load() || !secondaryCalled.Load() {
		t.Fatalf("expected both primary and secondary to be tried: primary=%v secondary=%v", primaryCalled.Load(), secondaryCalled.Load())
	}
	if ans.Rcode != dns.RcodeSuccess || len(ans.Answer) != 1 || ans.Answer[0].(*dns.A).A.String() != "93.184.216.34" {
		t.Fatalf("failover response failed: %+v", ans)
	}

	// 2. Truncated UDP reply whose TCP fallback fails MUST return an error from defaultDNSExchange.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp loopback: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	if tcpLn, lerr := net.Listen("tcp", pc.LocalAddr().String()); lerr == nil {
		t.Cleanup(func() { _ = tcpLn.Close() })
		go func() {
			for {
				c, aerr := tcpLn.Accept()
				if aerr != nil {
					return
				}
				_ = c.Close()
			}
		}()
	}
	go func() {
		buf := make([]byte, 1500)
		n, addr, rerr := pc.ReadFrom(buf)
		if rerr != nil {
			return
		}
		var req dns.Msg
		if req.Unpack(buf[:n]) != nil {
			return
		}
		rep := new(dns.Msg)
		rep.SetReply(&req)
		rep.Truncated = true
		wire, perr := rep.Pack()
		if perr == nil {
			_, _ = pc.WriteTo(wire, addr)
		}
	}()
	qTC := new(dns.Msg)
	qTC.SetQuestion("truncated.example.com.", dns.TypeA)
	ctxTC, cancelTC := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelTC()
	if gotResp, tcErr := defaultDNSExchange(ctxTC, qTC, pc.LocalAddr().String()); tcErr == nil {
		t.Fatalf("expected error when TCP fallback after truncated UDP fails, got resp=%+v", gotResp)
	}

	// 3. EDNS0 OPT RR attached on UDP replies when client sends EDNS0, and 512B cap without EDNS0.
	rMany := NewDNSResolver(vm, []string{"1.1.1.1"}, func(ctx context.Context, req *dns.Msg, server string) (*dns.Msg, error) {
		resp := new(dns.Msg)
		resp.SetReply(req)
		// 35 distinct public A records (> 512 bytes packed, < 1232 bytes packed).
		for i := 1; i <= 35; i++ {
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.IPv4(93, 184, 216, byte(i)),
			})
		}
		return resp, nil
	})
	qEDNS := new(dns.Msg)
	qEDNS.SetQuestion("many.example.com.", dns.TypeA)
	qEDNS.SetEdns0(1232, false)
	qEDNSWire, _ := qEDNS.Pack()
	rawEDNS, ok := rMany.HandleRawUDP(context.Background(), qEDNSWire)
	if !ok {
		t.Fatal("HandleRawUDP with EDNS0 failed")
	}
	var ednsReply dns.Msg
	if err := ednsReply.Unpack(rawEDNS); err != nil {
		t.Fatalf("unpack EDNS0 reply: %v", err)
	}
	if ednsReply.Truncated || ednsReply.IsEdns0() == nil || len(ednsReply.Answer) != 35 {
		t.Fatalf("expected untruncated EDNS0 reply with OPT RR and 35 answers, got tc=%v opt=%v ans=%d", ednsReply.Truncated, ednsReply.IsEdns0() != nil, len(ednsReply.Answer))
	}

	qNoEDNS := new(dns.Msg)
	qNoEDNS.SetQuestion("many.example.com.", dns.TypeA)
	qNoEDNSWire, _ := qNoEDNS.Pack()
	rawNoEDNS, ok := rMany.HandleRawUDP(context.Background(), qNoEDNSWire)
	if !ok {
		t.Fatal("HandleRawUDP without EDNS0 failed")
	}
	var noEDNSReply dns.Msg
	if err := noEDNSReply.Unpack(rawNoEDNS); err != nil {
		t.Fatalf("unpack non-EDNS0 reply: %v", err)
	}
	if !noEDNSReply.Truncated || noEDNSReply.IsEdns0() != nil || len(rawNoEDNS) > 512 {
		t.Fatalf("expected truncated <=512B reply without OPT RR, got tc=%v opt=%v len=%d", noEDNSReply.Truncated, noEDNSReply.IsEdns0() != nil, len(rawNoEDNS))
	}

	// 4. External CNAME targeting a configured MITM domain MUST be rejected with SERVFAIL;
	//    spoofed mismatched upstream Question MUST be rejected with SERVFAIL.
	rSec := NewDNSResolver(vm, []string{"1.1.1.1"}, func(ctx context.Context, req *dns.Msg, server string) (*dns.Msg, error) {
		resp := new(dns.Msg)
		resp.SetReply(req)
		switch strings.ToLower(req.Question[0].Name) {
		case "alias-to-mitm.example.com.":
			resp.Answer = []dns.RR{
				&dns.CNAME{Hdr: dns.RR_Header{Name: "alias-to-mitm.example.com.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: "github.com."},
				&dns.A{Hdr: dns.RR_Header{Name: "github.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("93.184.216.34")},
			}
		case "spoofed-q.example.com.":
			resp.Question[0].Name = "different.example.com."
			resp.Answer = []dns.RR{
				&dns.A{Hdr: dns.RR_Header{Name: "spoofed-q.example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("93.184.216.34")},
			}
		}
		return resp, nil
	})

	qMitmCNAME := new(dns.Msg)
	qMitmCNAME.SetQuestion("alias-to-mitm.example.com.", dns.TypeA)
	if r := rSec.Resolve(context.Background(), qMitmCNAME); r.Rcode != dns.RcodeServerFailure || len(r.Answer) != 0 {
		t.Fatalf("expected SERVFAIL for external CNAME into MITM domain, got rcode=%d ans=%d", r.Rcode, len(r.Answer))
	}

	qSpoof := new(dns.Msg)
	qSpoof.SetQuestion("spoofed-q.example.com.", dns.TypeA)
	if r := rSec.Resolve(context.Background(), qSpoof); r.Rcode != dns.RcodeServerFailure || len(r.Answer) != 0 {
		t.Fatalf("expected SERVFAIL for mismatched upstream Question, got rcode=%d ans=%d", r.Rcode, len(r.Answer))
	}

	// 5. Local MITM VIP lookup is NOT starved when all 64 upstream inflight slots are full.
	started := make(chan struct{}, DNSMaxInFlight)
	release := make(chan struct{})
	rStarve := NewDNSResolver(vm, []string{"1.1.1.1"}, func(ctx context.Context, req *dns.Msg, server string) (*dns.Msg, error) {
		started <- struct{}{}
		<-release
		rep := new(dns.Msg)
		rep.SetReply(req)
		return rep, nil
	})
	var wg sync.WaitGroup
	for i := 0; i < DNSMaxInFlight; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			qs := new(dns.Msg)
			qs.SetQuestion("slow.example.com.", dns.TypeA)
			_ = rStarve.Resolve(context.Background(), qs)
		}()
	}
	for i := 0; i < DNSMaxInFlight; i++ {
		<-started
	}

	qVIP := new(dns.Msg)
	qVIP.SetQuestion("github.com.", dns.TypeA)
	rVIP := rStarve.Resolve(context.Background(), qVIP)
	if rVIP.Rcode != dns.RcodeSuccess || len(rVIP.Answer) != 1 || rVIP.Answer[0].(*dns.A).A.String() != "198.18.0.1" {
		t.Fatalf("local MITM VIP starved during upstream saturation: %+v", rVIP)
	}
	close(release)
	wg.Wait()

	// 6. normalizeUpstreamServer rejects hostnames, zones, and invalid ports.
	for _, bad := range []string{"dns.google:53", "example.com", "fe80::1%eth0", "[fe80::1%eth0]:53", "1.1.1.1:0", "1.1.1.1:70000", "1.1.1.1:dns", ""} {
		if got, ok := normalizeUpstreamServer(bad); ok {
			t.Fatalf("expected normalizeUpstreamServer(%q) to reject, got %q", bad, got)
		}
	}
	for raw, want := range map[string]string{
		"1.1.1.1":                   "1.1.1.1:53",
		"1.1.1.1:5353":              "1.1.1.1:5353",
		"[2606:4700:4700::1111]:53": "[2606:4700:4700::1111]:53",
	} {
		got, ok := normalizeUpstreamServer(raw)
		if !ok || got != want {
			t.Fatalf("normalizeUpstreamServer(%q) = (%q, %v), want (%q, true)", raw, got, ok, want)
		}
	}
}

func TestUplinkHandshakeAndAuditAndSNIRegressionFixes(t *testing.T) {
	brokerPub, brokerPriv := genTestKeypair(t)
	workerPub, workerPriv := genTestKeypair(t)

	// 1. BrokerUplinkHandshake rejects hello.Gen == 0.
	w1, b1 := net.Pipe()
	done1 := make(chan struct{})
	go func() {
		defer close(done1)
		_ = WorkerUplinkHandshake(w1, testWSID, 0, brokerPub, workerPriv)
		_ = w1.Close()
	}()
	if _, err := BrokerUplinkHandshake(b1, testWSID, workerPub, brokerPriv); err == nil {
		t.Fatal("expected BrokerUplinkHandshake to reject gen == 0")
	}
	_ = b1.Close()
	<-done1

	// 2. BrokerUplinkHandshake rejects non-canonical base64 with embedded newline.
	w2, b2 := net.Pipe()
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		rawNonce := make([]byte, uplinkNonceBytes)
		b64 := base64.StdEncoding.EncodeToString(rawNonce)
		badHello := uplinkWorkerHello{
			ProtoVersion: UplinkProtoVersion,
			WSID:         testWSID,
			Gen:          1,
			NonceW:       b64[:10] + "\n" + b64[10:],
		}
		_ = writeUplinkJSON2(w2, badHello)
		_ = w2.Close()
	}()
	if _, err := BrokerUplinkHandshake(b2, testWSID, workerPub, brokerPriv); err == nil {
		t.Fatal("expected BrokerUplinkHandshake to reject base64 with embedded newline")
	}
	_ = b2.Close()
	<-done2

	// 3. SendAuditEvent queue-full preserves prior suppressed count and does not burn rate tokens.
	hub := NewUplinkHub(testWSID, brokerPub, workerPriv)
	bSess, _ := connectTestBrokerToHub(t, hub, testWSID, workerPub, brokerPriv)
	t.Cleanup(func() {
		hub.Detach()
		_ = bSess.Close()
	})
	hub.auditMu.Lock()
	hub.auditRunning = true // hold worker so queue stays full
	hub.auditQueue = make([]AuditEventHeader, 32)
	hub.auditBuckets["test_ev"] = &auditBucket{
		windowStart: time.Now(),
		sent:        2,
		suppressed:  4,
	}
	hub.auditMu.Unlock()

	hub.SendAuditEvent(AuditEventHeader{Event: "test_ev"})

	hub.auditMu.Lock()
	b := hub.auditBuckets["test_ev"]
	gotSent := b.sent
	gotSup := b.suppressed
	hub.auditQueue = nil
	hub.auditRunning = false
	hub.auditMu.Unlock()
	if gotSent != 2 || gotSup != 5 {
		t.Fatalf("expected sent=2 suppressed=5 on full queue, got sent=%d suppressed=%d", gotSent, gotSup)
	}

	// 4. TLS SNI rejects SSLv3 (0x0300), invalid version (0x0304), and unknown name_type != 0.
	sslv3 := buildSimpleClientHello("example.com")
	sslv3[2] = 0x00
	if _, _, err := PeekClientHelloSNI(bytes.NewReader(sslv3), time.Second, nil); !errors.Is(err, ErrMalformedClientHello) {
		t.Fatalf("expected ErrMalformedClientHello for SSLv3, got %v", err)
	}

	badVer := buildSimpleClientHello("example.com")
	badVer[2] = 0x04
	if _, _, err := PeekClientHelloSNI(bytes.NewReader(badVer), time.Second, nil); !errors.Is(err, ErrMalformedClientHello) {
		t.Fatalf("expected ErrMalformedClientHello for 0x0304, got %v", err)
	}

	unknownNameType := wrapTLSHandshake(tlsHandshakeClientHello, buildTestClientHelloBody(buildSNIExtension(
		struct {
			typ  byte
			name string
		}{1, "weird"},
		struct {
			typ  byte
			name string
		}{0, "example.com"},
	)))
	if _, _, err := PeekClientHelloSNI(bytes.NewReader(unknownNameType), time.Second, nil); !errors.Is(err, ErrInvalidSNI) {
		t.Fatalf("expected ErrInvalidSNI for unknown name_type != 0, got %v", err)
	}
}

type rstSniffConn struct {
	net.Conn
	mu       sync.Mutex
	buf      []byte
	rstCount atomic.Int32
}

func (c *rstSniffConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.mu.Lock()
		c.buf = append(c.buf, p[:n]...)
		for len(c.buf) >= 4 {
			frameLen := int(binary.BigEndian.Uint32(c.buf[:4]))
			if frameLen <= 0 || len(c.buf) < 4+frameLen {
				break
			}
			pkt := c.buf[4 : 4+frameLen]
			if len(pkt) >= 20 && pkt[0]>>4 == 4 {
				ihl := int(pkt[0]&0x0f) * 4
				if ihl >= 20 && len(pkt) >= ihl+20 && pkt[9] == ipProtoTCP {
					tcpHdr := header.TCP(pkt[ihl:])
					if tcpHdr.Flags().Contains(header.TCPFlagRst) && tcpHdr.SourcePort() == 443 {
						c.rstCount.Add(1)
					}
				}
			}
			c.buf = c.buf[4+frameLen:]
		}
		c.mu.Unlock()
	}
	return n, err
}

func TestCutNetworkBrokerOnlyFlushesTCPRST(t *testing.T) {
	brokerPub, brokerPriv := genTestKeypair(t)
	workerPub, workerPriv := genTestKeypair(t)

	hub := NewUplinkHub(testWSID, brokerPub, workerPriv)
	bSess, _ := connectTestBrokerToHub(t, hub, testWSID, workerPub, brokerPriv)

	holdRelease := make(chan struct{})
	t.Cleanup(func() { close(holdRelease) })

	go func() {
		for {
			st, err := bSess.AcceptStream()
			if err != nil {
				return
			}
			go func(stream net.Conn) {
				defer stream.Close()
				stType, _, err := ReadStreamPreamble(stream)
				if err != nil || stType != StreamTypeMITMTLS {
					return
				}
				if _, _, err := PeekClientHelloSNI(stream, 2*time.Second, stream.SetReadDeadline); err != nil {
					return
				}
				_, _ = stream.Write([]byte("HELD"))
				select {
				case <-holdRelease:
				case <-bSess.CloseChan():
				}
			}(st)
		}
	}()

	hostStack, err := NewStack(StackConfig{
		WSID:        testWSID,
		MITMDomains: []string{"hold.example.org"},
		Uplink:      hub,
	})
	if err != nil {
		t.Fatalf("NewStack: %v", err)
	}
	t.Cleanup(func() {
		hostStack.CutNetwork()
		tcpip.ReleaseDanglingEndpoints()
	})

	l3Guest, l3HostRaw := net.Pipe()
	sniffer := &rstSniffConn{Conn: l3HostRaw}
	serveErrCh := make(chan error, 1)
	go func() {
		serveErrCh <- hostStack.ServeL3Conn(context.Background(), sniffer)
	}()

	guest := newTestGuestStack(t, l3Guest)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// Establish a single broker-only MITM flow (zero passthrough flows).
	mitmConn, err := guest.dialTCP(ctx, "198.18.0.1", 443)
	if err != nil {
		t.Fatalf("dial MITM VIP 443: %v", err)
	}
	defer mitmConn.Close()

	if _, err := mitmConn.Write(buildSimpleClientHello("hold.example.org")); err != nil {
		t.Fatalf("write ClientHello: %v", err)
	}
	banner := make([]byte, 4)
	_ = mitmConn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(mitmConn, banner); err != nil || string(banner) != "HELD" {
		t.Fatalf("read HELD banner: got=%q err=%v", string(banner), err)
	}

	// CutNetwork must abort the broker-only endpoint and flush its TCP RST
	// over l3.sock before closing l3.sock.
	hostStack.CutNetwork()

	if gotRSTs := sniffer.rstCount.Load(); gotRSTs == 0 {
		t.Fatalf("expected at least 1 TCP RST frame flushed over l3.sock for broker-only CutNetwork, got 0")
	}

	_ = mitmConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	var tmp [16]byte
	if _, err := mitmConn.Read(tmp[:]); err == nil {
		t.Fatal("expected guest MITM socket Read to fail immediately after CutNetwork RST")
	}

	select {
	case err := <-serveErrCh:
		if !errors.Is(err, ErrNetworkCut) {
			t.Fatalf("ServeL3Conn err = %v, want ErrNetworkCut", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ServeL3Conn did not return after CutNetwork")
	}
}

func TestCutNetworkConcurrentCallsAndDetachCount(t *testing.T) {
	// Part 1: Verify Detach() returns the exact count of aborted broker endpoints.
	t.Run("detach_returns_aborted_count", func(t *testing.T) {
		brokerPub, brokerPriv := genTestKeypair(t)
		workerPub, workerPriv := genTestKeypair(t)

		hub := NewUplinkHub(testWSID, brokerPub, workerPriv)
		bSess, _ := connectTestBrokerToHub(t, hub, testWSID, workerPub, brokerPriv)
		holdRelease := make(chan struct{})
		t.Cleanup(func() { close(holdRelease) })

		go func() {
			for {
				st, err := bSess.AcceptStream()
				if err != nil {
					return
				}
				go func(stream net.Conn) {
					defer stream.Close()
					if stType, _, err := ReadStreamPreamble(stream); err != nil || stType != StreamTypeMITMTLS {
						return
					}
					if _, _, err := PeekClientHelloSNI(stream, 2*time.Second, stream.SetReadDeadline); err != nil {
						return
					}
					_, _ = stream.Write([]byte("OK"))
					select {
					case <-holdRelease:
					case <-bSess.CloseChan():
					}
				}(st)
			}
		}()

		hostStack, err := NewStack(StackConfig{
			WSID:        testWSID,
			MITMDomains: []string{"hold.example.org"},
			Uplink:      hub,
		})
		if err != nil {
			t.Fatalf("NewStack: %v", err)
		}
		t.Cleanup(func() {
			hostStack.CutNetwork()
			tcpip.ReleaseDanglingEndpoints()
		})

		l3Guest, l3Host := net.Pipe()
		go func() { _ = hostStack.ServeL3Conn(context.Background(), l3Host) }()
		guest := newTestGuestStack(t, l3Guest)

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()

		var conns []*gonet.TCPConn
		for i := 0; i < 2; i++ {
			c, err := guest.dialTCP(ctx, "198.18.0.1", 443)
			if err != nil {
				t.Fatalf("dial #%d: %v", i, err)
			}
			conns = append(conns, c)
			_, _ = c.Write(buildSimpleClientHello("hold.example.org"))
			okBuf := make([]byte, 2)
			_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
			if _, err := io.ReadFull(c, okBuf); err != nil {
				t.Fatalf("read OK #%d: %v", i, err)
			}
		}
		defer func() {
			for _, c := range conns {
				_ = c.Close()
			}
		}()

		if got := hostStack.Detach(); got != 2 {
			t.Fatalf("first Detach() = %d, want 2", got)
		}
		if got := hostStack.Detach(); got != 0 {
			t.Fatalf("second Detach() = %d, want 0", got)
		}
	})

	// Part 2: Concurrent CutNetwork() calls with active broker + passthrough
	// flows and concurrent incoming SYNs must serialize cleanly under -race.
	t.Run("concurrent_cut_network_race", func(t *testing.T) {
		brokerPub, brokerPriv := genTestKeypair(t)
		workerPub, workerPriv := genTestKeypair(t)

		hub := NewUplinkHub(testWSID, brokerPub, workerPriv)
		bSess, _ := connectTestBrokerToHub(t, hub, testWSID, workerPub, brokerPriv)
		holdRelease := make(chan struct{})
		t.Cleanup(func() { close(holdRelease) })

		go func() {
			for {
				st, err := bSess.AcceptStream()
				if err != nil {
					return
				}
				go func(stream net.Conn) {
					defer stream.Close()
					if stType, _, err := ReadStreamPreamble(stream); err != nil || stType != StreamTypeMITMTLS {
						return
					}
					if _, _, err := PeekClientHelloSNI(stream, 2*time.Second, stream.SetReadDeadline); err != nil {
						return
					}
					_, _ = stream.Write([]byte("OK"))
					select {
					case <-holdRelease:
					case <-bSess.CloseChan():
					}
				}(st)
			}
		}()

		mockDial := func(ctx context.Context, _, _ string) (net.Conn, error) {
			c1, c2 := net.Pipe()
			go func() {
				defer c2.Close()
				if _, _, err := PeekClientHelloSNI(c2, 2*time.Second, c2.SetReadDeadline); err != nil {
					return
				}
				_, _ = c2.Write([]byte("OK"))
				select {
				case <-holdRelease:
				case <-ctx.Done():
				}
			}()
			return c1, nil
		}

		hostStack, err := NewStack(StackConfig{
			WSID:        testWSID,
			MITMDomains: []string{"hold.example.org"},
			Uplink:      hub,
			DialContext: mockDial,
		})
		if err != nil {
			t.Fatalf("NewStack: %v", err)
		}
		t.Cleanup(func() {
			hostStack.CutNetwork()
			tcpip.ReleaseDanglingEndpoints()
		})

		l3Guest, l3Host := net.Pipe()
		serveErrCh := make(chan error, 1)
		go func() {
			serveErrCh <- hostStack.ServeL3Conn(context.Background(), l3Host)
		}()
		guest := newTestGuestStack(t, l3Guest)

		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()

		// Open active broker MITM flow and active passthrough flow.
		mitmConn, err := guest.dialTCP(ctx, "198.18.0.1", 443)
		if err != nil {
			t.Fatalf("dial MITM: %v", err)
		}
		defer mitmConn.Close()
		_, _ = mitmConn.Write(buildSimpleClientHello("hold.example.org"))
		okBuf := make([]byte, 2)
		_ = mitmConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.ReadFull(mitmConn, okBuf); err != nil {
			t.Fatalf("read MITM OK: %v", err)
		}

		pubConn, err := guest.dialTCP(ctx, "93.184.216.34", 443)
		if err != nil {
			t.Fatalf("dial public 443: %v", err)
		}
		defer pubConn.Close()
		_, _ = pubConn.Write(buildSimpleClientHello("example.com"))
		_ = pubConn.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.ReadFull(pubConn, okBuf); err != nil {
			t.Fatalf("read public OK: %v", err)
		}

		// Spawn concurrent new-connection attempts racing with CutNetwork().
		dialStop := make(chan struct{})
		var dialWG sync.WaitGroup
		for i := 0; i < 4; i++ {
			dialWG.Add(1)
			go func() {
				defer dialWG.Done()
				for {
					select {
					case <-dialStop:
						return
					default:
						dctx, dcancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
						c, derr := guest.dialTCP(dctx, "93.184.216.34", 443)
						dcancel()
						if derr == nil && c != nil {
							_ = c.Close()
						}
					}
				}
			}()
		}

		// Launch 8 concurrent CutNetwork() callers simultaneously.
		const callers = 8
		barrier := make(chan struct{})
		var cutWG sync.WaitGroup
		cutWG.Add(callers)
		for i := 0; i < callers; i++ {
			go func() {
				defer cutWG.Done()
				<-barrier
				hostStack.CutNetwork()
			}()
		}
		close(barrier)
		cutWG.Wait()

		close(dialStop)
		dialWG.Wait()

		if !hostStack.IsNetworkCut() {
			t.Fatal("expected IsNetworkCut() == true after concurrent CutNetwork()")
		}
		select {
		case err := <-serveErrCh:
			if !errors.Is(err, ErrNetworkCut) {
				t.Fatalf("ServeL3Conn err = %v, want ErrNetworkCut", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("ServeL3Conn did not exit after concurrent CutNetwork()")
		}
	})
}
