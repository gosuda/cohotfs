package l3net

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gosuda/cohotfs/internal/policy"
)

func FuzzPeekClientHelloSNI(f *testing.F) {
	// Valid single-record and multi-record ClientHellos.
	f.Add(buildSimpleClientHello("github.com"))
	f.Add(buildSimpleClientHello("Api.Anthropic.COM", 2, 2, 13, 19, 100))

	// Adversarial / malformed TLS seeds.
	f.Add([]byte{0x16, 0x03, 0x01, 0x00, 0x00})
	f.Add([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	f.Add(buildSimpleClientHello("93.184.216.34"))
	f.Add(buildSimpleClientHello("github.com."))
	f.Add(buildSimpleClientHello(""))
	f.Add(wrapTLSHandshake(0x02, buildTestClientHelloBody(nil)))

	ext := buildSNIExtension(struct {
		typ  byte
		name string
	}{0, "example.com"})
	f.Add(wrapTLSHandshake(tlsHandshakeClientHello, buildTestClientHelloBody(append(ext, ext...))))

	f.Fuzz(func(t *testing.T, data []byte) {
		sni, raw, err := PeekClientHelloSNI(bytes.NewReader(data), time.Second, nil)
		if err != nil {
			return
		}
		if len(raw) == 0 || len(raw) > MaxClientHelloBytes {
			t.Fatalf("invalid raw byte count %d", len(raw))
		}
		if !bytes.HasPrefix(data, raw) {
			t.Fatal("returned raw bytes are not an exact prefix of input")
		}
		if sni == "" || sni != strings.ToLower(sni) {
			t.Fatalf("SNI not normalized lowercase: %q", sni)
		}
		if strings.HasPrefix(sni, ".") || strings.HasSuffix(sni, ".") {
			t.Fatalf("SNI has leading/trailing dot: %q", sni)
		}
		if _, err := policy.NormalizeHostKey(sni); err != nil {
			t.Fatalf("SNI %q failed NormalizeHostKey: %v", sni, err)
		}
	})
}

func FuzzValidateInboundIPv4(f *testing.F) {
	f.Add(makeTestIPv4Packet("10.0.2.15", "93.184.216.34", ipProtoTCP, make([]byte, 20), nil, 0))
	f.Add(makeTestUDPPacket("10.0.2.15", "10.0.2.3", 40000, 53, []byte("dns-query"), nil, 0))
	f.Add(makeTestUDPPacket("10.0.2.15", "93.184.216.34", 40001, 443, []byte("quic-data"), []byte{1, 1, 1, 0}, 0))
	f.Add(makeTestIPv4Packet("10.0.2.15", "127.0.0.1", ipProtoTCP, make([]byte, 20), nil, 0))
	f.Add(makeTestIPv4Packet("10.0.2.14", "93.184.216.34", ipProtoTCP, make([]byte, 20), nil, 0))
	f.Add(makeTestIPv4Packet("10.0.2.15", "10.0.2.255", ipProtoUDP, make([]byte, 8), nil, 0))
	f.Add([]byte{0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	f.Add([]byte{0x45, 0x00})

	f.Fuzz(func(t *testing.T, pkt []byte) {
		if ValidateInboundIPv4(pkt) {
			if len(pkt) < 20 {
				t.Fatalf("accepted runt packet len=%d", len(pkt))
			}
			if pkt[0]>>4 != 4 {
				t.Fatalf("accepted non-IPv4 version=%d", pkt[0]>>4)
			}
			ihl := int(pkt[0]&0x0f) * 4
			totalLen := int(binary.BigEndian.Uint16(pkt[2:4]))
			if ihl < 20 || totalLen < ihl || totalLen > len(pkt) {
				t.Fatalf("accepted bad header lengths ihl=%d total=%d len=%d", ihl, totalLen, len(pkt))
			}
			var src4, dst4 [4]byte
			copy(src4[:], pkt[12:16])
			copy(dst4[:], pkt[16:20])
			srcIP := netip.AddrFrom4(src4)
			dstIP := netip.AddrFrom4(dst4)
			if srcIP != GuestIPv4 {
				t.Fatalf("accepted spoofed srcIP=%v", srcIP)
			}
			if dstIP == GuestIPv4 || dstIP.IsLoopback() || dstIP.IsMulticast() || dstIP.IsUnspecified() {
				t.Fatalf("accepted disallowed dstIP=%v", dstIP)
			}
			if pkt[9] != ipProtoICMP && pkt[9] != ipProtoTCP && pkt[9] != ipProtoUDP {
				t.Fatalf("accepted disallowed proto=%d", pkt[9])
			}
		}

		// Also exercise BuildICMPPortUnreachable on arbitrary bytes for panic/checksum safety.
		if icmpOut, ok := BuildICMPPortUnreachable(pkt); ok {
			if len(icmpOut) < 56 {
				t.Fatalf("ICMP output too short: %d", len(icmpOut))
			}
			if icmpOut[20] != 3 || icmpOut[21] != 3 {
				t.Fatalf("expected Type 3 Code 3, got %d/%d", icmpOut[20], icmpOut[21])
			}
			if internetChecksum(icmpOut[:20]) != 0 {
				t.Fatal("invalid IPv4 checksum in synthesized ICMP packet")
			}
			if internetChecksum(icmpOut[20:]) != 0 {
				t.Fatal("invalid ICMP checksum in synthesized ICMP packet")
			}
		}
	})
}
