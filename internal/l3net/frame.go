package l3net

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
)

const (
	// SignRPCPort is the virtual TCP port for guest commit-signing RPCs on 10.0.2.4.
	SignRPCPort uint16 = 18081

	// MaxL3FrameBytes is the maximum valid L3 IP packet length in a 4-byte length-prefixed frame.
	MaxL3FrameBytes = 65535

	ipProtoICMP byte = 1
	ipProtoTCP  byte = 6
	ipProtoUDP  byte = 17
)

var (
	// GuestIPv4 is the fixed IPv4 address assigned to guest eth0 in NetModeLink.
	GuestIPv4 = netip.MustParseAddr("10.0.2.15")

	// DNSIPv4 is the virtual host netstack DNS resolver IPv4 address.
	DNSIPv4 = netip.MustParseAddr("10.0.2.3")

	// SignRPCIPv4 is the virtual host netstack commit-signing RPC IPv4 address.
	SignRPCIPv4 = netip.MustParseAddr("10.0.2.4")

	// ErrInvalidL3FrameLength indicates a fatal 0 or >65535 length prefix on l3.sock.
	ErrInvalidL3FrameLength = errors.New("l3net: invalid L3 frame length")

	guestSubnetBroadcastIPv4 = netip.MustParseAddr("10.0.2.255")
	globalBroadcastIPv4      = netip.MustParseAddr("255.255.255.255")
)

// ReadL3Frame reads a 4-byte big-endian length-prefixed L3 IP packet frame.
// A frame length of 0 or >65535 returns ErrInvalidL3FrameLength without
// allocating, signaling a fatal stream desynchronization on l3.sock.
func ReadL3Frame(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > MaxL3FrameBytes {
		return nil, fmt.Errorf("%w: %d", ErrInvalidL3FrameLength, n)
	}
	pkt := make([]byte, n)
	if _, err := io.ReadFull(r, pkt); err != nil {
		return nil, err
	}
	return pkt, nil
}

// WriteL3Frame writes a 4-byte big-endian length-prefixed L3 IP packet frame.
func WriteL3Frame(w io.Writer, pkt []byte) error {
	if len(pkt) == 0 || len(pkt) > MaxL3FrameBytes {
		return fmt.Errorf("%w: %d", ErrInvalidL3FrameLength, len(pkt))
	}
	var stackBuf [2048]byte
	var frame []byte
	if 4+len(pkt) <= len(stackBuf) {
		frame = stackBuf[:4+len(pkt)]
	} else {
		frame = make([]byte, 4+len(pkt))
	}
	binary.BigEndian.PutUint32(frame[:4], uint32(len(pkt)))
	copy(frame[4:], pkt)
	return writeFull(w, frame)
}

// ValidateInboundIPv4 validates a raw packet received from guest eth0 over
// l3.sock before injecting it into the host netstack. Invalid packets return
// false and MUST be silently dropped without closing l3.sock.
func ValidateInboundIPv4(pkt []byte) bool {
	if len(pkt) < 20 {
		return false
	}
	if pkt[0]>>4 != 4 {
		return false
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || ihl > len(pkt) {
		return false
	}
	totalLen := int(binary.BigEndian.Uint16(pkt[2:4]))
	if totalLen < ihl || totalLen > len(pkt) {
		return false
	}

	var src4, dst4 [4]byte
	copy(src4[:], pkt[12:16])
	copy(dst4[:], pkt[16:20])
	srcIP := netip.AddrFrom4(src4)
	dstIP := netip.AddrFrom4(dst4)

	if srcIP != GuestIPv4 {
		return false
	}
	if dstIP == GuestIPv4 ||
		dstIP.IsLoopback() ||
		dstIP.IsUnspecified() ||
		dst4[0] == 0 ||
		dstIP.IsMulticast() ||
		dstIP == guestSubnetBroadcastIPv4 ||
		dstIP == globalBroadcastIPv4 {
		return false
	}

	switch pkt[9] {
	case ipProtoICMP, ipProtoTCP, ipProtoUDP:
		return true
	default:
		return false
	}
}

// BuildICMPPortUnreachable synthesizes an RFC 792 / RFC 1812 ICMPv4
// Destination Unreachable, Port Unreachable (Type 3, Code 3) IPv4 packet in
// response to an inbound UDP packet. It returns (nil, false) for non-IPv4,
// non-UDP, malformed headers, non-first IP fragments (fragOffset > 0), packets
// with fewer than 8 bytes of UDP payload, or multicast/broadcast/unspecified
// addresses.
func BuildICMPPortUnreachable(origPkt []byte) ([]byte, bool) {
	if len(origPkt) < 20 {
		return nil, false
	}
	if origPkt[0]>>4 != 4 {
		return nil, false
	}
	origIHL := int(origPkt[0]&0x0f) * 4
	if origIHL < 20 || origIHL > len(origPkt) {
		return nil, false
	}
	origTotalLen := int(binary.BigEndian.Uint16(origPkt[2:4]))
	if origTotalLen < origIHL || origTotalLen > len(origPkt) {
		return nil, false
	}
	if origPkt[9] != ipProtoUDP {
		return nil, false
	}

	// RFC 792 / RFC 1812: never send ICMP error for non-first fragments.
	fragOffset := binary.BigEndian.Uint16(origPkt[6:8]) & 0x1fff
	if fragOffset > 0 {
		return nil, false
	}

	// Must have at least 8 bytes of UDP header/payload to quote.
	if origTotalLen-origIHL < 8 {
		return nil, false
	}

	var src4, dst4 [4]byte
	copy(src4[:], origPkt[12:16])
	copy(dst4[:], origPkt[16:20])
	origSrc := netip.AddrFrom4(src4)
	origDst := netip.AddrFrom4(dst4)

	if origSrc.IsUnspecified() || src4[0] == 0 || origSrc.IsMulticast() ||
		origSrc == guestSubnetBroadcastIPv4 || origSrc == globalBroadcastIPv4 {
		return nil, false
	}
	if origDst.IsUnspecified() || dst4[0] == 0 || origDst.IsMulticast() ||
		origDst == guestSubnetBroadcastIPv4 || origDst == globalBroadcastIPv4 {
		return nil, false
	}

	quoteLen := origIHL + 8
	totalLen := 20 + 8 + quoteLen
	out := make([]byte, totalLen)

	// Outer IPv4 header (20 bytes).
	out[0] = 0x45 // Version=4, IHL=5
	out[1] = 0    // TOS
	binary.BigEndian.PutUint16(out[2:4], uint16(totalLen))
	binary.BigEndian.PutUint16(out[4:6], 0) // Identification
	binary.BigEndian.PutUint16(out[6:8], 0) // Flags / Fragment Offset
	out[8] = 64                             // TTL
	out[9] = ipProtoICMP                    // Protocol = ICMPv4
	// Checksum computed below.
	copy(out[12:16], dst4[:]) // Source = original destination
	copy(out[16:20], src4[:]) // Destination = original source

	// ICMPv4 header (8 bytes): Type=3 (Dest Unreachable), Code=3 (Port Unreachable).
	out[20] = 3
	out[21] = 3
	// out[22:24] = checksum, out[24:28] = unused 0.

	// Quoted original IPv4 header + first 8 bytes of UDP datagram.
	copy(out[28:], origPkt[:quoteLen])

	// ICMPv4 checksum over ICMP header + quoted payload.
	icmpSum := internetChecksum(out[20:])
	binary.BigEndian.PutUint16(out[22:24], icmpSum)

	// IPv4 header checksum.
	ipSum := internetChecksum(out[:20])
	binary.BigEndian.PutUint16(out[10:12], ipSum)

	return out, true
}

// buildIPv4UDPPacket constructs a valid IPv4 + UDP packet with computed IPv4
// and UDP checksums.
func buildIPv4UDPPacket(srcIP, dstIP netip.Addr, srcPort, dstPort uint16, payload []byte) ([]byte, error) {
	srcIP = srcIP.Unmap()
	dstIP = dstIP.Unmap()
	if !srcIP.Is4() || !dstIP.Is4() {
		return nil, errors.New("l3net: buildIPv4UDPPacket requires IPv4 addresses")
	}
	udpLen := 8 + len(payload)
	totalLen := 20 + udpLen
	if totalLen > MaxL3FrameBytes {
		return nil, fmt.Errorf("%w: UDP packet %d > %d", ErrInvalidL3FrameLength, totalLen, MaxL3FrameBytes)
	}

	out := make([]byte, totalLen)
	src4 := srcIP.As4()
	dst4 := dstIP.As4()

	// IPv4 header.
	out[0] = 0x45
	out[1] = 0
	binary.BigEndian.PutUint16(out[2:4], uint16(totalLen))
	binary.BigEndian.PutUint16(out[4:6], 0)
	binary.BigEndian.PutUint16(out[6:8], 0)
	out[8] = 64
	out[9] = ipProtoUDP
	copy(out[12:16], src4[:])
	copy(out[16:20], dst4[:])
	binary.BigEndian.PutUint16(out[10:12], internetChecksum(out[:20]))

	// UDP header.
	binary.BigEndian.PutUint16(out[20:22], srcPort)
	binary.BigEndian.PutUint16(out[22:24], dstPort)
	binary.BigEndian.PutUint16(out[24:26], uint16(udpLen))
	copy(out[28:], payload)

	// UDP checksum (IPv4 pseudo-header + UDP header + payload).
	csum := ipv4UDPChecksum(src4, dst4, out[20:])
	if csum == 0 {
		csum = 0xffff // RFC 768: zero checksum is transmitted as 0xffff.
	}
	binary.BigEndian.PutUint16(out[26:28], csum)

	return out, nil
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

func ipv4UDPChecksum(src4, dst4 [4]byte, udpSeg []byte) uint16 {
	var pseudo [12]byte
	copy(pseudo[0:4], src4[:])
	copy(pseudo[4:8], dst4[:])
	pseudo[8] = 0
	pseudo[9] = ipProtoUDP
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(udpSeg)))

	var sum uint32
	for i := 0; i < 12; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(pseudo[i : i+2]))
	}
	for i := 0; i+1 < len(udpSeg); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(udpSeg[i : i+2]))
	}
	if len(udpSeg)%2 == 1 {
		sum += uint32(udpSeg[len(udpSeg)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
