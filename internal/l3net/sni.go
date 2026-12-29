package l3net

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/gosuda/cohotfs/internal/policy"
)

const (
	// MaxClientHelloBytes is the maximum raw bytes read while reassembling
	// multi-record TLS ClientHello messages (16 KiB).
	MaxClientHelloBytes = 16 << 10

	// DefaultSNITimeout is the default read deadline for PeekClientHelloSNI.
	DefaultSNITimeout = 5 * time.Second

	tlsRecordTypeHandshake byte   = 0x16
	tlsHandshakeClientHello byte  = 0x01
	tlsExtServerName       uint16 = 0x0000
	tlsNameTypeHostName    byte   = 0x00
)

var (
	// ErrNotTLSHandshake indicates the first or subsequent record is not TLS Handshake (0x16).
	ErrNotTLSHandshake = errors.New("l3net: expected TLS handshake record (0x16)")

	// ErrEmptyTLSRecord indicates a zero-length TLS record fragment.
	ErrEmptyTLSRecord = errors.New("l3net: empty TLS record fragment")

	// ErrClientHelloTooLarge indicates raw ClientHello bytes exceeded MaxClientHelloBytes.
	ErrClientHelloTooLarge = errors.New("l3net: ClientHello exceeds 16 KiB limit")

	// ErrNotClientHello indicates the TLS handshake message type is not ClientHello (0x01).
	ErrNotClientHello = errors.New("l3net: expected TLS ClientHello (0x01)")

	// ErrMalformedClientHello indicates truncated or structurally invalid ClientHello framing.
	ErrMalformedClientHello = errors.New("l3net: malformed TLS ClientHello")

	// ErrMissingSNI indicates the ClientHello contained no valid server_name host_name.
	ErrMissingSNI = errors.New("l3net: ClientHello missing SNI")

	// ErrDuplicateSNIExtension indicates more than one server_name (0x0000) extension.
	ErrDuplicateSNIExtension = errors.New("l3net: duplicate server_name extension")

	// ErrDuplicateSNIHostName indicates more than one host_name (name_type=0) entry.
	ErrDuplicateSNIHostName = errors.New("l3net: duplicate SNI host_name entry")

	// ErrInvalidSNI indicates an invalid SNI (empty, IP literal, trailing dot, or bad hostname).
	ErrInvalidSNI = errors.New("l3net: invalid SNI hostname")
)

// PeekClientHelloSNI reads and reassembles consecutive TLS handshake records
// (content type 0x16) from r up to MaxClientHelloBytes (16 KiB) within timeout,
// strictly parses the ClientHello SNI extension, and returns the lowercase
// normalized SNI together with the exact raw bytes read from r for replay.
func PeekClientHelloSNI(r io.Reader, timeout time.Duration, setReadDeadline func(time.Time) error) (string, []byte, error) {
	if timeout <= 0 {
		timeout = DefaultSNITimeout
	}
	if setReadDeadline != nil {
		if err := setReadDeadline(time.Now().Add(timeout)); err != nil {
			return "", nil, fmt.Errorf("l3net: set SNI read deadline: %w", err)
		}
		defer func() { _ = setReadDeadline(time.Time{}) }()
	}

	rawBuf := make([]byte, 0, 1024)
	hsBuf := make([]byte, 0, 1024)
	var hsLen int
	haveHeader := false

	for {
		if len(rawBuf)+5 > MaxClientHelloBytes {
			return "", nil, ErrClientHelloTooLarge
		}
		var recHdr [5]byte
		if _, err := io.ReadFull(r, recHdr[:]); err != nil {
			return "", nil, err
		}
		if recHdr[0] != tlsRecordTypeHandshake {
			return "", nil, ErrNotTLSHandshake
		}
		// TLS record layer version must be TLS 1.0..1.3 (0x0301..0x0303).
		if recHdr[1] != 0x03 || recHdr[2] < 0x01 || recHdr[2] > 0x03 {
			return "", nil, ErrMalformedClientHello
		}

		recLen := int(binary.BigEndian.Uint16(recHdr[3:5]))
		if recLen == 0 {
			return "", nil, ErrEmptyTLSRecord
		}
		if len(rawBuf)+5+recLen > MaxClientHelloBytes {
			return "", nil, ErrClientHelloTooLarge
		}

		payload := make([]byte, recLen)
		if _, err := io.ReadFull(r, payload); err != nil {
			return "", nil, err
		}
		rawBuf = append(rawBuf, recHdr[:]...)
		rawBuf = append(rawBuf, payload...)
		hsBuf = append(hsBuf, payload...)

		if !haveHeader && len(hsBuf) >= 4 {
			if hsBuf[0] != tlsHandshakeClientHello {
				return "", nil, ErrNotClientHello
			}
			hsLen = int(hsBuf[1])<<16 | int(hsBuf[2])<<8 | int(hsBuf[3])
			if 4+hsLen > MaxClientHelloBytes {
				return "", nil, ErrClientHelloTooLarge
			}
			haveHeader = true
		}

		if haveHeader && len(hsBuf) >= 4+hsLen {
			break
		}
	}

	sni, err := parseClientHelloSNI(hsBuf[4 : 4+hsLen])
	if err != nil {
		return "", nil, err
	}
	return sni, rawBuf, nil
}

func parseClientHelloSNI(body []byte) (string, error) {
	pos := 0

	// Legacy version (2) + Random (32).
	if len(body) < 34 {
		return "", ErrMalformedClientHello
	}
	pos += 34

	// Legacy session ID (1-byte length <= 32).
	if pos+1 > len(body) {
		return "", ErrMalformedClientHello
	}
	sidLen := int(body[pos])
	pos++
	if sidLen > 32 || pos+sidLen > len(body) {
		return "", ErrMalformedClientHello
	}
	pos += sidLen

	// Cipher suites (2-byte length, even and >= 2).
	if pos+2 > len(body) {
		return "", ErrMalformedClientHello
	}
	csLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if csLen < 2 || csLen%2 != 0 || pos+csLen > len(body) {
		return "", ErrMalformedClientHello
	}
	pos += csLen

	// Compression methods (1-byte length >= 1).
	if pos+1 > len(body) {
		return "", ErrMalformedClientHello
	}
	cmLen := int(body[pos])
	pos++
	if cmLen < 1 || pos+cmLen > len(body) {
		return "", ErrMalformedClientHello
	}
	pos += cmLen

	// Extensions block is required to carry SNI.
	if pos == len(body) {
		return "", ErrMissingSNI
	}
	if pos+2 > len(body) {
		return "", ErrMalformedClientHello
	}
	extTotalLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if pos+extTotalLen != len(body) {
		return "", ErrMalformedClientHello
	}

	extData := body[pos:]
	seenSNIExt := false
	rawSNI := ""

	for len(extData) > 0 {
		if len(extData) < 4 {
			return "", ErrMalformedClientHello
		}
		extType := binary.BigEndian.Uint16(extData[0:2])
		extLen := int(binary.BigEndian.Uint16(extData[2:4]))
		extData = extData[4:]
		if extLen > len(extData) {
			return "", ErrMalformedClientHello
		}
		extBody := extData[:extLen]
		extData = extData[extLen:]

		if extType != tlsExtServerName {
			continue
		}
		if seenSNIExt {
			return "", ErrDuplicateSNIExtension
		}
		seenSNIExt = true

		hostName, err := parseServerNameExtension(extBody)
		if err != nil {
			return "", err
		}
		rawSNI = hostName
	}

	if !seenSNIExt || rawSNI == "" {
		return "", ErrMissingSNI
	}
	return validateSNIHostname(rawSNI)
}

func parseServerNameExtension(extBody []byte) (string, error) {
	if len(extBody) < 2 {
		return "", ErrMalformedClientHello
	}
	listLen := int(binary.BigEndian.Uint16(extBody[0:2]))
	if listLen == 0 || 2+listLen != len(extBody) {
		return "", ErrMalformedClientHello
	}

	list := extBody[2:]
	seenHostName := false
	var hostName string

	for len(list) > 0 {
		if len(list) < 3 {
			return "", ErrMalformedClientHello
		}
		nameType := list[0]
		nameLen := int(binary.BigEndian.Uint16(list[1:3]))
		list = list[3:]
		if nameLen > len(list) {
			return "", ErrMalformedClientHello
		}
		nameBytes := list[:nameLen]
		list = list[nameLen:]

		if nameType != tlsNameTypeHostName {
			return "", ErrInvalidSNI
		}
		if seenHostName {
			return "", ErrDuplicateSNIHostName
		}
		seenHostName = true
		if nameLen == 0 {
			return "", ErrInvalidSNI
		}
		hostName = string(nameBytes)
	}

	if !seenHostName {
		return "", ErrMissingSNI
	}
	return hostName, nil
}

func validateSNIHostname(raw string) (string, error) {
	if raw == "" {
		return "", ErrInvalidSNI
	}
	// Reject trailing or leading dot explicitly before normalization.
	if strings.HasPrefix(raw, ".") || strings.HasSuffix(raw, ".") {
		return "", fmt.Errorf("%w: %q", ErrInvalidSNI, raw)
	}
	lower := strings.ToLower(raw)
	norm, err := policy.NormalizeHostKey(lower)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidSNI, err)
	}
	return norm, nil
}
