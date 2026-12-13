package compat

import (
	"bufio"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
)

// Trojan protocol constants (trojan-gfw/docs/protocol.md).
const (
	// keyLength is the length of the lowercase hex SHA-224 digest of the
	// Trojan password.
	keyLength = 56

	// cmdConnect asks the server for a TCP tunnel to the target.
	cmdConnect byte = 0x01
	// cmdUDPAssociate asks the server for a UDP relay.
	cmdUDPAssociate byte = 0x03

	// Address types shared with SOCKS5 (RFC 1928).
	atypIPv4   byte = 0x01
	atypDomain byte = 0x03
	atypIPv6   byte = 0x04

	crlf = "\r\n"
)

var (
	// ErrAuthFailed is returned when the credential line does not match
	// hex(SHA224(password)). It is deliberately distinct from malformed
	// header errors so callers can meter authentication failures.
	ErrAuthFailed = errors.New("compat: trojan authentication failed")
	// ErrMalformedHeader is returned for a syntactically invalid request.
	ErrMalformedHeader = errors.New("compat: malformed trojan request")
	// ErrHeaderTooLong is returned when a line exceeds its length bound.
	ErrHeaderTooLong = errors.New("compat: trojan request header too long")
	// ErrBadATYP is returned for an unknown SOCKS5 address type.
	ErrBadATYP = errors.New("compat: unsupported address type")
	// ErrBadCommand is returned for a Trojan command this server does not
	// implement (only CONNECT and UDP ASSOCIATE exist).
	ErrBadCommand = errors.New("compat: unsupported trojan command")
)

// trojanKey returns hex(SHA224(password)) as the 56-byte on-wire credential.
// The encoding is lowercase hex, matching the reference implementation and
// mihomo's transport/trojan.Key.
func trojanKey(password string) (key [keyLength]byte) {
	sum := sha256.Sum224([]byte(password))
	hex.Encode(key[:], sum[:])
	return key
}

// target is a decoded SOCKS5-style destination.
type target struct {
	atyp byte
	host string // dotted IPv4, IPv6 literal or domain name
	port uint16
}

// String formats the target as host:port for dialing and logging.
func (t target) String() string {
	return net.JoinHostPort(t.host, fmt.Sprintf("%d", t.port))
}

// readCRLFLine reads one CRLF-terminated line, returning it without the CRLF.
// It fails with ErrHeaderTooLong if the line exceeds max bytes without a
// terminator, and with ErrMalformedHeader if a bare LF terminates the line.
func readCRLFLine(br *bufio.Reader, max int) ([]byte, error) {
	line := make([]byte, 0, 64)
	for {
		b, err := br.ReadByte()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil, fmt.Errorf("%w: connection closed inside header", ErrMalformedHeader)
			}
			return nil, err
		}
		if b == '\n' {
			if len(line) == 0 || line[len(line)-1] != '\r' {
				return nil, fmt.Errorf("%w: bare LF", ErrMalformedHeader)
			}
			return line[:len(line)-1], nil
		}
		line = append(line, b)
		if len(line) > max+1 { // +1 tolerates the trailing CR before the LF
			return nil, fmt.Errorf("%w: %d bytes", ErrHeaderTooLong, len(line))
		}
	}
}

// readTarget reads ATYP | ADDR | PORT from br.
func readTarget(br *bufio.Reader) (target, error) {
	atyp, err := br.ReadByte()
	if err != nil {
		return target{}, err
	}
	t := target{atyp: atyp}
	switch atyp {
	case atypIPv4:
		var b [4]byte
		if _, err := io.ReadFull(br, b[:]); err != nil {
			return target{}, err
		}
		t.host = net.IP(b[:]).String()
	case atypIPv6:
		var b [16]byte
		if _, err := io.ReadFull(br, b[:]); err != nil {
			return target{}, err
		}
		t.host = net.IP(b[:]).String()
	case atypDomain:
		n, err := br.ReadByte()
		if err != nil {
			return target{}, err
		}
		if n == 0 {
			return target{}, fmt.Errorf("%w: empty domain", ErrMalformedHeader)
		}
		b := make([]byte, n)
		if _, err := io.ReadFull(br, b); err != nil {
			return target{}, err
		}
		for _, c := range b {
			if c == 0 || c == '\r' || c == '\n' {
				return target{}, fmt.Errorf("%w: illegal domain byte", ErrMalformedHeader)
			}
		}
		t.host = string(b)
	default:
		return target{}, fmt.Errorf("%w: 0x%02x", ErrBadATYP, atyp)
	}
	var pb [2]byte
	if _, err := io.ReadFull(br, pb[:]); err != nil {
		return target{}, err
	}
	t.port = binary.BigEndian.Uint16(pb[:])
	if t.port == 0 {
		return target{}, fmt.Errorf("%w: zero port", ErrMalformedHeader)
	}
	return t, nil
}

// writeTarget appends ATYP | ADDR | PORT for t to b. It is the inverse of
// readTarget and is used when relaying UDP responses back to the client.
func appendTarget(b []byte, t target) []byte {
	b = append(b, t.atyp)
	switch t.atyp {
	case atypIPv4:
		b = append(b, net.ParseIP(t.host).To4()...)
	case atypIPv6:
		b = append(b, net.ParseIP(t.host).To16()...)
	case atypDomain:
		b = append(b, byte(len(t.host)))
		b = append(b, t.host...)
	}
	return binary.BigEndian.AppendUint16(b, t.port)
}

// readRequest parses and authenticates a Trojan request header against a static
// key:
//
//	hex(SHA224(password)) CRLF CMD ATYP ADDR PORT CRLF
//
// The credential comparison is constant time. Any credential mismatch,
// including a wrong length or non-hex characters, is reported as
// ErrAuthFailed: the client gets a closed connection either way and the
// server meters it as an authentication failure.
func readRequest(br *bufio.Reader, key [keyLength]byte) (byte, target, error) {
	line, err := readAuthLine(br)
	if err != nil {
		return 0, target{}, err
	}
	if len(line) != keyLength || subtle.ConstantTimeCompare(line, key[:]) != 1 {
		return 0, target{}, ErrAuthFailed
	}
	return readRequestAfterCredential(br)
}

// KeyForPassword returns the 56-byte on-wire credential for password. It lets
// callers build a per-device credential resolver without reimplementing the
// Trojan key derivation.
func KeyForPassword(password string) [keyLength]byte { return trojanKey(password) }

// readAuthLine reads the credential line without verifying it. Callers that
// use a dynamic credential resolver (per-device Trojan passwords) verify it
// themselves, constant-time, before calling readRequestAfterCredential.
func readAuthLine(br *bufio.Reader) ([]byte, error) {
	return readCRLFLine(br, maxGreetingLine)
}

// readRequestAfterCredential parses CMD | ATYP | ADDR | PORT | CRLF once the
// credential line has already been read and verified.
func readRequestAfterCredential(br *bufio.Reader) (byte, target, error) {
	cmd, err := br.ReadByte()
	if err != nil {
		return 0, target{}, err
	}
	tgt, err := readTarget(br)
	if err != nil {
		return 0, target{}, err
	}
	var tail [2]byte
	if _, err := io.ReadFull(br, tail[:]); err != nil {
		return 0, target{}, err
	}
	if string(tail[:]) != crlf {
		return 0, target{}, fmt.Errorf("%w: missing request CRLF", ErrMalformedHeader)
	}
	return cmd, tgt, nil
}

// readUDPFrame reads one Trojan UDP frame:
//
//	ATYP ADDR PORT LENGTH(2) CRLF PAYLOAD
//
// LENGTH is big endian and bounded by maxUDPPacket.
func readUDPFrame(br *bufio.Reader) (target, []byte, error) {
	tgt, err := readTarget(br)
	if err != nil {
		return target{}, nil, err
	}
	var hdr [4]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return target{}, nil, err
	}
	if hdr[2] != '\r' || hdr[3] != '\n' {
		return target{}, nil, fmt.Errorf("%w: missing UDP frame CRLF", ErrMalformedHeader)
	}
	n := int(binary.BigEndian.Uint16(hdr[:2]))
	if n > maxUDPPacket {
		return target{}, nil, fmt.Errorf("%w: udp payload %d > %d", ErrHeaderTooLong, n, maxUDPPacket)
	}
	if n == 0 {
		return tgt, nil, nil
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(br, payload); err != nil {
		return target{}, nil, err
	}
	return tgt, payload, nil
}

// appendUDPFrame appends one Trojan UDP frame for target and payload.
func appendUDPFrame(b []byte, t target, payload []byte) []byte {
	b = appendTarget(b, t)
	b = binary.BigEndian.AppendUint16(b, uint16(len(payload)))
	b = append(b, crlf...)
	b = append(b, payload...)
	return b
}
