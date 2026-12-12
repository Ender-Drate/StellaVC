// Package wire implements the StellaVC/1 application framing: address encoding,
// control frames, handshake payloads and datagram framing.
//
// StellaVC/1 runs inside QUIC (see package transport). All structures here are
// plaintext at this layer: confidentiality, integrity and authenticity are
// provided by QUIC's TLS 1.3 handshake and packet protection. This package
// must never be used to carry secrets without a QUIC connection underneath.
package wire

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
)

const (
	// Major is the StellaVC protocol major version carried in HELLO.
	Major = 1
	// ALPN is the TLS application-layer protocol negotiation identifier.
	ALPN = "stellavc/1"
	// Magic is the 4-byte protocol identifier that starts every HELLO.
	Magic = "SVC1"
	// MaxFrameLen bounds a single control frame payload.
	MaxFrameLen = 4096
	// HandshakePadSize is the fixed size of HELLO/HELLO_ACK when handshake
	// padding is enabled. Constant-size handshakes hide the certificate and
	// capability profile from passive observers.
	HandshakePadSize = 1024
	// MaxDatagramPayload is the maximum size of an StellaVC datagram frame before
	// QUIC/UDP padding. It is deliberately below a 1280-byte IPv6 minimum MTU
	// minus QUIC and UDP headers.
	MaxDatagramPayload = 1200
)

// Security policy values negotiated during the TLS handshake and echoed in
// HELLO so that both sides can detect and report a downgrade.
const (
	PolicyClassicalOnly uint8 = 0 // explicitly enabled compatibility mode
	PolicyPreferred     uint8 = 1 // hybrid when both sides support it (default)
	PolicyRequired      uint8 = 2 // hybrid only, refuse anything else
)

// PolicyString returns a human readable policy name.
func PolicyString(p uint8) string {
	switch p {
	case PolicyClassicalOnly:
		return "classical-only"
	case PolicyPreferred:
		return "hybrid-preferred"
	case PolicyRequired:
		return "hybrid-required"
	default:
		return "unknown(" + strconv.Itoa(int(p)) + ")"
	}
}

// Capability bits advertised in HELLO.
const (
	CapDatagram     uint16 = 1 << 0 // QUIC DATAGRAM (RFC 9221) for UDP proxying
	CapPadding      uint16 = 1 << 1 // peer may send padded handshakes/datagrams
	CapUDPStream    uint16 = 1 << 2 // fall back to stream-encapsulated UDP
	CapPlainOpen    uint16 = 1 << 3 // reserved; must be 0 in v1
	CapAllSupported        = CapDatagram | CapPadding | CapUDPStream
)

// Commands carried by an OPEN frame.
const (
	CmdConnect    uint8 = 0x01 // stream carries a TCP byte stream
	CmdConnectUDP uint8 = 0x02 // stream carries length-framed UDP datagrams
)

// OPEN_REPLY status codes.
const (
	StatusOK      uint8 = 0
	StatusRefuse  uint8 = 1 // policy/ACL refused the destination
	StatusBadAddr uint8 = 2 // malformed or unsupported address
	StatusDialErr uint8 = 3 // destination unreachable
)

// Control frame types.
const (
	FrameHello     uint8 = 0x01
	FrameHelloAck  uint8 = 0x02
	FramePing      uint8 = 0x03
	FramePong      uint8 = 0x04
	FrameClose     uint8 = 0x05
	FrameRekey     uint8 = 0x06
	FrameOpen      uint8 = 0x07
	FrameOpenReply uint8 = 0x08
)

// QUIC application error codes used by StellaVC.
const (
	AppErrSessionRevoked uint64 = 0x01
	AppErrPolicy         uint64 = 0x02
	AppErrRekey          uint64 = 0x03
	AppErrShutdown       uint64 = 0x04
	AppErrVersion        uint64 = 0x05
	AppErrProtocol       uint64 = 0x06
	AppErrAuth           uint64 = 0x07
)

// Padding modes.
const (
	PadOff       uint8 = 0
	PadHandshake uint8 = 1
	PadBuckets   uint8 = 2
)

// Addr is a SOCKS-style destination address.
type Addr struct {
	Type uint8  // AddrIPv4, AddrDomain or AddrIPv6
	Host string // dotted quad, domain name or textual IPv6
	Port uint16
}

const (
	AddrIPv4   uint8 = 1
	AddrDomain uint8 = 3
	AddrIPv6   uint8 = 4
)

var (
	ErrShortBuffer = errors.New("wire: short buffer")
	ErrBadAddr     = errors.New("wire: bad address")
	ErrBadFrame    = errors.New("wire: bad frame")
	ErrTooLarge    = errors.New("wire: payload too large")
)

// ParseAddr converts a host:port string into an Addr.
func ParseAddr(hostport string) (Addr, error) {
	host, portStr, err := net.SplitHostPort(hostport)
	if err != nil {
		return Addr{}, err
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return Addr{}, fmt.Errorf("wire: bad port: %w", err)
	}
	return NewAddr(host, uint16(port))
}

// NewAddr classifies host and returns an Addr.
func NewAddr(host string, port uint16) (Addr, error) {
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			return Addr{Type: AddrIPv4, Host: ip4.String(), Port: port}, nil
		}
		return Addr{Type: AddrIPv6, Host: ip.String(), Port: port}, nil
	}
	if len(host) == 0 || len(host) > 255 {
		return Addr{}, ErrBadAddr
	}
	return Addr{Type: AddrDomain, Host: host, Port: port}, nil
}

// String formats the address as host:port.
func (a Addr) String() string {
	return net.JoinHostPort(a.Host, strconv.Itoa(int(a.Port)))
}

// Size returns the encoded length in bytes.
func (a Addr) Size() int {
	switch a.Type {
	case AddrIPv4:
		return 1 + 4 + 2
	case AddrIPv6:
		return 1 + 16 + 2
	case AddrDomain:
		return 1 + 1 + len(a.Host) + 2
	default:
		return 0
	}
}

// AppendTo encodes a into dst.
func (a Addr) AppendTo(dst []byte) ([]byte, error) {
	switch a.Type {
	case AddrIPv4:
		ip := net.ParseIP(a.Host).To4()
		if ip == nil {
			return dst, ErrBadAddr
		}
		dst = append(dst, AddrIPv4)
		dst = append(dst, ip...)
	case AddrIPv6:
		ip := net.ParseIP(a.Host)
		if ip == nil || ip.To4() != nil {
			return dst, ErrBadAddr
		}
		dst = append(dst, AddrIPv6)
		dst = append(dst, ip.To16()...)
	case AddrDomain:
		if len(a.Host) == 0 || len(a.Host) > 255 {
			return dst, ErrBadAddr
		}
		dst = append(dst, AddrDomain, uint8(len(a.Host)))
		dst = append(dst, a.Host...)
	default:
		return dst, ErrBadAddr
	}
	return binary.BigEndian.AppendUint16(dst, a.Port), nil
}

// ReadAddr decodes an Addr from b and returns the number of bytes consumed.
func ReadAddr(b []byte) (Addr, int, error) {
	if len(b) < 1 {
		return Addr{}, 0, ErrShortBuffer
	}
	switch b[0] {
	case AddrIPv4:
		if len(b) < 1+4+2 {
			return Addr{}, 0, ErrShortBuffer
		}
		a := Addr{Type: AddrIPv4, Host: net.IP(b[1:5]).String(), Port: binary.BigEndian.Uint16(b[5:7])}
		return a, 7, nil
	case AddrIPv6:
		if len(b) < 1+16+2 {
			return Addr{}, 0, ErrShortBuffer
		}
		a := Addr{Type: AddrIPv6, Host: net.IP(b[1:17]).String(), Port: binary.BigEndian.Uint16(b[17:19])}
		return a, 19, nil
	case AddrDomain:
		if len(b) < 2 {
			return Addr{}, 0, ErrShortBuffer
		}
		n := int(b[1])
		if n == 0 {
			return Addr{}, 0, ErrBadAddr
		}
		if len(b) < 2+n+2 {
			return Addr{}, 0, ErrShortBuffer
		}
		a := Addr{Type: AddrDomain, Host: string(b[2 : 2+n]), Port: binary.BigEndian.Uint16(b[2+n : 2+n+2])}
		return a, 2 + n + 2, nil
	default:
		return Addr{}, 0, ErrBadAddr
	}
}

// Frame is a control frame: one type byte and a length-prefixed payload.
type Frame struct {
	Type    uint8
	Payload []byte
}

// Encode serialises the frame into the 3-byte header + payload layout.
func (f Frame) Encode() ([]byte, error) {
	if len(f.Payload) > MaxFrameLen {
		return nil, ErrTooLarge
	}
	out := make([]byte, 3+len(f.Payload))
	out[0] = f.Type
	binary.BigEndian.PutUint16(out[1:3], uint16(len(f.Payload)))
	copy(out[3:], f.Payload)
	return out, nil
}

// ReadFrame reads one frame from b. It returns the frame, bytes consumed and
// an error. Unknown frame types are returned to the caller so that the
// connection can be closed (fail-closed) rather than ignored.
func ReadFrame(b []byte) (Frame, int, error) {
	if len(b) < 3 {
		return Frame{}, 0, ErrShortBuffer
	}
	n := int(binary.BigEndian.Uint16(b[1:3]))
	if n > MaxFrameLen {
		return Frame{}, 0, ErrTooLarge
	}
	if len(b) < 3+n {
		return Frame{}, 0, ErrShortBuffer
	}
	return Frame{Type: b[0], Payload: b[3 : 3+n]}, 3 + n, nil
}

// Hello is the client's first control message.
type Hello struct {
	Version   uint8
	Policy    uint8
	Caps      uint16
	Nonce     [32]byte
	PadMode   uint8
	PadBucket uint16
	padLen    uint16
}

const helloFixed = 4 + 1 + 1 + 2 + 32 + 1 + 2 + 2

// Encode serialises HELLO, optionally padding it to HandshakePadSize.
func (h *Hello) Encode() ([]byte, error) {
	if h.PadMode == PadHandshake && HandshakePadSize < helloFixed {
		return nil, ErrBadFrame
	}
	size := helloFixed
	if h.PadMode == PadHandshake {
		size = HandshakePadSize
	}
	out := make([]byte, size)
	copy(out[0:4], Magic)
	out[4] = h.Version
	out[5] = h.Policy
	binary.BigEndian.PutUint16(out[6:8], h.Caps)
	copy(out[8:40], h.Nonce[:])
	out[40] = h.PadMode
	binary.BigEndian.PutUint16(out[41:43], h.PadBucket)
	binary.BigEndian.PutUint16(out[43:45], uint16(size-helloFixed))
	return out, nil
}

// DecodeHello parses a HELLO payload. Any trailing bytes beyond the declared
// padding are rejected so that the frame cannot be used as a covert channel.
func DecodeHello(b []byte) (*Hello, error) {
	if len(b) < helloFixed {
		return nil, ErrShortBuffer
	}
	if string(b[0:4]) != Magic {
		return nil, ErrBadFrame
	}
	h := &Hello{
		Version:   b[4],
		Policy:    b[5],
		Caps:      binary.BigEndian.Uint16(b[6:8]),
		PadMode:   b[40],
		PadBucket: binary.BigEndian.Uint16(b[41:43]),
	}
	copy(h.Nonce[:], b[8:40])
	h.padLen = binary.BigEndian.Uint16(b[43:45])
	if int(h.padLen) != len(b)-helloFixed {
		return nil, ErrBadFrame
	}
	for _, c := range b[helloFixed:] {
		if c != 0 {
			return nil, ErrBadFrame
		}
	}
	if h.Version != Major {
		return nil, fmt.Errorf("wire: unsupported version %d", h.Version)
	}
	if h.Policy > PolicyRequired {
		return nil, ErrBadFrame
	}
	if h.Caps&^CapAllSupported != 0 {
		return nil, ErrBadFrame
	}
	return h, nil
}

// HelloAck is the server's response to HELLO.
type HelloAck struct {
	Status       uint8 // 0 = accepted
	PolicyResult uint8 // 1 = hybrid negotiated, 0 = classical
	SessionID    [16]byte
	Nonce        [32]byte
	Caps         uint16
	RekeyAfter   uint32 // seconds; 0 disables scheduled rekey
	IdleTimeout  uint16 // seconds
	PadMode      uint8
	PadBucket    uint16
	padLen       uint16
}

const ackFixed = 1 + 1 + 16 + 32 + 2 + 4 + 2 + 1 + 2 + 2

// Encode serialises HELLO_ACK with the same padding rule as HELLO.
func (a *HelloAck) Encode() ([]byte, error) {
	if a.PadMode == PadHandshake && HandshakePadSize < ackFixed {
		return nil, ErrBadFrame
	}
	size := ackFixed
	if a.PadMode == PadHandshake {
		size = HandshakePadSize
	}
	out := make([]byte, size)
	out[0] = a.Status
	out[1] = a.PolicyResult
	copy(out[2:18], a.SessionID[:])
	copy(out[18:50], a.Nonce[:])
	binary.BigEndian.PutUint16(out[50:52], a.Caps)
	binary.BigEndian.PutUint32(out[52:56], a.RekeyAfter)
	binary.BigEndian.PutUint16(out[56:58], a.IdleTimeout)
	out[58] = a.PadMode
	binary.BigEndian.PutUint16(out[59:61], a.PadBucket)
	binary.BigEndian.PutUint16(out[61:63], uint16(size-ackFixed))
	return out, nil
}

// DecodeHelloAck parses a HELLO_ACK payload.
func DecodeHelloAck(b []byte) (*HelloAck, error) {
	if len(b) < ackFixed {
		return nil, ErrShortBuffer
	}
	a := &HelloAck{
		Status:       b[0],
		PolicyResult: b[1],
		Caps:         binary.BigEndian.Uint16(b[50:52]),
		RekeyAfter:   binary.BigEndian.Uint32(b[52:56]),
		IdleTimeout:  binary.BigEndian.Uint16(b[56:58]),
		PadMode:      b[58],
		PadBucket:    binary.BigEndian.Uint16(b[59:61]),
	}
	copy(a.SessionID[:], b[2:18])
	copy(a.Nonce[:], b[18:50])
	a.padLen = binary.BigEndian.Uint16(b[61:63])
	if int(a.padLen) != len(b)-ackFixed {
		return nil, ErrBadFrame
	}
	for _, c := range b[ackFixed:] {
		if c != 0 {
			return nil, ErrBadFrame
		}
	}
	if a.Caps&^CapAllSupported != 0 {
		return nil, ErrBadFrame
	}
	return a, nil
}

// Open describes a proxied stream request.
type Open struct {
	Cmd  uint8
	Addr Addr
}

// Encode serialises an OPEN frame.
func (o Open) Encode() ([]byte, error) {
	f := Frame{Type: FrameOpen}
	f.Payload = append(f.Payload, o.Cmd)
	var err error
	f.Payload, err = o.Addr.AppendTo(f.Payload)
	if err != nil {
		return nil, err
	}
	return f.Encode()
}

// DecodeOpen parses an OPEN frame payload.
func DecodeOpen(p []byte) (Open, error) {
	if len(p) < 1 {
		return Open{}, ErrShortBuffer
	}
	if p[0] != CmdConnect && p[0] != CmdConnectUDP {
		return Open{}, ErrBadFrame
	}
	addr, n, err := ReadAddr(p[1:])
	if err != nil {
		return Open{}, err
	}
	if 1+n != len(p) {
		return Open{}, ErrBadFrame
	}
	return Open{Cmd: p[0], Addr: addr}, nil
}

// OpenReply is the server's response to an OPEN frame.
type OpenReply struct {
	Status uint8
	Addr   Addr
}

// Encode serialises an OPEN_REPLY frame.
func (r OpenReply) Encode() ([]byte, error) {
	f := Frame{Type: FrameOpenReply}
	f.Payload = append(f.Payload, r.Status)
	var err error
	f.Payload, err = r.Addr.AppendTo(f.Payload)
	if err != nil {
		return nil, err
	}
	return f.Encode()
}

// DecodeOpenReply parses an OPEN_REPLY payload.
func DecodeOpenReply(p []byte) (OpenReply, error) {
	if len(p) < 1 {
		return OpenReply{}, ErrShortBuffer
	}
	addr, n, err := ReadAddr(p[1:])
	if err != nil {
		return OpenReply{}, err
	}
	if 1+n != len(p) {
		return OpenReply{}, ErrBadFrame
	}
	return OpenReply{Status: p[0], Addr: addr}, nil
}

// Datagram is an unreliable UDP payload carried in a QUIC DATAGRAM frame.
type Datagram struct {
	Assoc uint32
	Addr  Addr
	Data  []byte
}

// Encode serialises a datagram, padding to bucket bytes when bucket > 0.
// Padding bytes are zero and are stripped by ReadDatagram using the payload
// length prefix. bucket must be >= the unpadded size.
func (d Datagram) Encode(bucket int) ([]byte, error) {
	out := make([]byte, 0, 4+1+19+len(d.Data)+2)
	out = binary.BigEndian.AppendUint32(out, d.Assoc)
	off := len(out)
	out = append(out, 0) // flags placeholder
	var err error
	out, err = d.Addr.AppendTo(out)
	if err != nil {
		return nil, err
	}
	out = binary.BigEndian.AppendUint16(out, uint16(len(d.Data)))
	out = append(out, d.Data...)
	if len(out) > MaxDatagramPayload {
		return nil, ErrTooLarge
	}
	if bucket > 0 && len(out) < bucket {
		if bucket > MaxDatagramPayload {
			return nil, ErrTooLarge
		}
		out = append(out, make([]byte, bucket-len(out))...)
	}
	_ = off
	return out, nil
}

// ReadDatagram parses a datagram produced by Encode.
func ReadDatagram(b []byte) (Datagram, error) {
	if len(b) < 4+1+1 {
		return Datagram{}, ErrShortBuffer
	}
	assoc := binary.BigEndian.Uint32(b[0:4])
	addr, n, err := ReadAddr(b[5:])
	if err != nil {
		return Datagram{}, err
	}
	rest := b[5+n:]
	if len(rest) < 2 {
		return Datagram{}, ErrShortBuffer
	}
	l := int(binary.BigEndian.Uint16(rest[0:2]))
	if l > len(rest)-2 {
		return Datagram{}, ErrShortBuffer
	}
	payload := rest[2 : 2+l]
	// Any trailing bytes must be zero padding.
	for _, c := range rest[2+l:] {
		if c != 0 {
			return Datagram{}, ErrBadFrame
		}
	}
	data := make([]byte, len(payload))
	copy(data, payload)
	return Datagram{Assoc: assoc, Addr: addr, Data: data}, nil
}

// EncodeUDPStream frames UDP payloads carried over a reliable stream (fallback
// when QUIC DATAGRAM is unavailable): u16 length + payload.
func EncodeUDPStream(p []byte) []byte {
	out := make([]byte, 2+len(p))
	binary.BigEndian.PutUint16(out[0:2], uint16(len(p)))
	copy(out[2:], p)
	return out
}

// Close frame payload codes, used to tell the peer why the session ended.
const (
	CloseUserRequest uint8 = 0
	CloseRekey       uint8 = 1
	CloseRevoked     uint8 = 2
	CloseShutdown    uint8 = 3
	ClosePolicy      uint8 = 4
)
