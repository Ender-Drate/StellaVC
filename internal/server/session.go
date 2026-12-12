package server

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"

	"stellavc/internal/svccrypto"
	"stellavc/internal/wire"
)

// Session is an authenticated StellaVC connection.
type Session struct {
	ID        [16]byte
	DeviceID  string
	UserID    string
	Conn      *quic.Conn
	Hybrid    bool
	Curve     tls.CurveID
	StartedAt time.Time

	policy     string
	rekeyAfter time.Duration
	caps       uint16
	padMode    uint8
	padBucket  int

	Streams  atomic.Int64
	BytesIn  atomic.Uint64
	BytesOut atomic.Uint64

	closeOnce sync.Once
	closeErr  error

	mu     sync.Mutex
	assocs map[uint32]*udpAssoc
}

// udpAssoc is one UDP association (SOCKS5-style UDP relay target).
type udpAssoc struct {
	id       uint32
	conn     *net.UDPConn
	lastUsed atomic.Int64
}

// Close terminates the QUIC connection with an application error.
func (s *Session) Close(code uint64, reason string) {
	s.closeOnce.Do(func() {
		if s.Conn != nil {
			s.closeErr = s.Conn.CloseWithError(quic.ApplicationErrorCode(code), reason)
		}
	})
}

// IDString renders the session ID for logs.
func (s *Session) IDString() string { return hex.EncodeToString(s.ID[:]) }

func newSessionID() [16]byte {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		panic(err)
	}
	return id
}

// readFrame reads one control frame from a byte stream.
func readFrame(r io.Reader) (wire.Frame, error) {
	var hdr [3]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return wire.Frame{}, err
	}
	n := int(binary.BigEndian.Uint16(hdr[1:3]))
	if n > wire.MaxFrameLen {
		return wire.Frame{}, wire.ErrTooLarge
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return wire.Frame{}, err
	}
	return wire.Frame{Type: hdr[0], Payload: payload}, nil
}

func writeFrame(w io.Writer, f wire.Frame) error {
	b, err := f.Encode()
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

// controlHandshake performs the HELLO/HELLO_ACK exchange on the control stream.
func (s *Server) controlHandshake(ctx context.Context, sess *Session, stream *quic.Stream) error {
	timeout := s.cfg.HandshakeTimeout.Duration()
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	_ = stream.SetReadDeadline(time.Now().Add(timeout))
	br := bufio.NewReaderSize(stream, 2048)
	f, err := readFrame(br)
	if err != nil {
		return fmt.Errorf("server: read HELLO: %w", err)
	}
	if f.Type != wire.FrameHello {
		return fmt.Errorf("server: expected HELLO, got frame %d", f.Type)
	}
	hello, err := wire.DecodeHello(f.Payload)
	if err != nil {
		return fmt.Errorf("server: bad HELLO: %w", err)
	}
	// The policy negotiated in TLS must match what the client claims. A client
	// claiming hybrid-required over a classical TLS session is lying (or was
	// downgraded by a middlebox) and must be rejected.
	if hello.Policy == wire.PolicyRequired && !sess.Hybrid {
		return fmt.Errorf("server: client requires hybrid but TLS negotiated %s", sess.Curve)
	}
	if s.pol == svccrypto.Required && !sess.Hybrid {
		return fmt.Errorf("server: hybrid key exchange required")
	}

	sess.caps = hello.Caps & wire.CapAllSupported
	if !s.cfg.UDP {
		sess.caps &^= wire.CapDatagram
	}
	sess.padMode = wire.PadOff
	sess.padBucket = 0
	if hello.Caps&wire.CapPadding != 0 && s.cfg.Padding.Mode != "off" {
		sess.padMode = hello.PadMode
		sess.padBucket = int(hello.PadBucket)
		if sess.padMode == wire.PadBuckets {
			if sess.padBucket < 256 || sess.padBucket > wire.MaxDatagramPayload {
				return fmt.Errorf("server: invalid padding bucket %d", sess.padBucket)
			}
		}
	}
	sess.ID = newSessionID()

	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	ack := &wire.HelloAck{
		Status:       0,
		PolicyResult: boolByte(sess.Hybrid),
		SessionID:    sess.ID,
		Nonce:        nonce,
		Caps:         sess.caps,
		IdleTimeout:  uint16(s.cfg.IdleTimeout.Duration().Seconds()),
		PadMode:      sess.padMode,
		PadBucket:    uint16(sess.padBucket),
	}
	if sess.rekeyAfter > 0 {
		ack.RekeyAfter = uint32(sess.rekeyAfter.Seconds())
	}
	payload, err := ack.Encode()
	if err != nil {
		return err
	}
	_ = stream.SetWriteDeadline(time.Now().Add(timeout))
	if err := writeFrame(stream, wire.Frame{Type: wire.FrameHelloAck, Payload: payload}); err != nil {
		return err
	}
	_ = stream.SetReadDeadline(time.Time{})
	_ = stream.SetWriteDeadline(time.Time{})

	// Keep reading control frames for the lifetime of the session.
	go s.controlLoop(sess, stream, br)
	if sess.caps&wire.CapDatagram != 0 {
		go s.datagramLoop(ctx, sess)
	}
	return nil
}

func boolByte(b bool) uint8 {
	if b {
		return 1
	}
	return 0
}

// controlLoop handles PING/CLOSE from the client. Unknown frames close the
// session (fail-closed).
func (s *Server) controlLoop(sess *Session, ctrl *quic.Stream, br *bufio.Reader) {
	for {
		f, err := readFrame(br)
		if err != nil {
			sess.Close(wire.AppErrProtocol, "control stream closed")
			return
		}
		switch f.Type {
		case wire.FramePing:
			if err := writeFrame(ctrl, wire.Frame{Type: wire.FramePong, Payload: f.Payload}); err != nil {
				return
			}
		case wire.FrameClose:
			code := wire.CloseUserRequest
			if len(f.Payload) > 0 {
				code = f.Payload[0]
			}
			_ = code
			sess.Close(0, "client closed")
			return
		default:
			s.log.Warn("unexpected control frame", "type", f.Type, "session", sess.IDString())
			sess.Close(wire.AppErrProtocol, "unexpected control frame")
			return
		}
	}
}

// rekeyTimer closes the session when the rekey interval elapses so that the
// client establishes a new QUIC connection with a fresh hybrid handshake.
func (sess *Session) rekeyTimer() {
	time.Sleep(sess.rekeyAfter)
	sess.Close(wire.AppErrRekey, "rekey required")
}

// getAssoc returns (creating if needed) the UDP association for a datagram.
func (s *Server) getAssoc(sess *Session, id uint32, target wire.Addr) (*udpAssoc, error) {
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if a, ok := sess.assocs[id]; ok {
		a.lastUsed.Store(time.Now().Unix())
		if a.conn.RemoteAddr().String() != target.String() {
			// Association ID reuse with a different target is a protocol error:
			// it would allow cross-target injection.
			return nil, errors.New("server: udp association target mismatch")
		}
		return a, nil
	}
	raddr, err := net.ResolveUDPAddr("udp", target.String())
	if err != nil {
		return nil, err
	}
	conn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		return nil, err
	}
	a := &udpAssoc{id: id, conn: conn}
	a.lastUsed.Store(time.Now().Unix())
	if sess.assocs == nil {
		sess.assocs = make(map[uint32]*udpAssoc)
	}
	sess.assocs[id] = a
	go s.udpReadLoop(sess, a)
	// Opportunistic cleanup of idle associations.
	go func() {
		t := time.NewTicker(15 * time.Second)
		defer t.Stop()
		for range t.C {
			if time.Now().Unix()-a.lastUsed.Load() > 60 {
				sess.mu.Lock()
				if sess.assocs[id] == a {
					delete(sess.assocs, id)
				}
				sess.mu.Unlock()
				a.conn.Close()
				return
			}
			select {
			case <-sess.Conn.Context().Done():
				a.conn.Close()
				return
			default:
			}
		}
	}()
	return a, nil
}

func (s *Server) udpReadLoop(sess *Session, a *udpAssoc) {
	buf := make([]byte, 65535)
	for {
		n, err := a.conn.Read(buf)
		if err != nil {
			return
		}
		addr, err := wire.NewAddr(a.conn.RemoteAddr().(*net.UDPAddr).IP.String(), uint16(a.conn.RemoteAddr().(*net.UDPAddr).Port))
		if err != nil {
			continue
		}
		dg := wire.Datagram{Assoc: a.id, Addr: addr, Data: buf[:n]}
		out, err := dg.Encode(sess.padBucket)
		if err != nil {
			continue
		}
		if err := sess.Conn.SendDatagram(out); err != nil {
			// Datagram too large or connection gone; drop silently (UDP).
			continue
		}
		s.metrics.UDPDatagrams.Add(1)
		sess.BytesOut.Add(uint64(n))
	}
}

// datagramLoop receives UDP datagrams from the client.
func (s *Server) datagramLoop(ctx context.Context, sess *Session) {
	for {
		b, err := sess.Conn.ReceiveDatagram(ctx)
		if err != nil {
			return
		}
		dg, err := wire.ReadDatagram(b)
		if err != nil {
			continue
		}
		assoc, err := s.getAssoc(sess, dg.Assoc, dg.Addr)
		if err != nil {
			continue
		}
		if _, err := assoc.conn.Write(dg.Data); err != nil {
			continue
		}
		s.metrics.UDPDatagrams.Add(1)
		sess.BytesIn.Add(uint64(len(dg.Data)))
	}
}
