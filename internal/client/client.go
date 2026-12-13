package client

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	mathrand "math/rand"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"

	"stellavc/internal/svccrypto"
	"stellavc/internal/wire"
)

// Errors returned by the client.
var (
	ErrPolicy       = errors.New("client: key exchange policy not satisfied")
	ErrServerStatus = errors.New("client: server refused the request")
	ErrNoSession    = errors.New("client: no established session")
)

// Client maintains a QUIC session to one StellaVC server and exposes proxying
// primitives to the local proxies (SOCKS5, HTTP, TUN).
type Client struct {
	prof    *Profile
	pol     svccrypto.Policy
	tlsConf *tls.Config
	qcfg    *quic.Config
	log     *slog.Logger
	pin     [32]byte

	mu   sync.Mutex
	sess *Session
	h3   *h3Client
	fb   *fallbackClient
	// endpoint is the server address that produced the current session.
	epMu     sync.Mutex
	endpoint string

	hybridOnce atomic.Bool
	bytesIn    atomic.Uint64
	bytesOut   atomic.Uint64
	handshakes atomic.Int64
}

// Session is an established StellaVC connection.
type Session struct {
	conn      *quic.Conn
	ctrl      *quic.Stream
	ID        [16]byte
	Hybrid    bool
	Curve     tls.CurveID
	caps      uint16
	padBucket int
	closed    atomic.Bool

	client *Client

	udpMu     sync.Mutex
	udpAssocs map[uint32]*UDPConn

	// Optional application-level UDP pacing (see Profile.Shaping).
	shapingPacing time.Duration
	shapingJitter time.Duration
	sendMu        sync.Mutex
	lastSend      time.Time
}

// pace applies the optional UDP pacing/jitter before a datagram is sent.
func (s *Session) pace() {
	if s.shapingPacing <= 0 && s.shapingJitter <= 0 {
		return
	}
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	now := time.Now()
	if s.shapingPacing > 0 {
		if next := s.lastSend.Add(s.shapingPacing); now.Before(next) {
			time.Sleep(next.Sub(now))
			now = time.Now()
		}
	}
	if s.shapingJitter > 0 {
		time.Sleep(time.Duration(mathrand.Int63n(int64(s.shapingJitter)+1)))
		now = time.Now()
	}
	s.lastSend = now
}

// New builds a client from a profile.
const (
	defaultInitialStreamWindow uint64 = 512 << 10
	defaultMaxStreamWindow     uint64 = 8 << 20
	defaultInitialConnWindow   uint64 = 2 << 20
	defaultMaxConnWindow       uint64 = 32 << 20
)

func orDefault(v, def uint64) uint64 {
	if v == 0 {
		return def
	}
	return v
}

func New(prof *Profile, logger *slog.Logger) (*Client, error) {
	if err := prof.Validate(); err != nil {
		return nil, err
	}
	if logger == nil {
		logger = slog.Default()
	}
	pol, err := prof.PolicyValue()
	if err != nil {
		return nil, err
	}
	pin, err := svccrypto.ParseFingerprint(prof.Pin)
	if err != nil {
		return nil, err
	}
	caCert, err := svccrypto.ParseCertPEM([]byte(prof.CAPEM))
	if err != nil {
		return nil, fmt.Errorf("client: ca_pem: %w", err)
	}
	leafCert, err := svccrypto.ParseCertPEM([]byte(prof.CertPEM))
	if err != nil {
		return nil, fmt.Errorf("client: cert_pem: %w", err)
	}
	signer, err := svccrypto.ParseKeyPEM([]byte(prof.KeyPEM))
	if err != nil {
		return nil, fmt.Errorf("client: key_pem: %w", err)
	}
	certPair := &svccrypto.CertPair{
		Cert: leafCert, CertPEM: []byte(prof.CertPEM), KeyPEM: []byte(prof.KeyPEM), Signer: signer,
	}
	tlsConf, err := svccrypto.ClientTLSConfig(certPair, []*x509.Certificate{caCert}, pin, prof.ServerName, pol)
	if err != nil {
		return nil, err
	}
	c := &Client{
		prof: prof, pol: pol, tlsConf: tlsConf, log: logger, pin: pin,
		qcfg: &quic.Config{
			MaxIdleTimeout:                 75 * time.Second,
			HandshakeIdleTimeout:           10 * time.Second,
			KeepAlivePeriod:                20 * time.Second,
			MaxIncomingStreams:             16,
			InitialStreamReceiveWindow:     orDefault(prof.InitialStreamWindow, defaultInitialStreamWindow),
			MaxStreamReceiveWindow:         orDefault(prof.MaxStreamWindow, defaultMaxStreamWindow),
			InitialConnectionReceiveWindow: orDefault(prof.InitialConnWindow, defaultInitialConnWindow),
			MaxConnectionReceiveWindow:     orDefault(prof.MaxConnWindow, defaultMaxConnWindow),
			EnableDatagrams:                prof.UDP,
			InitialPacketSize:              uint16(prof.MTU),
			Allow0RTT:                      false,
		},
	}
	if prof.Transport == "h3" {
		c.h3 = newH3Client(c)
	}
	return c, nil
}

// Transport reports the negotiated data-plane transport ("quic", "h3" or
// "h3-fallback").
func (c *Client) Transport() string {
	if c.fb != nil {
		return "h3-fallback"
	}
	if c.h3 != nil {
		return "h3"
	}
	return "quic"
}

// Connect establishes the data-plane connection (QUIC session or h3 dial).
// When the h3 transport is unreachable and the profile carries a fallback_url,
// it falls back to HTTP/1.1 CONNECT over TLS (TCP).
func (c *Client) Connect(ctx context.Context) error {
	if c.fb != nil {
		return nil
	}
	if c.h3 != nil {
		h3Ctx := ctx
		if c.prof.FallbackURL != "" {
			var cancel context.CancelFunc
			h3Ctx, cancel = context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
		}
		if err := c.h3.dial(h3Ctx); err == nil {
			c.handshakes.Add(1)
			return nil
		} else if c.prof.FallbackURL == "" {
			return err
		} else {
			c.log.Warn("h3 transport unreachable; using HTTPS CONNECT fallback", "err", err)
		}
		fb, ferr := newFallbackClient(ctx, c.prof, c.tlsConf, c.log)
		if ferr != nil {
			return fmt.Errorf("client: h3 unreachable and fallback failed: %w", ferr)
		}
		c.fb = fb
		c.handshakes.Add(1)
		return nil
	}
	_, err := c.Session(ctx)
	return err
}

// Profile returns the client profile.
func (c *Client) Profile() *Profile { return c.prof }

// Stats snapshots client counters.
func (c *Client) Stats() (bytesIn, bytesOut uint64, handshakes int64) {
	return c.bytesIn.Load(), c.bytesOut.Load(), c.handshakes.Load()
}

// endpoints returns the primary server followed by fallbacks, de-duplicated.
func (c *Client) endpoints() []string {
	eps := make([]string, 0, 1+len(c.prof.ServerFallbacks))
	seen := make(map[string]struct{}, 1+len(c.prof.ServerFallbacks))
	add := func(ep string) {
		if ep == "" {
			return
		}
		if _, ok := seen[ep]; ok {
			return
		}
		seen[ep] = struct{}{}
		eps = append(eps, ep)
	}
	add(c.prof.Server)
	for _, ep := range c.prof.ServerFallbacks {
		add(ep)
	}
	return eps
}

// Endpoint returns the server endpoint used by the current session.
func (c *Client) Endpoint() string {
	if c.h3 != nil {
		return c.h3.Endpoint()
	}
	c.epMu.Lock()
	defer c.epMu.Unlock()
	return c.endpoint
}

// dialAttemptTimeout bounds a single endpoint attempt so that a dead primary
// does not stall failover for the whole handshake timeout.
const dialAttemptTimeout = 3 * time.Second

// dialOnce performs the QUIC + StellaVC control handshake, trying the primary
// server and then any configured fallbacks.
func (c *Client) dialOnce(ctx context.Context) (*Session, error) {
	var lastErr error
	for _, ep := range c.endpoints() {
		attemptCtx, cancel := context.WithTimeout(ctx, dialAttemptTimeout)
		sess, err := c.dialEndpoint(attemptCtx, ep)
		cancel()
		if err == nil {
			c.epMu.Lock()
			c.endpoint = ep
			c.epMu.Unlock()
			return sess, nil
		}
		lastErr = err
		c.log.Warn("endpoint failed; trying next", "endpoint", ep, "err", err)
	}
	if lastErr == nil {
		lastErr = ErrNoSession
	}
	return nil, lastErr
}

// dialEndpoint performs one QUIC + StellaVC handshake against one endpoint.
func (c *Client) dialEndpoint(ctx context.Context, endpoint string) (*Session, error) {
	conn, err := quic.DialAddr(ctx, endpoint, c.tlsConf, c.qcfg)
	if err != nil {
		return nil, fmt.Errorf("client: dial %s: %w", endpoint, err)
	}
	cs := conn.ConnectionState()
	hybrid := svccrypto.IsHybrid(cs.TLS.CurveID)
	if err := c.pol.EnforceNegotiated(cs.TLS.CurveID); err != nil {
		conn.CloseWithError(quic.ApplicationErrorCode(wire.AppErrPolicy), "policy")
		if svccrypto.IsDowngrade(err) {
			c.log.Warn("SECURITY: server negotiated a classical group; hybrid key exchange was not available",
				"group", cs.TLS.CurveID.String())
		} else {
			return nil, err
		}
	}
	if cs.Used0RTT {
		conn.CloseWithError(quic.ApplicationErrorCode(wire.AppErrProtocol), "0-rtt not allowed")
		return nil, fmt.Errorf("client: server accepted 0-RTT, which StellaVC forbids")
	}
	ctrl, err := conn.OpenStreamSync(ctx)
	if err != nil {
		conn.CloseWithError(0, "no control stream")
		return nil, err
	}
	caps := wire.CapUDPStream
	if c.prof.UDP && cs.SupportsDatagrams.Remote {
		caps |= wire.CapDatagram
	}
	padMode, padBucket := paddingParams(c.prof.Padding, c.prof.MTU)
	if padMode != wire.PadOff {
		caps |= wire.CapPadding
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	polByte := uint8(wire.PolicyPreferred)
	switch c.pol {
	case svccrypto.Required:
		polByte = wire.PolicyRequired
	case svccrypto.ClassicalOnly:
		polByte = wire.PolicyClassicalOnly
	}
	hello := &wire.Hello{Version: wire.Major, Policy: polByte, Caps: caps, Nonce: nonce, PadMode: padMode, PadBucket: padBucket}
	payload, err := hello.Encode()
	if err != nil {
		return nil, err
	}
	_ = ctrl.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if err := writeFrame(ctrl, wire.Frame{Type: wire.FrameHello, Payload: payload}); err != nil {
		return nil, err
	}
	_ = ctrl.SetReadDeadline(time.Now().Add(15 * time.Second))
	br := bufio.NewReaderSize(ctrl, 4096)
	f, err := readFrame(br)
	if err != nil {
		return nil, fmt.Errorf("client: read HELLO_ACK: %w", err)
	}
	if f.Type != wire.FrameHelloAck {
		return nil, fmt.Errorf("client: expected HELLO_ACK, got %d", f.Type)
	}
	ack, err := wire.DecodeHelloAck(f.Payload)
	if err != nil {
		return nil, err
	}
	_ = ctrl.SetReadDeadline(time.Time{})
	_ = ctrl.SetWriteDeadline(time.Time{})
	if ack.Status != 0 {
		conn.CloseWithError(quic.ApplicationErrorCode(wire.AppErrPolicy), "server status")
		return nil, fmt.Errorf("%w: status %d", ErrServerStatus, ack.Status)
	}
	if ack.PolicyResult == 1 && !hybrid {
		conn.CloseWithError(quic.ApplicationErrorCode(wire.AppErrPolicy), "policy mismatch")
		return nil, fmt.Errorf("client: server claims hybrid but TLS negotiated %s", cs.TLS.CurveID)
	}
	if c.pol == svccrypto.Required && ack.PolicyResult != 1 {
		conn.CloseWithError(quic.ApplicationErrorCode(wire.AppErrPolicy), "hybrid required")
		return nil, ErrPolicy
	}
	sess := &Session{
		conn: conn, ctrl: ctrl, ID: ack.SessionID, Hybrid: hybrid, Curve: cs.TLS.CurveID,
		caps: ack.Caps, padBucket: int(ack.PadBucket), client: c,
		udpAssocs:     make(map[uint32]*UDPConn),
		shapingPacing: time.Duration(c.prof.Shaping.PacingMs) * time.Millisecond,
		shapingJitter: time.Duration(c.prof.Shaping.JitterMs) * time.Millisecond,
	}
	c.handshakes.Add(1)
	sessCtx, cancel := context.WithCancel(context.Background())
	go c.controlLoop(sessCtx, sess, br, cancel)
	if sess.caps&wire.CapDatagram != 0 {
		go c.udpLoop(sessCtx, sess)
	}
	c.log.Info("connected",
		"server", endpoint, "session", hex.EncodeToString(sess.ID[:]),
		"group", cs.TLS.CurveID.String(), "hybrid", hybrid, "policy", c.pol.String())
	return sess, nil
}

func paddingParams(p PaddingConfig, mtu int) (uint8, uint16) {
	switch strings.ToLower(strings.TrimSpace(p.Mode)) {
	case "handshake":
		return wire.PadHandshake, 0
	case "buckets":
		return wire.PadBuckets, uint16(p.Bucket)
	case "full":
		// Fixed-size handshake plus fixed-size datagrams, capped by the wire
		// format limit and the configured MTU.
		bucket := mtu
		if bucket > wire.MaxDatagramPayload {
			bucket = wire.MaxDatagramPayload
		}
		return wire.PadHandshake, uint16(bucket)
	default:
		return wire.PadOff, 0
	}
}

// Session returns the current session, dialling if needed.
func (c *Client) Session(ctx context.Context) (*Session, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sess != nil && !c.sess.closed.Load() {
		return c.sess, nil
	}
	sess, err := c.dialOnce(ctx)
	if err != nil {
		return nil, err
	}
	c.sess = sess
	return sess, nil
}

// Close tears down the current session (if any). The client can be reused:
// the next Session/Dial call establishes a fresh connection.
func (c *Client) Close() error {
	var err error
	if c.h3 != nil {
		err = c.h3.Close()
	}
	c.fb = nil
	c.mu.Lock()
	sess := c.sess
	c.sess = nil
	c.mu.Unlock()
	if sess != nil {
		sess.closed.Store(true)
		err = errors.Join(err, sess.conn.CloseWithError(0, "client closed"))
	}
	return err
}

func (c *Client) invalidate(s *Session) {
	c.mu.Lock()
	if c.sess == s {
		c.sess = nil
	}
	c.mu.Unlock()
}

// SessionID returns the current session ID, if any.
func (c *Client) SessionID() string {
	if c.h3 != nil {
		return "h3"
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.sess == nil {
		return ""
	}
	return hex.EncodeToString(c.sess.ID[:])
}

// Hybrid returns whether the current session uses a hybrid key exchange.
func (c *Client) Hybrid() bool {
	if c.fb != nil {
		return svccrypto.IsHybrid(c.fb.curve)
	}
	if c.h3 != nil {
		c.h3.mu.Lock()
		defer c.h3.mu.Unlock()
		if c.h3.conn == nil {
			return false
		}
		return svccrypto.IsHybrid(c.h3.conn.ConnectionState().TLS.CurveID)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.sess != nil && c.sess.Hybrid
}

func (c *Client) controlLoop(ctx context.Context, sess *Session, br *bufio.Reader, cancel context.CancelFunc) {
	defer cancel()
	for {
		f, err := readFrame(br)
		if err != nil {
			sess.closed.Store(true)
			c.invalidate(sess)
			return
		}
		switch f.Type {
		case wire.FramePong:
			// keepalive acknowledgement; nothing to do
		case wire.FrameRekey:
			c.log.Info("server requested rekey; establishing a new hybrid session")
			go c.rekey(sess)
		case wire.FrameClose:
			sess.closed.Store(true)
			c.invalidate(sess)
			return
		default:
			c.log.Warn("unexpected control frame from server", "type", f.Type)
		}
	}
}

func (c *Client) rekey(old *Session) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	ns, err := c.dialOnce(ctx)
	if err != nil {
		c.log.Warn("rekey failed; session will drop", "err", err)
		return
	}
	c.mu.Lock()
	c.sess = ns
	c.mu.Unlock()
	// The old session is left to drain; the server closes it after a grace
	// period.
}

// StreamConn is a proxied bidirectional stream (QUIC stream or a generic
// net.Conn used by the h3 transport).
type StreamConn struct {
	s     *quic.Stream
	conn  net.Conn // non-nil for non-QUIC transports
	r     *bufio.Reader
	once  sync.Once
	bytes *atomic.Uint64
}

// Read implements io.Reader.
func (sc *StreamConn) Read(p []byte) (int, error) {
	if sc.conn != nil {
		n, err := sc.conn.Read(p)
		if n > 0 && sc.bytes != nil {
			sc.bytes.Add(uint64(n))
		}
		return n, err
	}
	n, err := sc.r.Read(p)
	if n > 0 && sc.bytes != nil {
		sc.bytes.Add(uint64(n))
	}
	return n, err
}

// Write implements io.Writer.
func (sc *StreamConn) Write(p []byte) (int, error) {
	if sc.conn != nil {
		n, err := sc.conn.Write(p)
		if n > 0 && sc.bytes != nil {
			sc.bytes.Add(uint64(n))
		}
		return n, err
	}
	n, err := sc.s.Write(p)
	if n > 0 && sc.bytes != nil {
		sc.bytes.Add(uint64(n))
	}
	return n, err
}

// Close closes both directions.
func (sc *StreamConn) Close() error {
	if sc.conn != nil {
		sc.once.Do(func() { _ = sc.conn.Close() })
		return nil
	}
	sc.once.Do(func() {
		_ = sc.s.Close()
	})
	return nil
}

// CloseWrite half-closes the sending direction. Non-QUIC transports may not
// support half-close; the adapter then treats it as a no-op.
func (sc *StreamConn) CloseWrite() error {
	if sc.conn != nil {
		if cw, ok := sc.conn.(interface{ CloseWrite() error }); ok {
			return cw.CloseWrite()
		}
		return nil
	}
	return sc.s.Close()
}

// SetReadDeadline sets the read deadline on the underlying stream.
func (sc *StreamConn) SetReadDeadline(t time.Time) error {
	if sc.conn != nil {
		return sc.conn.SetReadDeadline(t)
	}
	return sc.s.SetReadDeadline(t)
}

// SetWriteDeadline sets the write deadline on the underlying stream.
func (sc *StreamConn) SetWriteDeadline(t time.Time) error {
	if sc.conn != nil {
		return sc.conn.SetWriteDeadline(t)
	}
	return sc.s.SetWriteDeadline(t)
}

// DialTCP opens a proxied TCP stream to target.
func (c *Client) DialTCP(ctx context.Context, target wire.Addr) (*StreamConn, error) {
	if c.fb != nil {
		return c.fb.dialTCP(ctx, target)
	}
	if c.h3 != nil {
		return c.h3.dialTCP(ctx, target)
	}
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		sess, err := c.Session(ctx)
		if err != nil {
			lastErr = err
			waitBackoff(ctx, attempt)
			continue
		}
		openCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		stream, err := sess.conn.OpenStreamSync(openCtx)
		cancel()
		if err != nil {
			lastErr = err
			c.invalidate(sess)
			waitBackoff(ctx, attempt)
			continue
		}
		br, err := openStream(ctx, stream, wire.CmdConnect, target)
		if err != nil {
			_ = stream.Close()
			lastErr = err
			continue
		}
		return &StreamConn{s: stream, r: br, bytes: &c.bytesIn}, nil
	}
	return nil, lastErr
}

func waitBackoff(ctx context.Context, attempt int) {
	d := time.Duration(100*(1<<attempt)) * time.Millisecond
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// openStream writes the OPEN frame and waits for OPEN_REPLY.
func openStream(ctx context.Context, stream *quic.Stream, cmd uint8, target wire.Addr) (*bufio.Reader, error) {
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(15 * time.Second)
	}
	_ = stream.SetWriteDeadline(deadline)
	f := wire.Frame{Type: wire.FrameOpen}
	f.Payload = append(f.Payload, cmd)
	var err error
	f.Payload, err = target.AppendTo(f.Payload)
	if err != nil {
		return nil, err
	}
	if err := writeFrame(stream, f); err != nil {
		return nil, err
	}
	_ = stream.SetReadDeadline(deadline)
	br := bufio.NewReaderSize(stream, 256)
	rf, err := readFrame(br)
	if err != nil {
		return nil, err
	}
	if rf.Type != wire.FrameOpenReply {
		return nil, fmt.Errorf("client: expected OPEN_REPLY, got %d", rf.Type)
	}
	rep, err := wire.DecodeOpenReply(rf.Payload)
	if err != nil {
		return nil, err
	}
	_ = stream.SetReadDeadline(time.Time{})
	_ = stream.SetWriteDeadline(time.Time{})
	if rep.Status != wire.StatusOK {
		return nil, fmt.Errorf("%w: status %d", ErrServerStatus, rep.Status)
	}
	// Return the buffered reader: bytes may have arrived together with
	// OPEN_REPLY and must not be dropped.
	return br, nil
}

// UDPConn is a proxied UDP association. It is backed either by QUIC DATAGRAM
// (unreliable, preferred) or by a length-framed stream when the peer does not
// negotiate datagram support (CapUDPStream).
type UDPConn struct {
	sess   *Session
	assoc  uint32
	target wire.Addr
	ch     chan []byte
	closed atomic.Bool
	dl     atomic.Int64 // read deadline in unix nanoseconds, 0 = none

	stream *StreamConn // non-nil for the stream fallback
	tunnel io.ReadWriteCloser // non-nil for non-QUIC transports (h3)
	buf    []byte
}

// DialUDP opens a UDP association to target, preferring QUIC DATAGRAM and
// falling back to length-framed streams when the peer lacks datagram support.
func (c *Client) DialUDP(ctx context.Context, target wire.Addr) (*UDPConn, error) {
	if c.fb != nil {
		return nil, errors.New("client: h3 fallback (HTTPS CONNECT) does not support UDP")
	}
	if c.h3 != nil {
		return c.h3.dialUDP(ctx, target)
	}
	sess, err := c.Session(ctx)
	if err != nil {
		return nil, err
	}
	if sess.caps&wire.CapDatagram == 0 {
		if sess.caps&wire.CapUDPStream == 0 {
			return nil, fmt.Errorf("client: server supports neither datagrams nor UDP streams")
		}
		sc, err := c.openUDPStream(ctx, target)
		if err != nil {
			return nil, err
		}
		return &UDPConn{sess: sess, target: target, stream: sc, ch: make(chan []byte, 64), buf: make([]byte, 65535)}, nil
	}
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	assoc := binary.BigEndian.Uint32(b)
	u := &UDPConn{sess: sess, assoc: assoc, target: target, ch: make(chan []byte, 64)}
	sess.udpMu.Lock()
	sess.udpAssocs[assoc] = u
	sess.udpMu.Unlock()
	return u, nil
}

// openUDPStream establishes a stream-framed UDP association.
func (c *Client) openUDPStream(ctx context.Context, target wire.Addr) (*StreamConn, error) {
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		sess, err := c.Session(ctx)
		if err != nil {
			lastErr = err
			waitBackoff(ctx, attempt)
			continue
		}
		stream, err := sess.conn.OpenStreamSync(ctx)
		if err != nil {
			lastErr = err
			c.invalidate(sess)
			waitBackoff(ctx, attempt)
			continue
		}
		br, err := openStream(ctx, stream, wire.CmdConnectUDP, target)
		if err != nil {
			_ = stream.Close()
			lastErr = err
			continue
		}
		return &StreamConn{s: stream, r: br, bytes: &c.bytesOut}, nil
	}
	return nil, lastErr
}

// Write sends a datagram.
func (u *UDPConn) Write(p []byte) (int, error) {
	if u.closed.Load() {
		return 0, net.ErrClosed
	}
	if u.sess != nil {
		u.sess.pace()
	}
	if u.tunnel != nil {
		return u.tunnel.Write(p)
	}
	if u.stream != nil {
		if len(p) > 65535 {
			return 0, fmt.Errorf("client: UDP payload too large")
		}
		var hdr [2]byte
		binary.BigEndian.PutUint16(hdr[:], uint16(len(p)))
		if _, err := u.stream.Write(hdr[:]); err != nil {
			return 0, err
		}
		if _, err := u.stream.Write(p); err != nil {
			return 0, err
		}
		return len(p), nil
	}
	dg := wire.Datagram{Assoc: u.assoc, Addr: u.target, Data: p}
	out, err := dg.Encode(u.sess.padBucket)
	if err != nil {
		return 0, err
	}
	if err := u.sess.conn.SendDatagram(out); err != nil {
		return 0, err
	}
	return len(p), nil
}

// Read receives a datagram.
func (u *UDPConn) Read(p []byte) (int, error) {
	if u.tunnel != nil {
		return u.tunnel.Read(p)
	}
	if u.stream != nil {
		if d := u.dl.Load(); d != 0 {
			_ = u.stream.SetReadDeadline(time.Unix(0, d))
		} else {
			_ = u.stream.SetReadDeadline(time.Time{})
		}
		var hdr [2]byte
		if _, err := io.ReadFull(u.stream.r, hdr[:]); err != nil {
			return 0, err
		}
		n := int(binary.BigEndian.Uint16(hdr[:]))
		if n > len(u.buf) {
			return 0, fmt.Errorf("client: UDP frame too large")
		}
		if _, err := io.ReadFull(u.stream.r, u.buf[:n]); err != nil {
			return 0, err
		}
		return copy(p, u.buf[:n]), nil
	}
	if d := u.dl.Load(); d != 0 {
		timer := time.NewTimer(time.Until(time.Unix(0, d)))
		defer timer.Stop()
		select {
		case dd, ok := <-u.ch:
			if !ok {
				return 0, net.ErrClosed
			}
			return copy(p, dd), nil
		case <-timer.C:
			return 0, os.ErrDeadlineExceeded
		}
	}
	d, ok := <-u.ch
	if !ok {
		return 0, net.ErrClosed
	}
	return copy(p, d), nil
}

// SetReadDeadline sets the read deadline.
func (u *UDPConn) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		u.dl.Store(0)
	} else {
		u.dl.Store(t.UnixNano())
	}
	if dc, ok := u.tunnel.(net.Conn); ok {
		return dc.SetReadDeadline(t)
	}
	return nil
}

// Close removes the association.
func (u *UDPConn) Close() error {
	if u.closed.Swap(true) {
		return nil
	}
	if u.tunnel != nil {
		return u.tunnel.Close()
	}
	if u.stream != nil {
		return u.stream.Close()
	}
	u.sess.udpMu.Lock()
	delete(u.sess.udpAssocs, u.assoc)
	u.sess.udpMu.Unlock()
	close(u.ch)
	return nil
}

// LocalAddr implements net.Conn-like semantics for the zero value.
func (u *UDPConn) LocalAddr() net.Addr  { return &net.UDPAddr{} }
func (u *UDPConn) RemoteAddr() net.Addr { return &net.UDPAddr{} }

func (c *Client) udpLoop(ctx context.Context, sess *Session) {
	for {
		b, err := sess.conn.ReceiveDatagram(ctx)
		if err != nil {
			return
		}
		dg, err := wire.ReadDatagram(b)
		if err != nil {
			continue
		}
		sess.udpMu.Lock()
		u := sess.udpAssocs[dg.Assoc]
		sess.udpMu.Unlock()
		if u == nil {
			continue
		}
		select {
		case u.ch <- dg.Data:
		default:
			// drop on backpressure, like a real UDP socket
		}
	}
}

// writeFrame writes one control frame.
func writeFrame(w io.Writer, f wire.Frame) error {
	b, err := f.Encode()
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

// readFrame reads one control frame.
func readFrame(r io.Reader) (wire.Frame, error) {
	var hdr [3]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return wire.Frame{}, err
	}
	n := int(binary.BigEndian.Uint16(hdr[1:3]))
	if n > wire.MaxFrameLen {
		return wire.Frame{}, wire.ErrTooLarge
	}
	p := make([]byte, n)
	if _, err := io.ReadFull(r, p); err != nil {
		return wire.Frame{}, err
	}
	return wire.Frame{Type: hdr[0], Payload: p}, nil
}
