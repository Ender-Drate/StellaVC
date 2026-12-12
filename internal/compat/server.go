package compat

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"stellavc/internal/svccrypto"
)

// Stats is a snapshot of the compatibility plane counters.
type Stats struct {
	// Accepted is the number of authenticated Trojan requests served.
	Accepted int64
	// Rejected is the number of connections refused or dropped before a
	// request was authenticated (TLS failure, policy failure, malformed
	// header, connection limit, rate limit).
	Rejected int64
	// AuthFailures is the number of requests with a wrong password digest.
	AuthFailures int64
	// Handshakes is the number of successful TLS 1.3 handshakes.
	Handshakes int64
	// HybridHandshakes is the subset of Handshakes using a hybrid (ML-KEM)
	// key exchange group.
	HybridHandshakes int64
	// ClassicHandshakes is the subset of Handshakes using a classical group.
	ClassicHandshakes int64
	// Downgrades counts handshakes that negotiated a classical group while
	// the policy is hybrid-preferred. hybrid-required cannot downgrade: the
	// handshake itself fails.
	Downgrades int64
	// ActiveConnections is the number of live TLS connections.
	ActiveConnections int
	// TCPForwards and UDPForwards count served tunnels per command.
	TCPForwards int64
	UDPForwards int64
	// BytesIn is client-to-target payload and BytesOut target-to-client.
	BytesIn  uint64
	BytesOut uint64
	// Groups counts successful handshakes per negotiated TLS group name,
	// e.g. "X25519MLKEM768".
	Groups map[string]int64
}

// metrics holds the live counters behind Stats.
type metrics struct {
	accepted     atomic.Int64
	rejected     atomic.Int64
	authFailures atomic.Int64
	handshakes   atomic.Int64
	hybrid       atomic.Int64
	classic      atomic.Int64
	downgrades   atomic.Int64
	tcpForwards  atomic.Int64
	udpForwards  atomic.Int64
	bytesIn      atomic.Uint64
	bytesOut     atomic.Uint64

	groupMu sync.Mutex
	groups  map[string]int64
}

func newMetrics() *metrics { return &metrics{groups: make(map[string]int64)} }

func (m *metrics) noteGroup(name string) {
	m.groupMu.Lock()
	m.groups[name]++
	m.groupMu.Unlock()
}

func (m *metrics) snapshot(active int64) Stats {
	m.groupMu.Lock()
	groups := make(map[string]int64, len(m.groups))
	for k, v := range m.groups {
		groups[k] = v
	}
	m.groupMu.Unlock()
	return Stats{
		Accepted:          m.accepted.Load(),
		Rejected:          m.rejected.Load(),
		AuthFailures:      m.authFailures.Load(),
		Handshakes:        m.handshakes.Load(),
		HybridHandshakes:  m.hybrid.Load(),
		ClassicHandshakes: m.classic.Load(),
		Downgrades:        m.downgrades.Load(),
		ActiveConnections: int(active),
		TCPForwards:       m.tcpForwards.Load(),
		UDPForwards:       m.udpForwards.Load(),
		BytesIn:           m.bytesIn.Load(),
		BytesOut:          m.bytesOut.Load(),
		Groups:            groups,
	}
}

// Server is the Trojan-over-TLS compatibility plane.
type Server struct {
	cfg     Config
	log     *slog.Logger
	tlsConf *tls.Config
	key     [keyLength]byte
	limiter *failureLimiter
	metrics *metrics

	ln net.Listener

	mu    sync.Mutex
	conns map[net.Conn]struct{}

	active    atomic.Int64
	wg        sync.WaitGroup
	closeOnce sync.Once
	closed    atomic.Bool
}

// New validates cfg and builds a server. It does not bind the listen address;
// call Start for that.
func New(cfg Config) (*Server, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	cert, err := tls.X509KeyPair(cfg.CertPEM, cfg.KeyPEM)
	if err != nil {
		return nil, fmt.Errorf("compat: bad certificate: %w", err)
	}
	s := &Server{
		cfg:     cfg,
		log:     cfg.Logger,
		tlsConf: tlsConfig(cert, cfg.Policy),
		key:     trojanKey(cfg.Password),
		limiter: newFailureLimiter(failureWindow, failureLimit, failureBlock),
		metrics: newMetrics(),
		conns:   make(map[net.Conn]struct{}),
	}
	if cfg.Policy == svccrypto.ClassicalOnly {
		s.log.Warn("SECURITY: trojan compatibility plane uses classical-only key exchange; post-quantum protection is disabled")
	}
	if len(cfg.Password) < 16 {
		s.log.Warn("SECURITY: trojan compatibility password is shorter than 16 characters; use a high-entropy password")
	}
	return s, nil
}

// Start binds the listen address and begins accepting connections.
func (s *Server) Start() error {
	if s.closed.Load() {
		return errors.New("compat: server is closed")
	}
	s.mu.Lock()
	if s.ln != nil {
		s.mu.Unlock()
		return errors.New("compat: server already started")
	}
	ln, err := net.Listen("tcp", s.cfg.Listen)
	if err != nil {
		s.mu.Unlock()
		return fmt.Errorf("compat: listen: %w", err)
	}
	s.ln = ln
	s.mu.Unlock()

	curves := make([]string, 0, len(s.cfg.Policy.CurvePreferences()))
	for _, c := range s.cfg.Policy.CurvePreferences() {
		curves = append(curves, c.String())
	}
	s.log.Info("trojan compatibility plane listening",
		"addr", ln.Addr().String(), "policy", s.cfg.Policy.String(), "curves", curves)

	s.wg.Add(1)
	go s.acceptLoop()
	return nil
}

// Addr returns the bound listen address, or "" before Start.
func (s *Server) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln == nil {
		return ""
	}
	return s.ln.Addr().String()
}

// Connections returns the number of live connections (including connections
// still in the TLS handshake).
func (s *Server) Connections() int { return int(s.active.Load()) }

// Stats snapshots the compatibility plane counters.
func (s *Server) Stats() Stats { return s.metrics.snapshot(s.active.Load()) }

// Policy returns the key-exchange policy enforced by the plane.
func (s *Server) Policy() svccrypto.Policy { return s.cfg.Policy }

// Close stops accepting and closes every live connection.
func (s *Server) Close() error {
	var err error
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		s.mu.Lock()
		if s.ln != nil {
			err = s.ln.Close()
		}
		for c := range s.conns {
			_ = c.Close()
		}
		s.mu.Unlock()

		done := make(chan struct{})
		go func() {
			s.wg.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			err = errors.Join(err, errors.New("compat: close timed out waiting for connections"))
		}
	})
	return err
}

func (s *Server) acceptLoop() {
	defer s.wg.Done()
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			if s.closed.Load() {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			s.log.Error("compat: accept failed", "err", err)
			return
		}
		if !s.admit(conn) {
			continue
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer s.done(conn)
			s.handle(conn)
		}()
	}
}

// admit applies the connection limit and per-IP failure limiter, then tracks
// the connection. Connections refused here are closed by the caller.
func (s *Server) admit(conn net.Conn) bool {
	if s.closed.Load() {
		_ = conn.Close()
		return false
	}
	if int(s.active.Load()) >= s.cfg.MaxConns {
		s.metrics.rejected.Add(1)
		s.log.Debug("compat: connection limit reached", "remote", conn.RemoteAddr().String(), "max_conns", s.cfg.MaxConns)
		_ = conn.Close()
		return false
	}
	if !s.limiter.allow(conn.RemoteAddr()) {
		s.metrics.rejected.Add(1)
		s.log.Warn("compat: client IP rate limited after repeated failures", "remote", conn.RemoteAddr().String())
		_ = conn.Close()
		return false
	}
	s.active.Add(1)
	s.mu.Lock()
	s.conns[conn] = struct{}{}
	s.mu.Unlock()
	return true
}

func (s *Server) done(conn net.Conn) {
	s.mu.Lock()
	delete(s.conns, conn)
	s.mu.Unlock()
	s.active.Add(-1)
	_ = conn.Close()
}

// handle runs one connection: TLS handshake, policy check, Trojan request and
// relay dispatch. Request headers and credentials are never logged.
func (s *Server) handle(raw net.Conn) {
	remote := raw.RemoteAddr()

	ctx, cancel := context.WithTimeout(context.Background(), handshakeTimeout)
	tconn := tls.Server(raw, s.tlsConf)
	err := tconn.HandshakeContext(ctx)
	cancel()
	if err != nil {
		s.metrics.rejected.Add(1)
		s.limiter.fail(remote)
		s.log.Debug("compat: TLS handshake failed", "remote", remote.String(), "err", err)
		return
	}

	cs := tconn.ConnectionState()
	group := cs.CurveID.String()
	hybrid := svccrypto.IsHybrid(cs.CurveID)
	if err := s.cfg.Policy.EnforceNegotiated(cs.CurveID); err != nil {
		// hybrid-preferred reports a downgrade instead of refusing: record it
		// loudly (never silently) and continue. hybrid-required cannot reach
		// this point with a classical group because the TLS handshake itself
		// failed; if it ever did, treat it as a policy violation.
		var downgrade *svccrypto.DowngradeError
		if errors.As(err, &downgrade) {
			s.metrics.downgrades.Add(1)
			s.log.Warn("compat: hybrid key exchange downgraded to a classical group",
				"remote", remote.String(), "group", group, "policy", s.cfg.Policy.String())
		} else {
			s.metrics.rejected.Add(1)
			s.limiter.fail(remote)
			s.log.Warn("compat: negotiated key exchange violates policy",
				"remote", remote.String(), "group", group, "policy", s.cfg.Policy.String(), "err", err)
			return
		}
	}

	s.metrics.handshakes.Add(1)
	s.metrics.noteGroup(group)
	if hybrid {
		s.metrics.hybrid.Add(1)
	} else {
		s.metrics.classic.Add(1)
	}

	_ = tconn.SetReadDeadline(time.Now().Add(s.cfg.IdleTimeout))
	br := bufio.NewReaderSize(&deadlineReader{r: tconn, c: tconn, d: s.cfg.IdleTimeout}, 4096)
	cmd, tgt, err := readRequest(br, s.key)
	if err != nil {
		if errors.Is(err, ErrAuthFailed) {
			s.metrics.authFailures.Add(1)
			s.limiter.fail(remote)
			s.log.Warn("compat: trojan authentication failed", "remote", remote.String())
		} else {
			s.metrics.rejected.Add(1)
			s.limiter.fail(remote)
			s.log.Warn("compat: malformed trojan request", "remote", remote.String(), "err", err)
		}
		return
	}
	if cmd != cmdConnect && cmd != cmdUDPAssociate {
		s.metrics.rejected.Add(1)
		s.log.Warn("compat: unsupported trojan command", "remote", remote.String(), "command", cmd)
		return
	}
	// The raw TLS conn is no longer needed for handshake timing; handlers
	// install their own read/write deadlines.
	_ = tconn.SetReadDeadline(time.Time{})

	s.limiter.success(remote)
	s.metrics.accepted.Add(1)
	s.log.Info("trojan compat session established",
		"remote", remote.String(), "group", group, "hybrid", hybrid, "target", tgt.String(),
		"command", map[byte]string{cmdConnect: "connect", cmdUDPAssociate: "udp-associate"}[cmd])

	switch cmd {
	case cmdConnect:
		s.handleTCP(tconn, br, tgt, remote)
	case cmdUDPAssociate:
		s.handleUDP(tconn, br, remote)
	}
	_ = tconn.Close()
}

// deadlineReader reads from an underlying reader and extends the read deadline
// on c before each read. It lets buffered bytes (payload already sitting in the
// bufio.Reader) be relayed like any other data.
type deadlineReader struct {
	r io.Reader
	c net.Conn
	d time.Duration
}

func (x *deadlineReader) Read(p []byte) (int, error) {
	if x.d > 0 {
		_ = x.c.SetReadDeadline(time.Now().Add(x.d))
	}
	return x.r.Read(p)
}

// deadlineWriter writes to an underlying writer and extends the write deadline
// on c before each write.
type deadlineWriter struct {
	w io.Writer
	c net.Conn
	d time.Duration
}

func (x *deadlineWriter) Write(p []byte) (int, error) {
	if x.d > 0 {
		_ = x.c.SetWriteDeadline(time.Now().Add(x.d))
	}
	return x.w.Write(p)
}

// closeWrite half-closes c when the concrete connection supports it, so a TCP
// relay can propagate EOF in each direction independently.
func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}
