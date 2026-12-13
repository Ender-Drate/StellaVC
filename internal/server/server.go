package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"stellavc/internal/store"
	"stellavc/internal/svccrypto"
	"stellavc/internal/wire"
)

// ErrNotInitialised is returned when the state directory has no PKI material.
var ErrNotInitialised = errors.New("server: state directory not initialised")

// Metric counters exposed by Stats.
type Metrics struct {
	Connections       atomic.Int64
	HandshakesHybrid  atomic.Int64
	HandshakesClassic atomic.Int64
	HandshakeRejects  atomic.Int64
	Downgrades        atomic.Int64
	StreamsOpen       atomic.Int64
	StreamsTotal      atomic.Int64
	BytesIn           atomic.Uint64
	BytesOut          atomic.Uint64
	UDPDatagrams      atomic.Uint64
	AuthFailures      atomic.Int64
}

// Stats is a snapshot of server counters.
type Stats struct {
	Connections       int64
	ActiveSessions    int
	HybridHandshakes  int64
	ClassicHandshakes int64
	HandshakeRejects  int64
	Downgrades        int64
	StreamsOpen       int64
	StreamsTotal      int64
	BytesIn           uint64
	BytesOut          uint64
	UDPDatagrams      uint64
	AuthFailures      int64
}

// Server is the StellaVC server.
type Server struct {
	cfg      *Config
	log      *slog.Logger
	pol      svccrypto.Policy
	st       *store.Store
	ca       *svccrypto.CertPair
	identity *svccrypto.CertPair

	ln      *quic.Listener
	tlsConf *tls.Config
	quicCfg *quic.Config

	h3        *http3.Server
	h3conn    *net.UDPConn
	h3addr    string
	h3limiter *subLimiter

	// Same-port h3 cover dispatch (see quicCoverHandler / quicMuxTLSConfig).
	coverH3     *http3.Server
	h3QuicMu    sync.Mutex
	h3QuicConns map[*quic.Conn]struct{}

	fallback  *http.Server
	fbLn      net.Listener
	fbAddr    string
	fbLimiter *subLimiter

	// compatCloser closes live compatibility-plane connections of a device
	// (set by cmd/stellavc-server when the Trojan plane is enabled).
	compatMu     sync.Mutex
	compatCloser func(deviceID string) int

	h3Mu      sync.Mutex
	h3Tunnels map[string]map[*h3Tunnel]struct{}

	mu       sync.RWMutex
	sessions map[[16]byte]*Session
	byDevice map[string]map[[16]byte]struct{}

	relayPool sync.Pool

	metrics   Metrics
	closeOnce sync.Once

	bootstrap AdminBootstrap
}

// New loads state and builds a server. It does not start listening.
func New(cfg *Config, logger *slog.Logger) (*Server, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if logger == nil {
		logger = slog.Default()
	}
	pol, err := cfg.PolicyValue()
	if err != nil {
		return nil, err
	}
	master, err := LoadMasterKey(cfg.StateDir)
	if err != nil {
		return nil, err
	}
	st, err := store.Open(DatabasePath(cfg.StateDir), master)
	if err != nil {
		return nil, err
	}
	ca, err := svccrypto.LoadPair(PKIDir(cfg.StateDir), "ca")
	if err != nil {
		st.Close()
		return nil, fmt.Errorf("%w: %v (run 'stellavc-server init' first)", ErrNotInitialised, err)
	}
	identity, err := svccrypto.LoadPair(PKIDir(cfg.StateDir), "server")
	if err != nil {
		st.Close()
		return nil, fmt.Errorf("%w: %v (run 'stellavc-server init' first)", ErrNotInitialised, err)
	}
	s := &Server{
		cfg: cfg, log: logger, pol: pol, st: st, ca: ca, identity: identity,
		sessions: make(map[[16]byte]*Session),
		byDevice: make(map[string]map[[16]byte]struct{}),
	}
	h3lim := newSubLimiter(120, time.Minute)
	s.h3limiter = h3lim
	s.fbLimiter = newSubLimiter(120, time.Minute)
	s.relayPool.New = func() any {
		b := make([]byte, cfg.RelayBuffer)
		return &b
	}
	tlsConf, err := svccrypto.ServerTLSConfig(identity, ca.Cert, pol, s.authenticate)
	if err != nil {
		st.Close()
		return nil, err
	}
	s.tlsConf = tlsConf
	s.quicCfg = &quic.Config{
		MaxIdleTimeout:                 cfg.IdleTimeout.Duration(),
		HandshakeIdleTimeout:           cfg.HandshakeTimeout.Duration(),
		MaxIncomingStreams:             cfg.MaxStreams,
		MaxIncomingUniStreams:          16,
		InitialStreamReceiveWindow:     cfg.InitialStreamWindow,
		MaxStreamReceiveWindow:         cfg.MaxStreamWindow,
		InitialConnectionReceiveWindow: cfg.InitialConnWindow,
		MaxConnectionReceiveWindow:     cfg.MaxConnWindow,
		EnableDatagrams:                cfg.UDP,
		InitialPacketSize:              uint16(cfg.MTU),
		Allow0RTT:                      false,
		KeepAlivePeriod:                0,
	}
	return s, nil
}

// Store exposes the persistence layer (used by the admin and control planes).
func (s *Server) Store() *store.Store { return s.st }

// CA returns the deployment CA (used by the admin plane to issue devices).
func (s *Server) CA() *svccrypto.CertPair { return s.ca }

// Config returns the running configuration.
func (s *Server) Config() *Config { return s.cfg }

// Policy returns the effective key-exchange policy.
func (s *Server) Policy() svccrypto.Policy { return s.pol }

// Start begins listening. It returns once the listener is bound.
func (s *Server) Start(ctx context.Context) error {
	if s.cfg.Transport == "h3" {
		addr, err := net.ResolveUDPAddr("udp", s.cfg.H3Listen)
		if err != nil {
			return fmt.Errorf("server: resolve h3_listen: %w", err)
		}
		conn, err := net.ListenUDP("udp", addr)
		if err != nil {
			return fmt.Errorf("server: listen h3: %w", err)
		}
		if err := s.StartH3On(ctx, conn); err != nil {
			return err
		}
		if s.cfg.FallbackListen != "" {
			if err := s.startFallback(); err != nil {
				return err
			}
		}
		return nil
	}
	tlsCfg := s.tlsConf
	qcfg := s.quicCfg
	if s.cfg.CoverOnQuic {
		// Serve an h3 cover site on the same UDP port for h3 ALPN probes while
		// keeping the StellaVC/1 ALPN on mTLS.
		tlsCfg = s.quicMuxTLSConfig()
		qcopy := *s.quicCfg
		qcopy.EnableDatagrams = true
		qcfg = &qcopy
		s.coverH3 = &http3.Server{
			Handler:         s.quicCoverHandler(),
			EnableDatagrams: true,
			QUICConfig:      qcfg,
		}
	}
	ln, err := quic.ListenAddr(s.cfg.Listen, tlsCfg, qcfg)
	if err != nil {
		return err
	}
	s.ln = ln
	return nil
}

// StartOn begins listening on a caller-provided packet connection, which lets
// tests and advanced deployments wrap the socket (metrics, BPF, etc.).
func (s *Server) StartOn(ctx context.Context, conn net.PacketConn) error {
	ln, err := quic.Listen(conn, s.tlsConf, s.quicCfg)
	if err != nil {
		return err
	}
	s.ln = ln
	return nil
}

// Addr returns the bound UDP address.
func (s *Server) Addr() string {
	if s.h3addr != "" {
		return s.h3addr
	}
	if s.ln == nil {
		return ""
	}
	return s.ln.Addr().String()
}

// Serve accepts connections until ctx is cancelled.
func (s *Server) Serve(ctx context.Context) error {
	if s.h3 != nil {
		// The http3 server serves connections in its own goroutines; block
		// until the caller stops the process.
		<-ctx.Done()
		return nil
	}
	if s.ln == nil {
		return errors.New("server: not started")
	}
	if s.pol == svccrypto.ClassicalOnly {
		s.log.Warn("SECURITY: classical-only policy is active; post-quantum key exchange is disabled")
	}
	for {
		conn, err := s.ln.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var nerr interface{ Temporary() bool }
			if errors.As(err, &nerr) && nerr.Temporary() {
				time.Sleep(10 * time.Millisecond)
				continue
			}
			return err
		}
		if s.coverH3 != nil && conn.ConnectionState().TLS.NegotiatedProtocol == http3.NextProtoH3 {
			go s.serveH3OnQuic(conn)
			continue
		}
		go s.handleConn(ctx, conn)
	}
}

// Close shuts the listener and all sessions down.
func (s *Server) Close() error {
	var err error
	s.closeOnce.Do(func() {
		s.closeAllH3Tunnels()
		s.mu.Lock()
		for _, sess := range s.sessions {
			sess.Close(wire.AppErrShutdown, "server shutdown")
		}
		s.mu.Unlock()
		if s.ln != nil {
			err = s.ln.Close()
		}
		if s.coverH3 != nil {
			err = errors.Join(err, s.coverH3.Close())
		}
		s.h3QuicMu.Lock()
		for conn := range s.h3QuicConns {
			_ = conn.CloseWithError(0, "server shutdown")
		}
		s.h3QuicMu.Unlock()
		if s.h3 != nil {
			err = errors.Join(err, s.h3.Close())
		}
		if s.h3conn != nil {
			err = errors.Join(err, s.h3conn.Close())
		}
		if s.fallback != nil {
			err = errors.Join(err, s.fallback.Close())
		}
		if s.fbLn != nil {
			err = errors.Join(err, s.fbLn.Close())
		}
		err = errors.Join(err, s.st.Close())
	})
	return err
}

// Stats snapshots the counters.
func (s *Server) Stats() Stats {
	s.mu.RLock()
	active := len(s.sessions)
	s.mu.RUnlock()
	return Stats{
		Connections:       s.metrics.Connections.Load(),
		ActiveSessions:    active,
		HybridHandshakes:  s.metrics.HandshakesHybrid.Load(),
		ClassicHandshakes: s.metrics.HandshakesClassic.Load(),
		HandshakeRejects:  s.metrics.HandshakeRejects.Load(),
		Downgrades:        s.metrics.Downgrades.Load(),
		StreamsOpen:       s.metrics.StreamsOpen.Load(),
		StreamsTotal:      s.metrics.StreamsTotal.Load(),
		BytesIn:           s.metrics.BytesIn.Load(),
		BytesOut:          s.metrics.BytesOut.Load(),
		UDPDatagrams:      s.metrics.UDPDatagrams.Load(),
		AuthFailures:      s.metrics.AuthFailures.Load(),
	}
}

// authenticate runs inside the TLS handshake (VerifyConnection). It enforces
// device revocation and the per-device hybrid downgrade guard.
func (s *Server) authenticate(cert *x509.Certificate, cs tls.ConnectionState) error {
	serial := hex.EncodeToString(cert.SerialNumber.Bytes())
	dev, err := s.st.GetDeviceBySerial(serial)
	if err != nil {
		s.metrics.AuthFailures.Add(1)
		return fmt.Errorf("server: unknown device certificate (serial %s)", serial)
	}
	if dev.Revoked() {
		s.metrics.AuthFailures.Add(1)
		return fmt.Errorf("server: device %s revoked", dev.ID)
	}
	if dev.Expired(time.Now()) {
		s.metrics.AuthFailures.Add(1)
		return fmt.Errorf("server: device %s certificate expired", dev.ID)
	}
	hybrid := svccrypto.IsHybrid(cs.CurveID)
	if !hybrid && dev.LastHybrid {
		u, uerr := s.st.GetUserByID(dev.UserID)
		require := uerr == nil && u.RequireHybrid
		if s.pol == svccrypto.Required || require {
			s.metrics.Downgrades.Add(1)
			s.log.Warn("rejected classical handshake for device that previously negotiated hybrid",
				"device", dev.ID, "group", cs.CurveID.String(), "require_hybrid", require)
			return fmt.Errorf("server: device %s previously used hybrid key exchange; classical session refused", dev.ID)
		}
		s.metrics.Downgrades.Add(1)
		s.log.Warn("downgrade accepted (admin authorisation required in policy)",
			"device", dev.ID, "group", cs.CurveID.String())
	}
	return nil
}

func (s *Server) handleConn(parent context.Context, conn *quic.Conn) {
	cs := conn.ConnectionState()
	hybrid := svccrypto.IsHybrid(cs.TLS.CurveID)
	if hybrid {
		s.metrics.HandshakesHybrid.Add(1)
	} else {
		s.metrics.HandshakesClassic.Add(1)
	}
	s.metrics.Connections.Add(1)

	serial := ""
	deviceID := ""
	if len(cs.TLS.PeerCertificates) > 0 {
		serial = hex.EncodeToString(cs.TLS.PeerCertificates[0].SerialNumber.Bytes())
	}
	dev, err := s.st.GetDeviceBySerial(serial)
	if err != nil {
		s.metrics.HandshakeRejects.Add(1)
		conn.CloseWithError(quic.ApplicationErrorCode(wire.AppErrAuth), "unknown device")
		return
	}
	deviceID = dev.ID

	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	// Enforce the configured connection ceiling before doing any work.
	if s.cfg.MaxConnections > 0 && s.SessionCount() >= s.cfg.MaxConnections {
		s.metrics.HandshakeRejects.Add(1)
		conn.CloseWithError(quic.ApplicationErrorCode(wire.AppErrShutdown), "server at capacity")
		return
	}
	go func() {
		select {
		case <-ctx.Done():
		case <-conn.Context().Done():
			cancel()
		}
	}()

	// The control stream must be the first client-initiated bidirectional
	// stream. A client that opens data first is misbehaving: close.
	acceptCtx, acceptCancel := context.WithTimeout(ctx, s.cfg.HandshakeTimeout.Duration())
	ctrlStream, err := conn.AcceptStream(acceptCtx)
	acceptCancel()
	if err != nil {
		s.metrics.HandshakeRejects.Add(1)
		conn.CloseWithError(quic.ApplicationErrorCode(wire.AppErrProtocol), "no control stream")
		return
	}
	sess := &Session{
		DeviceID:   deviceID,
		UserID:     dev.UserID,
		Conn:       conn,
		Hybrid:     hybrid,
		Curve:      cs.TLS.CurveID,
		StartedAt:  time.Now(),
		policy:     s.cfg.Policy,
		rekeyAfter: s.cfg.RekeyAfter.Duration(),
	}
	if err := s.controlHandshake(ctx, sess, ctrlStream); err != nil {
		s.log.Info("control handshake failed", "device", deviceID, "err", err)
		s.metrics.HandshakeRejects.Add(1)
		conn.CloseWithError(quic.ApplicationErrorCode(wire.AppErrProtocol), "handshake failed")
		return
	}
	s.register(sess)
	defer s.unregister(sess)
	// Close the session when the device certificate expires, even if the
	// client keeps the connection alive.
	if until := time.Until(dev.ExpiresAt); until > 0 {
		timer := time.AfterFunc(until, func() {
			s.log.Info("closing session: device certificate expired",
				"device", deviceID, "session", hex.EncodeToString(sess.ID[:]))
			sess.Close(wire.AppErrAuth, "certificate expired")
		})
		defer timer.Stop()
	}
	s.log.Info("session established",
		"device", deviceID, "session", hex.EncodeToString(sess.ID[:]),
		"group", cs.TLS.CurveID.String(), "hybrid", hybrid, "remote", conn.RemoteAddr().String())
	_ = s.st.TouchDevice(deviceID, cs.TLS.CurveID.String(), hybrid)
	_ = s.st.AppendAudit("system", "session.connect", deviceID,
		fmt.Sprintf("session=%s group=%s hybrid=%t remote=%s", hex.EncodeToString(sess.ID[:]), cs.TLS.CurveID.String(), hybrid, conn.RemoteAddr()))

	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	_ = ticker
	if sess.rekeyAfter > 0 {
		go sess.rekeyTimer()
	}

	// Accept proxied streams.
	for {
		stream, err := conn.AcceptStream(ctx)
		if err != nil {
			return
		}
		if sess.Streams.Load() >= s.cfg.MaxStreams {
			stream.Close()
			continue
		}
		s.metrics.StreamsOpen.Add(1)
		s.metrics.StreamsTotal.Add(1)
		sess.Streams.Add(1)
		go func() {
			defer func() {
				sess.Streams.Add(-1)
				s.metrics.StreamsOpen.Add(-1)
			}()
			s.handleStream(ctx, sess, stream)
		}()
	}
}

func (s *Server) register(sess *Session) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions[sess.ID] = sess
	if s.byDevice[sess.DeviceID] == nil {
		s.byDevice[sess.DeviceID] = make(map[[16]byte]struct{})
	}
	s.byDevice[sess.DeviceID][sess.ID] = struct{}{}
}

func (s *Server) unregister(sess *Session) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, sess.ID)
	if m := s.byDevice[sess.DeviceID]; m != nil {
		delete(m, sess.ID)
		if len(m) == 0 {
			delete(s.byDevice, sess.DeviceID)
		}
	}
}

// RevokeSessionsForDevice closes every live session of a device and returns
// the number of sessions terminated.
// SetCompatCloser registers a callback that closes live compatibility-plane
// (Trojan) connections for a device. It is called by device revocation.
func (s *Server) SetCompatCloser(fn func(deviceID string) int) {
	s.compatMu.Lock()
	s.compatCloser = fn
	s.compatMu.Unlock()
}

// RevokeSessionsForDevice closes every live session and compat connection of a
// device and returns how many were closed.
func (s *Server) RevokeSessionsForDevice(deviceID string) int {
	s.mu.Lock()
	ids := make([][16]byte, 0, len(s.byDevice[deviceID]))
	for id := range s.byDevice[deviceID] {
		ids = append(ids, id)
	}
	s.mu.Unlock()
	for _, id := range ids {
		s.mu.RLock()
		sess := s.sessions[id]
		s.mu.RUnlock()
		if sess != nil {
			sess.Close(wire.AppErrSessionRevoked, "session revoked")
		}
	}
	closed := len(ids) + s.closeH3Tunnels(deviceID)
	s.compatMu.Lock()
	closer := s.compatCloser
	s.compatMu.Unlock()
	if closer != nil {
		closed += closer(deviceID)
	}
	return closed
}

// RevokeSessionsForUser closes every live session belonging to a user.
func (s *Server) RevokeSessionsForUser(userID string) int {
	s.mu.RLock()
	var ids [][16]byte
	for id, sess := range s.sessions {
		if sess.UserID == userID {
			ids = append(ids, id)
		}
	}
	s.mu.RUnlock()
	n := 0
	for _, id := range ids {
		s.mu.RLock()
		sess := s.sessions[id]
		s.mu.RUnlock()
		if sess != nil {
			sess.Close(wire.AppErrSessionRevoked, "session revoked")
			n++
		}
	}
	return n
}

// SessionCount returns the number of live sessions.
func (s *Server) SessionCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.sessions)
}
