package server

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"stellavc/internal/store"
)

// h3CoverPage is the static page served on GET / by the h3 transport. It is
// deliberately boring: the endpoint should look like a normal HTTPS site to a
// passive observer or an active prober.
const h3CoverPage = `<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Welcome</title>
<meta name="viewport" content="width=device-width, initial-scale=1">
</head>
<body style="font-family:system-ui,sans-serif;max-width:40rem;margin:4rem auto;padding:0 1rem">
<h1>Welcome</h1>
<p>This site is served over HTTP/3.</p>
</body>
</html>
`

// StartH3On starts the HTTP/3 transport on a caller-provided UDP socket.
func (s *Server) StartH3On(ctx context.Context, conn net.PacketConn) error {
	tlsConf := s.h3TLSConfig()
	srv := &http3.Server{
		TLSConfig:       tlsConf,
		Handler:         s.h3Handler(),
		EnableDatagrams: true,
		QUICConfig:      &quic.Config{EnableDatagrams: true},
		MaxHeaderBytes:  1 << 16,
		Logger:          s.log.With("transport", "h3"),
	}
	// Keep the raw socket so Addr/Close work for both *net.UDPConn and wrapped
	// packet connections.
	if udp, ok := conn.(*net.UDPConn); ok {
		s.h3conn = udp
	}
	s.h3 = srv
	s.h3addr = conn.LocalAddr().String()
	go func() {
		if err := srv.Serve(conn); err != nil && ctx.Err() == nil && !isClosedErr(err) {
			s.log.Warn("h3 transport stopped", "err", err)
		}
	}()
	return nil
}

func isClosedErr(err error) bool {
	return err != nil && (strings.Contains(err.Error(), "closed") || strings.Contains(err.Error(), "use of closed"))
}

// h3TLSConfig derives the HTTP/3 TLS configuration from the QUIC one: same
// certificate and hybrid curve policy, but no client certificates (the h3
// profile authenticates with a bearer capability inside TLS).
func (s *Server) h3TLSConfig() *tls.Config {
	base := s.tlsConf.Clone()
	base.NextProtos = []string{http3.NextProtoH3}
	base.ClientAuth = tls.NoClientCert
	base.ClientCAs = nil
	base.VerifyConnection = nil
	base.VerifyPeerCertificate = nil
	return base
}

func (s *Server) addr() string {
	if s.h3addr != "" {
		return s.h3addr
	}
	return s.Addr()
}

// h3Handler routes cover-site requests and CONNECT / CONNECT-UDP tunnels.
func (s *Server) h3Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.h3limiter.allow(clientIP(r)) {
			w.Header().Set("Retry-After", "60")
			http.Error(w, "rate limited", http.StatusTooManyRequests)
			return
		}
		switch r.Method {
		case http.MethodConnect:
			s.h3Proxy(w, r)
		case http.MethodGet, http.MethodHead:
			s.serveCover(w, r)
		default:
			w.Header().Set("Allow", "GET, HEAD, CONNECT")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})
}

// h3Proxy validates the bearer capability and dispatches TCP vs UDP tunnels.
func (s *Server) h3Proxy(w http.ResponseWriter, r *http.Request) {
	dev, err := s.h3Authorize(r)
	if err != nil {
		w.Header().Set("WWW-Authenticate", `Bearer realm="proxy"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	target := r.Host
	if target == "" {
		target = r.URL.Host
	}
	if _, _, err := net.SplitHostPort(target); err != nil {
		http.Error(w, "bad target", http.StatusBadRequest)
		return
	}
	if r.Proto == "connect-udp" {
		s.h3ProxyUDP(w, r, dev, target)
		return
	}
	s.h3ProxyTCP(w, r, dev, target)
}

// h3Authorize checks the X-Device-Id header plus the Bearer capability issued
// in the profile. Tokens rotate with the device certificate serial.
func (s *Server) h3Authorize(r *http.Request) (*store.Device, error) {
	deviceID := r.Header.Get("X-Device-Id")
	auth := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if deviceID == "" || !strings.HasPrefix(auth, prefix) {
		return nil, fmt.Errorf("missing credentials")
	}
	token := strings.TrimPrefix(auth, prefix)
	if token == "" {
		return nil, fmt.Errorf("missing token")
	}
	dev, err := s.st.GetDevice(deviceID)
	if err != nil {
		return nil, err
	}
	if dev.Revoked() {
		return nil, fmt.Errorf("device revoked")
	}
	if dev.Expired(time.Now()) {
		return nil, fmt.Errorf("device certificate expired")
	}
	want := s.st.Capability("h3", dev.ID, dev.Serial)
	if subtle.ConstantTimeCompare([]byte(token), []byte(want)) != 1 {
		return nil, fmt.Errorf("bad capability")
	}
	active, err := s.st.HasActiveSubscription(dev.ID)
	if err != nil {
		return nil, err
	}
	if !active {
		return nil, fmt.Errorf("subscription inactive")
	}
	return dev, nil
}

func (s *Server) h3ProxyTCP(w http.ResponseWriter, r *http.Request, dev *store.Device, target string) {
	upstream, err := net.DialTimeout("tcp", target, 10*time.Second)
	if err != nil {
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return
	}
	defer upstream.Close()
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	streamer, ok := w.(http3.HTTPStreamer)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	s.log.Debug("h3 tcp connect", "device", dev.ID, "target", target)
	w.WriteHeader(http.StatusOK)
	flusher.Flush()
	hs := streamer.HTTPStream()
	defer hs.Close()
	tunnel := s.registerH3Tunnel(dev.ID, dev.ExpiresAt, func() { _ = hs.Close() })
	defer s.unregisterH3Tunnel(dev.ID, tunnel)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upstream, hs)
		if cw, ok := upstream.(*net.TCPConn); ok {
			_ = cw.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(hs, upstream)
	}()
	wg.Wait()
}

func (s *Server) h3ProxyUDP(w http.ResponseWriter, r *http.Request, dev *store.Device, target string) {
	udpTarget, err := net.ResolveUDPAddr("udp", target)
	if err != nil {
		http.Error(w, "bad target", http.StatusBadRequest)
		return
	}
	upstream, err := net.DialUDP("udp", nil, udpTarget)
	if err != nil {
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return
	}
	defer upstream.Close()
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	streamer, ok := w.(http3.HTTPStreamer)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	s.log.Debug("h3 udp connect", "device", dev.ID, "target", target)
	w.WriteHeader(http.StatusOK)
	flusher.Flush()
	hs := streamer.HTTPStream()
	defer hs.Close()
	tunnel := s.registerH3Tunnel(dev.ID, dev.ExpiresAt, func() { _ = hs.Close() })
	defer s.unregisterH3Tunnel(dev.ID, tunnel)
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	go func() {
		buf := make([]byte, 64*1024)
		for {
			n, err := upstream.Read(buf)
			if n > 0 {
				if err := hs.SendDatagram(buf[:n]); err != nil {
					cancel()
					return
				}
			}
			if err != nil {
				cancel()
				return
			}
		}
	}()
	for {
		d, err := hs.ReceiveDatagram(ctx)
		if err != nil {
			return
		}
		if _, err := upstream.Write(d); err != nil {
			return
		}
	}
}

// h3Tunnel is an active h3 CONNECT / CONNECT-UDP or fallback CONNECT tunnel.
// Tunnels are tracked so they can be closed when the device is revoked or its
// certificate expires.
type h3Tunnel struct {
	once    sync.Once
	closeFn func()
	timer   *time.Timer
}

// Close closes the tunnel exactly once and stops its expiry timer.
func (t *h3Tunnel) Close() {
	t.once.Do(func() {
		if t.timer != nil {
			t.timer.Stop()
		}
		t.closeFn()
	})
}

// registerH3Tunnel tracks a tunnel and schedules closure at the certificate
// expiry time.
func (s *Server) registerH3Tunnel(deviceID string, expiresAt time.Time, closeFn func()) *h3Tunnel {
	t := &h3Tunnel{closeFn: closeFn}
	if until := time.Until(expiresAt); until > 0 {
		t.timer = time.AfterFunc(until, func() {
			s.log.Info("closing h3 tunnel: device certificate expired", "device", deviceID)
			t.Close()
		})
	} else {
		t.Close()
	}
	s.h3Mu.Lock()
	if s.h3Tunnels == nil {
		s.h3Tunnels = make(map[string]map[*h3Tunnel]struct{})
	}
	if s.h3Tunnels[deviceID] == nil {
		s.h3Tunnels[deviceID] = make(map[*h3Tunnel]struct{})
	}
	s.h3Tunnels[deviceID][t] = struct{}{}
	s.h3Mu.Unlock()
	return t
}

func (s *Server) unregisterH3Tunnel(deviceID string, t *h3Tunnel) {
	s.h3Mu.Lock()
	if m := s.h3Tunnels[deviceID]; m != nil {
		delete(m, t)
		if len(m) == 0 {
			delete(s.h3Tunnels, deviceID)
		}
	}
	s.h3Mu.Unlock()
}

// closeH3Tunnels closes every tracked tunnel of a device and returns the count.
func (s *Server) closeH3Tunnels(deviceID string) int {
	s.h3Mu.Lock()
	var tunnels []*h3Tunnel
	for t := range s.h3Tunnels[deviceID] {
		tunnels = append(tunnels, t)
	}
	delete(s.h3Tunnels, deviceID)
	s.h3Mu.Unlock()
	for _, t := range tunnels {
		t.Close()
	}
	return len(tunnels)
}

func (s *Server) closeAllH3Tunnels() {
	s.h3Mu.Lock()
	all := s.h3Tunnels
	s.h3Tunnels = nil
	s.h3Mu.Unlock()
	for _, tunnels := range all {
		for t := range tunnels {
			t.Close()
		}
	}
}
// quicMuxTLSConfig dispatches the default QUIC listener by ALPN: clients that
// offer h3 get the cover-site TLS config (no client certificate), everything
// else uses the StellaVC/1 mTLS configuration.
func (s *Server) quicMuxTLSConfig() *tls.Config {
	h3cfg := s.h3TLSConfig()
	mux := s.tlsConf.Clone()
	mux.NextProtos = []string{"stellavc/1"}
	mux.GetConfigForClient = func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
		for _, p := range chi.SupportedProtos {
			if p == http3.NextProtoH3 {
				return h3cfg, nil
			}
		}
		return nil, nil
	}
	return mux
}

// quicCoverHandler serves the cover site to h3 probes on the QUIC port.
// CONNECT is refused unless h3_on_quic is explicitly enabled.
func (s *Server) quicCoverHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.h3limiter.allow(clientIP(r)) {
			w.Header().Set("Retry-After", "60")
			http.Error(w, "rate limited", http.StatusTooManyRequests)
			return
		}
		switch r.Method {
		case http.MethodConnect:
			if !s.cfg.H3OnQuic {
				w.Header().Set("WWW-Authenticate", `Bearer realm="proxy"`)
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			s.h3Proxy(w, r)
		case http.MethodGet, http.MethodHead:
			s.serveCover(w, r)
		default:
			w.Header().Set("Allow", "GET, HEAD, CONNECT")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})
}

// serveH3OnQuic runs the HTTP/3 handler on one QUIC connection accepted by the
// main (mTLS) listener whose negotiated ALPN is h3.
func (s *Server) serveH3OnQuic(conn *quic.Conn) {
	s.h3QuicMu.Lock()
	if s.h3QuicConns == nil {
		s.h3QuicConns = make(map[*quic.Conn]struct{})
	}
	s.h3QuicConns[conn] = struct{}{}
	s.h3QuicMu.Unlock()
	defer func() {
		s.h3QuicMu.Lock()
		delete(s.h3QuicConns, conn)
		s.h3QuicMu.Unlock()
		_ = conn.CloseWithError(0, "")
	}()
	if err := s.coverH3.ServeQUICConn(conn); err != nil && !isClosedErr(err) && !errors.Is(err, http.ErrServerClosed) {
		s.log.Debug("h3 cover connection ended", "err", err)
	}
}