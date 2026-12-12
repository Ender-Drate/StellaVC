package compat

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"stellavc/internal/svccrypto"
)

// testCertPEM issues a short-lived server certificate for localhost.
func testCertPEM(t *testing.T) (certPEM, keyPEM []byte) {
	t.Helper()
	ca, err := svccrypto.NewCA("compat-test-ca", time.Hour)
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	srv, err := ca.IssueServer([]string{"localhost", "127.0.0.1", "::1"}, time.Hour)
	if err != nil {
		t.Fatalf("IssueServer: %v", err)
	}
	return srv.CertPEM, srv.KeyPEM
}

// newCompatServer starts a compatibility server on 127.0.0.1:0 for a test.
func newCompatServer(t *testing.T, pol svccrypto.Policy, idle time.Duration, maxConns int, logger *slog.Logger) (*Server, string) {
	t.Helper()
	certPEM, keyPEM := testCertPEM(t)
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	s, err := New(Config{
		Listen:      "127.0.0.1:0",
		Password:    testPassword,
		CertPEM:     certPEM,
		KeyPEM:      keyPEM,
		Policy:      pol,
		IdleTimeout: idle,
		MaxConns:    maxConns,
		Logger:      logger,
	})
	if err != nil {
		t.Fatalf("compat.New: %v", err)
	}
	if err := s.Start(); err != nil {
		t.Fatalf("compat.Start: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, s.Addr()
}

// dialCompat performs a TLS 1.3 handshake with the compatibility server.
// curves nil means the Go default group list.
func dialCompat(t *testing.T, addr string, curves []tls.CurveID) (*tls.Conn, error) {
	t.Helper()
	cfg := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, // test-only self-signed certificate
		ServerName:         "localhost",
	}
	if curves != nil {
		cfg.CurvePreferences = curves
	}
	raw, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	c := tls.Client(raw, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := c.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return c, nil
}

func mustDialCompat(t *testing.T, addr string) *tls.Conn {
	t.Helper()
	c, err := dialCompat(t, addr, nil)
	if err != nil {
		t.Fatalf("TLS dial: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func splitHostPort(t *testing.T, addr string) (string, int) {
	t.Helper()
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("SplitHostPort(%q): %v", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("bad port %q: %v", portStr, err)
	}
	return host, port
}

// startTCPEcho runs a TCP echo server and returns its address.
func startTCPEcho(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()
	return ln.Addr().String()
}

// startTCPReadAllResponder accepts one connection, reads until EOF, writes
// response and closes. It proves that half-close is propagated end to end.
func startTCPReadAllResponder(t *testing.T, response string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen responder: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(io.Discard, c)
				_, _ = io.WriteString(c, response)
			}(c)
		}
	}()
	return ln.Addr().String()
}

// startUDPEcho runs a UDP echo server and returns its address.
func startUDPEcho(t *testing.T) *net.UDPAddr {
	t.Helper()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen udp echo: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteToUDP(buf[:n], addr)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr)
}

// waitFor polls cond until it returns true or a timeout expires.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestTCPForwardEcho(t *testing.T) {
	echoAddr := startTCPEcho(t)
	srv, addr := newCompatServer(t, svccrypto.Required, 0, 0, nil)

	c := mustDialCompat(t, addr)
	host, port := splitHostPort(t, echoAddr)
	payload := []byte("hello over trojan tcp")
	// Header and payload in one write exercises the "payload already buffered
	// by the header reader" path.
	if _, err := c.Write(append(buildRequest(testPassword, cmdConnect, host, port), payload...)); err != nil {
		t.Fatalf("write request: %v", err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echo = %q, want %q", got, payload)
	}

	waitFor(t, "forward counters", func() bool {
		st := srv.Stats()
		return st.Accepted == 1 && st.TCPForwards == 1
	})
	// Byte counters are published when the relay finishes.
	_ = c.Close()
	waitFor(t, "byte counters", func() bool {
		return srv.Stats().BytesIn >= uint64(len(payload))
	})
	st := srv.Stats()
	if st.Handshakes != 1 || st.HybridHandshakes != 1 || st.ClassicHandshakes != 0 {
		t.Fatalf("handshake stats = %+v, want one hybrid handshake", st)
	}
	if st.Groups["X25519MLKEM768"] != 1 {
		t.Fatalf("group counters = %v, want X25519MLKEM768=1", st.Groups)
	}
	if st.Downgrades != 0 {
		t.Fatalf("downgrades = %d, want 0", st.Downgrades)
	}
}

func TestTCPHalfClose(t *testing.T) {
	responder := startTCPReadAllResponder(t, "RESPONSE-AFTER-EOF")
	srv, addr := newCompatServer(t, svccrypto.Required, 0, 0, nil)

	c := mustDialCompat(t, addr)
	host, port := splitHostPort(t, responder)
	if _, err := c.Write(append(buildRequest(testPassword, cmdConnect, host, port), []byte("request-body")...)); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := c.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	if string(got) != "RESPONSE-AFTER-EOF" {
		t.Fatalf("response = %q", got)
	}
	waitFor(t, "bytes out", func() bool { return srv.Stats().BytesOut >= uint64(len(got)) })
}

func TestTCPWrongPassword(t *testing.T) {
	echoAddr := startTCPEcho(t)
	srv, addr := newCompatServer(t, svccrypto.Required, 0, 0, nil)
	host, port := splitHostPort(t, echoAddr)

	c := mustDialCompat(t, addr)
	if _, err := c.Write(buildRequest("definitely-not-the-password", cmdConnect, host, port)); err != nil {
		t.Fatalf("write: %v", err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var one [1]byte
	if _, err := c.Read(one[:]); err == nil {
		t.Fatal("server kept the connection open after a wrong password")
	}
	waitFor(t, "auth failure counter", func() bool { return srv.Stats().AuthFailures == 1 })
	st := srv.Stats()
	if st.Accepted != 0 || st.TCPForwards != 0 {
		t.Fatalf("accepted/forwarded after auth failure: %+v", st)
	}
}

func TestRequiredPolicyRejectsClassicalOnlyClient(t *testing.T) {
	srv, addr := newCompatServer(t, svccrypto.Required, 0, 0, nil)
	if _, err := dialCompat(t, addr, []tls.CurveID{tls.X25519, tls.CurveP256}); err == nil {
		t.Fatal("hybrid-required server completed a handshake with a classical-only client")
	}
	// The failed handshake is visible in the reject counter, never a silent
	// downgrade.
	waitFor(t, "reject counter", func() bool { return srv.Stats().Rejected >= 1 })
	if st := srv.Stats(); st.HybridHandshakes != 0 || st.ClassicHandshakes != 0 {
		t.Fatalf("failed handshake was counted as success: %+v", st)
	}
}

func TestClassicalOnlyPolicy(t *testing.T) {
	echoAddr := startTCPEcho(t)
	srv, addr := newCompatServer(t, svccrypto.ClassicalOnly, 0, 0, nil)

	c, err := dialCompat(t, addr, []tls.CurveID{tls.X25519, tls.CurveP256})
	if err != nil {
		t.Fatalf("classical-only server rejected a classical client: %v", err)
	}
	defer c.Close()
	host, port := splitHostPort(t, echoAddr)
	if _, err := c.Write(append(buildRequest(testPassword, cmdConnect, host, port), "x"...)); err != nil {
		t.Fatalf("write: %v", err)
	}
	waitFor(t, "classical handshake", func() bool { return srv.Stats().ClassicHandshakes == 1 })
	st := srv.Stats()
	if st.HybridHandshakes != 0 {
		t.Fatalf("classical-only server recorded a hybrid handshake: %+v", st)
	}
	if st.Groups["X25519"] != 1 {
		t.Fatalf("groups = %v, want X25519=1", st.Groups)
	}
}

func TestPreferredPolicyRecordsDowngrade(t *testing.T) {
	echoAddr := startTCPEcho(t)
	srv, addr := newCompatServer(t, svccrypto.Preferred, 0, 0, nil)

	c, err := dialCompat(t, addr, []tls.CurveID{tls.X25519, tls.CurveP256})
	if err != nil {
		t.Fatalf("hybrid-preferred server rejected a classical client: %v", err)
	}
	defer c.Close()
	host, port := splitHostPort(t, echoAddr)
	if _, err := c.Write(append(buildRequest(testPassword, cmdConnect, host, port), "x"...)); err != nil {
		t.Fatalf("write: %v", err)
	}
	waitFor(t, "downgrade counter", func() bool {
		st := srv.Stats()
		return st.Downgrades == 1 && st.Accepted == 1 && st.ClassicHandshakes == 1
	})
	st := srv.Stats()
	if st.Accepted != 1 || st.ClassicHandshakes != 1 {
		t.Fatalf("stats = %+v, want one accepted classical session", st)
	}
}

func TestMaxConnections(t *testing.T) {
	srv, addr := newCompatServer(t, svccrypto.Required, 0, 1, nil)

	first := mustDialCompat(t, addr)
	waitFor(t, "first connection", func() bool { return srv.Connections() == 1 })

	if _, err := dialCompat(t, addr, nil); err == nil {
		t.Fatal("server accepted a second connection with MaxConns=1")
	}
	waitFor(t, "reject counter", func() bool { return srv.Stats().Rejected >= 1 })

	_ = first.Close()
	waitFor(t, "connection drain", func() bool { return srv.Connections() == 0 })

	third, err := dialCompat(t, addr, nil)
	if err != nil {
		t.Fatalf("connection slot was not released: %v", err)
	}
	_ = third.Close()
}

func TestUDPForwardEcho(t *testing.T) {
	echo := startUDPEcho(t)
	srv, addr := newCompatServer(t, svccrypto.Required, 0, 0, nil)

	c := mustDialCompat(t, addr)
	host := echo.IP.String()
	port := echo.Port
	// The UDP ASSOCIATE request carries the first target, matching mihomo.
	if _, err := c.Write(buildRequest(testPassword, cmdUDPAssociate, host, port)); err != nil {
		t.Fatalf("write request: %v", err)
	}
	payload := []byte("ping-over-trojan-udp")
	frame := appendUDPFrame(nil, targetForHostPort(host, port), payload)
	if _, err := c.Write(frame); err != nil {
		t.Fatalf("write udp frame: %v", err)
	}

	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(c)
	gotTarget, gotPayload, err := readUDPFrame(br)
	if err != nil {
		t.Fatalf("read udp response: %v", err)
	}
	if !bytes.Equal(gotPayload, payload) {
		t.Fatalf("udp echo = %q, want %q", gotPayload, payload)
	}
	if gotTarget.atyp != atypIPv4 || gotTarget.host != "127.0.0.1" || int(gotTarget.port) != port {
		t.Fatalf("response source = %+v, want 127.0.0.1:%d", gotTarget, port)
	}
	waitFor(t, "udp counters", func() bool { return srv.Stats().UDPForwards == 1 })
}

func TestIdleTimeoutClosesConnection(t *testing.T) {
	echoAddr := startTCPEcho(t)
	srv, addr := newCompatServer(t, svccrypto.Required, 300*time.Millisecond, 0, nil)

	c := mustDialCompat(t, addr)
	host, port := splitHostPort(t, echoAddr)
	if _, err := c.Write(buildRequest(testPassword, cmdConnect, host, port)); err != nil {
		t.Fatalf("write: %v", err)
	}
	// Stay idle; the server must reclaim the relay after IdleTimeout.
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	var one [1]byte
	if _, err := c.Read(one[:]); err == nil {
		t.Fatal("idle connection was not closed")
	}
	waitFor(t, "idle connection drain", func() bool { return srv.Connections() == 0 })
}

func TestLogsDoNotLeakSecrets(t *testing.T) {
	var buf bytes.Buffer
	var logMu sync.Mutex
	logger := slog.New(slog.NewTextHandler(&lockedWriter{w: &buf, mu: &logMu}, &slog.HandlerOptions{Level: slog.LevelDebug}))
	echoAddr := startTCPEcho(t)
	_, addr := newCompatServer(t, svccrypto.Required, 0, 0, logger)
	host, port := splitHostPort(t, echoAddr)

	// One valid session and one wrong-password session.
	c := mustDialCompat(t, addr)
	if _, err := c.Write(append(buildRequest(testPassword, cmdConnect, host, port), "x"...)); err != nil {
		t.Fatalf("write: %v", err)
	}
	badPassword := "wrong-password-do-not-log"
	bad, err := dialCompat(t, addr, nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	if _, err := bad.Write(buildRequest(badPassword, cmdConnect, host, port)); err != nil {
		t.Fatalf("write bad: %v", err)
	}
	_ = bad.SetReadDeadline(time.Now().Add(2 * time.Second))
	var one [1]byte
	_, _ = bad.Read(one[:])

	waitFor(t, "log entries", func() bool {
		logMu.Lock()
		defer logMu.Unlock()
		out := buf.String()
		return strings.Contains(out, "session established") && strings.Contains(out, "authentication failed")
	})

	logMu.Lock()
	out := buf.String()
	logMu.Unlock()
	if strings.Contains(out, testPassword) {
		t.Fatal("plaintext password appeared in the server log")
	}
	if strings.Contains(out, badPassword) {
		t.Fatal("plaintext wrong password appeared in the server log")
	}
	key := trojanKey(testPassword)
	digest := string(key[:])
	if strings.Contains(out, digest) {
		t.Fatal("hex credential digest appeared in the server log")
	}
}

type lockedWriter struct {
	w  io.Writer
	mu *sync.Mutex
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func TestServerLifecycle(t *testing.T) {
	certPEM, keyPEM := testCertPEM(t)
	s, err := New(Config{
		Listen:   "127.0.0.1:0",
		Password: testPassword,
		CertPEM:  certPEM,
		KeyPEM:   keyPEM,
		Policy:   svccrypto.Required,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if got := s.Addr(); got != "" {
		t.Fatalf("Addr before Start = %q", got)
	}
	if st := s.Stats(); st.Accepted != 0 || len(st.Groups) != 0 {
		t.Fatalf("Stats before Start = %+v", st)
	}
	if err := s.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if s.Addr() == "" {
		t.Fatal("Addr is empty after Start")
	}
	if s.Connections() != 0 {
		t.Fatalf("Connections = %d, want 0", s.Connections())
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if err := s.Start(); err == nil {
		t.Fatal("Start after Close succeeded")
	}
}
