package compat

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"stellavc/internal/svccrypto"
)

func newCompatServerWith(t *testing.T, mutate func(*Config)) (*Server, string) {
	t.Helper()
	certPEM, keyPEM := testCertPEM(t)
	cfg := Config{
		Listen:  "127.0.0.1:0",
		CertPEM: certPEM,
		KeyPEM:  keyPEM,
		Policy:  svccrypto.Required,
		Logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	mutate(&cfg)
	s, err := New(cfg)
	if err != nil {
		t.Fatalf("compat.New: %v", err)
	}
	if err := s.Start(); err != nil {
		t.Fatalf("compat.Start: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, s.Addr()
}

// resolverFor builds a per-device resolver matching password.
func resolverFor(password, deviceID string, exp time.Time) func([]byte) (Identity, bool) {
	want := KeyForPassword(password)
	return func(cred []byte) (Identity, bool) {
		if bytes.Equal(cred, want[:]) {
			return Identity{DeviceID: deviceID, ExpiresAt: exp}, true
		}
		return Identity{}, false
	}
}

func TestPerDeviceCredentialAuth(t *testing.T) {
	const password = "device-specific-password"
	echo := startTCPEcho(t)
	host, port := splitHostPort(t, echo)
	_, addr := newCompatServerWith(t, func(c *Config) {
		c.Resolve = resolverFor(password, "dev-1", time.Now().Add(time.Hour))
	})
	start := time.Now()
	conn := mustDialCompat(t, addr)
	if _, err := conn.Write(append(buildRequest(password, cmdConnect, host, port), []byte("dev-auth")...)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 8)
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(buf) != "dev-auth" {
		t.Fatalf("echo = %q", buf)
	}
	t.Logf("per-device trojan: TLS(hybrid)+auth+first echo = %s", time.Since(start).Round(time.Microsecond))
}

func TestDeviceExpiryClosesCompatConnection(t *testing.T) {
	const password = "short-lived-device-password"
	echo := startTCPEcho(t)
	host, port := splitHostPort(t, echo)
	srv, addr := newCompatServerWith(t, func(c *Config) {
		c.Resolve = resolverFor(password, "dev-exp", time.Now().Add(300*time.Millisecond))
	})
	conn := mustDialCompat(t, addr)
	if _, err := conn.Write(append(buildRequest(password, cmdConnect, host, port), []byte("x")...)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "compat relay admitted", func() bool { return srv.Stats().Accepted >= 1 })
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err != nil { // drain echo
		t.Fatalf("drain echo: %v", err)
	}
	// Wait past the certificate expiry; the server must close the relay.
	time.Sleep(600 * time.Millisecond)
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("compat connection stayed open past device expiry")
	}
}

func TestCloseDeviceCompatConnections(t *testing.T) {
	const password = "revoke-me-password-123"
	echo := startTCPEcho(t)
	host, port := splitHostPort(t, echo)
	srv, addr := newCompatServerWith(t, func(c *Config) {
		c.Resolve = resolverFor(password, "dev-revoke", time.Now().Add(time.Hour))
	})
	conn := mustDialCompat(t, addr)
	if _, err := conn.Write(append(buildRequest(password, cmdConnect, host, port), []byte("x")...)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "compat relay admitted", func() bool { return srv.Stats().Accepted >= 1 })
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err != nil { // drain echo
		t.Fatalf("drain echo: %v", err)
	}
	if n := srv.CloseDevice("dev-revoke"); n != 1 {
		t.Fatalf("CloseDevice closed %d connections, want 1", n)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("relay survived CloseDevice")
	}
}

func TestCoverSiteForBrowserProbe(t *testing.T) {
	srv, addr := newCompatServerWith(t, func(c *Config) { c.Password = "cover-probe-shared-password" })
	start := time.Now()
	// TLS + HTTP/1.1 probe (what curl/browsers do). ALPN must be http/1.1.
	raw, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	tlsConf := &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true, ServerName: "localhost", NextProtos: []string{"http/1.1"}}
	conn := tls.Client(raw, tlsConf)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := conn.HandshakeContext(ctx); err != nil {
		t.Fatalf("handshake: %v", err)
	}
	if got := conn.ConnectionState().NegotiatedProtocol; got != "http/1.1" {
		t.Fatalf("ALPN = %q, want http/1.1", got)
	}
	if _, err := conn.Write([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	resp, err := io.ReadAll(conn)
	if err != nil && len(resp) == 0 {
		t.Fatalf("read cover response: %v", err)
	}
	text := string(resp)
	t.Logf("cover probe: TLS(hybrid)+HTTP response = %s", time.Since(start).Round(time.Microsecond))
	if !strings.HasPrefix(text, "HTTP/1.1 200 OK") || !strings.Contains(text, "<!doctype html>") {
		t.Fatalf("cover response = %q", text[:min(len(text), 120)])
	}
	waitFor(t, "cover probe counter", func() bool { return srv.Stats().CoverProbes >= 1 })

	// Unknown path looks like a normal 404.
	raw2, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw2.Close()
	conn2 := tls.Client(raw2, tlsConf)
	ctx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel2()
	if err := conn2.HandshakeContext(ctx2); err != nil {
		t.Fatal(err)
	}
	if _, err := conn2.Write([]byte("GET /missing HTTP/1.1\r\nHost: example.com\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	_ = conn2.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := bufio.NewReader(conn2).ReadString('\n')
	if err != nil || !strings.Contains(line, "404") {
		t.Fatalf("unknown path status = %q (%v)", line, err)
	}
}
