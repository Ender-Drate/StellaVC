package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"stellavc/internal/client"
	"stellavc/internal/svccrypto"
	"stellavc/internal/wire"
)

// newQuicTestServer starts a default (QUIC + mTLS) server and provisions one
// device/profile. mutate runs before Initialise.
func newQuicTestServer(t *testing.T, mutate func(*Config)) (*Server, *client.Profile) {
	t.Helper()
	cfg := DefaultConfig()
	cfg.StateDir = t.TempDir()
	cfg.ServerName = "localhost"
	cfg.AdminListen = ""
	cfg.Listen = "127.0.0.1:0"
	if mutate != nil {
		mutate(cfg)
	}
	if err := Initialise(cfg, InitOptions{}); err != nil {
		t.Fatalf("initialise: %v", err)
	}
	srv, err := New(cfg, h3TestLogger())
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); _ = srv.Close() })
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("start: %v", err)
	}
	go func() { _ = srv.Serve(ctx) }()
	cfg.PublicAddr = srv.Addr()

	user, err := srv.Store().CreateUser("cover-user")
	if err != nil {
		t.Fatal(err)
	}
	issued, err := srv.IssueDevice(user.ID, "cover-device", 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := srv.Store().CreateSubscription(issued.Device.ID, "stellavc", time.Hour, ""); err != nil {
		t.Fatal(err)
	}
	prof, err := srv.BuildProfile(issued.Device, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	return srv, prof
}

func TestDefaultPolicyHybridRequired(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Policy != "hybrid-required" {
		t.Fatalf("DefaultConfig().Policy = %q, want hybrid-required", cfg.Policy)
	}
	if pol, err := cfg.PolicyValue(); err != nil || pol != svccrypto.Required {
		t.Fatalf("default policy value = %v / %v, want Required", pol, err)
	}
	_, _ = newQuicTestServer(t, nil) // must validate with the new default
}

// TestQuicPortH3Cover verifies that the default QUIC listener answers h3
// probes with the cover site while the VPN ALPN keeps working.
func TestQuicPortH3Cover(t *testing.T) {
	srv, prof := newQuicTestServer(t, nil)
	if prof.Transport != "quic" {
		t.Fatalf("profile transport = %q", prof.Transport)
	}
	h3probe := newH3TestClient(t, prof)
	t.Logf("h3 probe to QUIC port: handshake=%s bytes=%d", h3probe.handshake.Round(time.Microsecond), h3probe.hsBytes)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	str, resp, err := h3probe.request(ctx, http.MethodGet, "cover.invalid", "/", "")
	if err != nil {
		t.Fatalf("h3 probe GET /: %v", err)
	}
	body, _ := io.ReadAll(str)
	if resp.StatusCode != http.StatusOK || len(body) == 0 {
		t.Fatalf("cover probe = %d (%d bytes)", resp.StatusCode, len(body))
	}
	if _, resp, err = h3probe.request(ctx, http.MethodGet, "cover.invalid", "/nope", ""); err != nil || resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown probe = %v / %v", respStatus(resp), err)
	}
	// CONNECT is refused unless h3_on_quic is enabled (default false).
	if _, resp, err = h3probe.request(ctx, http.MethodConnect, "example.com:80", "", ""); err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("CONNECT on cover port = %v / %v", respStatus(resp), err)
	}

	// The VPN path (stellavc/1 + mTLS) still works on the same port.
	vpn, err := client.New(prof, h3TestLogger())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = vpn.Close() })
	if err := vpn.Connect(ctx); err != nil {
		t.Fatalf("vpn connect: %v", err)
	}
	echo := newTCPEchoServer(t)
	sc, err := vpn.DialTCP(ctx, targetOfHostPort(t, echo))
	if err != nil {
		t.Fatalf("vpn dial: %v", err)
	}
	if _, err := sc.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(sc, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("vpn echo = %q (%v)", buf, err)
	}
	_ = sc.Close()
	_ = srv
}

func TestQuicPortH3CoverDisabled(t *testing.T) {
	_, prof := newQuicTestServer(t, func(c *Config) { c.CoverOnQuic = false })
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(prof.CAPEM)) {
		t.Fatal("no CA in profile")
	}
	tlsConf := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, ServerName: prof.ServerName, NextProtos: []string{http3.NextProtoH3}}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := quic.DialAddr(ctx, prof.Server, tlsConf, &quic.Config{EnableDatagrams: true}); err == nil {
		t.Fatal("h3 handshake unexpectedly succeeded with cover_on_quic disabled")
	}
}

func TestQuicPortH3TunnelsOptIn(t *testing.T) {
	_, prof := newQuicTestServer(t, func(c *Config) { c.H3OnQuic = true })
	h3probe := newH3TestClient(t, prof)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	echo := newTCPEchoServer(t)
	str, resp, err := h3probe.request(ctx, http.MethodConnect, echo, "", "")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("h3 tunnel on quic port = %v / %v", respStatus(resp), err)
	}
	if _, err := str.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(str, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("h3 tunnel echo = %q (%v)", buf, err)
	}
	_ = str.Close()
}

func targetOfHostPort(t *testing.T, hostPort string) wire.Addr {
	t.Helper()
	host, portStr, err := net.SplitHostPort(hostPort)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := wire.NewAddr(host, uint16(port))
	if err != nil {
		t.Fatal(err)
	}
	return addr
}