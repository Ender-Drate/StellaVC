package server

import (
	"context"
	"io"
	"testing"
	"time"

	"stellavc/internal/client"
	"stellavc/internal/wire"
)

func TestEndpointFailoverQUIC(t *testing.T) {
	srv, _ := newQuicTestServer(t, nil)
	cfg := srv.Config()
	cfg.ExtraEndpoints = []string{srv.Addr()}

	user, err := srv.Store().CreateUser("failover-user")
	if err != nil {
		t.Fatal(err)
	}
	issued, err := srv.IssueDevice(user.ID, "failover-device", 0)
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
	if len(prof.ServerFallbacks) != 1 || prof.ServerFallbacks[0] != srv.Addr() {
		t.Fatalf("profile fallbacks = %v, want %q", prof.ServerFallbacks, srv.Addr())
	}
	// Primary points at a dead port; the client must fail over.
	prof.Server = "127.0.0.1:1"
	c, err := client.New(prof, h3TestLogger())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	start := time.Now()
	if err := c.Connect(ctx); err != nil {
		t.Fatalf("failover connect: %v", err)
	}
	t.Logf("quic failover connect: %s, endpoint=%s", time.Since(start).Round(time.Microsecond), c.Endpoint())
	if c.Endpoint() != srv.Addr() {
		t.Fatalf("endpoint = %q, want fallback %q", c.Endpoint(), srv.Addr())
	}
	echo := newTCPEchoServer(t)
	sc, err := c.DialTCP(ctx, targetOfHostPort(t, echo))
	if err != nil {
		t.Fatalf("dial after failover: %v", err)
	}
	if _, err := sc.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(sc, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo = %q (%v)", buf, err)
	}
	_ = sc.Close()
}

func TestEndpointFailoverH3(t *testing.T) {
	srv, prof, _ := newH3TestServer(t)
	prof.Server = "127.0.0.1:1"
	prof.ServerFallbacks = []string{srv.Addr()}
	prof.FallbackURL = ""
	c, err := client.New(prof, h3TestLogger())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	start := time.Now()
	if err := c.Connect(ctx); err != nil {
		t.Fatalf("h3 failover connect: %v", err)
	}
	t.Logf("h3 failover connect: %s, transport=%s endpoint=%s", time.Since(start).Round(time.Microsecond), c.Transport(), c.Endpoint())
	if c.Transport() != "h3" || c.Endpoint() != srv.Addr() {
		t.Fatalf("transport/endpoint = %q/%q", c.Transport(), c.Endpoint())
	}
	echo := newTCPEchoServer(t)
	sc, err := c.DialTCP(ctx, targetOfHostPort(t, echo))
	if err != nil {
		t.Fatalf("dial after failover: %v", err)
	}
	_ = sc.Close()
}

// TestShapingPacing verifies that UDP datagram sends are paced at the
// configured minimum interval.
func TestShapingPacing(t *testing.T) {
	_, prof := newQuicTestServer(t, func(c *Config) {
		c.Shaping = ShapingConfig{PacingMs: 5}
	})
	c, err := client.New(prof, h3TestLogger())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := c.Connect(ctx); err != nil {
		t.Fatalf("connect: %v", err)
	}
	echo := newUDPEchoServer(t)
	u, err := c.DialUDP(ctx, targetOfHostPort(t, echo))
	if err != nil {
		t.Fatalf("dial udp: %v", err)
	}
	defer u.Close()
	const n = 5
	payload := []byte("p")
	start := time.Now()
	for i := 0; i < n; i++ {
		if _, err := u.Write(payload); err != nil {
			t.Fatal(err)
		}
	}
	elapsed := time.Since(start)
	t.Logf("pacing: %d datagrams took %s (pacing=5ms)", n, elapsed.Round(time.Microsecond))
	if elapsed < (n-1)*5*time.Millisecond {
		t.Fatalf("datagrams were not paced: %s", elapsed)
	}
	buf := make([]byte, 64)
	for i := 0; i < n; i++ {
		_ = u.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, err := u.Read(buf); err != nil {
			t.Fatalf("read echo %d: %v", i, err)
		}
	}
}

func TestEndpointAndShapingValidation(t *testing.T) {
	if _, err := client.ParseProfile([]byte(validProfileYAML("server_fallbacks: [\"bad\"]"))); err == nil {
		t.Fatal("client accepted a malformed server_fallbacks entry")
	}
	if _, err := client.ParseProfile([]byte(validProfileYAML("shaping: {pacing_ms: 2000}"))); err == nil {
		t.Fatal("client accepted out-of-range shaping")
	}
	cfg := DefaultConfig()
	cfg.ExtraEndpoints = []string{"bad"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("server accepted a malformed extra_endpoints entry")
	}
	cfg = DefaultConfig()
	cfg.Shaping = ShapingConfig{JitterMs: 5000}
	if err := cfg.Validate(); err == nil {
		t.Fatal("server accepted out-of-range shaping")
	}
	_ = wire.MaxDatagramPayload
}

// validProfileYAML builds a minimal valid profile with an extra YAML fragment.
func validProfileYAML(extra string) string {
	return "server: 127.0.0.1:8443\n" +
		"server_name: localhost\n" +
		"pin: " + "00" + "\n" +
		"policy: hybrid-required\n" +
		"ca_pem: x\ncert_pem: x\nkey_pem: x\n" +
		"mtu: 1280\n" +
		extra + "\n"
}
