package server

import (
	"context"
	"io"
	"testing"
	"time"

	"stellavc/internal/client"
	"stellavc/internal/svccrypto"
	"stellavc/internal/wire"
)

func TestFullPaddingDatagramSize(t *testing.T) {
	// 64-byte payload must be padded to the constant datagram ceiling.
	dg := wire.Datagram{Assoc: 7, Addr: wire.Addr{Type: wire.AddrIPv4, Host: "127.0.0.1", Port: 9}, Data: make([]byte, 64)}
	out, err := dg.Encode(wire.MaxDatagramPayload)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != wire.MaxDatagramPayload {
		t.Fatalf("padded datagram = %d bytes, want %d", len(out), wire.MaxDatagramPayload)
	}
	// The handshake padding mode is shared with full mode.
	h := &wire.Hello{Version: wire.Major, PadMode: wire.PadHandshake}
	hb, err := h.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if len(hb) != wire.HandshakePadSize {
		t.Fatalf("padded HELLO = %d bytes, want %d", len(hb), wire.HandshakePadSize)
	}
}

func TestFullPaddingUDPTunnel(t *testing.T) {
	_, prof := newQuicTestServer(t, func(c *Config) {
		c.Padding = PaddingConfig{Mode: "full", Bucket: 1280}
		c.UDP = true
	})
	c, err := client.New(prof, h3TestLogger())
	if err != nil {
		t.Fatal(err)
	}
	norm := c.Profile().Padding
	if norm.Mode != "full" || norm.Bucket != wire.MaxDatagramPayload {
		t.Fatalf("profile padding = %+v, want full/%d", norm, wire.MaxDatagramPayload)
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
	payload := make([]byte, 64)
	copy(payload, "padded")
	if _, err := u.Write(payload); err != nil {
		t.Fatal(err)
	}
	_ = u.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 2048)
	n, err := u.Read(buf)
	if err != nil {
		t.Fatalf("udp read: %v", err)
	}
	if string(buf[:n]) != string(payload) {
		t.Fatalf("udp echo = %q", buf[:n])
	}
	t.Logf("full padding: 64-byte payload travels as fixed %d-byte StellaVC datagrams", wire.MaxDatagramPayload)
}

func TestIPDialQUIC(t *testing.T) {
	_, prof := newQuicTestServer(t, func(c *Config) {
		c.ExtraSANs = []string{"127.0.0.1"}
	})
	// Dial by IP literal: Go omits SNI, the certificate is verified by CA+pin.
	prof.ServerName = "127.0.0.1"
	c, err := client.New(prof, h3TestLogger())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := c.Connect(ctx); err != nil {
		t.Fatalf("IP dial connect: %v", err)
	}
	echo := newTCPEchoServer(t)
	sc, err := c.DialTCP(ctx, targetOfHostPort(t, echo))
	if err != nil {
		t.Fatalf("dial: %v", err)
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

func TestInitExtraSansIPCertificate(t *testing.T) {
	srv, _ := newQuicTestServer(t, func(c *Config) {
		c.ExtraSANs = []string{"203.0.113.7"}
	})
	pair, err := svccrypto.LoadPair(PKIDir(srv.Config().StateDir), "server")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, ip := range pair.Cert.IPAddresses {
		if ip.String() == "203.0.113.7" {
			found = true
		}
	}
	if !found {
		t.Fatalf("server certificate is missing the extra IP SAN: %v", pair.Cert.IPAddresses)
	}
}
