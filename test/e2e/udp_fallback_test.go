package e2e

import (
	"context"
	"net"
	"testing"
	"time"

	"stellavc/internal/wire"
)

// TestUDPStreamFallback verifies the reliable-stream UDP fallback used when the
// server (or a middlebox) does not negotiate QUIC DATAGRAM.
func TestUDPStreamFallback(t *testing.T) {
	h := newHarnessOpts(t, "hybrid-required", false)
	c := h.dialer(t)

	uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := uc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = uc.WriteToUDP(buf[:n], from)
		}
	}()
	target, err := wire.NewAddr("127.0.0.1", uint16(uc.LocalAddr().(*net.UDPAddr).Port))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	u, err := c.DialUDP(ctx, target)
	if err != nil {
		t.Fatalf("DialUDP fallback: %v", err)
	}
	defer u.Close()
	if _, err := u.Write([]byte("stream-udp")); err != nil {
		t.Fatalf("write: %v", err)
	}
	_ = u.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 1024)
	n, err := u.Read(buf)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf[:n]) != "stream-udp" {
		t.Fatalf("unexpected payload %q", buf[:n])
	}
}
