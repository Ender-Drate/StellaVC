package e2e

import (
	"context"
	"testing"
	"time"

	"stellavc/internal/client"
)

// TestDeviceExpiryRejectsQUIC verifies the default QUIC transport enforces
// certificate expiry: an already established session is closed at expiry and a
// fresh handshake with the expired certificate fails.
func TestDeviceExpiryRejectsQUIC(t *testing.T) {
	h := newHarnessConfigured(t, "hybrid-required", true, nil)
	h.cfg.PublicAddr = h.srv.Addr()

	user, err := h.st.CreateUser("expiry-user")
	if err != nil {
		t.Fatal(err)
	}
	issued, err := h.srv.IssueDevice(user.ID, "expiry-device", 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := h.st.CreateSubscription(issued.Device.ID, "stellavc", time.Hour, ""); err != nil {
		t.Fatal(err)
	}
	prof, err := h.srv.BuildProfile(issued.Device, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	c, err := client.New(prof, testLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := c.Connect(ctx); err != nil {
		t.Fatalf("connect before expiry: %v", err)
	}
	echo := startTCPEcho(t)
	sc, err := c.DialTCP(ctx, targetOf(t, echo))
	if err != nil {
		t.Fatalf("dial before expiry: %v", err)
	}
	_ = sc.Close()

	// Wait for certificate expiry; the server closes the live session.
	time.Sleep(2500 * time.Millisecond)

	if _, err := c.DialTCP(ctx, targetOf(t, echo)); err == nil {
		t.Fatal("expired device still proxied through the existing session")
	}
	// A fresh client with the expired certificate must not connect.
	fresh, err := client.New(prof, testLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close()
	if err := fresh.Connect(ctx); err == nil {
		t.Fatal("expired certificate was accepted on a fresh handshake")
	}
}
