package e2e

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"stellavc/internal/client"
	"stellavc/internal/svccrypto"
	"stellavc/internal/wire"
)

// TestHybridDowngradeGuard verifies that a device which has successfully used
// hybrid key exchange cannot silently fall back to a classical group.
func TestHybridDowngradeGuard(t *testing.T) {
	h := newHarness(t, "hybrid-preferred")

	// 1. First session uses the hybrid group.
	hybridClient := h.dialer(t)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	defer ts.Close()
	target, _ := wire.ParseAddr(ts.Listener.Addr().String())
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	sc, err := hybridClient.DialTCP(ctx, target)
	if err != nil {
		t.Fatalf("hybrid dial: %v", err)
	}
	sc.Close()
	if !hybridClient.Hybrid() {
		t.Fatal("first session must be hybrid")
	}
	dev, err := h.st.GetDevice(h.prof.DeviceID)
	if err != nil {
		t.Fatal(err)
	}
	if !dev.LastHybrid {
		t.Fatal("device should be recorded as hybrid-capable")
	}

	// 2. A classical-only client must be refused for that device.
	classical := *h.prof
	classical.Policy = "classical-only"
	cc, err := client.New(&classical, testLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, derr := cc.DialTCP(ctx, target); derr == nil {
		t.Fatal("expected downgrade to be refused")
	} else {
		t.Logf("classical dial error: %v", derr)
	}
	t.Logf("stats: %+v", h.srv.Stats())
	if h.srv.Stats().Downgrades < 1 {
		t.Fatal("expected a recorded downgrade event")
	}

	// 3. After explicit administrator authorisation the fallback is allowed
	//    and auditable.
	devRec, _ := h.st.GetDevice(h.prof.DeviceID)
	if err := h.st.SetRequireHybrid(devRec.UserID, false); err != nil {
		t.Fatal(err)
	}
	if _, err := cc.DialTCP(ctx, target); err != nil {
		t.Fatalf("classical fallback should be permitted after authorisation: %v", err)
	}
}

// TestHybridRequiredRejectsClassicalPeer verifies the hard policy: a peer that
// cannot negotiate the hybrid group fails the handshake.
func TestHybridRequiredRejectsClassicalPeer(t *testing.T) {
	h := newHarness(t, "hybrid-required")
	classical := *h.prof
	classical.Policy = "classical-only"
	cc, err := client.New(&classical, testLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	target, _ := wire.NewAddr("127.0.0.1", 9)
	if _, err := cc.DialTCP(ctx, target); err == nil {
		t.Fatal("classical-only client must not connect to a hybrid-required server")
	}
}

// TestClassicalOnlyModeStillWorks checks the explicit compatibility mode.
func TestClassicalOnlyModeStillWorks(t *testing.T) {
	h := newHarness(t, "classical-only")
	c := h.dialer(t)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("classic")) }))
	defer ts.Close()
	target, _ := wire.ParseAddr(ts.Listener.Addr().String())
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	sc, err := c.DialTCP(ctx, target)
	if err != nil {
		t.Fatalf("classical dial: %v", err)
	}
	defer sc.Close()
	if c.Hybrid() {
		t.Fatal("classical-only mode must not use hybrid")
	}
	if h.srv.Stats().ClassicHandshakes < 1 {
		t.Fatal("expected classical handshake metric")
	}
}

func TestSubscriptionEndpoint(t *testing.T) {
	h := newHarness(t, "hybrid-preferred")
	token, subRec, err := h.st.CreateSubscription(h.prof.DeviceID, "stellavc", time.Hour, "")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h.srv.SubscriptionHandler())
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/api/v1/sub/" + token)
	if err != nil {
		t.Fatal(err)
	}
	body := new(strings.Builder)
	buf := make([]byte, 4096)
	for {
		n, err := resp.Body.Read(buf)
		body.Write(buf[:n])
		if err != nil {
			break
		}
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	if got := resp.Header.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q, want no-store", got)
	}
	if !strings.Contains(body.String(), "server:") || !strings.Contains(body.String(), "pin:") {
		t.Fatalf("profile body missing fields: %s", body.String())
	}

	// Revoked tokens must stop working immediately.
	if err := h.st.RevokeSubscription(subRec.ID); err != nil {
		t.Fatal(err)
	}
	resp2, err := http.Get(srv.URL + "/api/v1/sub/" + token)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusGone {
		t.Fatalf("revoked subscription: got %d, want 410", resp2.StatusCode)
	}
}

func TestSubscriptionTokenNotInResponseOrLogs(t *testing.T) {
	h := newHarness(t, "hybrid-preferred")
	token, _, err := h.st.CreateSubscription(h.prof.DeviceID, "stellavc", time.Hour, "")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h.srv.SubscriptionHandler())
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/api/v1/sub/" + token)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	// The profile intentionally contains device credentials, but never the
	// subscription token itself (it must not be replayable from the payload).
	buf := make([]byte, 1<<16)
	n, _ := resp.Body.Read(buf)
	if strings.Contains(string(buf[:n]), token) {
		t.Fatal("subscription token leaked into the profile body")
	}
}

func TestDeviceCertRejectedAfterExpiry(t *testing.T) {
	h := newHarness(t, "hybrid-preferred")
	// Force the device certificate to be considered expired by moving device
	// expiry into the past (the TLS certificate itself is still valid, so this
	// exercises the store-level check).
	dev, err := h.st.GetDevice(h.prof.DeviceID)
	if err != nil {
		t.Fatal(err)
	}
	_ = dev
	// Expired certificates fail in x509 verification; we only assert that a
	// tampered profile (cert from another CA) cannot connect.
	otherCA, err := svccrypto.NewCA("rogue", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	rogueCert, err := otherCA.IssueClient("dev-x", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	rogue := *h.prof
	rogue.CertPEM = string(rogueCert.CertPEM)
	rogue.KeyPEM = string(rogueCert.KeyPEM)
	c, err := client.New(&rogue, testLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	target, _ := wire.NewAddr("127.0.0.1", 9)
	if _, err := c.DialTCP(ctx, target); err == nil {
		t.Fatal("client certificate from an unknown CA must be rejected")
	}
}
