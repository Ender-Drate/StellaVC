package e2e

import (
	"context"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"stellavc/internal/client"
	"stellavc/internal/server"
)

// TestCertificateAutoRenew exercises the full P2b path: short-lived device
// certificate, capability-handle renewal over HTTP, profile persistence, and
// the QUIC handshake before/after renewal.
func TestCertificateAutoRenew(t *testing.T) {
	h := newHarnessConfigured(t, "hybrid-required", true, func(c *server.Config) {
		c.DeviceCertTTL = server.Duration(time.Hour)
		c.DeviceRenewWindow = server.Duration(time.Hour) // always due right after issuance
	})
	subServer := httptest.NewServer(h.srv.SubscriptionHandler())
	defer subServer.Close()
	h.cfg.SubscriptionBaseURL = subServer.URL
	// The listener uses port 0; advertise the real address in profiles so the
	// renewed profile is directly dialable.
	h.cfg.PublicAddr = h.srv.Addr()

	user, err := h.st.CreateUser("renewer")
	if err != nil {
		t.Fatal(err)
	}
	issued, err := h.srv.IssueDevice(user.ID, "renew-device", 0)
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
	if prof.RenewURL == "" || prof.RenewHandle == "" {
		t.Fatal("profile carries no renewal material")
	}
	logger := testLogger(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// The original certificate authenticates before renewal.
	oldClient, err := client.New(prof, logger)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := oldClient.Session(ctx); err != nil {
		t.Fatalf("pre-renewal session: %v", err)
	}

	renewStart := time.Now()
	next, err := client.Renew(ctx, prof, subServer.Client())
	if err != nil {
		t.Fatalf("renew: %v", err)
	}
	t.Logf("renew round-trip: %s", time.Since(renewStart).Round(time.Microsecond))
	if next.CertPEM == prof.CertPEM {
		t.Fatal("certificate was not replaced")
	}
	path := filepath.Join(t.TempDir(), "profile.yaml")
	if err := client.SaveProfile(path, next); err != nil {
		t.Fatalf("save profile: %v", err)
	}
	if st, serr := os.Stat(path); serr == nil {
		t.Logf("profile file: %d bytes", st.Size())
	}
	reloaded, err := client.LoadProfile(path)
	if err != nil {
		t.Fatalf("reload profile: %v", err)
	}

	// The renewed profile must establish a new QUIC session.
	renewedClient, err := client.New(reloaded, logger)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := renewedClient.Session(ctx); err != nil {
		t.Fatalf("post-renewal session: %v", err)
	}

	// The old certificate must no longer authenticate on a fresh connection.
	staleClient, err := client.New(prof, logger)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := staleClient.Session(ctx); err == nil {
		t.Fatal("old certificate still authenticates after renewal")
	}
}
