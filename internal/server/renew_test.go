package server

import (
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"stellavc/internal/client"
	"stellavc/internal/store"
	"stellavc/internal/svccrypto"
)

// newRenewServer starts a server bound to no listener; subscription handlers
// are exercised directly through httptest.
func newRenewServer(t *testing.T, certTTL, renewWindow time.Duration) *Server {
	t.Helper()
	cfg := DefaultConfig()
	cfg.StateDir = t.TempDir()
	cfg.Listen = "127.0.0.1:0"
	cfg.ServerName = "localhost"
	cfg.AdminListen = ""
	cfg.DeviceCertTTL = Duration(certTTL)
	cfg.DeviceRenewWindow = Duration(renewWindow)
	if err := Initialise(cfg, InitOptions{}); err != nil {
		t.Fatalf("initialise: %v", err)
	}
	srv, err := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return srv
}

func provisionRenewDevice(t *testing.T, s *Server) (*store.User, *IssuedDevice, *client.Profile) {
	t.Helper()
	u, err := s.Store().CreateUser("renew-user")
	if err != nil {
		t.Fatal(err)
	}
	issued, err := s.IssueDevice(u.ID, "laptop", 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Store().CreateSubscription(issued.Device.ID, "stellavc", time.Hour, ""); err != nil {
		t.Fatal(err)
	}
	prof, err := s.BuildProfile(issued.Device, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	return u, issued, prof
}

func serialOf(t *testing.T, certPEM []byte) string {
	t.Helper()
	cert, err := svccrypto.ParseCertPEM(certPEM)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(cert.SerialNumber.Bytes())
}

func renewRequest(t *testing.T, h http.Handler, deviceID, handle string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/v1/renew/"+deviceID, nil)
	if handle != "" {
		req.Header.Set("X-Renew-Handle", handle)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	return rr
}

func TestCertificateRenewal(t *testing.T) {
	s := newRenewServer(t, time.Hour, time.Hour) // window == ttl => always due
	_, issued, prof := provisionRenewDevice(t, s)
	h := s.SubscriptionHandler()

	if prof.RenewURL == "" || prof.RenewHandle == "" {
		t.Fatalf("profile is missing renewal material: %q", prof.RenewURL)
	}
	start := time.Now()
	rr := renewRequest(t, h, issued.Device.ID, prof.RenewHandle)
	elapsed := time.Since(start)
	if rr.Code != http.StatusOK {
		t.Fatalf("renew = %d: %s", rr.Code, rr.Body.String())
	}
	t.Logf("renewal handler: %s, response %d bytes", elapsed.Round(time.Microsecond), rr.Body.Len())

	var renewed client.Profile
	if err := json.Unmarshal(rr.Body.Bytes(), &renewed); err != nil {
		t.Fatalf("decode profile: %v", err)
	}
	if renewed.CertPEM == string(issued.CertPEM) {
		t.Fatal("certificate was not replaced")
	}
	if renewed.RenewHandle == "" || renewed.RenewHandle == prof.RenewHandle {
		t.Fatal("renewal handle must rotate with the certificate")
	}
	if _, err := svccrypto.ParseKeyPEM([]byte(renewed.KeyPEM)); err != nil {
		t.Fatalf("renewed private key invalid: %v", err)
	}

	// The old serial must stop authenticating, the new one must resolve.
	if _, err := s.Store().GetDeviceBySerial(serialOf(t, issued.CertPEM)); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("old serial still authorized: %v", err)
	}
	dev, err := s.Store().GetDeviceBySerial(serialOf(t, []byte(renewed.CertPEM)))
	if err != nil {
		t.Fatalf("new serial not found: %v", err)
	}
	if dev.ID != issued.Device.ID {
		t.Fatalf("device id changed: %s != %s", dev.ID, issued.Device.ID)
	}

	// The server authentication path must reject the old certificate and
	// accept the renewed one (this is what the QUIC handshake calls).
	oldCert, err := svccrypto.ParseCertPEM(issued.CertPEM)
	if err != nil {
		t.Fatal(err)
	}
	newCert, err := svccrypto.ParseCertPEM([]byte(renewed.CertPEM))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.authenticate(oldCert, tls.ConnectionState{}); err == nil {
		t.Fatal("old certificate still authenticates after renewal")
	}
	if err := s.authenticate(newCert, tls.ConnectionState{}); err != nil {
		t.Fatalf("renewed certificate does not authenticate: %v", err)
	}
}

func TestCertificateRenewalNotDue(t *testing.T) {
	s := newRenewServer(t, 2*time.Hour, time.Minute)
	_, issued, prof := provisionRenewDevice(t, s)
	h := s.SubscriptionHandler()
	rr := renewRequest(t, h, issued.Device.ID, prof.RenewHandle)
	if rr.Code != http.StatusConflict {
		t.Fatalf("renew before window = %d, want 409", rr.Code)
	}
}

func TestCertificateRenewalErrors(t *testing.T) {
	s := newRenewServer(t, time.Hour, time.Hour)
	_, issued, prof := provisionRenewDevice(t, s)
	h := s.SubscriptionHandler()

	// Wrong method.
	req := httptest.NewRequest(http.MethodGet, "/api/v1/renew/"+issued.Device.ID, nil)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET renew = %d, want 405", rr.Code)
	}

	// Missing / wrong capability handle.
	if rr := renewRequest(t, h, issued.Device.ID, ""); rr.Code != http.StatusUnauthorized {
		t.Fatalf("missing handle = %d, want 401", rr.Code)
	}
	if rr := renewRequest(t, h, issued.Device.ID, "not-the-handle"); rr.Code != http.StatusUnauthorized {
		t.Fatalf("wrong handle = %d, want 401", rr.Code)
	}

	// Unknown device.
	if rr := renewRequest(t, h, "missing-device", prof.RenewHandle); rr.Code != http.StatusNotFound {
		t.Fatalf("unknown device = %d, want 404", rr.Code)
	}

	// Revoked device.
	if err := s.Store().RevokeDevice(issued.Device.ID); err != nil {
		t.Fatal(err)
	}
	if rr := renewRequest(t, h, issued.Device.ID, prof.RenewHandle); rr.Code != http.StatusGone {
		t.Fatalf("revoked device renew = %d, want 410", rr.Code)
	}
}

func TestCertificateRenewalRequiresActiveSubscription(t *testing.T) {
	s := newRenewServer(t, time.Hour, time.Hour)
	u, err := s.Store().CreateUser("no-sub")
	if err != nil {
		t.Fatal(err)
	}
	issued, err := s.IssueDevice(u.ID, "laptop", 0)
	if err != nil {
		t.Fatal(err)
	}
	prof, err := s.BuildProfile(issued.Device, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	h := s.SubscriptionHandler()
	if rr := renewRequest(t, h, issued.Device.ID, prof.RenewHandle); rr.Code != http.StatusGone {
		t.Fatalf("renew without subscription = %d, want 410", rr.Code)
	}
}

func TestCertificateRenewalRateLimited(t *testing.T) {
	s := newRenewServer(t, time.Hour, time.Hour)
	_, issued, prof := provisionRenewDevice(t, s)
	h := s.SubscriptionHandler()
	handle := prof.RenewHandle
	codes := make([]int, 0, 8)
	for i := 0; i < 8; i++ {
		rr := renewRequest(t, h, issued.Device.ID, handle)
		codes = append(codes, rr.Code)
		if rr.Code == http.StatusOK {
			var next client.Profile
			if err := json.Unmarshal(rr.Body.Bytes(), &next); err != nil {
				t.Fatal(err)
			}
			handle = next.RenewHandle
		}
	}
	// 6 per minute per IP; the 7th and 8th must be throttled.
	if codes[5] != http.StatusOK || codes[6] != http.StatusTooManyRequests || codes[7] != http.StatusTooManyRequests {
		t.Fatalf("unexpected renewal rate-limit sequence: %v", codes)
	}
}
