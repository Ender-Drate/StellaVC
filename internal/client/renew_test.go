package client

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"stellavc/internal/svccrypto"
)

func testProfile(t *testing.T, certTTL time.Duration, renewURL, handle string) *Profile {
	t.Helper()
	ca, err := svccrypto.NewCA("renew-test-ca", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := ca.IssueServer([]string{"localhost"}, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cli, err := ca.IssueClient("device", certTTL)
	if err != nil {
		t.Fatal(err)
	}
	return &Profile{
		Server:      "127.0.0.1:8443",
		ServerName:  "localhost",
		Pin:         svccrypto.FingerprintHex(svccrypto.SPKIFingerprint(srv.Cert)),
		Policy:      "hybrid-required",
		CAPEM:       string(ca.CertPEM),
		CertPEM:     string(cli.CertPEM),
		KeyPEM:      string(cli.KeyPEM),
		UDP:         true,
		MTU:         1280,
		SocksListen: "127.0.0.1:1080",
		RenewURL:    renewURL,
		RenewHandle: handle,
	}
}

func TestNeedsRenewal(t *testing.T) {
	prof := testProfile(t, 10*time.Minute, "http://example.invalid/renew", "handle")
	expiry, err := prof.CertExpiry()
	if err != nil {
		t.Fatal(err)
	}
	if prof.NeedsRenewal(time.Now()) {
		t.Fatal("a fresh certificate must not need renewal")
	}
	if !prof.NeedsRenewal(expiry.Add(-time.Minute)) {
		t.Fatal("a certificate in its second half of life must need renewal")
	}

	noMaterial := testProfile(t, 10*time.Minute, "", "")
	if noMaterial.NeedsRenewal(expiry.Add(-time.Minute)) {
		t.Fatal("profiles without renewal material must never auto-renew")
	}
}

func TestRenewSuccess(t *testing.T) {
	prof := testProfile(t, 10*time.Minute, "placeholder", "old-handle")
	ca, err := svccrypto.NewCA("renew-test-ca", 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := ca.IssueServer([]string{"localhost"}, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	prof.CAPEM = string(ca.CertPEM)
	prof.Pin = svccrypto.FingerprintHex(svccrypto.SPKIFingerprint(srv.Cert))

	nextCert, err := ca.IssueClient("device", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s", r.Method)
		}
		if got := r.Header.Get("X-Renew-Handle"); got != "old-handle" {
			t.Errorf("handle = %q", got)
		}
		next := *prof
		next.CertPEM = string(nextCert.CertPEM)
		next.KeyPEM = string(nextCert.KeyPEM)
		next.RenewHandle = "new-handle"
		next.SocksListen = ""
		_ = json.NewEncoder(w).Encode(&next)
	}))
	defer ts.Close()
	prof.RenewURL = ts.URL

	got, err := Renew(context.Background(), prof, ts.Client())
	if err != nil {
		t.Fatalf("renew: %v", err)
	}
	if got.CertPEM != string(nextCert.CertPEM) || got.RenewHandle != "new-handle" {
		t.Fatal("renewal response not applied")
	}
	if got.SocksListen != prof.SocksListen {
		t.Fatalf("local listener override lost: %q", got.SocksListen)
	}
}

func TestRenewRejectsIdentityChange(t *testing.T) {
	prof := testProfile(t, 10*time.Minute, "placeholder", "handle")
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next := *prof
		next.Pin = "00" + prof.Pin[2:]
		_ = json.NewEncoder(w).Encode(&next)
	}))
	defer ts.Close()
	prof.RenewURL = ts.URL
	if _, err := Renew(context.Background(), prof, ts.Client()); err == nil {
		t.Fatal("renewal must reject a changed server pin")
	}
}

func TestRenewErrorStatuses(t *testing.T) {
	prof := testProfile(t, 10*time.Minute, "placeholder", "handle")
	cases := []struct {
		status int
		want   error
	}{
		{http.StatusConflict, ErrRenewalNotDue},
		{http.StatusGone, ErrRenewalRejected},
		{http.StatusUnauthorized, ErrRenewalRejected},
	}
	for _, tc := range cases {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(tc.status)
		}))
		prof.RenewURL = ts.URL
		_, err := Renew(context.Background(), prof, ts.Client())
		if !errors.Is(err, tc.want) {
			t.Fatalf("status %d: err = %v, want %v", tc.status, err, tc.want)
		}
		ts.Close()
	}
}

func TestSaveProfileRoundTrip(t *testing.T) {
	prof := testProfile(t, time.Hour, "http://example.invalid/renew", "handle")
	path := filepath.Join(t.TempDir(), "profile.yaml")
	if err := SaveProfile(path, prof); err != nil {
		t.Fatal(err)
	}
	back, err := LoadProfile(path)
	if err != nil {
		t.Fatal(err)
	}
	if back.Pin != prof.Pin || back.CertPEM != prof.CertPEM || back.RenewHandle != prof.RenewHandle {
		t.Fatal("profile round-trip changed fields")
	}
}
