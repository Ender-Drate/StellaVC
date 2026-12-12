package svccrypto

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"testing"
	"time"
)

func TestPolicyCurves(t *testing.T) {
	if got := Required.CurvePreferences(); len(got) != 1 || !IsHybrid(got[0]) {
		t.Fatalf("required must offer only a hybrid group: %v", got)
	}
	for _, c := range ClassicalOnly.CurvePreferences() {
		if IsHybrid(c) {
			t.Fatalf("classical-only offered %v", c)
		}
	}
	if !IsHybrid(Preferred.CurvePreferences()[0]) {
		t.Fatal("preferred must try hybrid first")
	}
}

func TestEnforceNegotiated(t *testing.T) {
	if err := Required.EnforceNegotiated(tls.X25519); err == nil {
		t.Fatal("required accepted a classical group")
	}
	if err := Required.EnforceNegotiated(tls.X25519MLKEM768); err != nil {
		t.Fatalf("required rejected hybrid: %v", err)
	}
	err := Preferred.EnforceNegotiated(tls.X25519)
	if err == nil || !IsDowngrade(err) {
		t.Fatalf("preferred should signal a downgrade, got %v", err)
	}
	if err := Preferred.EnforceNegotiated(tls.X25519MLKEM768); err != nil {
		t.Fatal(err)
	}
	if err := ClassicalOnly.EnforceNegotiated(tls.X25519); err != nil {
		t.Fatal(err)
	}
}

func TestCAIssueAndVerify(t *testing.T) {
	ca, err := NewCA("test-ca", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := ca.IssueServer([]string{"localhost", "127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cli, err := ca.IssueClient("dev-1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	if _, err := srv.Cert.Verify(x509.VerifyOptions{Roots: pool, DNSName: "localhost", KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		t.Fatalf("server cert verify: %v", err)
	}
	if _, err := cli.Cert.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("client cert verify: %v", err)
	}
	if got := FingerprintHex(SPKIFingerprint(srv.Cert)); len(got) != 64 {
		t.Fatalf("fingerprint length %d", len(got))
	}
	fp, err := ParseFingerprint(FingerprintHex(SPKIFingerprint(srv.Cert)))
	if err != nil || fp != SPKIFingerprint(srv.Cert) {
		t.Fatalf("fingerprint roundtrip: %v", err)
	}
	if _, err := ParseFingerprint("short"); err == nil {
		t.Fatal("accepted an invalid fingerprint")
	}
}

// TestTLSHandshakeGroups performs a real TLS 1.3 handshake between the StellaVC
// client and server configurations and asserts the negotiated group.
func TestTLSHandshakeGroups(t *testing.T) {
	ca, err := NewCA("test-ca", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := ca.IssueServer([]string{"localhost"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cli, err := ca.IssueClient("dev", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	pin := SPKIFingerprint(srv.Cert)

	for _, tc := range []struct {
		name    string
		pol     Policy
		wantHyb bool
	}{
		{"required", Required, true},
		{"preferred", Preferred, true},
		{"classical", ClassicalOnly, false},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			srvCfg, err := ServerTLSConfig(srv, ca.Cert, tc.pol, func(c *x509.Certificate, cs tls.ConnectionState) error { return nil })
			if err != nil {
				t.Fatal(err)
			}
			cliCfg, err := ClientTLSConfig(cli, []*x509.Certificate{ca.Cert}, pin, "localhost", tc.pol)
			if err != nil {
				t.Fatal(err)
			}
			c1, c2 := net.Pipe()
			defer c1.Close()
			defer c2.Close()
			done := make(chan error, 1)
			go func() {
				ts := tls.Server(c1, srvCfg)
				if err := ts.Handshake(); err != nil {
					done <- err
					return
				}
				done <- nil
			}()
			cc := tls.Client(c2, cliCfg)
			if err := cc.Handshake(); err != nil {
				t.Fatalf("client handshake: %v", err)
			}
			if err := <-done; err != nil {
				t.Fatalf("server handshake: %v", err)
			}
			cs := cc.ConnectionState()
			if tc.wantHyb != IsHybrid(cs.CurveID) {
				t.Fatalf("group %s, wantHybrid=%v", cs.CurveID, tc.wantHyb)
			}
			if cs.Version != tls.VersionTLS13 {
				t.Fatalf("negotiated TLS %x", cs.Version)
			}
		})
	}
}

// TestClientRejectsWrongPin ensures pinning is enforced independently of the
// certificate chain.
func TestClientRejectsWrongPin(t *testing.T) {
	ca, _ := NewCA("ca", time.Hour)
	srv, _ := ca.IssueServer([]string{"localhost"}, time.Hour)
	cli, _ := ca.IssueClient("dev", time.Hour)
	wrong := [32]byte{1, 2, 3}
	cliCfg, err := ClientTLSConfig(cli, []*x509.Certificate{ca.Cert}, wrong, "localhost", Required)
	if err != nil {
		t.Fatal(err)
	}
	srvCfg, _ := ServerTLSConfig(srv, ca.Cert, Required, nil)
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	go func() {
		ts := tls.Server(c1, srvCfg)
		_ = ts.Handshake()
	}()
	cc := tls.Client(c2, cliCfg)
	if err := cc.Handshake(); err == nil {
		t.Fatal("handshake succeeded despite a wrong pin")
	}
}
