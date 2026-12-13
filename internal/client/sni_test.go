package client

import (
	"crypto/tls"
	"crypto/x509"
	"testing"
	"time"

	"stellavc/internal/svccrypto"
)

// TestIPDialOmitsSNI proves the documented SNI mitigation: when the profile
// dials an IP literal, Go does not put an SNI extension into ClientHello (the
// certificate must carry an IP SAN and is still verified by CA + SPKI pin).
func TestIPDialOmitsSNI(t *testing.T) {
	ca, err := svccrypto.NewCA("sni-test-ca", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	serverPair, err := ca.IssueServer([]string{"127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	clientPair, err := ca.IssueClient("sni-device", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	serverConf, err := svccrypto.ServerTLSConfig(serverPair, ca.Cert, svccrypto.Required, nil)
	if err != nil {
		t.Fatal(err)
	}
	sniCh := make(chan string, 1)
	base := serverConf.Clone()
	base.GetConfigForClient = func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
		select {
		case sniCh <- chi.ServerName:
		default:
		}
		return nil, nil
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", base)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		tc := c.(*tls.Conn)
		_ = tc.Handshake()
		_ = tc.Close()
	}()
	cliConf, err := svccrypto.ClientTLSConfig(clientPair, []*x509.Certificate{ca.Cert},
		svccrypto.SPKIFingerprint(serverPair.Cert), "127.0.0.1", svccrypto.Required)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := tls.Dial("tcp", ln.Addr().String(), cliConf)
	if err != nil {
		t.Fatalf("IP dial handshake: %v", err)
	}
	_ = conn.Close()
	select {
	case got := <-sniCh:
		if got != "" {
			t.Fatalf("SNI = %q, want empty for an IP-literal dial", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server did not observe a ClientHello")
	}
}
