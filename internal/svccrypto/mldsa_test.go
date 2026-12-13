package svccrypto

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// countingConn counts bytes read/written, used to measure the TLS handshake
// transcript size.
type countingConn struct {
	net.Conn
	read, write atomic.Int64
}

func (c *countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.read.Add(int64(n))
	return n, err
}

func (c *countingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.write.Add(int64(n))
	return n, err
}

type handshakeResult struct {
	bytes   int64
	dur     time.Duration
	version uint16
	curve   tls.CurveID
	checked bool
}

// runMutualHandshake performs a TLS 1.3 mTLS handshake over net.Pipe with the
// production ServerTLSConfig/ClientTLSConfig helpers.
func runMutualHandshake(t *testing.T, alg KeyAlgorithm) handshakeResult {
	t.Helper()
	ca, err := NewCAWith("mldsa-spike-ca", time.Hour, alg)
	if err != nil {
		t.Fatalf("CA: %v", err)
	}
	server, err := ca.IssueServerWith([]string{"localhost"}, time.Hour, alg)
	if err != nil {
		t.Fatalf("server cert: %v", err)
	}
	client, err := ca.IssueClientWith("spike-device", time.Hour, alg)
	if err != nil {
		t.Fatalf("client cert: %v", err)
	}

	var checked atomic.Bool
	srvConf, err := ServerTLSConfig(server, ca.Cert, Required, func(c *x509.Certificate, _ tls.ConnectionState) error {
		checked.Store(true)
		return nil
	})
	if err != nil {
		t.Fatalf("server tls config: %v", err)
	}
	cliConf, err := ClientTLSConfig(client, []*x509.Certificate{ca.Cert}, SPKIFingerprint(server.Cert), "localhost", Required)
	if err != nil {
		t.Fatalf("client tls config: %v", err)
	}

	c1, c2 := net.Pipe()
	deadline := time.Now().Add(15 * time.Second)
	_ = c1.SetDeadline(deadline)
	_ = c2.SetDeadline(deadline)
	sc := &countingConn{Conn: c1}
	cc := &countingConn{Conn: c2}
	srvTLS := tls.Server(sc, srvConf)
	cliTLS := tls.Client(cc, cliConf)

	var wg sync.WaitGroup
	wg.Add(1)
	var srvErr error
	go func() {
		defer wg.Done()
		srvErr = srvTLS.Handshake()
	}()
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cliErr := cliTLS.HandshakeContext(ctx)
	dur := time.Since(start)
	wg.Wait()
	if cliErr != nil {
		t.Fatalf("%s client handshake: %v", alg, cliErr)
	}
	if srvErr != nil {
		t.Fatalf("%s server handshake: %v", alg, srvErr)
	}
	cs := cliTLS.ConnectionState()
	if cs.Version != tls.VersionTLS13 {
		t.Fatalf("version = %x, want TLS 1.3", cs.Version)
	}
	if !IsHybrid(cs.CurveID) {
		t.Fatalf("curve = %v, want a hybrid group under Required policy", cs.CurveID)
	}
	// net.Pipe has no reader after the handshake, so a TLS close_notify would
	// block; closing the underlying pipes is enough for the spike.
	_ = c1.Close()
	_ = c2.Close()
	return handshakeResult{
		bytes:   sc.read.Load() + sc.write.Load(),
		dur:     dur,
		version: cs.Version,
		curve:   cs.CurveID,
		checked: checked.Load(),
	}
}

func TestMLDSACertSizes(t *testing.T) {
	type sizes struct {
		caDER, serverDER, clientDER int
		serverKeyPEM                int
		pubAlg                      string
		sigAlg                      string
	}
	measure := func(alg KeyAlgorithm) sizes {
		ca, err := NewCAWith("size-ca", time.Hour, alg)
		if err != nil {
			t.Fatal(err)
		}
		srv, err := ca.IssueServerWith([]string{"localhost"}, time.Hour, alg)
		if err != nil {
			t.Fatal(err)
		}
		cli, err := ca.IssueClientWith("size-device", time.Hour, alg)
		if err != nil {
			t.Fatal(err)
		}
		return sizes{
			caDER: len(ca.Cert.Raw), serverDER: len(srv.Cert.Raw), clientDER: len(cli.Cert.Raw),
			serverKeyPEM: len(srv.KeyPEM),
			pubAlg:       srv.Cert.PublicKeyAlgorithm.String(),
			sigAlg:       srv.Cert.SignatureAlgorithm.String(),
		}
	}
	ed := measure(AlgorithmEd25519)
	pq := measure(AlgorithmMLDSA65)
	t.Logf("Ed25519: ca=%dB server=%dB client=%dB serverKeyPEM=%dB alg=%s/%s",
		ed.caDER, ed.serverDER, ed.clientDER, ed.serverKeyPEM, ed.pubAlg, ed.sigAlg)
	t.Logf("ML-DSA-65: ca=%dB server=%dB client=%dB serverKeyPEM=%dB alg=%s/%s",
		pq.caDER, pq.serverDER, pq.clientDER, pq.serverKeyPEM, pq.pubAlg, pq.sigAlg)

	if pq.serverDER <= ed.serverDER {
		t.Fatalf("ML-DSA certificate should be larger than Ed25519")
	}
	// The wire cost is dominated by the two certificates; keep a rough bound
	// so a future Go change does not silently balloon the handshake.
	if got := pq.serverDER + pq.clientDER; got > 12000 {
		t.Fatalf("ML-DSA server+client certs unexpectedly large: %d bytes", got)
	}
}

func TestMLDSASPKIPin(t *testing.T) {
	ca, err := NewCAWith("pin-ca", time.Hour, AlgorithmMLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := ca.IssueServerWith([]string{"localhost"}, time.Hour, AlgorithmMLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	pin := SPKIFingerprint(srv.Cert)
	if len(FingerprintHex(pin)) != 64 {
		t.Fatalf("pin should be 64 hex chars")
	}
	// Re-parsing the certificate must yield the same pin.
	parsed, err := ParseCertPEM(srv.CertPEM)
	if err != nil {
		t.Fatal(err)
	}
	if SPKIFingerprint(parsed) != pin {
		t.Fatal("pin changed after PEM round-trip")
	}
	if _, err := ParseKeyPEM(srv.KeyPEM); err != nil {
		t.Fatalf("ML-DSA PKCS#8 key must parse: %v", err)
	}
}

func TestMLDSAHandshakeAndPinEnforcement(t *testing.T) {
	for _, alg := range []KeyAlgorithm{AlgorithmEd25519, AlgorithmMLDSA65} {
		t.Run(string(alg), func(t *testing.T) {
			var total int64
			var totalDur time.Duration
			var lastCurve tls.CurveID
			const runs = 5
			for i := 0; i < runs; i++ {
				res := runMutualHandshake(t, alg)
				if !res.checked {
					t.Fatal("server check callback was not called")
				}
				total += res.bytes
				totalDur += res.dur
				lastCurve = res.curve
			}
			t.Logf("%s: handshake %.0f B, median %.2f ms (curve=%v)",
				alg, float64(total)/runs, float64(totalDur.Microseconds())/float64(runs)/1000, lastCurve)
		})
	}
}

// TestMLDSAPinMismatchFails proves pinning still applies: a client configured
// with the wrong SPKI pin must fail the handshake even with a valid chain.
func TestMLDSAPinMismatchFails(t *testing.T) {
	ca, err := NewCAWith("pin-fail-ca", time.Hour, AlgorithmMLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	server, err := ca.IssueServerWith([]string{"localhost"}, time.Hour, AlgorithmMLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	client, err := ca.IssueClientWith("device", time.Hour, AlgorithmMLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	srvConf, err := ServerTLSConfig(server, ca.Cert, Required, nil)
	if err != nil {
		t.Fatal(err)
	}
	var wrong [32]byte
	cliConf, err := ClientTLSConfig(client, []*x509.Certificate{ca.Cert}, wrong, "localhost", Required)
	if err != nil {
		t.Fatal(err)
	}
	c1, c2 := net.Pipe()
	// Keep the deadlines short: after the pin mismatch both peers abort and
	// net.Pipe writes can block until a deadline fires.
	_ = c1.SetDeadline(time.Now().Add(2 * time.Second))
	_ = c2.SetDeadline(time.Now().Add(2 * time.Second))
	go func() {
		_ = tls.Server(c1, srvConf).Handshake()
		_ = c1.Close()
	}()
	err = tls.Client(c2, cliConf).Handshake()
	_ = c2.Close()
	if err == nil {
		t.Fatal("handshake must fail on pin mismatch")
	}
}
