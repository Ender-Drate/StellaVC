package h3spike

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"stellavc/internal/svccrypto"
)

// P0 spike: verify that quic-go v0.66 can serve HTTP/3 CONNECT (TCP tunnel)
// and Extended CONNECT with :protocol=connect-udp (H3 datagrams), using only
// the public http3 API (HTTPStreamer / RequestStream).
//
//	NVP_H3SPIKE=1 go test ./test/h3spike -run Spike -v

func requireSpike(t *testing.T) {
	t.Helper()
	if os.Getenv("NVP_H3SPIKE") == "" {
		t.Skip("set NVP_H3SPIKE=1 to run the h3/CONNECT spike")
	}
}

type h3Env struct {
	srv     *http3.Server
	udp     *net.UDPConn
	addr    string
	cliConf *tls.Config
}

func newH3Env(t *testing.T, handler http.Handler) *h3Env {
	t.Helper()
	ca, err := svccrypto.NewCA("h3-spike-ca", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	serverPair, err := ca.IssueServer([]string{"localhost"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(serverPair.CertPEM, serverPair.KeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	srvTLSCfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{http3.NextProtoH3},
	}
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	srv := &http3.Server{
		TLSConfig:       srvTLSCfg,
		Handler:         handler,
		EnableDatagrams: true,
		QUICConfig:      &quic.Config{EnableDatagrams: true},
	}
	go func() { _ = srv.Serve(udp) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = udp.Close()
	})
	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	return &h3Env{
		srv:  srv,
		udp:  udp,
		addr: udp.LocalAddr().String(),
		cliConf: &tls.Config{
			MinVersion: tls.VersionTLS13,
			RootCAs:    pool,
			ServerName: "localhost",
			NextProtos: []string{http3.NextProtoH3},
		},
	}
}

// dialH3 returns an HTTP/3 client connection plus the QUIC handshake duration
// and ALPN, so the spike can report what a passive observer would see.
// countPC counts datagram bytes so the spike can report the QUIC handshake
// footprint (what a DPI device can see on the wire).
type countPC struct {
	net.PacketConn
	read, write atomic.Int64
}

func (c *countPC) ReadFrom(p []byte) (int, net.Addr, error) {
	n, a, err := c.PacketConn.ReadFrom(p)
	c.read.Add(int64(n))
	return n, a, err
}

func (c *countPC) WriteTo(p []byte, a net.Addr) (int, error) {
	n, err := c.PacketConn.WriteTo(p, a)
	c.write.Add(int64(n))
	return n, err
}

func (e *h3Env) dialH3(t *testing.T) (*http3.ClientConn, time.Duration, int64, string, int) {
	t.Helper()
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("client socket: %v", err)
	}
	cpc := &countPC{PacketConn: udp}
	raddr, err := net.ResolveUDPAddr("udp", e.addr)
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	start := time.Now()
	conn, err := quic.Dial(ctx, cpc, raddr, e.cliConf, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	hs := time.Since(start)
	hsBytes := cpc.read.Load() + cpc.write.Load()
	tr := &http3.Transport{EnableDatagrams: true}
	cc := tr.NewClientConn(conn)
	t.Cleanup(func() {
		_ = cc.CloseWithError(0, "spike done")
		_ = udp.Close()
	})
	st := conn.ConnectionState().TLS
	return cc, hs, hsBytes, st.NegotiatedProtocol, len(st.PeerCertificates)
}

func echoHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		http.NotFound(w, r)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "no flusher", http.StatusInternalServerError)
		return
	}
	streamer, ok := w.(http3.HTTPStreamer)
	if !ok {
		http.Error(w, "no HTTPStreamer", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusOK)
	flusher.Flush()
	hs := streamer.HTTPStream()
	defer hs.Close()
	buf := make([]byte, 32*1024)
	for {
		n, err := hs.Read(buf)
		if n > 0 {
			if _, werr := hs.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func udpEchoHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect || r.Proto != "connect-udp" {
		http.NotFound(w, r)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "no flusher", http.StatusInternalServerError)
		return
	}
	streamer, ok := w.(http3.HTTPStreamer)
	if !ok {
		http.Error(w, "no HTTPStreamer", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusOK)
	flusher.Flush()
	hs := streamer.HTTPStream()
	defer hs.Close()
	ctx := r.Context()
	for {
		d, err := hs.ReceiveDatagram(ctx)
		if err != nil {
			return
		}
		if err := hs.SendDatagram(d); err != nil {
			return
		}
	}
}

func TestSpikeH3ConnectTCP(t *testing.T) {
	requireSpike(t)
	clientCerts := make(chan int, 1)
	env := newH3Env(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect && r.Proto == "connect-udp" {
			udpEchoHandler(w, r)
			return
		}
		if r.Method == http.MethodConnect {
			n := -1 // unknown: r.TLS not populated by the http3 server
			if r.TLS != nil {
				n = len(r.TLS.PeerCertificates)
			}
			select {
			case clientCerts <- n:
			default:
			}
		}
		echoHandler(w, r)
	}))
	cc, hsDur, hsBytes, alpn, serverCerts := env.dialH3(t)
	t.Logf("QUIC handshake: %s, %d bytes, ALPN=%q, server certs=%d", hsDur.Round(time.Microsecond), hsBytes, alpn, serverCerts)
	if alpn != http3.NextProtoH3 {
		t.Fatalf("ALPN = %q, want %q", alpn, http3.NextProtoH3)
	}
	if serverCerts != 1 {
		t.Fatalf("expected exactly one server certificate, got %d", serverCerts)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	start := time.Now()
	str, err := cc.OpenRequestStream(ctx)
	if err != nil {
		t.Fatalf("open request stream: %v", err)
	}
	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Scheme: "https", Host: "echo.invalid"},
		Host:   "echo.invalid:443",
		Header: http.Header{},
	}
	if err := str.SendRequestHeader(req); err != nil {
		t.Fatalf("send CONNECT: %v", err)
	}
	resp, err := str.ReadResponse()
	if err != nil {
		t.Fatalf("read CONNECT response: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status = %d", resp.StatusCode)
	}
	t.Logf("CONNECT round-trip (request→200): %s", time.Since(start).Round(time.Microsecond))
	select {
	case n := <-clientCerts:
		t.Logf("server observed client certificates: %d (treat -1 as unknown)", n)
		if n > 0 {
			t.Fatalf("spike client unexpectedly presented %d certificate(s)", n)
		}
	default:
	}

	ping := []byte("ping")
	start = time.Now()
	if _, err := str.Write(ping); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, len(ping))
	if _, err := io.ReadFull(str, buf); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(buf) != string(ping) {
		t.Fatalf("echo mismatch: %q", buf)
	}
	t.Logf("TCP tunnel echo RTT: %s", time.Since(start).Round(time.Microsecond))

	const total = 8 << 20
	var wg sync.WaitGroup
	wg.Add(1)
	writeErr := make(chan error, 1)
	start = time.Now()
	go func() {
		defer wg.Done()
		chunk := make([]byte, 64*1024)
		left := total
		for left > 0 {
			n := len(chunk)
			if left < n {
				n = left
			}
			if _, err := str.Write(chunk[:n]); err != nil {
				writeErr <- err
				return
			}
			left -= n
		}
	}()
	readChunk := make([]byte, 64*1024)
	left := total
	for left > 0 {
		n := len(readChunk)
		if left < n {
			n = left
		}
		if _, err := io.ReadFull(str, readChunk[:n]); err != nil {
			t.Fatalf("read: %v", err)
		}
		left -= n
	}
	wg.Wait()
	select {
	case err := <-writeErr:
		t.Fatalf("write: %v", err)
	default:
	}
	elapsed := time.Since(start)
	mbps := float64(total) / elapsed.Seconds() / (1 << 20)
	t.Logf("TCP tunnel throughput (echo, 8 MiB): %.2f MB/s", mbps)
	_ = str.Close()
}

func TestSpikeH3ConnectUDP(t *testing.T) {
	requireSpike(t)
	env := newH3Env(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect && r.Proto == "connect-udp" {
			udpEchoHandler(w, r)
			return
		}
		echoHandler(w, r)
	}))
	cc, hsDur, hsBytes, alpn, _ := env.dialH3(t)
	t.Logf("QUIC handshake: %s, %d bytes, ALPN=%q", hsDur.Round(time.Microsecond), hsBytes, alpn)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	str, err := cc.OpenRequestStream(ctx)
	if err != nil {
		t.Fatalf("open request stream: %v", err)
	}
	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Scheme: "https", Host: "udp.invalid"},
		Host:   "udp.invalid:443",
		Proto:  "connect-udp",
		Header: http.Header{"Capsule-Protocol": {"?1"}},
	}
	if err := str.SendRequestHeader(req); err != nil {
		t.Fatalf("send CONNECT-UDP: %v", err)
	}
	resp, err := str.ReadResponse()
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT-UDP status = %d", resp.StatusCode)
	}

	payload := make([]byte, 1000)
	got := 0
	var rtts []time.Duration
	for i := 0; i < 50; i++ {
		start := time.Now()
		if err := str.SendDatagram(payload); err != nil {
			t.Fatalf("send datagram: %v", err)
		}
		dctx, dcancel := context.WithTimeout(ctx, 2*time.Second)
		_, err := str.ReceiveDatagram(dctx)
		dcancel()
		if err != nil {
			t.Fatalf("receive datagram: %v", err)
		}
		rtts = append(rtts, time.Since(start))
		got++
	}
	var sum time.Duration
	for _, d := range rtts {
		sum += d
	}
	t.Logf("CONNECT-UDP datagrams: %d/%d echoed, mean RTT %s", got, len(rtts), (sum / time.Duration(len(rtts))).Round(time.Microsecond))
	_ = str.Close()
}
