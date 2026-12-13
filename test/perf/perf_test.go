package perf

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"stellavc/internal/client"
	"stellavc/internal/server"
	"stellavc/internal/store"
	"stellavc/internal/svccrypto"
	"stellavc/internal/wire"
)

func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// countingPacketConn counts UDP payload bytes on the wire for the whole
// benchmark, which is how we report real on-the-wire protocol overhead.
type countingPacketConn struct {
	net.PacketConn
	rx, tx atomic.Uint64
}

func (c *countingPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, a, err := c.PacketConn.ReadFrom(p)
	if n > 0 {
		c.rx.Add(uint64(n))
	}
	return n, a, err
}

func (c *countingPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	n, err := c.PacketConn.WriteTo(p, addr)
	if n > 0 {
		c.tx.Add(uint64(n))
	}
	return n, err
}

type perfEnv struct {
	srv  *server.Server
	wire *countingPacketConn
	cl   *client.Client
	prof *client.Profile
}

func newPerfEnv(tb testing.TB, policy string, mtu int) *perfEnv {
	tb.Helper()
	return newPerfEnvDial(tb, policy, mtu, "")
}

// newPerfEnvDial is newPerfEnv with an explicit address the client dials,
// which allows routing the QUIC connection through an impairment proxy.
func newPerfEnvDial(tb testing.TB, policy string, mtu int, dial string) *perfEnv {
	tb.Helper()
	return newPerfEnvTuned(tb, policy, mtu, dial, nil)
}

// newPerfEnvTuned is newPerfEnvDial with a hook to mutate the server config
// (used for A/B tests of flow-control and buffer settings).
func newPerfEnvTuned(tb testing.TB, policy string, mtu int, dial string, tune func(*server.Config)) *perfEnv {
	tb.Helper()
	dir := tb.TempDir()
	cfg := server.DefaultConfig()
	cfg.StateDir = dir
	cfg.Listen = "127.0.0.1:0"
	cfg.ServerName = "localhost"
	cfg.Policy = policy
	cfg.AdminListen = ""
	cfg.RekeyAfter = 0
	cfg.MTU = mtu
	cfg.UDP = true
	if tune != nil {
		tune(cfg)
	}
	if err := server.Initialise(cfg, server.InitOptions{}); err != nil {
		tb.Fatal(err)
	}
	srv, err := server.New(cfg, quietLogger())
	if err != nil {
		tb.Fatal(err)
	}
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		tb.Fatal(err)
	}
	// Large socket buffers keep bursts (and the impairment proxy) from
	// dropping datagrams in the kernel.
	_ = udp.SetReadBuffer(4 << 20)
	_ = udp.SetWriteBuffer(4 << 20)
	cpc := &countingPacketConn{PacketConn: udp}
	ctx, cancel := context.WithCancel(context.Background())
	tb.Cleanup(func() { cancel(); srv.Close(); udp.Close() })
	if err := srv.StartOn(ctx, cpc); err != nil {
		tb.Fatal(err)
	}
	go func() { _ = srv.Serve(ctx) }()

	ca, err := svccrypto.LoadPair(server.PKIDir(dir), "ca")
	if err != nil {
		tb.Fatal(err)
	}
	srvPair, err := svccrypto.LoadPair(server.PKIDir(dir), "server")
	if err != nil {
		tb.Fatal(err)
	}
	master, err := server.LoadMasterKey(dir)
	if err != nil {
		tb.Fatal(err)
	}
	st, err := store.Open(server.DatabasePath(dir), master)
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = st.Close() })
	user, err := st.CreateUser("perf")
	if err != nil {
		tb.Fatal(err)
	}
	devCert, err := ca.IssueClient("perf-dev", 24*time.Hour)
	if err != nil {
		tb.Fatal(err)
	}
	serial := hex.EncodeToString(devCert.Cert.SerialNumber.Bytes())
	dev, err := st.CreateDevice(user.ID, "perf", serial, devCert.CertPEM, devCert.KeyPEM, 24*time.Hour)
	if err != nil {
		tb.Fatal(err)
	}
	prof := &client.Profile{
		Server: srv.Addr(), ServerName: "localhost",
		Pin:    svccrypto.FingerprintHex(svccrypto.SPKIFingerprint(srvPair.Cert)),
		Policy: policy, CAPEM: string(ca.CertPEM),
		CertPEM: string(devCert.CertPEM), KeyPEM: string(devCert.KeyPEM),
		UDP: true, MTU: mtu, DeviceID: dev.ID,
	}
	if dial != "" {
		prof.Server = dial
	}
	cl, err := client.New(prof, quietLogger())
	if err != nil {
		tb.Fatal(err)
	}
	return &perfEnv{srv: srv, wire: cpc, cl: cl, prof: prof}
}

// BenchmarkTLSHandshake measures full TLS 1.3 handshake latency and bytes with
// the real StellaVC TLS configuration over loopback TCP.
func BenchmarkTLSHandshake(b *testing.B) {
	ca, err := svccrypto.NewCA("bench", time.Hour)
	if err != nil {
		b.Fatal(err)
	}
	srvCert, err := ca.IssueServer([]string{"localhost"}, time.Hour)
	if err != nil {
		b.Fatal(err)
	}
	cliCert, err := ca.IssueClient("bench", time.Hour)
	if err != nil {
		b.Fatal(err)
	}
	pin := svccrypto.SPKIFingerprint(srvCert.Cert)
	cliPair := &svccrypto.CertPair{Cert: cliCert.Cert, CertPEM: cliCert.CertPEM, KeyPEM: cliCert.KeyPEM, Signer: cliCert.Signer}

	for _, tc := range []struct {
		name string
		pol  svccrypto.Policy
	}{
		{"hybrid-required", svccrypto.Required},
		{"classical-only", svccrypto.ClassicalOnly},
	} {
		b.Run(tc.name, func(b *testing.B) {
			srvCfg, err := svccrypto.ServerTLSConfig(srvCert, ca.Cert, tc.pol, nil)
			if err != nil {
				b.Fatal(err)
			}
			cliCfg, err := svccrypto.ClientTLSConfig(cliPair, []*x509.Certificate{ca.Cert}, pin, "localhost", tc.pol)
			if err != nil {
				b.Fatal(err)
			}
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				b.Fatal(err)
			}
			defer ln.Close()

			var totalBytes int64
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				done := make(chan int64, 1)
				go func() {
					c, err := ln.Accept()
					if err != nil {
						done <- 0
						return
					}
					cnt := &countingConn{Conn: c}
					ts := tls.Server(cnt, srvCfg)
					if err := ts.Handshake(); err != nil {
						c.Close()
						done <- 0
						return
					}
					c.Close()
					done <- cnt.n.Load()
				}()
				c, err := net.Dial("tcp", ln.Addr().String())
				if err != nil {
					b.Fatal(err)
				}
				cc := tls.Client(c, cliCfg)
				if err := cc.Handshake(); err != nil {
					c.Close()
					b.Fatal(err)
				}
				cs := cc.ConnectionState()
				if tc.pol == svccrypto.Required && !svccrypto.IsHybrid(cs.CurveID) {
					b.Fatalf("expected hybrid group, got %s", cs.CurveID)
				}
				cc.Close()
				c.Close()
				totalBytes += <-done
			}
			b.StopTimer()
			b.ReportMetric(float64(totalBytes)/float64(b.N), "handshake-bytes")
			b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N)/1e6, "ms/handshake")
		})
	}
}

func BenchmarkTunnelThroughput(b *testing.B) {
	for _, mtu := range []int{1280, 1452} {
		mtu := mtu
		b.Run(fmt.Sprintf("mtu%d", mtu), func(b *testing.B) {
			env := newPerfEnv(b, "hybrid-required", mtu)
			sink := newSinkServer(b)
			defer sink.Close()
			target, _ := wire.ParseAddr(sink.Addr().String())
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			const chunk = 8 << 20
			b.SetBytes(chunk)
			rxBefore, txBefore := env.wire.rx.Load(), env.wire.tx.Load()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				sc, err := env.cl.DialTCP(ctx, target)
				if err != nil {
					b.Fatal(err)
				}
				if _, err := fmt.Fprintf(sc, "%d\n", chunk); err != nil {
					b.Fatal(err)
				}
				if _, err := io.CopyN(sc, zeroReader{}, chunk); err != nil {
					b.Fatal(err)
				}
				ack := make([]byte, 3)
				if _, err := io.ReadFull(sc, ack); err != nil {
					b.Fatal(err)
				}
				sc.Close()
			}
			b.StopTimer()
			wireBytes := float64((env.wire.rx.Load() - rxBefore) + (env.wire.tx.Load() - txBefore))
			payload := float64(chunk) * float64(b.N)
			b.ReportMetric(wireBytes/payload*100, "wire-pct-of-payload")
		})
	}
}

// BenchmarkRawTCPThroughput is the no-VPN baseline used to report the share
// of cost attributable to StellaVC/QUIC in the same process and environment.
func BenchmarkRawTCPThroughput(b *testing.B) {
	sink := newSinkServer(b)
	defer sink.Close()
	addr := sink.Addr().String()
	const chunk = 8 << 20
	b.SetBytes(chunk)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := fmt.Fprintf(c, "%d\n", chunk); err != nil {
			b.Fatal(err)
		}
		if _, err := io.CopyN(c, zeroReader{}, chunk); err != nil {
			b.Fatal(err)
		}
		ack := make([]byte, 3)
		if _, err := io.ReadFull(c, ack); err != nil {
			b.Fatal(err)
		}
		c.Close()
	}
}

func BenchmarkSmallPackets(b *testing.B) {
	env := newPerfEnv(b, "hybrid-required", 1280)
	echo := newEchoServer(b)
	defer echo.Close()
	target, _ := wire.ParseAddr(echo.Addr().String())
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	sc, err := env.cl.DialTCP(ctx, target)
	if err != nil {
		b.Fatal(err)
	}
	defer sc.Close()
	br := bufio.NewReaderSize(sc, 4096)
	msg := make([]byte, 64)
	b.SetBytes(64)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := sc.Write(msg); err != nil {
			b.Fatal(err)
		}
		if _, err := io.ReadFull(br, msg); err != nil {
			b.Fatal(err)
		}
	}
	b.StopTimer()
	b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "roundtrips/s")
}

func BenchmarkUDPDatagram(b *testing.B) {
	env := newPerfEnv(b, "hybrid-required", 1280)
	uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		b.Fatal(err)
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
	target, _ := wire.NewAddr("127.0.0.1", uint16(uc.LocalAddr().(*net.UDPAddr).Port))
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	u, err := env.cl.DialUDP(ctx, target)
	if err != nil {
		b.Fatal(err)
	}
	defer u.Close()
	// 1100 bytes keeps the StellaVC datagram frame (assoc+addr+len) below the
	// 1200-byte MaxDatagramPayload limit.
	payload := make([]byte, 1100)
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := u.Write(payload); err != nil {
			b.Fatal(err)
		}
		_ = u.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := u.Read(payload); err != nil {
			b.Fatal(err)
		}
	}
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 0
	}
	return len(p), nil
}

type countingConn struct {
	net.Conn
	n atomic.Int64
}

func (c *countingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.n.Add(int64(n))
	return n, err
}

func (c *countingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.n.Add(int64(n))
	return n, err
}

// newSinkServer accepts "N\n" followed by N bytes and replies "OK\n".
func newSinkServer(tb testing.TB) net.Listener {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				br := bufio.NewReaderSize(c, 4096)
				line, err := br.ReadString('\n')
				if err != nil {
					return
				}
				var n int64
				if _, err := fmt.Sscanf(line, "%d", &n); err != nil {
					return
				}
				if _, err := io.CopyN(io.Discard, br, n); err != nil {
					return
				}
				c.Write([]byte("OK\n"))
			}()
		}
	}()
	return ln
}

func newEchoServer(tb testing.TB) net.Listener {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		tb.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	return ln
}
