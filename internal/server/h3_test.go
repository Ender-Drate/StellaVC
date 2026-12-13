package server

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"stellavc/internal/client"
)

func h3TestLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// newH3TestServer starts a StellaVC server in h3 transport mode and returns a
// client profile carrying the h3 capability token.
func newH3TestServer(t *testing.T) (*Server, *client.Profile, string) {
	t.Helper()
	return newH3TestServerWith(t, nil)
}

// newH3TestServerWith starts the server with extra configuration (cover_dir,
// fallback_listen, ...) before initialisation.
func newH3TestServerWith(t *testing.T, mutate func(*Config)) (*Server, *client.Profile, string) {
	t.Helper()
	cfg := DefaultConfig()
	cfg.StateDir = t.TempDir()
	cfg.ServerName = "localhost"
	cfg.AdminListen = ""
	cfg.Transport = "h3"
	cfg.H3Listen = "127.0.0.1:0"
	if mutate != nil {
		mutate(cfg)
	}
	if err := Initialise(cfg, InitOptions{}); err != nil {
		t.Fatalf("initialise: %v", err)
	}
	srv, err := New(cfg, h3TestLogger())
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		_ = srv.Close()
	})
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("start h3: %v", err)
	}
	go func() { _ = srv.Serve(ctx) }()
	if srv.Addr() == "" {
		t.Fatal("h3 listener has no address")
	}
	cfg.PublicAddr = srv.Addr()
	if srv.FallbackAddr() != "" {
		cfg.FallbackPublicAddr = "https://" + srv.FallbackAddr()
	}

	user, err := srv.Store().CreateUser("h3-user")
	if err != nil {
		t.Fatal(err)
	}
	issued, err := srv.IssueDevice(user.ID, "h3-device", 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := srv.Store().CreateSubscription(issued.Device.ID, "stellavc", time.Hour, ""); err != nil {
		t.Fatal(err)
	}
	prof, err := srv.BuildProfile(issued.Device, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if prof.Transport != "h3" || prof.TransportToken == "" {
		t.Fatalf("profile does not carry h3 material: transport=%q token=%v", prof.Transport, prof.TransportToken != "")
	}
	if prof.Server != srv.Addr() {
		t.Fatalf("profile server = %q, want %q", prof.Server, srv.Addr())
	}
	return srv, prof, issued.Device.ID
}

type h3TestClient struct {
	cc        *http3.ClientConn
	conn      *quic.Conn
	udp       *net.UDPConn
	handshake time.Duration
	hsBytes   int64
	deviceID  string
	token     string
}

type countUDP struct {
	net.PacketConn
	read, write atomic.Int64
}

func (c *countUDP) ReadFrom(p []byte) (int, net.Addr, error) {
	n, a, err := c.PacketConn.ReadFrom(p)
	c.read.Add(int64(n))
	return n, a, err
}

func (c *countUDP) WriteTo(p []byte, a net.Addr) (int, error) {
	n, err := c.PacketConn.WriteTo(p, a)
	c.write.Add(int64(n))
	return n, err
}

func newH3TestClient(t *testing.T, prof *client.Profile) *h3TestClient {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(prof.CAPEM)) {
		t.Fatal("no CA certificates in profile")
	}
	tlsConf := &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    pool,
		ServerName: prof.ServerName,
		NextProtos: []string{http3.NextProtoH3},
	}
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	cpc := &countUDP{PacketConn: udp}
	raddr, err := net.ResolveUDPAddr("udp", prof.Server)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	start := time.Now()
	conn, err := quic.Dial(ctx, cpc, raddr, tlsConf, &quic.Config{EnableDatagrams: true})
	if err != nil {
		t.Fatalf("dial h3: %v", err)
	}
	hs := time.Since(start)
	if got := conn.ConnectionState().TLS.NegotiatedProtocol; got != http3.NextProtoH3 {
		t.Fatalf("ALPN = %q", got)
	}
	cc := (&http3.Transport{EnableDatagrams: true}).NewClientConn(conn)
	t.Cleanup(func() {
		_ = cc.CloseWithError(0, "test done")
		_ = udp.Close()
	})
	return &h3TestClient{
		cc: cc, conn: conn, udp: udp, handshake: hs,
		hsBytes: cpc.read.Load() + cpc.write.Load(),
		deviceID: prof.DeviceID, token: prof.TransportToken,
	}
}

// request sends an HTTP/3 request (GET, CONNECT or Extended CONNECT) on a fresh
// request stream.
func (c *h3TestClient) request(ctx context.Context, method, target, path, proto string) (*http3.RequestStream, *http.Response, error) {
	str, err := c.cc.OpenRequestStream(ctx)
	if err != nil {
		return nil, nil, err
	}
	u, err := url.Parse("https://" + target)
	if err != nil {
		return nil, nil, err
	}
	if path != "" {
		u.Path = path
	}
	req := &http.Request{Method: method, URL: u, Host: target, Proto: proto, Header: http.Header{}}
	if c.deviceID != "" {
		req.Header.Set("X-Device-Id", c.deviceID)
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	if proto != "" {
		req.Header.Set("Capsule-Protocol", "?1")
	}
	if err := str.SendRequestHeader(req); err != nil {
		return nil, nil, err
	}
	resp, err := str.ReadResponse()
	if err != nil {
		return nil, nil, err
	}
	return str, resp, nil
}

func newTCPEchoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().String()
}

func newUDPEchoServer(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 64*1024)
		for {
			n, from, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteToUDP(buf[:n], from)
		}
	}()
	return pc.LocalAddr().String()
}

func TestH3CoverSiteAndAuth(t *testing.T) {
	_, prof, deviceID := newH3TestServer(t)
	c := newH3TestClient(t, prof)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// Cover site.
	str, resp, err := c.request(ctx, http.MethodGet, "cover.invalid", "/", "")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	body, err := io.ReadAll(str)
	if err != nil {
		t.Fatalf("read cover body: %v", err)
	}
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "Welcome") {
		t.Fatalf("cover site = %d %q", resp.StatusCode, string(body[:min(len(body), 80)]))
	}

	// Unknown path is a plain 404.
	_, resp, err = c.request(ctx, http.MethodGet, "cover.invalid", "/nope", "")
	if err != nil {
		t.Fatalf("GET unknown: %v", err)
	}
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown path = %d, want 404", resp.StatusCode)
	}

	// CONNECT without credentials is rejected.
	noAuth := *c
	noAuth.token = ""
	noAuth.deviceID = ""
	if _, resp, err = noAuth.request(ctx, http.MethodConnect, "example.com:80", "", ""); err != nil {
		t.Fatalf("CONNECT no auth: %v", err)
	}
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("CONNECT without credentials = %d, want 401", resp.StatusCode)
	}

	// Wrong capability is rejected.
	bad := *c
	bad.token = "wrong-token"
	if _, resp, err = bad.request(ctx, http.MethodConnect, "example.com:80", "", ""); err != nil {
		t.Fatalf("CONNECT bad token: %v", err)
	}
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("CONNECT with bad token = %d, want 401", resp.StatusCode)
	}

	_ = deviceID
}

func TestH3RevokedDeviceRejected(t *testing.T) {
	srv, prof, deviceID := newH3TestServer(t)
	c := newH3TestClient(t, prof)
	echo := newTCPEchoServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	// The device works before revocation.
	if _, resp, err := c.request(ctx, http.MethodConnect, echo, "", ""); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("pre-revocation CONNECT = %v / %v", respStatus(resp), err)
	}
	if err := srv.Store().RevokeDevice(deviceID); err != nil {
		t.Fatal(err)
	}
	c2 := newH3TestClient(t, prof)
	_, resp, err := c2.request(ctx, http.MethodConnect, echo, "", "")
	if err != nil {
		t.Fatalf("revoked CONNECT: %v", err)
	}
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked device CONNECT = %d, want 401", resp.StatusCode)
	}
}

func respStatus(resp *http.Response) int {
	if resp == nil {
		return 0
	}
	return resp.StatusCode
}

func TestH3TCPTunnel(t *testing.T) {
	_, prof, _ := newH3TestServer(t)
	c := newH3TestClient(t, prof)
	t.Logf("h3 handshake: %s, %d bytes, ALPN=%q", c.handshake.Round(time.Microsecond), c.hsBytes, c.conn.ConnectionState().TLS.NegotiatedProtocol)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	echo := newTCPEchoServer(t)
	str, resp, err := c.request(ctx, http.MethodConnect, echo, "", "")
	if err != nil {
		t.Fatalf("CONNECT: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status = %d", resp.StatusCode)
	}

	start := time.Now()
	if _, err := str.Write([]byte("ping")); err != nil {
		t.Fatalf("write ping: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(str, buf); err != nil {
		t.Fatalf("read ping: %v", err)
	}
	if string(buf) != "ping" {
		t.Fatalf("echo mismatch: %q", buf)
	}
	t.Logf("TCP tunnel echo RTT: %s", time.Since(start).Round(time.Microsecond))

	const total = 8 << 20
	start = time.Now()
	var wg sync.WaitGroup
	errCh := make(chan error, 1)
	wg.Add(1)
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
				errCh <- err
				return
			}
			left -= n
		}
	}()
	left := total
	readBuf := make([]byte, 64*1024)
	for left > 0 {
		n := len(readBuf)
		if left < n {
			n = left
		}
		if _, err := io.ReadFull(str, readBuf[:n]); err != nil {
			t.Fatalf("read tunnel: %v", err)
		}
		left -= n
	}
	wg.Wait()
	select {
	case err := <-errCh:
		t.Fatalf("write tunnel: %v", err)
	default:
	}
	mbps := float64(total) / time.Since(start).Seconds() / (1 << 20)
	t.Logf("TCP tunnel throughput (8 MiB echo): %.2f MB/s", mbps)
	_ = str.Close()
}

func TestH3UDPTunnel(t *testing.T) {
	_, prof, _ := newH3TestServer(t)
	c := newH3TestClient(t, prof)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	echo := newUDPEchoServer(t)
	str, resp, err := c.request(ctx, http.MethodConnect, echo, "", "connect-udp")
	if err != nil {
		t.Fatalf("CONNECT-UDP: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT-UDP status = %d", resp.StatusCode)
	}
	payload := make([]byte, 1000)
	got := 0
	var sum time.Duration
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
		sum += time.Since(start)
		got++
	}
	t.Logf("CONNECT-UDP: %d datagrams echoed, mean RTT %s", got, (sum / time.Duration(got)).Round(time.Microsecond))
	_ = str.Close()
}

func TestH3CoverDir(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("<html><body>My Cover Site</body></html>"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "assets"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "assets", "a.txt"), []byte("asset-body"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, prof, _ := newH3TestServerWith(t, func(c *Config) { c.CoverDir = dir })
	c := newH3TestClient(t, prof)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	str, resp, err := c.request(ctx, http.MethodGet, "cover.invalid", "/", "")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(str)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "My Cover Site") {
		t.Fatalf("cover dir index = %d %q", resp.StatusCode, string(body))
	}
	str, resp, err = c.request(ctx, http.MethodGet, "cover.invalid", "/assets/a.txt", "")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(str)
	if resp.StatusCode != http.StatusOK || string(body) != "asset-body" {
		t.Fatalf("cover asset = %d %q", resp.StatusCode, string(body))
	}
	for _, p := range []string{"/nope", "/assets/", "/../etc/passwd"} {
		_, resp, err = c.request(ctx, http.MethodGet, "cover.invalid", p, "")
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("%s = %d, want 404", p, resp.StatusCode)
		}
	}
}

func TestH3ProbeHardening(t *testing.T) {
	_, prof, _ := newH3TestServer(t)
	c := newH3TestClient(t, prof)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	str, resp, err := c.request(ctx, http.MethodGet, "cover.invalid", "/", "")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(str)
	lower := strings.ToLower(string(body))
	if strings.Contains(lower, "stellavc") || strings.Contains(lower, "nvp") {
		t.Fatalf("cover page leaks product identity: %q", string(body))
	}
	for name, vals := range resp.Header {
		for _, v := range vals {
			lv := strings.ToLower(v)
			if strings.Contains(lv, "stellavc") || strings.Contains(lv, "nvp") {
				t.Fatalf("response header %s leaks product identity: %q", name, v)
			}
		}
	}

	// Unknown path must look like a generic 404, not a product error page.
	_, resp, err = c.request(ctx, http.MethodGet, "cover.invalid", "/probe", "")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("probe path = %d, want 404", resp.StatusCode)
	}

	// Unauthenticated CONNECT is a plain 401.
	noAuth := *c
	noAuth.token = ""
	noAuth.deviceID = ""
	_, resp, err = noAuth.request(ctx, http.MethodConnect, "example.com:80", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated CONNECT = %d, want 401", resp.StatusCode)
	}
}

func TestFallbackListener(t *testing.T) {
	srv, prof, _ := newH3TestServerWith(t, func(c *Config) {
		c.FallbackListen = "127.0.0.1:0"
	})
	fbAddr := srv.FallbackAddr()
	if fbAddr == "" {
		t.Fatal("fallback listener not started")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(prof.CAPEM)) {
		t.Fatal("no CA in profile")
	}
	tlsConf := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, ServerName: prof.ServerName, NextProtos: []string{"http/1.1"}}
	start := time.Now()
	conn, err := tls.Dial("tcp", fbAddr, tlsConf)
	if err != nil {
		t.Fatalf("fallback TLS dial: %v", err)
	}
	t.Logf("fallback TLS handshake: %s", time.Since(start).Round(time.Microsecond))
	defer conn.Close()

	// Cover site over the fallback listener.
	if _, err := conn.Write([]byte("GET / HTTP/1.1\r\nHost: cover\r\nConnection: close\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil || !strings.Contains(status, "200") {
		t.Fatalf("fallback cover status = %q (%v)", status, err)
	}
	rest, _ := io.ReadAll(io.LimitReader(br, 4096))
	if !strings.Contains(string(rest), "Welcome") {
		t.Fatalf("fallback cover body = %q", string(rest))
	}

	// CONNECT with the capability token.
	echo := newTCPEchoServer(t)
	conn2, err := tls.Dial("tcp", fbAddr, tlsConf)
	if err != nil {
		t.Fatalf("fallback TLS dial 2: %v", err)
	}
	defer conn2.Close()
	fmt.Fprintf(conn2, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nX-Device-Id: %s\r\nAuthorization: Bearer %s\r\n\r\n",
		echo, echo, prof.DeviceID, prof.TransportToken)
	br2 := bufio.NewReader(conn2)
	status, err = br2.ReadString('\n')
	if err != nil || !strings.Contains(status, "200") {
		t.Fatalf("fallback CONNECT status = %q (%v)", status, err)
	}
	for {
		line, err := br2.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	if _, err := conn2.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(br2, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "ping" {
		t.Fatalf("fallback echo = %q", buf)
	}

	// Missing token is 401.
	conn3, err := tls.Dial("tcp", fbAddr, tlsConf)
	if err != nil {
		t.Fatal(err)
	}
	defer conn3.Close()
	fmt.Fprintf(conn3, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", echo, echo)
	br3 := bufio.NewReader(conn3)
	status, err = br3.ReadString('\n')
	if err != nil || !strings.Contains(status, "401") {
		t.Fatalf("fallback unauthenticated CONNECT = %q (%v)", status, err)
	}
}
// expireDevice forces a device certificate into the past (tests only).
func expireDevice(t *testing.T, srv *Server, deviceID string) {
	t.Helper()
	if _, err := srv.Store().DB().Exec("UPDATE devices SET expires_at=? WHERE id=?", time.Now().Add(-time.Minute).Unix(), deviceID); err != nil {
		t.Fatalf("expire device: %v", err)
	}
}

func TestH3ExpiredDeviceRejected(t *testing.T) {
	srv, prof, deviceID := newH3TestServer(t)
	c := newH3TestClient(t, prof)
	echo := newTCPEchoServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	// A valid certificate can connect.
	if _, resp, err := c.request(ctx, http.MethodConnect, echo, "", ""); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("valid CONNECT = %v / %v", respStatus(resp), err)
	}
	// Once expired, the same token must be refused.
	expireDevice(t, srv, deviceID)
	_, resp, err := c.request(ctx, http.MethodConnect, echo, "", "")
	if err != nil {
		t.Fatalf("expired CONNECT: %v", err)
	}
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expired device CONNECT = %d, want 401", resp.StatusCode)
	}
}

func TestH3TunnelClosedOnRevoke(t *testing.T) {
	srv, prof, deviceID := newH3TestServer(t)
	c := newH3TestClient(t, prof)
	echo := newTCPEchoServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	str, resp, err := c.request(ctx, http.MethodConnect, echo, "", "")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT = %v / %v", respStatus(resp), err)
	}
	if _, err := str.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(str, buf); err != nil {
		t.Fatalf("tunnel echo: %v", err)
	}

	if err := srv.Store().RevokeDevice(deviceID); err != nil {
		t.Fatal(err)
	}
	srv.RevokeSessionsForDevice(deviceID)

	_ = str.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := str.Read(buf); err == nil {
		t.Fatal("existing h3 tunnel was not closed after revocation")
	}
	// New tunnels are refused.
	_, resp, err = c.request(ctx, http.MethodConnect, echo, "", "")
	if err != nil {
		t.Fatalf("revoked CONNECT: %v", err)
	}
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked device CONNECT = %d, want 401", resp.StatusCode)
	}
}

func TestH3TunnelClosedOnExpiry(t *testing.T) {
	srv, _, _ := newH3TestServer(t)
	user, err := srv.Store().CreateUser("expiry-user")
	if err != nil {
		t.Fatal(err)
	}
	issued, err := srv.IssueDevice(user.ID, "expiry-device", 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := srv.Store().CreateSubscription(issued.Device.ID, "stellavc", time.Hour, ""); err != nil {
		t.Fatal(err)
	}
	prof, err := srv.BuildProfile(issued.Device, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	c := newH3TestClient(t, prof)
	echo := newTCPEchoServer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	str, resp, err := c.request(ctx, http.MethodConnect, echo, "", "")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT = %v / %v", respStatus(resp), err)
	}
	if _, err := str.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(str, buf); err != nil {
		t.Fatalf("tunnel echo: %v", err)
	}
	// Wait for the certificate expiry; the server closes the tunnel.
	time.Sleep(2500 * time.Millisecond)
	_ = str.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := str.Read(buf); err == nil {
		t.Fatal("existing h3 tunnel was not closed after certificate expiry")
	}
}

func TestFallbackExpiredRejected(t *testing.T) {
	srv, prof, deviceID := newH3TestServerWith(t, func(c *Config) {
		c.FallbackListen = "127.0.0.1:0"
	})
	fbAddr := srv.FallbackAddr()
	expireDevice(t, srv, deviceID)

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(prof.CAPEM)) {
		t.Fatal("no CA in profile")
	}
	tlsConf := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, ServerName: prof.ServerName, NextProtos: []string{"http/1.1"}}
	conn, err := tls.Dial("tcp", fbAddr, tlsConf)
	if err != nil {
		t.Fatalf("fallback dial: %v", err)
	}
	defer conn.Close()
	echo := newTCPEchoServer(t)
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nX-Device-Id: %s\r\nAuthorization: Bearer %s\r\n\r\n",
		echo, echo, prof.DeviceID, prof.TransportToken)
	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(status, "401") {
		t.Fatalf("expired fallback CONNECT = %q, want 401", status)
	}
}
func TestFallbackTunnelClosedOnRevoke(t *testing.T) {
	srv, prof, deviceID := newH3TestServerWith(t, func(c *Config) {
		c.FallbackListen = "127.0.0.1:0"
	})
	fbAddr := srv.FallbackAddr()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(prof.CAPEM)) {
		t.Fatal("no CA in profile")
	}
	tlsConf := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, ServerName: prof.ServerName, NextProtos: []string{"http/1.1"}}
	conn, err := tls.Dial("tcp", fbAddr, tlsConf)
	if err != nil {
		t.Fatalf("fallback dial: %v", err)
	}
	defer conn.Close()
	echo := newTCPEchoServer(t)
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nX-Device-Id: %s\r\nAuthorization: Bearer %s\r\n\r\n",
		echo, echo, prof.DeviceID, prof.TransportToken)
	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil || !strings.Contains(status, "200") {
		t.Fatalf("fallback CONNECT = %q (%v)", status, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(br, buf); err != nil {
		t.Fatalf("fallback echo: %v", err)
	}

	if err := srv.Store().RevokeDevice(deviceID); err != nil {
		t.Fatal(err)
	}
	srv.RevokeSessionsForDevice(deviceID)

	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := br.Read(buf); err == nil {
		t.Fatal("existing fallback tunnel was not closed after revocation")
	}
}