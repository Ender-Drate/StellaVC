package e2e

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"stellavc/internal/client"
	"stellavc/internal/server"
	"stellavc/internal/wire"
)

func startTCPEcho(t *testing.T) string {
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

func startUDPEcho(t *testing.T) string {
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

func targetOf(t *testing.T, hostPort string) wire.Addr {
	t.Helper()
	host, portStr, err := net.SplitHostPort(hostPort)
	if err != nil {
		t.Fatal(err)
	}
	var port int
	if _, err := fmt.Sscanf(portStr, "%d", &port); err != nil {
		t.Fatal(err)
	}
	addr, err := wire.NewAddr(host, uint16(port))
	if err != nil {
		t.Fatal(err)
	}
	return addr
}

// TestH3ClientTunnel exercises the client-side h3 transport end to end: dial,
// token auth, TCP CONNECT through the HTTP proxy, and UDP CONNECT-UDP.
func TestH3ClientTunnel(t *testing.T) {
	h := newHarnessConfigured(t, "hybrid-required", true, func(c *server.Config) {
		c.Transport = "h3"
		c.H3Listen = "127.0.0.1:0"
	})
	h.cfg.PublicAddr = h.srv.Addr()

	user, err := h.st.CreateUser("h3-client-user")
	if err != nil {
		t.Fatal(err)
	}
	issued, err := h.srv.IssueDevice(user.ID, "h3-client-device", 0)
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
	if prof.Transport != "h3" {
		t.Fatalf("profile transport = %q", prof.Transport)
	}

	c, err := client.New(prof, testLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	start := time.Now()
	if err := c.Connect(ctx); err != nil {
		t.Fatalf("connect h3: %v", err)
	}
	t.Logf("h3 connect: %s, transport=%s hybrid=%v", time.Since(start).Round(time.Microsecond), c.Transport(), c.Hybrid())

	// Direct TCP tunnel.
	tcpEcho := startTCPEcho(t)
	sc, err := c.DialTCP(ctx, targetOf(t, tcpEcho))
	if err != nil {
		t.Fatalf("dial tcp: %v", err)
	}
	if _, err := sc.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(sc, buf); err != nil {
		t.Fatalf("read tcp echo: %v", err)
	}
	if string(buf) != "ping" {
		t.Fatalf("tcp echo = %q", buf)
	}
	_ = sc.Close()

	// HTTP CONNECT proxy path (exercises the local proxy + h3 backend).
	proxyAddr, err := c.StartHTTP(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("start http proxy: %v", err)
	}
	conn, err := net.Dial("tcp", proxyAddr.String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", tcpEcho, tcpEcho)
	br := bufio.NewReader(conn)
	resp, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("proxy response: %v", err)
	}
	if len(resp) < 12 || resp[9:12] != "200" {
		t.Fatalf("proxy CONNECT response = %q", resp)
	}
	// Drain the remaining proxy headers before the tunnel data starts.
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("proxy headers: %v", err)
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	if _, err := conn.Write([]byte("pong")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(br, buf); err != nil {
		t.Fatalf("read proxy echo: %v", err)
	}
	if string(buf) != "pong" {
		t.Fatalf("proxy echo = %q", buf)
	}

	// UDP tunnel (CONNECT-UDP).
	udpEcho := startUDPEcho(t)
	u, err := c.DialUDP(ctx, targetOf(t, udpEcho))
	if err != nil {
		t.Fatalf("dial udp: %v", err)
	}
	defer u.Close()
	payload := []byte("datagram-ok")
	if _, err := u.Write(payload); err != nil {
		t.Fatalf("udp write: %v", err)
	}
	_ = u.SetReadDeadline(time.Now().Add(3 * time.Second))
	got := make([]byte, 64)
	n, err := u.Read(got)
	if err != nil {
		t.Fatalf("udp read: %v", err)
	}
	if string(got[:n]) != string(payload) {
		t.Fatalf("udp echo = %q", got[:n])
	}
}

// TestH3FallbackHTTPSConnect forces the h3 transport to fail and verifies the
// HTTPS CONNECT-over-TLS fallback: TCP works, UDP is explicitly unsupported.
func TestH3FallbackHTTPSConnect(t *testing.T) {
	h := newHarnessConfigured(t, "hybrid-required", true, func(c *server.Config) {
		c.Transport = "h3"
		c.H3Listen = "127.0.0.1:0"
		c.FallbackListen = "127.0.0.1:0"
	})
	h.cfg.PublicAddr = h.srv.Addr()
	h.cfg.FallbackPublicAddr = "https://" + h.srv.FallbackAddr()

	user, err := h.st.CreateUser("h3-fallback-user")
	if err != nil {
		t.Fatal(err)
	}
	issued, err := h.srv.IssueDevice(user.ID, "h3-fallback-device", 0)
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
	if prof.FallbackURL == "" {
		t.Fatal("profile has no fallback_url")
	}
	// Force the h3 dial to an unreachable endpoint.
	prof.Server = "127.0.0.1:1"

	c, err := client.New(prof, testLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	start := time.Now()
	if err := c.Connect(ctx); err != nil {
		t.Fatalf("connect with fallback: %v", err)
	}
	t.Logf("fallback connect: %s, transport=%s", time.Since(start).Round(time.Microsecond), c.Transport())
	if c.Transport() != "h3-fallback" {
		t.Fatalf("transport = %q, want h3-fallback", c.Transport())
	}

	echo := startTCPEcho(t)
	sc, err := c.DialTCP(ctx, targetOf(t, echo))
	if err != nil {
		t.Fatalf("fallback dial tcp: %v", err)
	}
	if _, err := sc.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(sc, buf); err != nil {
		t.Fatalf("fallback read: %v", err)
	}
	if string(buf) != "ping" {
		t.Fatalf("fallback echo = %q", buf)
	}
	_ = sc.Close()

	// Throughput over the fallback tunnel (8 MiB echo).
	const total = 8 << 20
	sc2, err := c.DialTCP(ctx, targetOf(t, echo))
	if err != nil {
		t.Fatalf("fallback dial tcp 2: %v", err)
	}
	start = time.Now()
	var wg sync.WaitGroup
	wg.Add(1)
	errCh := make(chan error, 1)
	go func() {
		defer wg.Done()
		chunk := make([]byte, 64*1024)
		left := total
		for left > 0 {
			n := len(chunk)
			if left < n {
				n = left
			}
			if _, err := sc2.Write(chunk[:n]); err != nil {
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
		if _, err := io.ReadFull(sc2, readBuf[:n]); err != nil {
			t.Fatalf("fallback read tunnel: %v", err)
		}
		left -= n
	}
	wg.Wait()
	select {
	case err := <-errCh:
		t.Fatalf("fallback write tunnel: %v", err)
	default:
	}
	mbps := float64(total) / time.Since(start).Seconds() / (1 << 20)
	t.Logf("fallback TCP tunnel throughput (8 MiB echo): %.2f MB/s", mbps)
	_ = sc2.Close()

	// UDP cannot be carried over HTTP/1.1 CONNECT; it must fail explicitly.
	if _, err := c.DialUDP(ctx, targetOf(t, startUDPEcho(t))); err == nil {
		t.Fatal("fallback DialUDP must fail explicitly")
	}
}
