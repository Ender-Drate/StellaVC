package client

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"time"

	"stellavc/internal/wire"
)

// fallbackClient is the HTTP/1.1 CONNECT-over-TLS fallback used when the h3
// (UDP) transport is unreachable. It looks like an ordinary HTTPS connection.
// One TLS connection carries exactly one tunnel (HTTP/1.1 CONNECT semantics).
type fallbackClient struct {
	prof    *Profile
	tlsConf *tls.Config
	log     *slog.Logger
	curve   tls.CurveID
}

func newFallbackClient(ctx context.Context, prof *Profile, tlsConf *tls.Config, logger *slog.Logger) (*fallbackClient, error) {
	f := &fallbackClient{prof: prof, tlsConf: tlsConf, log: logger}
	conn, err := f.dialTLS(ctx)
	if err != nil {
		return nil, err
	}
	// Probe the cover site so authentication/serving problems surface now
	// rather than on the first proxied connection.
	if _, err := conn.Write([]byte("GET / HTTP/1.1\r\nHost: cover\r\nConnection: close\r\n\r\n")); err != nil {
		_ = conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	_ = conn.Close()
	if err != nil {
		return nil, fmt.Errorf("client: fallback probe: %w", err)
	}
	if len(status) < 12 || status[9:12] != "200" {
		return nil, fmt.Errorf("client: fallback probe status %q", status)
	}
	return f, nil
}

func (f *fallbackClient) dialTLS(ctx context.Context) (*tls.Conn, error) {
	u, err := url.Parse(f.prof.FallbackURL)
	if err != nil {
		return nil, fmt.Errorf("client: fallback_url: %w", err)
	}
	addr := u.Host
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(addr, "443")
	}
	raw, err := net.DialTimeout("tcp", addr, 10*time.Second)
	if err != nil {
		return nil, fmt.Errorf("client: fallback dial: %w", err)
	}
	tlsConf := f.tlsConf.Clone()
	tlsConf.NextProtos = []string{"http/1.1"}
	conn := tls.Client(raw, tlsConf)
	hctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := conn.HandshakeContext(hctx); err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("client: fallback handshake: %w", err)
	}
	f.curve = conn.ConnectionState().CurveID
	return conn, nil
}

func (f *fallbackClient) dialTCP(ctx context.Context, target wire.Addr) (*StreamConn, error) {
	conn, err := f.dialTLS(ctx)
	if err != nil {
		return nil, err
	}
	host := net.JoinHostPort(target.Host, fmt.Sprintf("%d", target.Port))
	req := "CONNECT " + host + " HTTP/1.1\r\n" +
		"Host: " + host + "\r\n" +
		"X-Device-Id: " + f.prof.DeviceID + "\r\n" +
		"Authorization: Bearer " + f.prof.TransportToken + "\r\n\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		_ = conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("client: fallback CONNECT: %w", err)
	}
	if len(status) < 12 || status[9:12] != "200" {
		_ = conn.Close()
		return nil, fmt.Errorf("client: fallback CONNECT %s: %s", host, status)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("client: fallback headers: %w", err)
		}
		if line == "\r\n" || line == "\n" {
			break
		}
	}
	return &StreamConn{conn: &bufferedTLSConn{Conn: conn, r: br}}, nil
}

// bufferedTLSConn preserves bytes that were already buffered while reading the
// CONNECT response headers.
type bufferedTLSConn struct {
	*tls.Conn
	r *bufio.Reader
}

func (c *bufferedTLSConn) Read(p []byte) (int, error)  { return c.r.Read(p) }
func (c *bufferedTLSConn) Write(p []byte) (int, error) { return c.Conn.Write(p) }
