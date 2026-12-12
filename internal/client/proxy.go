package client

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"stellavc/internal/wire"
)

const copyBufSize = 32 * 1024

var copyPool = sync.Pool{New: func() any {
	b := make([]byte, copyBufSize)
	return &b
}}

// StartSOCKS binds a SOCKS5 listener and serves it in the background.
func (c *Client) StartSOCKS(ctx context.Context, addr string) (net.Addr, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("client: socks listen: %w", err)
	}
	go func() {
		if err := c.serveSOCKS(ctx, ln); err != nil && !errors.Is(err, net.ErrClosed) {
			c.log.Warn("socks server stopped", "err", err)
		}
	}()
	c.log.Info("SOCKS5 listening", "addr", ln.Addr().String())
	return ln.Addr(), nil
}

// StartHTTP binds an HTTP proxy listener and serves it in the background.
func (c *Client) StartHTTP(ctx context.Context, addr string) (net.Addr, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("client: http listen: %w", err)
	}
	go func() {
		if err := c.serveHTTP(ctx, ln); err != nil && !errors.Is(err, net.ErrClosed) {
			c.log.Warn("http proxy stopped", "err", err)
		}
	}()
	c.log.Info("HTTP proxy listening", "addr", ln.Addr().String())
	return ln.Addr(), nil
}

// Serve starts the configured local proxies and blocks until ctx is done.
func (c *Client) Serve(ctx context.Context) error {
	if c.prof.SocksListen == "" && c.prof.HTTPListen == "" {
		return errors.New("client: no local listener configured (socks_listen/http_listen are empty)")
	}
	errCh := make(chan error, 2)
	if c.prof.SocksListen != "" {
		if _, err := c.StartSOCKS(ctx, c.prof.SocksListen); err != nil {
			return err
		}
	}
	if c.prof.HTTPListen != "" {
		if _, err := c.StartHTTP(ctx, c.prof.HTTPListen); err != nil {
			return err
		}
	}
	select {
	case <-ctx.Done():
		return nil
	case err := <-errCh:
		return err
	}
}

// ---------------------------------------------------------------------------
// SOCKS5

func (c *Client) serveSOCKS(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	var tempDelay time.Duration
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return net.ErrClosed
			}
			if ne, ok := err.(net.Error); ok && ne.Temporary() {
				if tempDelay == 0 {
					tempDelay = 5 * time.Millisecond
				} else {
					tempDelay *= 2
				}
				if tempDelay > time.Second {
					tempDelay = time.Second
				}
				time.Sleep(tempDelay)
				continue
			}
			return err
		}
		tempDelay = 0
		go c.handleSOCKS(ctx, conn)
	}
}

const (
	socksVer      = 0x05
	socksNoAuth   = 0x00
	socksCmdConn  = 0x01
	socksCmdBind  = 0x02
	socksCmdUDP   = 0x03
	socksATYPIPv4 = 0x01
	socksATYPDom  = 0x03
	socksATYPIPv6 = 0x04
)

func (c *Client) handleSOCKS(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	br := bufio.NewReaderSize(conn, 4096)
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return
	}
	if hdr[0] != socksVer {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	ok := false
	for _, m := range methods {
		if m == socksNoAuth {
			ok = true
		}
	}
	if !ok {
		conn.Write([]byte{socksVer, 0xFF})
		return
	}
	if _, err := conn.Write([]byte{socksVer, socksNoAuth}); err != nil {
		return
	}
	target, cmd, err := readSOCKSRequest(br)
	if err != nil {
		writeSOCKSReply(conn, 0x08, wire.Addr{Type: wire.AddrIPv4, Host: "0.0.0.0"})
		return
	}
	_ = conn.SetDeadline(time.Time{})
	switch cmd {
	case socksCmdConn:
		_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
		rc, err := c.DialTCP(ctx, target)
		if err != nil {
			writeSOCKSReply(conn, socksStatus(err), wire.Addr{Type: wire.AddrIPv4, Host: "0.0.0.0"})
			return
		}
		_ = conn.SetDeadline(time.Time{})
		if err := writeSOCKSReply(conn, 0x00, wire.Addr{Type: wire.AddrIPv4, Host: "0.0.0.0"}); err != nil {
			rc.Close()
			return
		}
		relay(conn, rc, br)
	case socksCmdUDP:
		c.handleSOCKSUDP(ctx, conn, br, target)
	default:
		writeSOCKSReply(conn, 0x07, wire.Addr{Type: wire.AddrIPv4, Host: "0.0.0.0"})
	}
}

func socksStatus(err error) byte {
	switch {
	case errors.Is(err, ErrServerStatus):
		return 0x05 // connection refused by server policy/dial
	default:
		return 0x01
	}
}

func readSOCKSRequest(br *bufio.Reader) (wire.Addr, byte, error) {
	var h [4]byte
	if _, err := io.ReadFull(br, h[:]); err != nil {
		return wire.Addr{}, 0, err
	}
	if h[0] != socksVer {
		return wire.Addr{}, 0, errors.New("client: bad socks version")
	}
	cmd := h[1]
	var host string
	switch h[3] {
	case socksATYPIPv4:
		var b [4]byte
		if _, err := io.ReadFull(br, b[:]); err != nil {
			return wire.Addr{}, 0, err
		}
		host = net.IP(b[:]).String()
	case socksATYPIPv6:
		var b [16]byte
		if _, err := io.ReadFull(br, b[:]); err != nil {
			return wire.Addr{}, 0, err
		}
		host = net.IP(b[:]).String()
	case socksATYPDom:
		n, err := br.ReadByte()
		if err != nil {
			return wire.Addr{}, 0, err
		}
		b := make([]byte, int(n))
		if _, err := io.ReadFull(br, b); err != nil {
			return wire.Addr{}, 0, err
		}
		host = string(b)
	default:
		return wire.Addr{}, 0, errors.New("client: bad socks atyp")
	}
	var p [2]byte
	if _, err := io.ReadFull(br, p[:]); err != nil {
		return wire.Addr{}, 0, err
	}
	port := binary.BigEndian.Uint16(p[:])
	addr, err := wire.NewAddr(host, port)
	if err != nil {
		return wire.Addr{}, 0, err
	}
	return addr, cmd, nil
}

func writeSOCKSReply(w io.Writer, status byte, bound wire.Addr) error {
	b := []byte{socksVer, status, 0x00}
	var err error
	b, err = bound.AppendTo(b)
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

func (c *Client) handleSOCKSUDP(ctx context.Context, conn net.Conn, br *bufio.Reader, _ wire.Addr) {
	// Bind a local UDP socket and tell the client where to send datagrams.
	udpAddr, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
	if err != nil {
		writeSOCKSReply(conn, 0x01, wire.Addr{Type: wire.AddrIPv4, Host: "0.0.0.0"})
		return
	}
	uc, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		writeSOCKSReply(conn, 0x01, wire.Addr{Type: wire.AddrIPv4, Host: "0.0.0.0"})
		return
	}
	defer uc.Close()
	la := uc.LocalAddr().(*net.UDPAddr)
	bound, _ := wire.NewAddr(la.IP.String(), uint16(la.Port))
	if err := writeSOCKSReply(conn, 0x00, bound); err != nil {
		return
	}
	// The TCP control connection must stay open for the association lifetime.
	done := make(chan struct{})
	go func() {
		defer close(done)
		io.Copy(io.Discard, br)
	}()
	c.runSOCKSUDP(ctx, uc, done)
}

func (c *Client) runSOCKSUDP(ctx context.Context, uc *net.UDPConn, done <-chan struct{}) {
	type assoc struct {
		u        *UDPConn
		client   *net.UDPAddr
		lastUsed time.Time
	}
	var mu sync.Mutex
	assocs := make(map[string]*assoc)
	cleanup := time.NewTicker(30 * time.Second)
	defer cleanup.Stop()
	reply := make([]byte, 65535)
	clientCh := make(chan struct {
		data []byte
		from *net.UDPAddr
	}, 64)
	go func() {
		for {
			n, from, err := uc.ReadFromUDP(reply)
			if err != nil {
				close(clientCh)
				return
			}
			b := make([]byte, n)
			copy(b, reply[:n])
			clientCh <- struct {
				data []byte
				from *net.UDPAddr
			}{b, from}
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case <-done:
			return
		case <-cleanup.C:
			mu.Lock()
			for k, a := range assocs {
				if time.Since(a.lastUsed) > 60*time.Second {
					a.u.Close()
					delete(assocs, k)
				}
			}
			mu.Unlock()
		case pkt, ok := <-clientCh:
			if !ok {
				return
			}
			target, payload, err := parseSOCKSUDP(pkt.data)
			if err != nil {
				continue
			}
			key := target.String()
			mu.Lock()
			a := assocs[key]
			if a == nil {
				u, err := c.DialUDP(ctx, target)
				if err == nil {
					a = &assoc{u: u, client: pkt.from, lastUsed: time.Now()}
					assocs[key] = a
					go func(u *UDPConn, key string, cl *net.UDPAddr) {
						buf := make([]byte, 65535)
						for {
							n, err := u.Read(buf)
							if err != nil {
								return
							}
							out := buildSOCKSUDP(target, buf[:n])
							uc.WriteToUDP(out, cl)
						}
					}(u, key, pkt.from)
				}
			} else {
				a.lastUsed = time.Now()
				a.client = pkt.from
			}
			mu.Unlock()
			if a == nil {
				continue
			}
			if _, err := a.u.Write(payload); err != nil {
				continue
			}
		}
	}
}

func parseSOCKSUDP(b []byte) (wire.Addr, []byte, error) {
	if len(b) < 4 {
		return wire.Addr{}, nil, errors.New("client: short socks udp")
	}
	if b[0] != 0 || b[1] != 0 {
		return wire.Addr{}, nil, errors.New("client: bad socks udp rsv")
	}
	if b[2] != 0 {
		return wire.Addr{}, nil, errors.New("client: fragmented socks udp unsupported")
	}
	addr, n, err := wire.ReadAddr(b[3:])
	if err != nil {
		return wire.Addr{}, nil, err
	}
	return addr, b[3+n:], nil
}

func buildSOCKSUDP(addr wire.Addr, payload []byte) []byte {
	out := []byte{0, 0, 0}
	out, _ = addr.AppendTo(out)
	out = append(out, payload...)
	return out
}

// ---------------------------------------------------------------------------
// HTTP proxy

func (c *Client) serveHTTP(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return net.ErrClosed
			}
			return err
		}
		go c.handleHTTP(ctx, conn)
	}
}

func (c *Client) handleHTTP(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	br := bufio.NewReaderSize(conn, 8192)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	_ = conn.SetDeadline(time.Time{})
	if req.Method == http.MethodConnect {
		c.handleHTTPConnect(ctx, conn, br, req)
		return
	}
	host := req.Host
	if host == "" {
		writeHTTPStatus(conn, http.StatusBadRequest)
		return
	}
	target, err := wire.ParseAddr(ensurePort(host))
	if err != nil {
		writeHTTPStatus(conn, http.StatusBadRequest)
		return
	}
	rc, err := c.DialTCP(ctx, target)
	if err != nil {
		writeHTTPStatus(conn, http.StatusBadGateway)
		return
	}
	defer rc.Close()
	// Rewrite to origin-form for the destination server and send it through
	// the tunnel (not back to the local client).
	req.RequestURI = ""
	if err := req.Write(rc); err != nil {
		return
	}
	relayRaw(conn, rc, br)
}

func (c *Client) handleHTTPConnect(ctx context.Context, conn net.Conn, br *bufio.Reader, req *http.Request) {
	target, err := wire.ParseAddr(ensurePort(req.Host))
	if err != nil {
		writeHTTPStatus(conn, http.StatusBadRequest)
		return
	}
	rc, err := c.DialTCP(ctx, target)
	if err != nil {
		writeHTTPStatus(conn, http.StatusBadGateway)
		return
	}
	defer rc.Close()
	if _, err := conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		return
	}
	relay(conn, rc, br)
}

func ensurePort(host string) string {
	if _, _, err := net.SplitHostPort(host); err == nil {
		return host
	}
	return net.JoinHostPort(host, strconv.Itoa(80))
}

// relay pumps bytes between a local conn and a proxied stream.
func relay(local net.Conn, remote *StreamConn, localBuf *bufio.Reader) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		buf := copyPool.Get().(*[]byte)
		defer copyPool.Put(buf)
		if localBuf != nil {
			io.CopyBuffer(remote, localBuf, *buf)
		} else {
			io.CopyBuffer(remote, local, *buf)
		}
		remote.CloseWrite()
	}()
	go func() {
		defer wg.Done()
		buf := copyPool.Get().(*[]byte)
		defer copyPool.Put(buf)
		io.CopyBuffer(local, remote, *buf)
		if tc, ok := local.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
	}()
	wg.Wait()
}

// relayRaw is like relay but the local side is written raw (no half close).
func relayRaw(local net.Conn, remote *StreamConn, localBuf *bufio.Reader) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		buf := copyPool.Get().(*[]byte)
		defer copyPool.Put(buf)
		io.CopyBuffer(remote, local, *buf)
	}()
	go func() {
		defer wg.Done()
		buf := copyPool.Get().(*[]byte)
		defer copyPool.Put(buf)
		io.CopyBuffer(local, remote, *buf)
	}()
	wg.Wait()
}

// writeHTTPStatus writes a minimal HTTP error response on a raw connection.
func writeHTTPStatus(w io.Writer, code int) {
	fmt.Fprintf(w, "HTTP/1.1 %d %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", code, http.StatusText(code))
}
