package client

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"stellavc/internal/wire"
)

// h3Client is the HTTP/3 (CONNECT / CONNECT-UDP) data-plane transport. It is
// deliberately boring on the wire: ALPN h3, no client certificates, cover-site
// requests and RFC 9298-style tunnels to a single server.
type h3Client struct {
	mu       sync.Mutex
	conn     *quic.Conn
	cc       *http3.ClientConn
	prof     *Profile
	tlsConf  *tls.Config
	log      *slog.Logger
	bytesIn  *atomic.Uint64
	bytesOut *atomic.Uint64
	endpoint string
}

func newH3Client(c *Client) *h3Client {
	return &h3Client{
		prof: c.prof, tlsConf: c.tlsConf, log: c.log,
		bytesIn: &c.bytesIn, bytesOut: &c.bytesOut,
	}
}

func (h *h3Client) endpoints() []string {
	eps := make([]string, 0, 1+len(h.prof.ServerFallbacks))
	seen := make(map[string]struct{}, 1+len(h.prof.ServerFallbacks))
	add := func(ep string) {
		if ep == "" {
			return
		}
		if _, ok := seen[ep]; ok {
			return
		}
		seen[ep] = struct{}{}
		eps = append(eps, ep)
	}
	add(h.prof.Server)
	for _, ep := range h.prof.ServerFallbacks {
		add(ep)
	}
	return eps
}

// Endpoint returns the h3 endpoint that is in use.
func (h *h3Client) Endpoint() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.endpoint
}

func (h *h3Client) dial(ctx context.Context) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.cc != nil {
		return nil
	}
	tlsConf := h.tlsConf.Clone()
	tlsConf.NextProtos = []string{http3.NextProtoH3}
	qcfg := &quic.Config{
		MaxIdleTimeout:        75 * time.Second,
		HandshakeIdleTimeout:  10 * time.Second,
		KeepAlivePeriod:       20 * time.Second,
		EnableDatagrams:       true,
		InitialPacketSize:     uint16(h.prof.MTU),
		Allow0RTT:             false,
		MaxIncomingStreams:    64,
		MaxIncomingUniStreams: 64,
	}
	var lastErr error
	for _, ep := range h.endpoints() {
		attemptCtx, cancel := context.WithTimeout(ctx, dialAttemptTimeout)
		conn, err := quic.DialAddr(attemptCtx, ep, tlsConf, qcfg)
		cancel()
		if err != nil {
			lastErr = err
			h.log.Warn("h3 endpoint failed; trying next", "endpoint", ep, "err", err)
			continue
		}
		h.conn = conn
		h.cc = (&http3.Transport{EnableDatagrams: true}).NewClientConn(conn)
		h.endpoint = ep
		h.log.Info("h3 connected", "endpoint", ep)
		return nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no endpoint configured")
	}
	return fmt.Errorf("client: h3 dial: %w", lastErr)
}

func (h *h3Client) Close() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	var err error
	if h.cc != nil {
		err = h.cc.CloseWithError(0, "client closed")
		h.cc = nil
	}
	if h.conn != nil {
		err = h.conn.CloseWithError(0, "client closed")
		h.conn = nil
	}
	return err
}

func (h *h3Client) headers() http.Header {
	hd := http.Header{}
	hd.Set("X-Device-Id", h.prof.DeviceID)
	hd.Set("Authorization", "Bearer "+h.prof.TransportToken)
	return hd
}

func (h *h3Client) openStream(ctx context.Context, target wire.Addr, proto string) (*http3.RequestStream, error) {
	if err := h.dial(ctx); err != nil {
		return nil, err
	}
	host := net.JoinHostPort(target.Host, strconv.Itoa(int(target.Port)))
	openCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	str, err := h.cc.OpenRequestStream(openCtx)
	if err != nil {
		return nil, err
	}
	req := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Scheme: "https", Host: host},
		Host:   host,
		Proto:  proto,
		Header: h.headers(),
	}
	if proto != "" {
		req.Header.Set("Capsule-Protocol", "?1")
	}
	if err := str.SendRequestHeader(req); err != nil {
		_ = str.Close()
		return nil, err
	}
	resp, err := str.ReadResponse()
	if err != nil {
		_ = str.Close()
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = str.Close()
		return nil, fmt.Errorf("client: h3 CONNECT %s: status %d", host, resp.StatusCode)
	}
	return str, nil
}

func (h *h3Client) dialTCP(ctx context.Context, target wire.Addr) (*StreamConn, error) {
	str, err := h.openStream(ctx, target, "")
	if err != nil {
		return nil, err
	}
	return &StreamConn{conn: &h3Tunnel{str: str}, bytes: h.bytesOut}, nil
}

func (h *h3Client) dialUDP(ctx context.Context, target wire.Addr) (*UDPConn, error) {
	str, err := h.openStream(ctx, target, "connect-udp")
	if err != nil {
		return nil, err
	}
	return &UDPConn{tunnel: &h3Datagram{
		str:    str,
		pacing: time.Duration(h.prof.Shaping.PacingMs) * time.Millisecond,
		jitter: time.Duration(h.prof.Shaping.JitterMs) * time.Millisecond,
	}, ch: make(chan []byte, 1)}, nil
}

// h3Tunnel adapts an HTTP/3 CONNECT request stream to net.Conn. Half-close is
// not supported by the h3 profile; CloseWrite is a no-op.
type h3Tunnel struct {
	str *http3.RequestStream
}

func (t *h3Tunnel) Read(p []byte) (int, error)  { return t.str.Read(p) }
func (t *h3Tunnel) Write(p []byte) (int, error) { return t.str.Write(p) }
func (t *h3Tunnel) Close() error                { return t.str.Close() }
func (t *h3Tunnel) LocalAddr() net.Addr         { return &net.TCPAddr{} }
func (t *h3Tunnel) RemoteAddr() net.Addr        { return &net.TCPAddr{} }
func (t *h3Tunnel) SetDeadline(tm time.Time) error {
	if err := t.str.SetReadDeadline(tm); err != nil {
		return err
	}
	return t.str.SetWriteDeadline(tm)
}
func (t *h3Tunnel) SetReadDeadline(tm time.Time) error  { return t.str.SetReadDeadline(tm) }
func (t *h3Tunnel) SetWriteDeadline(tm time.Time) error { return t.str.SetWriteDeadline(tm) }
func (t *h3Tunnel) CloseWrite() error                   { return nil }

// h3Datagram adapts a CONNECT-UDP request stream to a datagram-oriented
// connection: Write/Read map to HTTP/3 datagrams.
type h3Datagram struct {
	str    *http3.RequestStream
	dl     atomic.Int64 // read deadline in unix nanoseconds, 0 = none
	pacing time.Duration
	jitter time.Duration
	sendMu sync.Mutex
	last   time.Time
}

// pace applies the optional UDP pacing/jitter before a datagram send.
func (d *h3Datagram) pace() {
	if d.pacing <= 0 && d.jitter <= 0 {
		return
	}
	d.sendMu.Lock()
	defer d.sendMu.Unlock()
	now := time.Now()
	if d.pacing > 0 {
		if next := d.last.Add(d.pacing); now.Before(next) {
			time.Sleep(next.Sub(now))
			now = time.Now()
		}
	}
	if d.jitter > 0 {
		time.Sleep(time.Duration(rand.Int63n(int64(d.jitter) + 1)))
		now = time.Now()
	}
	d.last = now
}

func (d *h3Datagram) Read(p []byte) (int, error) {
	ctx := context.Background()
	cancel := func() {}
	if dl := d.dl.Load(); dl != 0 {
		ctx, cancel = context.WithDeadline(context.Background(), time.Unix(0, dl))
	}
	defer cancel()
	data, err := d.str.ReceiveDatagram(ctx)
	if err != nil {
		return 0, err
	}
	return copy(p, data), nil
}

func (d *h3Datagram) Write(p []byte) (int, error) {
	d.pace()
	if err := d.str.SendDatagram(p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (d *h3Datagram) Close() error        { return d.str.Close() }
func (d *h3Datagram) LocalAddr() net.Addr { return &net.UDPAddr{} }
func (d *h3Datagram) RemoteAddr() net.Addr { return &net.UDPAddr{} }
func (d *h3Datagram) SetDeadline(tm time.Time) error {
	return d.SetReadDeadline(tm)
}
func (d *h3Datagram) SetWriteDeadline(time.Time) error { return nil }
func (d *h3Datagram) SetReadDeadline(tm time.Time) error {
	if tm.IsZero() {
		d.dl.Store(0)
	} else {
		d.dl.Store(tm.UnixNano())
	}
	return nil
}
