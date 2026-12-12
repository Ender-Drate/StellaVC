package e2e

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"stellavc/internal/client"
	"stellavc/internal/wire"
)

// udpProxy forwards QUIC datagrams and can duplicate or corrupt them, acting
// as an on-path attacker between client and server.
type udpProxy struct {
	ln           *net.UDPConn
	upstream     *net.UDPAddr
	client       atomic.Pointer[net.UDPAddr]
	mode         string
	count        atomic.Int64
	corruptAfter int64
}

func newUDPProxy(t *testing.T, upstream string, mode string) *udpProxy {
	t.Helper()
	ua, err := net.ResolveUDPAddr("udp", upstream)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	p := &udpProxy{ln: ln, upstream: ua, mode: mode, corruptAfter: 2}
	t.Cleanup(func() { ln.Close() })
	go p.run()
	return p
}

func (p *udpProxy) addr() string { return p.ln.LocalAddr().String() }

func (p *udpProxy) run() {
	buf := make([]byte, 65535)
	for {
		n, from, err := p.ln.ReadFromUDP(buf)
		if err != nil {
			return
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		if from.Port == p.upstream.Port {
			// server -> client
			if c := p.client.Load(); c != nil {
				p.ln.WriteToUDP(pkt, c)
				if p.mode == "replay" {
					p.ln.WriteToUDP(pkt, c)
				}
			}
			continue
		}
		p.client.Store(from)
		count := p.count.Add(1)
		if p.mode == "corrupt" && count > p.corruptAfter {
			pkt[len(pkt)-1] ^= 0xff
		}
		p.ln.WriteToUDP(pkt, p.upstream)
		if p.mode == "replay" {
			p.ln.WriteToUDP(pkt, p.upstream)
		}
	}
}

func TestTamperedPacketsAreRejected(t *testing.T) {
	h := newHarness(t, "hybrid-required")
	proxy := newUDPProxy(t, h.srv.Addr(), "corrupt")
	prof := *h.prof
	prof.Server = proxy.addr()
	c, err := client.New(&prof, testLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("should-not-arrive"))
	}))
	defer ts.Close()
	target, _ := wire.ParseAddr(ts.Listener.Addr().String())
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	sc, err := c.DialTCP(ctx, target)
	if err == nil {
		// Even if the handshake completed (small packets), the tunnel must not
		// survive tampering with the AEAD-protected packets.
		fmt.Fprintf(sc, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
		sc.SetReadDeadline(time.Now().Add(3 * time.Second))
		_, rerr := http.ReadResponse(bufio.NewReader(sc), nil)
		sc.Close()
		if rerr == nil {
			t.Fatal("tampered packets were accepted")
		}
		return
	}
}

func TestReplayedPacketsDoNotBreakSession(t *testing.T) {
	h := newHarness(t, "hybrid-required")
	proxy := newUDPProxy(t, h.srv.Addr(), "replay")
	prof := *h.prof
	prof.Server = proxy.addr()
	c, err := client.New(&prof, testLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "replay-ok")
	}))
	defer ts.Close()
	target, _ := wire.ParseAddr(ts.Listener.Addr().String())
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	sc, err := c.DialTCP(ctx, target)
	if err != nil {
		t.Fatalf("duplicated (replayed) packets must be dropped without breaking the session: %v", err)
	}
	defer sc.Close()
	if _, err := fmt.Fprintf(sc, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(sc), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "replay-ok" {
		t.Fatalf("unexpected body %q", body)
	}
}
