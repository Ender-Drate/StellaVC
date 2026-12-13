package perf

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"math/rand"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"stellavc/internal/client"
	"stellavc/internal/server"
	"stellavc/internal/wire"
)

// netImpair describes the emulated path between client and server.
type netImpair struct {
	rtt    time.Duration
	jitter time.Duration
	loss   float64 // 0..1, applied per direction
}

type queued struct {
	at  time.Time
	pkt []byte
	dst *net.UDPAddr
}

// impairProxy forwards QUIC datagrams and emulates one-way delay, jitter and
// packet loss. Packets are queued with a send deadline and drained by a single
// sender goroutine, so constant-delay paths preserve ordering and bursts are
// not dropped by the kernel socket buffer.
type impairProxy struct {
	ln       *net.UDPConn
	upstream *net.UDPAddr
	imp      netImpair
	client   atomic.Pointer[net.UDPAddr]

	mu     sync.Mutex
	queue  []queued
	closed bool
	wake   *sync.Cond
	once   sync.Once
}

func newImpairProxy(tb testing.TB, upstream string, imp netImpair) *impairProxy {
	tb.Helper()
	ua, err := net.ResolveUDPAddr("udp", upstream)
	if err != nil {
		tb.Fatalf("resolve upstream: %v", err)
	}
	ln, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		tb.Fatalf("listen impair proxy: %v", err)
	}
	_ = ln.SetReadBuffer(4 << 20)
	_ = ln.SetWriteBuffer(4 << 20)
	p := &impairProxy{ln: ln, upstream: ua, imp: imp}
	p.wake = sync.NewCond(&p.mu)
	go p.run()
	go p.sender()
	tb.Cleanup(p.Close)
	return p
}

func (p *impairProxy) addr() string { return p.ln.LocalAddr().String() }

func (p *impairProxy) Close() {
	p.once.Do(func() {
		p.mu.Lock()
		p.closed = true
		p.wake.Broadcast()
		p.mu.Unlock()
		_ = p.ln.Close()
	})
}

func (p *impairProxy) run() {
	buf := make([]byte, 65535)
	for {
		n, from, err := p.ln.ReadFromUDP(buf)
		if err != nil {
			return
		}
		pkt := append([]byte(nil), buf[:n]...)
		var dst *net.UDPAddr
		if from.IP.Equal(p.upstream.IP) && from.Port == p.upstream.Port {
			dst = p.client.Load()
		} else {
			p.client.Store(from)
			dst = p.upstream
		}
		if dst == nil {
			continue
		}
		if p.imp.loss > 0 && rand.Float64() < p.imp.loss {
			continue
		}
		delay := p.imp.rtt
		if p.imp.jitter > 0 {
			delay += time.Duration((rand.Float64() - 0.5) * 2 * float64(p.imp.jitter))
		}
		p.enqueue(queued{at: time.Now().Add(delay), pkt: pkt, dst: dst})
	}
}

func (p *impairProxy) enqueue(q queued) {
	p.mu.Lock()
	i := len(p.queue)
	for i > 0 && p.queue[i-1].at.After(q.at) {
		i--
	}
	p.queue = append(p.queue, queued{})
	copy(p.queue[i+1:], p.queue[i:])
	p.queue[i] = q
	p.mu.Unlock()
	p.wake.Signal()
}

func (p *impairProxy) sender() {
	for {
		p.mu.Lock()
		for len(p.queue) == 0 && !p.closed {
			p.wake.Wait()
		}
		if p.closed {
			p.mu.Unlock()
			return
		}
		wait := time.Until(p.queue[0].at)
		p.mu.Unlock()
		if wait > 0 {
			time.Sleep(wait)
		}
		p.mu.Lock()
		now := time.Now()
		n := 0
		for n < len(p.queue) && !p.queue[n].at.After(now) {
			n++
		}
		if n == 0 {
			p.mu.Unlock()
			continue
		}
		batch := make([]queued, n)
		copy(batch, p.queue[:n])
		p.queue = p.queue[n:]
		p.mu.Unlock()
		// Write the whole due batch without per-packet sleeping: Windows timer
		// granularity (~15 ms) would otherwise throttle high-RTT paths.
		for _, q := range batch {
			_, _ = p.ln.WriteToUDP(q.pkt, q.dst)
		}
	}
}

type netemRow struct {
	MTU         int
	RTTms       int
	LossPct     int
	HandshakeMs float64
	MBps        float64
	UDPDelivery float64 // %
}

// TestNetemMatrix runs a small RTT x loss x MTU matrix through an impairment
// proxy. It is opt-in because it takes tens of seconds:
//
//	NVP_NETEM=1 go test ./test/perf -run TestNetemMatrix -v
func TestNetemMatrix(t *testing.T) {
	if os.Getenv("NVP_NETEM") == "" {
		t.Skip("set NVP_NETEM=1 to run the impairment matrix")
	}
	type scenario struct{ mtu, rttMs, lossPct int }
	scenarios := []scenario{
		{1280, 0, 0},
		{1280, 20, 0},
		{1280, 100, 0},
		{1280, 20, 5},
		{1280, 100, 5},
		{1452, 20, 0},
	}

	var rows []netemRow
	for _, sc := range scenarios {
		row := netemRow{MTU: sc.mtu, RTTms: sc.rttMs, LossPct: sc.lossPct}
		env := newPerfEnv(t, "hybrid-required", sc.mtu)
		proxy := newImpairProxy(t, env.srv.Addr(), netImpair{
			rtt:  time.Duration(sc.rttMs) * time.Millisecond,
			loss: float64(sc.lossPct) / 100,
		})
		prof := *env.prof
		prof.Server = proxy.addr()
		cl, err := client.New(&prof, quietLogger())
		if err != nil {
			t.Fatalf("client: %v", err)
		}

		hsCtx, hsCancel := context.WithTimeout(context.Background(), 20*time.Second)
		start := time.Now()
		_, hsErr := cl.Session(hsCtx)
		hsCancel()
		if hsErr != nil {
			rows = append(rows, row)
			fmt.Printf("mtu=%d rtt=%dms loss=%d%% handshake FAILED: %v\n", sc.mtu, sc.rttMs, sc.lossPct, hsErr)
			cl.Close()
			proxy.Close()
			continue
		}
		row.HandshakeMs = float64(time.Since(start).Microseconds()) / 1000

		// Steady-state transfers are needed on high-RTT paths; lossy rows stay
		// short because slow start is expensive there.
		chunk := 32 << 20
		if sc.rttMs >= 100 {
			chunk = 16 << 20
		}
		if sc.lossPct > 0 {
			chunk = 2 << 20
		}
		sink := newSinkServer(t)
		target, _ := wire.ParseAddr(sink.Addr().String())
		txCtx, txCancel := context.WithTimeout(context.Background(), 60*time.Second)
		if sc, err := cl.DialTCP(txCtx, target); err == nil {
			txStart := time.Now()
			if _, err := fmt.Fprintf(sc, "%d\n", chunk); err == nil {
				if _, err := io.CopyN(sc, zeroReader{}, int64(chunk)); err == nil {
					ack := make([]byte, 3)
					if _, err := io.ReadFull(sc, ack); err == nil {
						row.MBps = float64(chunk) / time.Since(txStart).Seconds() / (1 << 20)
					}
				}
			}
			sc.Close()
		}
		txCancel()
		sink.Close()

		row.UDPDelivery = measureUDPDelivery(t, cl, 50, time.Duration(sc.rttMs)*time.Millisecond)
		cl.Close()
		proxy.Close()
		rows = append(rows, row)
		fmt.Printf("mtu=%d rtt=%dms loss=%d%% handshake=%.1fms throughput=%.2fMB/s udp=%.1f%%\n",
			sc.mtu, sc.rttMs, sc.lossPct, row.HandshakeMs, row.MBps, row.UDPDelivery)
	}

	fmt.Println("\n| MTU | RTT | loss | handshake (ms) | throughput (MB/s) | UDP delivery |")
	fmt.Println("| --- | --- | --- | --- | --- | --- |")
	for _, r := range rows {
		fmt.Printf("| %d | %d ms | %d%% | %.1f | %.2f | %.1f%% |\n", r.MTU, r.RTTms, r.LossPct, r.HandshakeMs, r.MBps, r.UDPDelivery)
	}
}

// measureUDPDelivery sends n datagrams to a local echo server and reports how
// many came back within the deadline.
func measureUDPDelivery(t *testing.T, cl *client.Client, n int, rttHint time.Duration) float64 {
	t.Helper()
	uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatalf("udp echo: %v", err)
	}
	defer uc.Close()
	_ = uc.SetReadBuffer(1 << 20)
	go func() {
		buf := make([]byte, 2048)
		for {
			m, from, err := uc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = uc.WriteToUDP(buf[:m], from)
		}
	}()
	target, _ := wire.NewAddr("127.0.0.1", uint16(uc.LocalAddr().(*net.UDPAddr).Port))
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	u, err := cl.DialUDP(ctx, target)
	if err != nil {
		return 0
	}
	defer u.Close()
	// Serial ping-pong: measures delivery and RTT without relying on the
	// (unreliable, queue-limited) QUIC datagram burst path.
	timeout := 3*rttHint + 300*time.Millisecond
	payload := make([]byte, 1100)
	buf := make([]byte, 2048)
	got := 0
	for i := 0; i < n; i++ {
		start := time.Now()
		if _, err := u.Write(payload); err != nil {
			continue
		}
		_ = u.SetReadDeadline(start.Add(timeout))
		if _, err := u.Read(buf); err == nil {
			got++
		}
	}
	return float64(got) / float64(n) * 100
}
// newSourceServer accepts one connection, reads "N\n" and writes N bytes.
func newSourceServer(tb testing.TB) net.Listener {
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
				_, _ = io.CopyN(c, zeroReader{}, n)
			}()
		}
	}()
	tb.Cleanup(func() { _ = ln.Close() })
	return ln
}

// transfer measures a single-stream upload (client writes) or download
// (client reads) in MiB/s.
func transfer(t *testing.T, cl *client.Client, target wire.Addr, n int, download bool) float64 {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	sc, err := cl.DialTCP(ctx, target)
	if err != nil {
		return 0
	}
	defer sc.Close()
	start := time.Now()
	if download {
		if _, err := fmt.Fprintf(sc, "%d\n", n); err != nil {
			return 0
		}
		if _, err := io.CopyN(io.Discard, sc, int64(n)); err != nil {
			return 0
		}
	} else {
		if _, err := fmt.Fprintf(sc, "%d\n", n); err != nil {
			return 0
		}
		if _, err := io.CopyN(sc, zeroReader{}, int64(n)); err != nil {
			return 0
		}
		ack := make([]byte, 3)
		if _, err := io.ReadFull(sc, ack); err != nil {
			return 0
		}
	}
	return float64(n) / time.Since(start).Seconds() / (1 << 20)
}

// TestNetemWindowAB compares the default flow-control/buffer settings with a
// tuned profile on emulated WAN paths, in both directions.
func TestNetemWindowAB(t *testing.T) {
	if os.Getenv("NVP_NETEM") == "" {
		t.Skip("set NVP_NETEM=1 to run the tuning A/B")
	}
	type spec struct {
		name   string
		server func(*server.Config)
		client func(*client.Profile)
	}
	serverTune := func(c *server.Config) {
		c.InitialStreamWindow = 4 << 20
		c.MaxStreamWindow = 32 << 20
		c.InitialConnWindow = 16 << 20
		c.MaxConnWindow = 128 << 20
		c.RelayBuffer = 128 << 10
	}
	clientTune := func(p *client.Profile) {
		p.InitialStreamWindow = 4 << 20
		p.MaxStreamWindow = 32 << 20
		p.InitialConnWindow = 16 << 20
		p.MaxConnWindow = 128 << 20
	}
	windowTune := func(c *server.Config) {
		c.InitialStreamWindow = 4 << 20
		c.MaxStreamWindow = 32 << 20
		c.InitialConnWindow = 16 << 20
		c.MaxConnWindow = 128 << 20
	}
	relayTune := func(c *server.Config) { c.RelayBuffer = 128 << 10 }
	specs := []spec{
		{name: "baseline"},
		{name: "server-only", server: serverTune},
		{name: "client-only", client: clientTune},
		{name: "tuned", server: serverTune, client: clientTune},
		{name: "windows-only", server: windowTune},
		{name: "relay-only", server: relayTune},
	}
	type row struct {
		name                string
		rttMs               int
		handshakeMs         float64
		upload, downloadMbs float64
	}
	var rows []row
	for _, sc := range []struct{ mtu, rttMs int }{{1280, 20}, {1280, 100}} {
		for _, sp := range specs {
			env := newPerfEnvTuned(t, "hybrid-required", sc.mtu, "", sp.server)
			proxy := newImpairProxy(t, env.srv.Addr(), netImpair{rtt: time.Duration(sc.rttMs) * time.Millisecond})
			prof := *env.prof
			prof.Server = proxy.addr()
			if sp.client != nil {
				sp.client(&prof)
			}
			cl, err := client.New(&prof, quietLogger())
			if err != nil {
				t.Fatalf("client: %v", err)
			}
			hsCtx, hsCancel := context.WithTimeout(context.Background(), 20*time.Second)
			start := time.Now()
			if _, err := cl.Session(hsCtx); err != nil {
				hsCancel()
				cl.Close()
				proxy.Close()
				t.Fatalf("%s rtt=%d handshake: %v", sp.name, sc.rttMs, err)
			}
			hs := float64(time.Since(start).Microseconds()) / 1000
			hsCancel()

			chunk := 32 << 20
			if sc.rttMs >= 100 {
				chunk = 16 << 20
			}
			sink := newSinkServer(t)
			sinkTarget, _ := wire.ParseAddr(sink.Addr().String())
			up := transfer(t, cl, sinkTarget, chunk, false)
			sink.Close()
			// Use a fresh connection for the download leg so upload state
			// (flow-control autotuning, relay buffers) cannot skew it.
			cl.Close()
			cl2, err := client.New(&prof, quietLogger())
			if err != nil {
				t.Fatalf("client down: %v", err)
			}
			dlCtx, dlCancel := context.WithTimeout(context.Background(), 20*time.Second)
			if _, err := cl2.Session(dlCtx); err != nil {
				dlCancel()
				t.Fatalf("%s rtt=%d download handshake: %v", sp.name, sc.rttMs, err)
			}
			dlCancel()

			src := newSourceServer(t)
			srcTarget, _ := wire.ParseAddr(src.Addr().String())
			down := transfer(t, cl2, srcTarget, chunk, true)
			cl2.Close()
			proxy.Close()
			rows = append(rows, row{name: sp.name, rttMs: sc.rttMs, handshakeMs: hs, upload: up, downloadMbs: down})
			fmt.Printf("%-12s rtt=%3dms handshake=%6.1fms upload=%7.2f MB/s download=%7.2f MB/s\n",
				sp.name, sc.rttMs, hs, up, down)
		}
	}
	fmt.Println("\n| config | RTT | handshake (ms) | upload (MB/s) | download (MB/s) |")
	fmt.Println("| --- | --- | --- | --- | --- |")
	for _, r := range rows {
		fmt.Printf("| %s | %d ms | %.1f | %.2f | %.2f |\n", r.name, r.rttMs, r.handshakeMs, r.upload, r.downloadMbs)
	}
}