package perf

import (
	"context"
	"fmt"
	"io"
	"os"
	"testing"
	"time"

	"stellavc/internal/client"
	"stellavc/internal/server"
	"stellavc/internal/store"
	"stellavc/internal/wire"
)

// newH3PerfEnv starts a StellaVC server in h3 transport mode and returns a
// profile that carries the h3 capability token.
func newH3PerfEnv(tb testing.TB) (*perfEnv, *client.Profile) {
	tb.Helper()
	dir := tb.TempDir()
	cfg := server.DefaultConfig()
	cfg.StateDir = dir
	cfg.ServerName = "localhost"
	cfg.AdminListen = ""
	cfg.RekeyAfter = 0
	cfg.Transport = "h3"
	cfg.H3Listen = "127.0.0.1:0"
	if err := server.Initialise(cfg, server.InitOptions{}); err != nil {
		tb.Fatal(err)
	}
	srv, err := server.New(cfg, quietLogger())
	if err != nil {
		tb.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	tb.Cleanup(func() { cancel(); srv.Close() })
	if err := srv.Start(ctx); err != nil {
		tb.Fatal(err)
	}
	go func() { _ = srv.Serve(ctx) }()
	cfg.PublicAddr = srv.Addr()

	master, err := server.LoadMasterKey(cfg.StateDir)
	if err != nil {
		tb.Fatal(err)
	}
	st, err := store.Open(server.DatabasePath(cfg.StateDir), master)
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { _ = st.Close() })
	user, err := st.CreateUser("h3-bench")
	if err != nil {
		tb.Fatal(err)
	}
	issued, err := srv.IssueDevice(user.ID, "h3-bench-device", 0)
	if err != nil {
		tb.Fatal(err)
	}
	if _, _, err := st.CreateSubscription(issued.Device.ID, "stellavc", time.Hour, ""); err != nil {
		tb.Fatal(err)
	}
	prof, err := srv.BuildProfile(issued.Device, time.Time{})
	if err != nil {
		tb.Fatal(err)
	}
	if prof.Transport != "h3" || prof.TransportToken == "" {
		tb.Fatalf("h3 profile incomplete: transport=%q", prof.Transport)
	}
	return &perfEnv{srv: srv}, prof
}

type benchRow struct {
	transport string
	rttMs     int
	handshake time.Duration
	mbps      float64
	udpPct    float64
}

// TestH3VsQUIC compares the h3 and QUIC transports on emulated WAN paths.
//
//	NVP_H3BENCH=1 go test ./test/perf -run TestH3VsQUIC -v
func TestH3VsQUIC(t *testing.T) {
	if os.Getenv("NVP_H3BENCH") == "" {
		t.Skip("set NVP_H3BENCH=1 to run the h3 vs quic comparison")
	}
	var rows []benchRow
	for _, rttMs := range []int{20, 100} {
		rtt := time.Duration(rttMs) * time.Millisecond

		// QUIC transport.
		qenv := newPerfEnv(t, "hybrid-required", 1280)
		qproxy := newImpairProxy(t, qenv.srv.Addr(), netImpair{rtt: rtt})
		qprof := *qenv.prof
		qprof.Server = qproxy.addr()
		qcl, err := client.New(&qprof, quietLogger())
		if err != nil {
			t.Fatal(err)
		}
		row := benchRow{transport: "quic", rttMs: rttMs}
		row.handshake = connectTimed(t, qcl)
		row.mbps, row.udpPct = benchTunnel(t, qcl, rtt, rttMs)
		_ = qcl.Close()
		qproxy.Close()
		rows = append(rows, row)
		t.Logf("quic rtt=%3dms handshake=%7s throughput=%7.2f MB/s udp=%5.1f%%",
			rttMs, row.handshake.Round(time.Microsecond), row.mbps, row.udpPct)

		// h3 transport.
		henv, hprof := newH3PerfEnv(t)
		hproxy := newImpairProxy(t, henv.srv.Addr(), netImpair{rtt: rtt})
		hprof.Server = hproxy.addr()
		hcl, err := client.New(hprof, quietLogger())
		if err != nil {
			t.Fatal(err)
		}
		hrow := benchRow{transport: "h3", rttMs: rttMs}
		hrow.handshake = connectTimed(t, hcl)
		hrow.mbps, hrow.udpPct = benchTunnel(t, hcl, rtt, rttMs)
		_ = hcl.Close()
		hproxy.Close()
		rows = append(rows, hrow)
		t.Logf("h3   rtt=%3dms handshake=%7s throughput=%7.2f MB/s udp=%5.1f%%",
			rttMs, hrow.handshake.Round(time.Microsecond), hrow.mbps, hrow.udpPct)
	}
	fmt.Println("\n| transport | RTT | handshake | throughput (MB/s) | UDP delivery |")
	fmt.Println("| --- | --- | --- | --- | --- |")
	for _, r := range rows {
		fmt.Printf("| %s | %d ms | %s | %.2f | %.1f%% |\n",
			r.transport, r.rttMs, r.handshake.Round(time.Microsecond), r.mbps, r.udpPct)
	}
}

func connectTimed(t *testing.T, cl *client.Client) time.Duration {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	start := time.Now()
	if err := cl.Connect(ctx); err != nil {
		t.Fatalf("connect: %v", err)
	}
	return time.Since(start)
}

func benchTunnel(t *testing.T, cl *client.Client, rtt time.Duration, rttMs int) (float64, float64) {
	t.Helper()
	chunk := 32 << 20
	if rttMs >= 100 {
		chunk = 16 << 20
	}
	sink := newSinkServer(t)
	target, _ := wire.ParseAddr(sink.Addr().String())
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	sc, err := cl.DialTCP(ctx, target)
	if err != nil {
		t.Fatalf("dial tcp: %v", err)
	}
	start := time.Now()
	if _, err := fmt.Fprintf(sc, "%d\n", chunk); err != nil {
		t.Fatal(err)
	}
	if _, err := io.CopyN(sc, zeroReader{}, int64(chunk)); err != nil {
		t.Logf("upload interrupted: %v", err)
	}
	ack := make([]byte, 3)
	if _, err := io.ReadFull(sc, ack); err != nil {
		t.Logf("ack read: %v", err)
	}
	mbps := float64(chunk) / time.Since(start).Seconds() / (1 << 20)
	sc.Close()
	sink.Close()
	return mbps, measureUDPDelivery(t, cl, 50, rtt)
}
