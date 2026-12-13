package e2e

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"

	"stellavc/internal/client"
	"stellavc/internal/server"
	"stellavc/internal/store"
	"stellavc/internal/svccrypto"
	"stellavc/internal/wire"
)

func testLogger(t *testing.T) *slog.Logger {
	t.Helper()
	lvl := slog.LevelWarn
	if os.Getenv("STELLAVC_TEST_DEBUG") != "" {
		lvl = slog.LevelDebug
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))
}

type harness struct {
	cfg  *server.Config
	srv  *server.Server
	st   *store.Store
	ca   *svccrypto.CertPair
	pin  [32]byte
	prof *client.Profile
	dir  string
}

// newHarness starts a server with the given policy and provisions one device.
func newHarness(t *testing.T, policy string) *harness {
	t.Helper()
	return newHarnessOpts(t, policy, true)
}

func newHarnessOpts(t *testing.T, policy string, udp bool) *harness {
	t.Helper()
	return newHarnessConfigured(t, policy, udp, nil)
}

// newHarnessConfigured is newHarnessOpts with a hook to mutate the server
// configuration before initialisation (used by certificate-renewal tests).
func newHarnessConfigured(t *testing.T, policy string, udp bool, configure func(*server.Config)) *harness {
	t.Helper()
	dir := t.TempDir()
	cfg := server.DefaultConfig()
	cfg.StateDir = dir
	cfg.Listen = "127.0.0.1:0"
	cfg.ServerName = "localhost"
	cfg.Policy = policy
	cfg.AdminListen = ""
	cfg.RekeyAfter = 0
	cfg.UDP = udp
	cfg.MTU = 1280
	if configure != nil {
		configure(cfg)
	}
	if err := server.Initialise(cfg, server.InitOptions{}); err != nil {
		t.Fatalf("initialise: %v", err)
	}
	srv, err := server.New(cfg, testLogger(t))
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		srv.Close()
	})
	if err := srv.Start(ctx); err != nil {
		t.Fatalf("start: %v", err)
	}
	go func() { _ = srv.Serve(ctx) }()

	ca, err := svccrypto.LoadPair(server.PKIDir(cfg.StateDir), "ca")
	if err != nil {
		t.Fatalf("load ca: %v", err)
	}
	srvPair, err := svccrypto.LoadPair(server.PKIDir(cfg.StateDir), "server")
	if err != nil {
		t.Fatalf("load server cert: %v", err)
	}
	pin := svccrypto.SPKIFingerprint(srvPair.Cert)

	master, err := server.LoadMasterKey(cfg.StateDir)
	if err != nil {
		t.Fatalf("master key: %v", err)
	}
	st, err := store.Open(server.DatabasePath(cfg.StateDir), master)
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	user, err := st.CreateUser("tester")
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	devCert, err := ca.IssueClient("dev-1", 24*time.Hour)
	if err != nil {
		t.Fatalf("issue client cert: %v", err)
	}
	serial := hex.EncodeToString(devCert.Cert.SerialNumber.Bytes())
	dev, err := st.CreateDevice(user.ID, "laptop", serial, devCert.CertPEM, devCert.KeyPEM, 24*time.Hour)
	if err != nil {
		t.Fatalf("create device: %v", err)
	}
	prof := &client.Profile{
		Server:     srv.Addr(),
		ServerName: "localhost",
		Pin:        svccrypto.FingerprintHex(pin),
		Policy:     policy,
		CAPEM:      string(ca.CertPEM),
		CertPEM:    string(devCert.CertPEM),
		KeyPEM:     string(devCert.KeyPEM),
		UDP:        true,
		MTU:        1280,
		DeviceID:   dev.ID,
	}
	return &harness{cfg: cfg, srv: srv, st: st, ca: ca, pin: pin, prof: prof, dir: dir}
}

func (h *harness) dialer(t *testing.T) *client.Client {
	t.Helper()
	c, err := client.New(h.prof, testLogger(t))
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	return c
}

func TestHybridTCPProxy(t *testing.T) {
	h := newHarness(t, "hybrid-required")
	c := h.dialer(t)

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "hello-from-%s", r.URL.Path)
	}))
	defer ts.Close()

	target, err := wire.ParseAddr(ts.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	sc, err := c.DialTCP(ctx, target)
	if err != nil {
		t.Fatalf("DialTCP: %v", err)
	}
	defer sc.Close()
	if _, err := fmt.Fprintf(sc, "GET /abc HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", ts.Listener.Addr().String()); err != nil {
		t.Fatalf("write: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(sc), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "hello-from-/abc" {
		t.Fatalf("unexpected body %q", body)
	}
	if !c.Hybrid() {
		t.Fatal("expected hybrid key exchange")
	}
	st := h.srv.Stats()
	if st.HybridHandshakes < 1 {
		t.Fatalf("expected hybrid handshake metric, got %+v", st)
	}
}

func TestHybridUDPProxy(t *testing.T) {
	h := newHarness(t, "hybrid-required")
	c := h.dialer(t)

	uc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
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
	target, err := wire.NewAddr("127.0.0.1", uint16(uc.LocalAddr().(*net.UDPAddr).Port))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	u, err := c.DialUDP(ctx, target)
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer u.Close()
	if _, err := u.Write([]byte("ping-udp")); err != nil {
		t.Fatalf("udp write: %v", err)
	}
	buf := make([]byte, 1024)
	_ = u.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := u.Read(buf)
	if err != nil {
		t.Fatalf("udp read: %v", err)
	}
	if string(buf[:n]) != "ping-udp" {
		t.Fatalf("unexpected udp payload %q", buf[:n])
	}
}

func TestWrongPinRejected(t *testing.T) {
	h := newHarness(t, "hybrid-preferred")
	h.prof.Pin = hex.EncodeToString(make([]byte, 32))
	c := h.dialer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	target, _ := wire.NewAddr("127.0.0.1", 1)
	if _, err := c.DialTCP(ctx, target); err == nil {
		t.Fatal("expected pin mismatch to fail")
	}
}

func TestRevokedDeviceRejected(t *testing.T) {
	h := newHarness(t, "hybrid-required")
	if err := h.st.RevokeDevice(h.prof.DeviceID); err != nil {
		t.Fatal(err)
	}
	c := h.dialer(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	target, _ := wire.NewAddr("127.0.0.1", 1)
	if _, err := c.DialTCP(ctx, target); err == nil {
		t.Fatal("expected revoked device to be rejected")
	}
}

func TestServerRevokesLiveSession(t *testing.T) {
	h := newHarness(t, "hybrid-required")
	c := h.dialer(t)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	}))
	defer ts.Close()
	target, _ := wire.ParseAddr(ts.Listener.Addr().String())
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	sc, err := c.DialTCP(ctx, target)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer sc.Close()
	if n := h.srv.RevokeSessionsForDevice(h.prof.DeviceID); n != 1 {
		t.Fatalf("expected 1 revoked session, got %d", n)
	}
	// The next write/read must fail because the QUIC connection was closed.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		buf := make([]byte, 16)
		if _, err := sc.Read(buf); err != nil {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("session was not closed after revocation")
}

func TestManyConcurrentStreams(t *testing.T) {
	h := newHarness(t, "hybrid-preferred")
	c := h.dialer(t)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("x"))
	}))
	defer ts.Close()
	target, _ := wire.ParseAddr(ts.Listener.Addr().String())
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	errs := make(chan error, 50)
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sc, err := c.DialTCP(ctx, target)
			if err != nil {
				errs <- err
				return
			}
			defer sc.Close()
			fmt.Fprintf(sc, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
			resp, err := http.ReadResponse(bufio.NewReader(sc), nil)
			if err != nil {
				errs <- err
				return
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent stream failed: %v", err)
	}
}

func TestTokenHashNeverStoredPlain(t *testing.T) {
	h := newHarness(t, "hybrid-preferred")
	token, sub, err := h.st.CreateSubscription(h.prof.DeviceID, "stellavc", time.Hour, "")
	if err != nil {
		t.Fatal(err)
	}
	if sub.TokenPrefix == token {
		t.Fatal("token prefix must not be the full token")
	}
	found, err := h.st.SubscriptionByToken(token)
	if err != nil || found.ID != sub.ID {
		t.Fatalf("lookup by token failed: %v", err)
	}
	sum := sha256.Sum256([]byte(token))
	if _, err := h.st.SubscriptionByHash(sum[:]); err != nil {
		t.Fatalf("lookup by hash failed: %v", err)
	}
}
