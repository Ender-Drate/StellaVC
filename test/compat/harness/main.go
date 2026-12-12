// Command compat-harness starts the StellaVC Trojan-over-TLS 1.3 compatibility
// plane together with a local HTTP server and a local UDP echo server, so an
// external client (mihomo/Nextin kernel) can be tested against it.
//
// It is a test aid, not a production binary: the certificate is generated
// locally and the stats endpoint is unauthenticated on loopback only.
//
// Typical use (see bench/compat_mihomo.ps1):
//
//	compat-harness.exe -policy hybrid-required -ready-file ready.json -duration 240s
//
// Once ready it writes a JSON file describing the listeners, the Trojan
// password and the server certificate SHA-256 fingerprint.
package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"stellavc/internal/compat"
	"stellavc/internal/svccrypto"
)

type readyInfo struct {
	CompatAddr  string         `json:"compat_addr"`
	HTTPAddr    string         `json:"http_addr"`
	UDPEchoAddr string         `json:"udp_echo_addr"`
	AdminAddr   string         `json:"admin_addr"`
	Password    string         `json:"password"`
	Policy      string         `json:"policy"`
	CertSHA256  string         `json:"cert_sha256"`
	Selftest    selftestResult `json:"selftest"`
}

func main() {
	listen := flag.String("listen", "127.0.0.1:0", "compatibility plane listen address")
	httpAddr := flag.String("http-addr", "127.0.0.1:0", "local HTTP server address (/health returns 200 stellavc-compat-ok)")
	policyStr := flag.String("policy", "hybrid-required", "hybrid-required | hybrid-preferred | classical-only")
	password := flag.String("password", "", "Trojan password; a random one is generated when empty")
	certFile := flag.String("cert", "", "server certificate PEM file; generated when empty")
	keyFile := flag.String("key", "", "server private key PEM file")
	readyFile := flag.String("ready-file", "", "write the ready JSON document to this path")
	duration := flag.Duration("duration", 120*time.Second, "exit after this duration (0 waits for a signal)")
	udpEcho := flag.Bool("udp-echo", true, "run a local UDP echo server")
	selftest := flag.Bool("selftest", true, "run an in-process real-TLS-client self-test before reporting ready")
	maxConns := flag.Int("max-conns", 64, "compatibility plane connection limit")
	logLevel := flag.String("log-level", "info", "debug | info | warn | error")
	flag.Parse()

	logger := newLogger(*logLevel)
	pol, err := parsePolicy(*policyStr)
	if err != nil {
		fatal(err)
	}

	pwd := *password
	if pwd == "" {
		pwd = randomHex(16)
	}

	var certPEM, keyPEM []byte
	if *certFile != "" || *keyFile != "" {
		if *certFile == "" || *keyFile == "" {
			fatal(errors.New("-cert and -key must be given together"))
		}
		certPEM, err = os.ReadFile(*certFile)
		if err != nil {
			fatal(fmt.Errorf("read certificate: %w", err))
		}
		keyPEM, err = os.ReadFile(*keyFile)
		if err != nil {
			fatal(fmt.Errorf("read private key: %w", err))
		}
	} else {
		pair, err := svccrypto.SelfSignedServer([]string{"localhost", "127.0.0.1", "::1"}, 24*time.Hour)
		if err != nil {
			fatal(fmt.Errorf("generate certificate: %w", err))
		}
		certPEM, keyPEM = pair.CertPEM, pair.KeyPEM
	}

	// Local HTTP target: proves that a proxied HTTP/1.1 request reaches an
	// upstream through the compatibility plane.
	httpLn, err := net.Listen("tcp", *httpAddr)
	if err != nil {
		fatal(fmt.Errorf("listen http: %w", err))
	}
	httpSrv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.Path != "/health" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "stellavc-compat-ok")
	})}
	go func() { _ = httpSrv.Serve(httpLn) }()

	// Local UDP echo target: proves the Trojan UDP ASSOCIATE relay end to end.
	var udpConn *net.UDPConn
	var udpEchoAddr string
	if *udpEcho {
		udpConn, err = net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			fatal(fmt.Errorf("listen udp echo: %w", err))
		}
		udpEchoAddr = udpConn.LocalAddr().String()
		go func() {
			buf := make([]byte, 65535)
			for {
				n, addr, err := udpConn.ReadFromUDP(buf)
				if err != nil {
					return
				}
				_, _ = udpConn.WriteToUDP(buf[:n], addr)
			}
		}()
	}

	// The compatibility plane itself.
	cs, err := compat.New(compat.Config{
		Listen:   *listen,
		Password: pwd,
		CertPEM:  certPEM,
		KeyPEM:   keyPEM,
		Policy:   pol,
		MaxConns: *maxConns,
		Logger:   logger,
	})
	if err != nil {
		fatal(fmt.Errorf("compat.New: %w", err))
	}
	if err := cs.Start(); err != nil {
		fatal(fmt.Errorf("compat.Start: %w", err))
	}

	// Loopback-only stats/admin endpoint for the test driver.
	adminLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fatal(fmt.Errorf("listen admin: %w", err))
	}
	adminMux := http.NewServeMux()
	adminMux.HandleFunc("/stats", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(cs.Stats())
	})
	adminMux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	})
	adminSrv := &http.Server{Handler: adminMux}
	go func() { _ = adminSrv.Serve(adminLn) }()

	// Determine the certificate SHA-256 fingerprint (mihomo's `fingerprint`
	// field is the full certificate digest, not the SPKI digest).
	fingerprint := ""
	if cp, err := svccrypto.ParseCertPEM(certPEM); err == nil {
		sum := sha256.Sum256(cp.Raw)
		fingerprint = formatFingerprint(sum[:])
	}

	// Real-TLS-client self-test against our own listener, before declaring
	// ready: proves the wire format and both Trojan commands independently of
	// any external client.
	var selftestRes selftestResult
	if *selftest {
		selftestRes = runSelfTest(cs.Addr(), httpLn.Addr().String(), udpEchoAddr, pwd)
		if selftestRes.OK {
			logger.Info("self-test passed",
				"group", selftestRes.Group, "tcp", selftestRes.TCP, "udp", selftestRes.UDP)
		} else {
			logger.Error("self-test FAILED", "detail", selftestRes.Detail)
		}
	} else {
		selftestRes = selftestResult{OK: true, Detail: "disabled"}
	}

	info := readyInfo{
		CompatAddr:  cs.Addr(),
		HTTPAddr:    httpLn.Addr().String(),
		UDPEchoAddr: udpEchoAddr,
		AdminAddr:   adminLn.Addr().String(),
		Password:    pwd,
		Policy:      pol.String(),
		CertSHA256:  fingerprint,
		Selftest:    selftestRes,
	}
	payload, err := json.MarshalIndent(info, "", "  ")
	if err != nil {
		fatal(err)
	}
	if *readyFile != "" {
		if err := writeFileAtomic(*readyFile, payload); err != nil {
			fatal(fmt.Errorf("write ready file: %w", err))
		}
	}
	fmt.Printf("READY %s\n", payload)
	logger.Info("compat harness ready",
		"compat", info.CompatAddr, "http", info.HTTPAddr, "udp_echo", info.UDPEchoAddr,
		"admin", info.AdminAddr, "policy", info.Policy)

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	if *duration > 0 {
		timer.Reset(*duration)
	}
	select {
	case <-stop:
		logger.Info("signal received, shutting down")
	case <-timer.C:
		logger.Info("duration elapsed, shutting down")
	}

	_ = cs.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	_ = httpSrv.Shutdown(ctx)
	_ = adminSrv.Shutdown(ctx)
	cancel()
	if udpConn != nil {
		_ = udpConn.Close()
	}

	stats, _ := json.Marshal(cs.Stats())
	fmt.Printf("FINAL_STATS %s\n", stats)
}

func newLogger(level string) *slog.Logger {
	var lvl slog.Level
	switch strings.ToLower(level) {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	return slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: lvl}))
}

func parsePolicy(s string) (svccrypto.Policy, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "hybrid-required", "required", "pq-required":
		return svccrypto.Required, nil
	case "hybrid-preferred", "preferred", "":
		return svccrypto.Preferred, nil
	case "classical-only", "classical":
		return svccrypto.ClassicalOnly, nil
	default:
		return 0, fmt.Errorf("unknown policy %q", s)
	}
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		fatal(err)
	}
	return hex.EncodeToString(b)
}

func formatFingerprint(sum []byte) string {
	parts := make([]string, 0, len(sum))
	for _, b := range sum {
		parts = append(parts, strings.ToUpper(hex.EncodeToString([]byte{b})))
	}
	return strings.Join(parts, ":")
}

func writeFileAtomic(path string, payload []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, payload, 0o600); err != nil {
		return err
	}
	_ = os.Remove(path)
	return os.Rename(tmp, path)
}

func fatal(err error) {
	fmt.Fprintf(os.Stderr, "compat-harness: %v\n", err)
	os.Exit(1)
}
