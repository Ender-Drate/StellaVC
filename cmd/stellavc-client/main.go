// Command stellavc-client runs the StellaVC client and exposes local SOCKS5/HTTP
// proxies (and, on supported platforms, a TUN interface).
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"stellavc/internal/client"
)

const version = "1.0.0"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "stellavc-client:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		usage()
		return errors.New("missing command")
	}
	switch args[0] {
	case "run":
		return cmdRun(args[1:])
	case "fetch":
		return cmdFetch(args[1:])
	case "version", "--version", "-v":
		fmt.Printf("stellavc-client %s (%s/%s, %s)\n", version, runtime.GOOS, runtime.GOARCH, runtime.Version())
		return nil
	case "help", "--help", "-h":
		usage()
		return nil
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `stellavc-client - StellaVC/1 client

Usage:
  stellavc-client run   --profile FILE [--socks ADDR] [--http ADDR] [--debug] [--no-renew]
  stellavc-client fetch --url URL --out FILE [--ca FILE] [--insecure]
  stellavc-client version
`)
}

func cmdRun(args []string) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	profilePath := fs.String("profile", "", "client profile (YAML)")
	socks := fs.String("socks", "", "override SOCKS5 listen address")
	httpAddr := fs.String("http", "", "override HTTP proxy listen address")
	debug := fs.Bool("debug", false, "debug logging")
	noRenew := fs.Bool("no-renew", false, "disable automatic certificate renewal on startup")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *profilePath == "" {
		return errors.New("--profile is required")
	}
	prof, err := client.LoadProfile(*profilePath)
	if err != nil {
		return err
	}
	lvl := slog.LevelInfo
	if *debug {
		lvl = slog.LevelDebug
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if !*noRenew && prof.NeedsRenewal(time.Now()) {
		rctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		next, rerr := client.Renew(rctx, prof, nil)
		cancel()
		switch {
		case rerr == nil:
			if serr := client.SaveProfile(*profilePath, next); serr != nil {
				logger.Warn("certificate renewed but profile could not be saved", "err", serr)
			} else {
				logger.Info("certificate renewed", "expires", expiryString(next))
			}
			prof = next
		case errors.Is(rerr, client.ErrRenewalNotDue):
			logger.Debug("certificate renewal not due yet")
		default:
			logger.Warn("certificate renewal failed; continuing with the current certificate", "err", rerr)
		}
	}
	if *socks != "" {
		prof.SocksListen = *socks
	}
	if *httpAddr != "" {
		prof.HTTPListen = *httpAddr
	}
	c, err := client.New(prof, logger)
	if err != nil {
		return err
	}

	// Establish the session eagerly so authentication/policy errors surface
	// immediately instead of on the first proxied connection.
	sessCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	err = c.Connect(sessCtx)
	cancel()
	if err != nil {
		return err
	}
	logger.Info("session established",
		"server", prof.Server, "transport", c.Transport(), "policy", prof.Policy,
		"hybrid", c.Hybrid(), "session", c.SessionID(),
		"socks", prof.SocksListen, "http", prof.HTTPListen)
	go func() {
		t := time.NewTicker(5 * time.Minute)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				in, out, hs := c.Stats()
				logger.Info("stats", "bytes_in", in, "bytes_out", out, "handshakes", hs, "session", c.SessionID())
			}
		}
	}()
	return c.Serve(ctx)
}

func cmdFetch(args []string) error {
	fs := flag.NewFlagSet("fetch", flag.ContinueOnError)
	url := fs.String("url", "", "subscription URL")
	out := fs.String("out", "", "output profile path")
	caFile := fs.String("ca", "", "extra CA certificate to trust")
	insecure := fs.Bool("insecure", false, "skip TLS verification (NOT recommended)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *url == "" || *out == "" {
		return errors.New("--url and --out are required")
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if *caFile != "" {
		pem, err := os.ReadFile(*caFile)
		if err != nil {
			return err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return errors.New("fetch: no certificates in --ca file")
		}
		tlsCfg.RootCAs = pool
	}
	if *insecure {
		tlsCfg.InsecureSkipVerify = true
		fmt.Fprintln(os.Stderr, "stellavc-client: WARNING: TLS verification disabled for this fetch")
	}
	hc := &http.Client{
		Timeout:   30 * time.Second,
		Transport: &http.Transport{TLSClientConfig: tlsCfg},
	}
	req, err := http.NewRequest(http.MethodGet, *url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "stellavc-client/"+version)
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("fetch: HTTP %d: %s", resp.StatusCode, string(body))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	prof, err := client.ParseProfile(body)
	if err != nil {
		return err
	}
	if err := prof.Save(*out); err != nil {
		return err
	}
	fmt.Printf("profile written to %s (device %s, server %s)\n", *out, prof.DeviceID, prof.Server)
	return nil
}

// expiryString formats the device certificate expiry for log output.
func expiryString(p *client.Profile) string {
	t, err := p.CertExpiry()
	if err != nil {
		return "unknown"
	}
	return t.UTC().Format(time.RFC3339)
}