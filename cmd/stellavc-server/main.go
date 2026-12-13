// Command stellavc-server runs the StellaVC server: QUIC listener, subscription
// endpoint, local control channel and (optionally) the Nextin compatibility
// plane.
package main

import (
	"context"
	"crypto/subtle"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"stellavc/internal/admin"
	"stellavc/internal/compat"
	"stellavc/internal/control"
	"stellavc/internal/server"
	"stellavc/internal/svccrypto"
)

var version = "dev"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "stellavc-server:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		usage()
		return errors.New("missing command")
	}
	switch args[0] {
	case "init":
		return cmdInit(args[1:])
	case "serve":
		return cmdServe(args[1:])
	case "pin":
		return cmdPin(args[1:])
	case "version", "--version", "-v":
		fmt.Printf("stellavc-server %s (%s/%s, %s)\n", version, runtime.GOOS, runtime.GOARCH, runtime.Version())
		return nil
	case "help", "--help", "-h":
		usage()
		return nil
	default:
		usage()
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `stellavc-server - StellaVC/1 server

Usage:
  stellavc-server init  [--state-dir DIR] [--listen ADDR] [--server-name NAME] [--extra-sans LIST] [--policy MODE] [--force]
  stellavc-server serve [--config FILE]
  stellavc-server pin   [--state-dir DIR]
  stellavc-server version

Policy modes: hybrid-required (default) | hybrid-preferred | classical-only
`)
}

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	stateDir := fs.String("state-dir", "state", "state directory")
	listen := fs.String("listen", "0.0.0.0:8443", "QUIC listen address")
	serverName := fs.String("server-name", "localhost", "public server name (TLS SAN)")
	extraSans := fs.String("extra-sans", "", "comma-separated extra DNS names or IPs for the server certificate")
	policy := fs.String("policy", "hybrid-required", "key exchange policy")
	subBase := fs.String("subscription-base-url", "", "public base URL for subscription links")
	publicAddr := fs.String("public-addr", "", "host:port advertised to clients")
	adminOrigin := fs.String("admin-origin", "http://localhost:8081", "admin WebAuthn origin")
	adminRPID := fs.String("admin-rpid", "localhost", "admin WebAuthn RP ID")
	adminListen := fs.String("admin-listen", "127.0.0.1:8081", "admin HTTP listen address")
	subListen := fs.String("subscription-listen", "127.0.0.1:8082", "subscription HTTP listen address")
	trojan := fs.Bool("trojan-enable", false, "enable the Trojan/TLS1.3 compatibility plane")
	trojanListen := fs.String("trojan-listen", "0.0.0.0:443", "compatibility plane listen address")
	trojanPassword := fs.String("trojan-password", "", "optional legacy shared Trojan password (>=16 chars); per-device passwords are issued via subscriptions")
	force := fs.Bool("force", false, "overwrite existing state")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg := server.DefaultConfig()
	cfg.StateDir = *stateDir
	cfg.Listen = *listen
	cfg.ServerName = *serverName
	for _, s := range strings.Split(*extraSans, ",") {
		if s = strings.TrimSpace(s); s != "" {
			cfg.ExtraSANs = append(cfg.ExtraSANs, s)
		}
	}
	cfg.Policy = *policy
	cfg.SubscriptionBaseURL = *subBase
	cfg.PublicAddr = *publicAddr
	cfg.AdminOrigin = *adminOrigin
	cfg.AdminRPID = *adminRPID
	cfg.AdminListen = *adminListen
	cfg.SubscriptionListen = *subListen
	cfg.TrojanEnable = *trojan
	cfg.TrojanListen = *trojanListen
	cfg.TrojanPassword = *trojanPassword
	if err := server.Initialise(cfg, server.InitOptions{Force: *force}); err != nil {
		return err
	}
	pin, err := server.ServerPin(cfg.StateDir)
	if err != nil {
		return err
	}
	fmt.Printf("initialised %s\n", cfg.StateDir)
	fmt.Printf("  config:      %s\n", filepath.Join(cfg.StateDir, "config.yaml"))
	fmt.Printf("  database:    %s\n", server.DatabasePath(cfg.StateDir))
	fmt.Printf("  server pin:  %s\n", pin)
	fmt.Printf("  policy:      %s\n", cfg.Policy)
	fmt.Println()
	fmt.Println("Next: stellavc-server serve --config " + filepath.Join(cfg.StateDir, "config.yaml"))
	fmt.Println("Then: stellavcctl admin init <username>   (creates a one-time bootstrap link)")
	return nil
}

func cmdPin(args []string) error {
	fs := flag.NewFlagSet("pin", flag.ContinueOnError)
	stateDir := fs.String("state-dir", "state", "state directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pin, err := server.ServerPin(*stateDir)
	if err != nil {
		return err
	}
	fmt.Println(pin)
	return nil
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "config file (default: <state-dir>/config.yaml)")
	stateDir := fs.String("state-dir", "state", "state directory (used when --config is empty)")
	debug := fs.Bool("debug", false, "debug logging")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *cfgPath == "" {
		*cfgPath = filepath.Join(*stateDir, "config.yaml")
	}
	cfg, err := server.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	lvl := slog.LevelInfo
	if *debug {
		lvl = slog.LevelDebug
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))
	slog.SetDefault(logger)

	srv, err := server.New(cfg, logger)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := srv.Start(ctx); err != nil {
		return err
	}
	logger.Info("StellaVC server listening", "addr", srv.Addr(), "policy", srv.Policy().String(), "pin", srv.ServerPin())
	if srv.Policy() == svccrypto.ClassicalOnly {
		logger.Warn("SECURITY WARNING: classical-only mode disables post-quantum key exchange")
	}

	errCh := make(chan error, 8)

	// Subscription endpoint.
	if cfg.SubscriptionListen != "" {
		ln, err := net.Listen("tcp", cfg.SubscriptionListen)
		if err != nil {
			srv.Close()
			return fmt.Errorf("subscription listen: %w", err)
		}
		httpSrv := &http.Server{
			Handler:           srv.SubscriptionHandler(),
			ReadHeaderTimeout: 10 * time.Second,
		}
		go func() { errCh <- httpSrv.Serve(ln) }()
		logger.Info("subscription endpoint listening", "addr", ln.Addr().String())
		go func() {
			<-ctx.Done()
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = httpSrv.Shutdown(shutdownCtx)
		}()
	}

	// Optional Prometheus metrics endpoint.
	if cfg.MetricsListen != "" {
		ln, err := net.Listen("tcp", cfg.MetricsListen)
		if err != nil {
			srv.Close()
			return fmt.Errorf("metrics listen: %w", err)
		}
		httpSrv := &http.Server{Handler: srv.MetricsHandler(), ReadHeaderTimeout: 5 * time.Second}
		go func() { errCh <- httpSrv.Serve(ln) }()
		logger.Info("metrics endpoint listening", "addr", ln.Addr().String())
		go func() {
			<-ctx.Done()
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = httpSrv.Shutdown(shutdownCtx)
		}()
	}

	// Management backend (Passkey / password+TOTP only).
	if cfg.AdminListen != "" {
		adminCfg := admin.Config{
			RPID:                cfg.AdminRPID,
			RPOrigin:            cfg.AdminOrigin,
			AdminOrigin:         cfg.AdminOrigin,
			SubscriptionBaseURL: cfg.SubscriptionBaseURL,
			SessionIdle:         30 * time.Minute,
			SessionAbsolute:     12 * time.Hour,
			SecureCookies:       strings.HasPrefix(cfg.AdminOrigin, "https://"),
			Logger:              logger.With("component", "admin"),
		}
		adm, err := admin.New(adminCfg, srv.Store(), srv.AdminHooks(), adminCfg.Logger)
		if err != nil {
			srv.Close()
			return fmt.Errorf("admin plane: %w", err)
		}
		srv.SetAdminBootstrap(adm)
		ln, err := net.Listen("tcp", cfg.AdminListen)
		if err != nil {
			srv.Close()
			return fmt.Errorf("admin listen: %w", err)
		}
		httpSrv := &http.Server{Handler: adm.Handler(), ReadHeaderTimeout: 10 * time.Second}
		go func() { errCh <- httpSrv.Serve(ln) }()
		logger.Info("admin plane listening", "addr", ln.Addr().String(), "rpid", cfg.AdminRPID, "origin", cfg.AdminOrigin)
		go func() {
			<-ctx.Done()
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = httpSrv.Shutdown(shutdownCtx)
		}()
	}

	// Local privileged control channel.
	ep := control.Endpoint(cfg.StateDir)
	ctrlLn, err := control.Listen(ctx, ep)
	if err != nil {
		logger.Warn("control channel unavailable; stellavcctl will not work", "endpoint", ep, "err", err)
	} else {
		go func() { errCh <- control.Serve(ctx, ctrlLn, srv.ControlRouter()) }()
		logger.Info("control channel listening", "endpoint", ep)
	}

	// Optional Nextin compatibility plane (Trojan over TLS 1.3).
	if cfg.TrojanEnable {
		cert, err := svccrypto.LoadPair(server.PKIDir(cfg.StateDir), "server")
		if err != nil {
			return err
		}
		pol, _ := cfg.PolicyValue()
		// Per-device credentials: each device's subscription carries its own
		// Trojan password, resolved here against the live device list so
		// revoked/expired devices are refused and live connections can be cut.
		resolve := func(credential []byte) (compat.Identity, bool) {
			devices, err := srv.Store().ListDevices()
			if err != nil {
				logger.Warn("compat: list devices for credential resolution failed", "err", err)
				return compat.Identity{}, false
			}
			now := time.Now()
			for _, d := range devices {
				if d.Revoked() || d.Expired(now) {
					continue
				}
				key := compat.KeyForPassword(srv.TrojanPasswordForDevice(d))
				if subtle.ConstantTimeCompare(credential, key[:]) == 1 {
					return compat.Identity{DeviceID: d.ID, ExpiresAt: d.ExpiresAt}, true
				}
			}
			return compat.Identity{}, false
		}
		cs, err := compat.New(compat.Config{
			Listen:      cfg.TrojanListen,
			Password:    cfg.TrojanPassword,
			Resolve:     resolve,
			CoverHTML:   srv.CoverSiteHTML(),
			CertPEM:     cert.CertPEM,
			KeyPEM:      cert.KeyPEM,
			Policy:      pol,
			IdleTimeout: 2 * time.Minute,
			MaxConns:    1024,
			Logger:      logger.With("component", "compat"),
		})
		if err != nil {
			return err
		}
		srv.SetCompatCloser(cs.CloseDevice)
		if err := cs.Start(); err != nil {
			return fmt.Errorf("compat listen: %w", err)
		}
		logger.Info("Nextin compatibility plane (trojan/tls1.3) listening", "addr", cs.Addr(), "policy", pol.String(), "device_auth", true)
		defer cs.Close()
	}

	go func() { errCh <- srv.Serve(ctx) }()
	select {
	case <-ctx.Done():
		logger.Info("shutting down")
		srv.Close()
		return nil
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) && ctx.Err() == nil {
			logger.Error("server stopped", "err", err)
			srv.Close()
			return err
		}
		return nil
	}
}
