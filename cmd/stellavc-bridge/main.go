// Command stellavc-bridge is the LAN bridge for clients that cannot speak StellaVC
// directly (for example Nextin on iOS/Apple TV). It terminates StellaVC locally and
// exposes a SOCKS5 listener on the LAN; Nextin imports a Clash YAML with a
// "type: socks5" node pointing at this host.
//
// This is an explicit bridge, not protocol emulation: StellaVC traffic still uses a
// hybrid post-quantum handshake up to this process.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"runtime"
	"syscall"

	"stellavc/internal/client"
)

const version = "1.0.0"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "stellavc-bridge:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("stellavc-bridge", flag.ContinueOnError)
	profilePath := fs.String("profile", "", "client profile (YAML)")
	listen := fs.String("listen", "0.0.0.0:1080", "SOCKS5 listen address (LAN clients)")
	httpAddr := fs.String("http", "", "optional HTTP proxy listen address")
	allowNonLoopback := fs.Bool("allow-lan", false, "required to bind a non-loopback address")
	debug := fs.Bool("debug", false, "debug logging")
	if len(args) == 1 && (args[0] == "version" || args[0] == "--version") {
		fmt.Printf("stellavc-bridge %s (%s/%s, %s)\n", version, runtime.GOOS, runtime.GOARCH, runtime.Version())
		return nil
	}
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
	prof.SocksListen = *listen
	prof.HTTPListen = *httpAddr
	if !isLoopbackAddr(*listen) && !*allowNonLoopback {
		return errors.New("refusing to bind a non-loopback SOCKS address without --allow-lan " +
			"(an unauthenticated proxy on the LAN is dangerous)")
	}
	lvl := slog.LevelInfo
	if *debug {
		lvl = slog.LevelDebug
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))
	c, err := client.New(prof, logger)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	logger.Warn("bridge mode: the SOCKS5 listener is unauthenticated; restrict it to a trusted LAN",
		"listen", prof.SocksListen, "policy", prof.Policy)
	addr, err := c.StartSOCKS(ctx, prof.SocksListen)
	if err != nil {
		return err
	}
	logger.Info("bridge ready", "socks", addr.String(), "server", prof.Server)
	if prof.HTTPListen != "" {
		if _, err := c.StartHTTP(ctx, prof.HTTPListen); err != nil {
			return err
		}
	}
	<-ctx.Done()
	return nil
}

func isLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
