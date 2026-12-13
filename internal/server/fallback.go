package server

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

// fallbackURL is the https endpoint clients use when the h3 (UDP) transport is
// unreachable. It points at the HTTP/1.1 CONNECT-over-TLS listener.
func (s *Server) fallbackURL() string {
	if s.cfg.FallbackPublicAddr != "" {
		return s.cfg.FallbackPublicAddr
	}
	host := s.cfg.ServerName
	_, port, err := net.SplitHostPort(s.cfg.FallbackListen)
	if err != nil {
		port = "443"
	}
	return "https://" + net.JoinHostPort(host, port)
}

// FallbackAddr returns the bound TCP address of the fallback listener.
func (s *Server) FallbackAddr() string { return s.fbAddr }

// startFallback starts the HTTP/1.1 CONNECT-over-TLS fallback listener. It
// looks like an ordinary HTTPS site (same certificate, ALPN http/1.1) and is
// used only when UDP is blocked.
func (s *Server) startFallback() error {
	ln, err := net.Listen("tcp", s.cfg.FallbackListen)
	if err != nil {
		return fmt.Errorf("server: listen fallback: %w", err)
	}
	tlsConf := s.tlsConf.Clone()
	tlsConf.NextProtos = []string{"http/1.1"}
	tlsConf.ClientAuth = tls.NoClientCert
	tlsConf.ClientCAs = nil
	tlsConf.VerifyConnection = nil
	tlsConf.VerifyPeerCertificate = nil
	srv := &http.Server{
		Handler:           s.fallbackHandler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	s.fbLn = ln
	s.fbAddr = ln.Addr().String()
	s.fallback = srv
	go func() {
		if err := srv.Serve(tls.NewListener(ln, tlsConf)); err != nil && !isClosedErr(err) && err != http.ErrServerClosed {
			s.log.Warn("fallback listener stopped", "err", err)
		}
	}()
	s.log.Info("h3 fallback (HTTPS CONNECT) listening", "addr", s.fbAddr)
	return nil
}

func (s *Server) fallbackHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.fbLimiter.allow(clientIP(r)) {
			w.Header().Set("Retry-After", "60")
			http.Error(w, "rate limited", http.StatusTooManyRequests)
			return
		}
		switch r.Method {
		case http.MethodConnect:
			s.fallbackConnect(w, r)
		case http.MethodGet, http.MethodHead:
			s.serveCover(w, r)
		default:
			w.Header().Set("Allow", "GET, HEAD, CONNECT")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		}
	})
}

func (s *Server) fallbackConnect(w http.ResponseWriter, r *http.Request) {
	dev, err := s.h3Authorize(r)
	if err != nil {
		w.Header().Set("WWW-Authenticate", `Bearer realm="proxy"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	target := r.Host
	if target == "" {
		target = r.URL.Host
	}
	if _, _, err := net.SplitHostPort(target); err != nil {
		http.Error(w, "bad target", http.StatusBadRequest)
		return
	}
	upstream, err := net.DialTimeout("tcp", target, 10*time.Second)
	if err != nil {
		http.Error(w, "bad gateway", http.StatusBadGateway)
		return
	}
	defer upstream.Close()
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	tunnel := s.registerH3Tunnel(dev.ID, dev.ExpiresAt, func() { _ = conn.Close() })
	defer s.unregisterH3Tunnel(dev.ID, tunnel)
	s.log.Debug("h3 fallback connect", "device", dev.ID, "target", target)
	if _, err := rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	if err := rw.Flush(); err != nil {
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(upstream, rw)
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	_, _ = io.Copy(conn, upstream)
	<-done
}

// serveCover serves the static cover site. With cover_dir set it serves files
// from that directory (index.html for "/", no directory listings, no path
// traversal); otherwise a small built-in page is returned for "/" only.
func (s *Server) serveCover(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if s.cfg.CoverDir != "" {
		rel := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		if rel == "" || rel == "." {
			rel = "index.html"
		}
		full := filepath.Join(s.cfg.CoverDir, filepath.FromSlash(rel))
		if relSafe, err := filepath.Rel(s.cfg.CoverDir, full); err != nil || strings.HasPrefix(relSafe, "..") {
			http.NotFound(w, r)
			return
		}
		info, err := os.Stat(full)
		if err != nil || info.IsDir() {
			http.NotFound(w, r)
			return
		}
		http.ServeFile(w, r, full)
		return
	}
	if r.URL.Path == "/" || r.URL.Path == "/index.html" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(h3CoverPage))
		}
		return
	}
	http.NotFound(w, r)
}

// CoverSiteHTML returns the cover-site index page: cover_dir/index.html when a
// cover directory is configured, otherwise the built-in page. The Trojan
// compatibility plane serves it to browser/active-probe requests so the
// listener looks like a normal HTTPS site.
func (s *Server) CoverSiteHTML() []byte {
	if s.cfg.CoverDir != "" {
		if b, err := os.ReadFile(filepath.Join(s.cfg.CoverDir, "index.html")); err == nil && len(b) > 0 {
			return b
		}
	}
	return []byte(h3CoverPage)
}