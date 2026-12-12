package compat

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net"
	"sync"
	"sync/atomic"
)

// handleTCP serves a Trojan CONNECT request: dial the target, then relay bytes
// in both directions with half-close so EOF propagates per direction.
func (s *Server) handleTCP(client *tls.Conn, br *bufio.Reader, tgt target, remote net.Addr) {
	ctx, cancel := context.WithTimeout(context.Background(), dialTimeout)
	dialer := net.Dialer{Timeout: dialTimeout}
	upstream, err := dialer.DialContext(ctx, "tcp", tgt.String())
	cancel()
	if err != nil {
		// Trojan has no error reply message; closing the TLS connection is the
		// only signal. Log the target and error, never the request header.
		s.log.Info("compat: upstream TCP dial failed", "remote", remote.String(), "target", tgt.String(), "err", err)
		return
	}
	defer upstream.Close()
	s.metrics.tcpForwards.Add(1)

	var wg sync.WaitGroup
	var bytesIn, bytesOut atomic.Uint64
	wg.Add(2)
	// client -> target
	go func() {
		defer wg.Done()
		n, _ := io.Copy(
			&deadlineWriter{w: upstream, c: upstream, d: s.cfg.IdleTimeout},
			&deadlineReader{r: br, c: client, d: s.cfg.IdleTimeout},
		)
		bytesIn.Store(uint64(n))
		closeWrite(upstream)
	}()
	// target -> client
	go func() {
		defer wg.Done()
		n, _ := io.Copy(
			&deadlineWriter{w: client, c: client, d: s.cfg.IdleTimeout},
			&deadlineReader{r: upstream, c: upstream, d: s.cfg.IdleTimeout},
		)
		bytesOut.Store(uint64(n))
		closeWrite(client)
	}()
	wg.Wait()

	s.metrics.bytesIn.Add(bytesIn.Load())
	s.metrics.bytesOut.Add(bytesOut.Load())
	s.log.Debug("compat: TCP session closed",
		"remote", remote.String(), "target", tgt.String(),
		"bytes_in", bytesIn.Load(), "bytes_out", bytesOut.Load())
}
