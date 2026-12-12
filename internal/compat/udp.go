package compat

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// udpResolver resolves domain-name UDP targets with a small per-association
// cache. The cache is scoped to one association so a DNS answer is not reused
// across unrelated sessions.
type udpResolver struct {
	mu    sync.Mutex
	cache map[string]*net.UDPAddr
}

func newUDPResolver() *udpResolver {
	return &udpResolver{cache: make(map[string]*net.UDPAddr)}
}

func (r *udpResolver) resolve(t target) (*net.UDPAddr, error) {
	switch t.atyp {
	case atypIPv4, atypIPv6:
		ip := net.ParseIP(t.host)
		if ip == nil {
			return nil, fmt.Errorf("compat: bad IP literal %q", t.host)
		}
		return &net.UDPAddr{IP: ip, Port: int(t.port)}, nil
	case atypDomain:
		r.mu.Lock()
		cached := r.cache[t.host]
		r.mu.Unlock()
		if cached != nil {
			return &net.UDPAddr{IP: cached.IP, Port: int(t.port)}, nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), resolveTimeout)
		defer cancel()
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, t.host)
		if err != nil {
			return nil, fmt.Errorf("compat: resolve %q: %w", t.host, err)
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("compat: resolve %q: no addresses", t.host)
		}
		addr := &net.UDPAddr{IP: ips[0].IP, Port: int(t.port)}
		r.mu.Lock()
		r.cache[t.host] = addr
		r.mu.Unlock()
		return addr, nil
	default:
		return nil, ErrBadATYP
	}
}

// targetFromUDPAddr encodes a received UDP source address as a SOCKS5-style
// target for the response frame.
func targetFromUDPAddr(a *net.UDPAddr) target {
	if v4 := a.IP.To4(); v4 != nil {
		return target{atyp: atypIPv4, host: net.IP(v4).String(), port: uint16(a.Port)}
	}
	return target{atyp: atypIPv6, host: a.IP.String(), port: uint16(a.Port)}
}

// handleUDP serves a Trojan UDP ASSOCIATE request.
//
// One association owns one local UDP socket. Client frames arrive on the TLS
// stream as
//
//	ATYP ADDR PORT LENGTH(2) CRLF PAYLOAD
//
// and are sent to their own destination; datagrams read back from the socket
// are wrapped in the same frame with the real source address. That is the
// original Trojan protocol framing (trojan-gfw docs, mihomo
// transport/trojan.WritePacket), which is what Nextin/mihomo speaks. It is not
// SOCKS5 UDP framing (RSV/FRAG): those bytes only exist on a local SOCKS5 hop,
// never on a Trojan TLS stream.
//
// The association is closed after IdleTimeout without traffic in either
// direction (read deadlines on both the TLS stream and the UDP socket enforce
// this).
func (s *Server) handleUDP(client *tls.Conn, br *bufio.Reader, remote net.Addr) {
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{})
	if err != nil {
		s.log.Info("compat: UDP association setup failed", "remote", remote.String(), "err", err)
		return
	}
	defer udpConn.Close()
	s.metrics.udpForwards.Add(1)
	resolver := newUDPResolver()

	ctx, cancel := context.WithCancel(context.Background())
	var closeOnce sync.Once
	shutdown := func() {
		closeOnce.Do(func() {
			cancel()
			_ = udpConn.Close()
			_ = client.Close()
		})
	}

	var wg sync.WaitGroup
	var bytesIn, bytesOut atomic.Uint64
	var pktsIn, pktsOut atomic.Uint64

	wg.Add(2)
	// client -> target
	go func() {
		defer wg.Done()
		defer shutdown()
		for {
			if ctx.Err() != nil {
				return
			}
			tgt, payload, err := readUDPFrame(br)
			if err != nil {
				if ctx.Err() == nil {
					s.log.Debug("compat: UDP association input closed", "remote", remote.String(), "err", err)
				}
				return
			}
			dst, err := resolver.resolve(tgt)
			if err != nil {
				s.log.Debug("compat: UDP target unresolved", "remote", remote.String(), "target", tgt.String(), "err", err)
				continue
			}
			n, err := udpConn.WriteToUDP(payload, dst)
			if err != nil {
				s.log.Debug("compat: UDP forward failed", "remote", remote.String(), "target", tgt.String(), "err", err)
				continue
			}
			pktsIn.Add(1)
			bytesIn.Add(uint64(n))
		}
	}()

	// target -> client
	go func() {
		defer wg.Done()
		defer shutdown()
		buf := make([]byte, maxClientUDPDatagram)
		for {
			if ctx.Err() != nil {
				return
			}
			_ = udpConn.SetReadDeadline(time.Now().Add(s.cfg.IdleTimeout))
			n, src, err := udpConn.ReadFromUDP(buf)
			if err != nil {
				if ctx.Err() == nil {
					s.log.Debug("compat: UDP association idle", "remote", remote.String())
				}
				return
			}
			frame := appendUDPFrame(make([]byte, 0, n+32), targetFromUDPAddr(src), buf[:n])
			_ = client.SetWriteDeadline(time.Now().Add(s.cfg.IdleTimeout))
			if _, err := client.Write(frame); err != nil {
				return
			}
			pktsOut.Add(1)
			bytesOut.Add(uint64(n))
		}
	}()

	wg.Wait()
	s.metrics.bytesIn.Add(bytesIn.Load())
	s.metrics.bytesOut.Add(bytesOut.Load())
	s.log.Debug("compat: UDP association closed",
		"remote", remote.String(),
		"pkts_in", pktsIn.Load(), "pkts_out", pktsOut.Load(),
		"bytes_in", bytesIn.Load(), "bytes_out", bytesOut.Load())
}
