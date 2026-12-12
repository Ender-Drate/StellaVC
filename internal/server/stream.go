package server

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/quic-go/quic-go"

	"stellavc/internal/wire"
)

const relayBufSize = 32 * 1024

var relayBufPool = sync.Pool{New: func() any {
	b := make([]byte, relayBufSize)
	return &b
}}

func getBuf() *[]byte  { return relayBufPool.Get().(*[]byte) }
func putBuf(b *[]byte) { relayBufPool.Put(b) }

// handleStream serves one proxied connection carried by a QUIC stream.
func (s *Server) handleStream(ctx context.Context, sess *Session, stream *quic.Stream) {
	defer stream.Close()
	_ = stream.SetReadDeadline(time.Now().Add(15 * time.Second))
	br := bufio.NewReaderSize(stream, 4096)
	f, err := readFrame(br)
	if err != nil {
		return
	}
	if f.Type != wire.FrameOpen {
		s.log.Warn("expected OPEN frame", "type", f.Type, "session", sess.IDString())
		return
	}
	open, err := wire.DecodeOpen(f.Payload)
	if err != nil {
		s.replyOpen(stream, wire.StatusBadAddr, wire.Addr{Type: wire.AddrIPv4, Host: "0.0.0.0"})
		return
	}
	_ = stream.SetReadDeadline(time.Time{})
	switch open.Cmd {
	case wire.CmdConnect:
		s.proxyTCP(ctx, sess, stream, br, open.Addr)
	case wire.CmdConnectUDP:
		s.proxyUDPStream(ctx, sess, stream, br, open.Addr)
	default:
		s.replyOpen(stream, wire.StatusBadAddr, wire.Addr{Type: wire.AddrIPv4, Host: "0.0.0.0"})
	}
}

func (s *Server) replyOpen(stream *quic.Stream, status uint8, bound wire.Addr) {
	if bound.Host == "" {
		bound = wire.Addr{Type: wire.AddrIPv4, Host: "0.0.0.0"}
	}
	rep := wire.OpenReply{Status: status, Addr: bound}
	b, err := rep.Encode()
	if err != nil {
		return
	}
	_ = stream.SetWriteDeadline(time.Now().Add(10 * time.Second))
	_, _ = stream.Write(b)
	_ = stream.SetWriteDeadline(time.Time{})
}

func addrFromNet(a net.Addr) wire.Addr {
	switch t := a.(type) {
	case *net.TCPAddr:
		wa, err := wire.NewAddr(t.IP.String(), uint16(t.Port))
		if err == nil {
			return wa
		}
	case *net.UDPAddr:
		wa, err := wire.NewAddr(t.IP.String(), uint16(t.Port))
		if err == nil {
			return wa
		}
	}
	return wire.Addr{Type: wire.AddrIPv4, Host: "0.0.0.0"}
}

// proxyTCP relays a TCP connection between the client and the destination.
func (s *Server) proxyTCP(ctx context.Context, sess *Session, stream *quic.Stream, br *bufio.Reader, target wire.Addr) {
	dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	d := net.Dialer{KeepAlive: 30 * time.Second}
	conn, err := d.DialContext(dctx, "tcp", target.String())
	if err != nil {
		s.log.Debug("dial failed", "target", target.String(), "err", err)
		s.replyOpen(stream, wire.StatusDialErr, wire.Addr{})
		return
	}
	defer conn.Close()
	s.replyOpen(stream, wire.StatusOK, addrFromNet(conn.LocalAddr()))

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		buf := getBuf()
		defer putBuf(buf)
		n, err := io.CopyBuffer(conn, br, *buf)
		sess.BytesIn.Add(uint64(n))
		s.metrics.BytesIn.Add(uint64(n))
		if err != nil && !errors.Is(err, io.EOF) {
			// Propagate an abort so the peer does not wait for data.
			stream.CancelRead(quic.StreamErrorCode(1))
		}
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		buf := getBuf()
		defer putBuf(buf)
		n, err := io.CopyBuffer(stream, conn, *buf)
		sess.BytesOut.Add(uint64(n))
		s.metrics.BytesOut.Add(uint64(n))
		_ = err
		_ = stream.Close()
	}()
	wg.Wait()
}

// proxyUDPStream relays UDP over a reliable stream when QUIC DATAGRAM is not
// negotiated. Frames are u16 length prefixed.
func (s *Server) proxyUDPStream(ctx context.Context, sess *Session, stream *quic.Stream, br *bufio.Reader, target wire.Addr) {
	raddr, err := net.ResolveUDPAddr("udp", target.String())
	if err != nil {
		s.replyOpen(stream, wire.StatusBadAddr, wire.Addr{})
		return
	}
	conn, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		s.replyOpen(stream, wire.StatusDialErr, wire.Addr{})
		return
	}
	defer conn.Close()
	s.replyOpen(stream, wire.StatusOK, addrFromNet(conn.LocalAddr()))

	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 65535)
		for {
			n, err := conn.Read(buf)
			if err != nil {
				return
			}
			if err := writeUDPFrame(stream, buf[:n]); err != nil {
				return
			}
			sess.BytesOut.Add(uint64(n))
			s.metrics.BytesOut.Add(uint64(n))
		}
	}()
	buf := make([]byte, 65535)
	for {
		n, err := readUDPFrame(br, buf)
		if err != nil {
			break
		}
		if _, err := conn.Write(buf[:n]); err != nil {
			break
		}
		sess.BytesIn.Add(uint64(n))
		s.metrics.BytesIn.Add(uint64(n))
	}
	conn.Close()
	<-done
}

func readUDPFrame(r io.Reader, buf []byte) (int, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, err
	}
	n := int(binary.BigEndian.Uint16(hdr[:]))
	if n > len(buf) {
		return 0, fmt.Errorf("server: udp frame too large")
	}
	if _, err := io.ReadFull(r, buf[:n]); err != nil {
		return 0, err
	}
	return n, nil
}

func writeUDPFrame(w io.Writer, p []byte) error {
	if len(p) > 65535 {
		return fmt.Errorf("server: udp payload too large")
	}
	var hdr [2]byte
	binary.BigEndian.PutUint16(hdr[:], uint16(len(p)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(p)
	return err
}
