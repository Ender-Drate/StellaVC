// Command compat-probe drives a SOCKS5 inbound (mihomo's mixed port) to prove
// that the whole path client -> mihomo/Nextin kernel -> StellaVC Trojan
// compatibility plane -> upstream works.
//
// It performs:
//   - an HTTP/1.1 GET through SOCKS5 CONNECT and checks the status/body;
//   - optionally a UDP echo through SOCKS5 UDP ASSOCIATE, which mihomo carries
//     over Trojan UDP ASSOCIATE to the compatibility plane.
//
// It prints a JSON result and exits non-zero on any mismatch.
package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

type result struct {
	Socks      string `json:"socks"`
	URL        string `json:"url"`
	HTTPStatus int    `json:"http_status"`
	HTTPBody   string `json:"http_body"`
	UDPTarget  string `json:"udp_target,omitempty"`
	UDPEcho    string `json:"udp_echo,omitempty"`
	OK         bool   `json:"ok"`
	Error      string `json:"error,omitempty"`
}

func main() {
	socksAddr := flag.String("socks", "", "SOCKS5 inbound address (mihomo mixed-port), host:port")
	url := flag.String("url", "", "HTTP URL to fetch through the proxy")
	expect := flag.String("expect", "stellavc-compat-ok", "substring that the HTTP body must contain")
	udpTarget := flag.String("udp-target", "", "optional UDP echo target (host:port) to probe through SOCKS5 UDP ASSOCIATE")
	timeout := flag.Duration("timeout", 30*time.Second, "overall timeout")
	flag.Parse()

	if *socksAddr == "" || *url == "" {
		fmt.Fprintln(os.Stderr, "compat-probe: -socks and -url are required")
		os.Exit(2)
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	res := result{Socks: *socksAddr, URL: *url, UDPTarget: *udpTarget}
	run := func() error {
		if err := probeHTTP(ctx, *socksAddr, *url, *expect, &res); err != nil {
			return fmt.Errorf("http probe: %w", err)
		}
		if *udpTarget != "" {
			echo, err := probeUDP(ctx, *socksAddr, *udpTarget)
			if err != nil {
				return fmt.Errorf("udp probe: %w", err)
			}
			res.UDPEcho = echo
		}
		return nil
	}

	if err := run(); err != nil {
		res.OK = false
		res.Error = err.Error()
		emit(res)
		os.Exit(1)
	}
	res.OK = true
	emit(res)
}

func emit(res result) {
	b, _ := json.MarshalIndent(res, "", "  ")
	fmt.Printf("%s\n", b)
}

func probeHTTP(ctx context.Context, socksAddr, url, expect string, res *result) error {
	dialer := &socks5Dialer{socksAddr: socksAddr}
	transport := &http.Transport{
		Proxy:             nil, // never use environment proxies
		DialContext:       dialer.DialContext,
		DisableKeepAlives: true,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 20 * time.Second}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return err
	}
	res.HTTPStatus = resp.StatusCode
	res.HTTPBody = string(body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d, want 200", resp.StatusCode)
	}
	if !strings.Contains(string(body), expect) {
		return fmt.Errorf("body %q does not contain %q", string(body), expect)
	}
	return nil
}

// socks5Dialer dials through a SOCKS5 server with no authentication.
type socks5Dialer struct {
	socksAddr string
}

func (d *socks5Dialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if network != "tcp" {
		return nil, fmt.Errorf("socks5Dialer: unsupported network %q", network)
	}
	return socks5Connect(ctx, d.socksAddr, addr)
}

// socks5Connect performs a SOCKS5 CONNECT to target through socksAddr.
func socks5Connect(ctx context.Context, socksAddr, target string) (net.Conn, error) {
	conn, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", socksAddr)
	if err != nil {
		return nil, fmt.Errorf("dial socks5 %s: %w", socksAddr, err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	fail := func(err error) (net.Conn, error) {
		_ = conn.Close()
		return nil, err
	}

	if _, err := conn.Write([]byte{5, 1, 0}); err != nil {
		return fail(err)
	}
	var method [2]byte
	if _, err := io.ReadFull(conn, method[:]); err != nil {
		return fail(fmt.Errorf("read method: %w", err))
	}
	if method[0] != 5 || method[1] != 0 {
		return fail(fmt.Errorf("socks5 server requires unsupported auth: %v", method))
	}

	addrBytes, err := encodeSocksAddr(target)
	if err != nil {
		return fail(err)
	}
	req := append([]byte{5, 1, 0}, addrBytes...)
	if _, err := conn.Write(req); err != nil {
		return fail(err)
	}
	rep, err := readSocksReply(conn)
	if err != nil {
		return fail(err)
	}
	if rep != 0 {
		return fail(fmt.Errorf("socks5 CONNECT rejected with reply %d", rep))
	}
	return conn, nil
}

// ReadSocksReply reads VER REP RSV ATYP ADDR PORT and returns REP.
func readSocksReply(conn net.Conn) (byte, error) {
	var head [4]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return 0, fmt.Errorf("read reply: %w", err)
	}
	if head[0] != 5 {
		return 0, fmt.Errorf("socks5 reply version %d", head[0])
	}
	if _, err := readSocksAddrBody(conn, head[3]); err != nil {
		return 0, err
	}
	return head[1], nil
}

// readSocksAddrBody reads ADDR+PORT given its ATYP.
func readSocksAddrBody(conn net.Conn, atyp byte) (string, error) {
	var host string
	switch atyp {
	case 1:
		var b [4]byte
		if _, err := io.ReadFull(conn, b[:]); err != nil {
			return "", err
		}
		host = net.IP(b[:]).String()
	case 4:
		var b [16]byte
		if _, err := io.ReadFull(conn, b[:]); err != nil {
			return "", err
		}
		host = net.IP(b[:]).String()
	case 3:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return "", err
		}
		b := make([]byte, int(l[0]))
		if _, err := io.ReadFull(conn, b); err != nil {
			return "", err
		}
		host = string(b)
	default:
		return "", fmt.Errorf("socks5 reply bad ATYP %d", atyp)
	}
	var port [2]byte
	if _, err := io.ReadFull(conn, port[:]); err != nil {
		return "", err
	}
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(port[:])))), nil
}

// encodeSocksAddr encodes ADDR+PORT (without VER/CMD) for target.
func encodeSocksAddr(target string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, fmt.Errorf("bad target %q: %w", target, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 0 || port > 65535 {
		return nil, fmt.Errorf("bad port in %q", target)
	}
	out := make([]byte, 0, 1+255+2)
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			out = append(out, 1)
			out = append(out, v4...)
		} else {
			out = append(out, 4)
			out = append(out, ip.To16()...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, fmt.Errorf("bad domain %q", host)
		}
		out = append(out, 3, byte(len(host)))
		out = append(out, host...)
	}
	return binary.BigEndian.AppendUint16(out, uint16(port)), nil
}

// probeUDP exercises SOCKS5 UDP ASSOCIATE and a UDP echo through it.
func probeUDP(ctx context.Context, socksAddr, target string) (string, error) {
	local, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return "", fmt.Errorf("bind local udp: %w", err)
	}
	defer local.Close()

	control, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", socksAddr)
	if err != nil {
		return "", fmt.Errorf("dial socks5 %s: %w", socksAddr, err)
	}
	defer control.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = control.SetDeadline(deadline)
		_ = local.SetDeadline(deadline)
	}

	// SOCKS5 greeting without authentication.
	if _, err := control.Write([]byte{5, 1, 0}); err != nil {
		return "", err
	}
	var method [2]byte
	if _, err := io.ReadFull(control, method[:]); err != nil {
		return "", err
	}
	if method[0] != 5 || method[1] != 0 {
		return "", fmt.Errorf("socks5 server requires unsupported auth: %v", method)
	}

	// UDP ASSOCIATE with the address of our local UDP socket.
	localAddr := local.LocalAddr().String()
	addrBytes, err := encodeSocksAddr(localAddr)
	if err != nil {
		return "", err
	}
	req := append([]byte{5, 3, 0}, addrBytes...)
	if _, err := control.Write(req); err != nil {
		return "", err
	}
	var head [4]byte
	if _, err := io.ReadFull(control, head[:]); err != nil {
		return "", fmt.Errorf("read associate reply: %w", err)
	}
	if head[0] != 5 || head[1] != 0 {
		return "", fmt.Errorf("socks5 UDP ASSOCIATE rejected: %v", head)
	}
	relay, err := readSocksAddrBody(control, head[3])
	if err != nil {
		return "", err
	}
	relayHost, relayPort, err := net.SplitHostPort(relay)
	if err != nil {
		return "", err
	}
	if ip := net.ParseIP(relayHost); ip == nil || ip.IsUnspecified() || relayPort == "0" {
		// mihomo replies with the TCP local address, so this is only a
		// fallback for servers that reply 0.0.0.0:0.
		host, port, err := net.SplitHostPort(socksAddr)
		if err != nil {
			return "", err
		}
		relay = net.JoinHostPort(host, port)
	}
	relayUDP, err := net.ResolveUDPAddr("udp", relay)
	if err != nil {
		return "", err
	}

	// Classic SOCKS5 UDP frame: RSV(2) FRAG(1) ADDR PORT DATA.
	dstBytes, err := encodeSocksAddr(target)
	if err != nil {
		return "", err
	}
	payload := []byte("stellavc-udp-echo-probe")
	frame := make([]byte, 0, 3+len(dstBytes)+len(payload))
	frame = append(frame, 0, 0, 0)
	frame = append(frame, dstBytes...)
	frame = append(frame, payload...)
	if _, err := local.WriteToUDP(frame, relayUDP); err != nil {
		return "", fmt.Errorf("send udp: %w", err)
	}

	buf := make([]byte, 65535)
	for {
		n, from, err := local.ReadFromUDP(buf)
		if err != nil {
			return "", fmt.Errorf("read udp echo: %w", err)
		}
		_ = from
		if n < 3 {
			return "", errors.New("short socks5 udp response")
		}
		rsv := binary.BigEndian.Uint16(buf[:2])
		if rsv != 0 || buf[2] != 0 {
			return "", fmt.Errorf("unexpected socks5 udp header: rsv=%d frag=%d", rsv, buf[2])
		}
		body := buf[3:n]
		if len(body) < 1 {
			return "", errors.New("short socks5 udp address")
		}
		// Skip ADDR+PORT then compare payload.
		addrLen, err := socksAddrWireLen(body)
		if err != nil {
			return "", err
		}
		if len(body) < addrLen {
			return "", errors.New("truncated socks5 udp address")
		}
		got := string(body[addrLen:])
		if got != string(payload) {
			return "", fmt.Errorf("udp echo %q, want %q", got, payload)
		}
		return got, nil
	}
}

// socksAddrWireLen returns the wire length of ATYP ADDR PORT stored in b.
func socksAddrWireLen(b []byte) (int, error) {
	switch b[0] {
	case 1:
		return 1 + 4 + 2, nil
	case 4:
		return 1 + 16 + 2, nil
	case 3:
		if len(b) < 2 {
			return 0, errors.New("short domain address")
		}
		return 1 + 1 + int(b[1]) + 2, nil
	default:
		return 0, fmt.Errorf("bad socks5 address type %d", b[0])
	}
}
