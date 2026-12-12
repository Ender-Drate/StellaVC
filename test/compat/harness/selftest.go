package main

// Self-test of the compatibility plane using a real TLS 1.3 client inside the
// harness process. It proves, without mihomo, that:
//   - a TLS 1.3 client can complete a handshake under the configured policy;
//   - the Trojan request header is accepted and a TCP tunnel to the local HTTP
//     server works (HTTP 200 + expected body);
//   - the Trojan UDP ASSOCIATE framing relays a datagram to the local UDP echo
//     server and back.
//
// If mihomo is also available the same listeners are then used for the full
// client -> mihomo -> compat -> upstream test.

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

type selftestResult struct {
	OK     bool   `json:"ok"`
	Group  string `json:"group"`
	TCP    string `json:"tcp"`
	UDP    string `json:"udp"`
	Detail string `json:"detail,omitempty"`
}

// runSelfTest dials the compatibility listener with a real TLS client and
// exercises both Trojan commands.
func runSelfTest(compatAddr, httpAddr, udpAddr, password string) selftestResult {
	res := selftestResult{}
	group, err := selfTestTCP(compatAddr, httpAddr, password)
	if err != nil {
		res.Detail = err.Error()
		return res
	}
	res.Group = group
	res.TCP = "http 200 + stellavc-compat-ok"
	if udpAddr != "" {
		echo, err := selfTestUDP(compatAddr, udpAddr, password)
		if err != nil {
			res.Detail = err.Error()
			return res
		}
		res.UDP = echo
	}
	res.OK = true
	return res
}

func selfTestTCP(compatAddr, httpAddr, password string) (string, error) {
	conn, group, err := selfTestDial(compatAddr)
	if err != nil {
		return "", err
	}
	defer conn.Close()

	header, err := trojanRequestHeader(password, 0x01, httpAddr)
	if err != nil {
		return "", err
	}
	req := "GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
	if _, err := conn.Write(append(header, req...)); err != nil {
		return "", fmt.Errorf("write request: %w", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	resp, err := io.ReadAll(conn)
	if err != nil {
		return "", fmt.Errorf("read response: %w", err)
	}
	body := string(resp)
	if !strings.Contains(body, "200 OK") {
		return "", fmt.Errorf("self-test HTTP status not 200: %q", firstLine(body))
	}
	if !strings.Contains(body, "stellavc-compat-ok") {
		return "", fmt.Errorf("self-test HTTP body mismatch: %q", tail(body, 80))
	}
	return group, nil
}

func selfTestUDP(compatAddr, udpAddr, password string) (string, error) {
	conn, _, err := selfTestDial(compatAddr)
	if err != nil {
		return "", err
	}
	defer conn.Close()

	header, err := trojanRequestHeader(password, 0x03, udpAddr)
	if err != nil {
		return "", err
	}
	if _, err := conn.Write(header); err != nil {
		return "", fmt.Errorf("write udp request: %w", err)
	}
	payload := "selftest-udp-echo"
	frame, err := trojanUDPFrame(udpAddr, []byte(payload))
	if err != nil {
		return "", err
	}
	if _, err := conn.Write(frame); err != nil {
		return "", fmt.Errorf("write udp frame: %w", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(conn)
	_, got, err := readSelfTestUDPFrame(br)
	if err != nil {
		return "", fmt.Errorf("read udp frame: %w", err)
	}
	if string(got) != payload {
		return "", fmt.Errorf("udp echo = %q, want %q", got, payload)
	}
	return string(got), nil
}

// selfTestDial performs a TLS 1.3 handshake to the compatibility listener.
func selfTestDial(addr string) (*tls.Conn, string, error) {
	raw, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return nil, "", err
	}
	cfg := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, // the harness generates its own certificate
		ServerName:         "localhost",
	}
	conn := tls.Client(raw, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, "", fmt.Errorf("TLS handshake: %w", err)
	}
	return conn, conn.ConnectionState().CurveID.String(), nil
}

// trojanRequestHeader builds:
//
//	hex(SHA224(password)) CRLF CMD ATYP ADDR PORT CRLF
func trojanRequestHeader(password string, cmd byte, hostport string) ([]byte, error) {
	sum := sha256.Sum224([]byte(password))
	key := make([]byte, hex.EncodedLen(len(sum)))
	hex.Encode(key, sum[:])
	out := make([]byte, 0, len(key)+2+1+32+2)
	out = append(out, key...)
	out = append(out, '\r', '\n')
	out = append(out, cmd)
	addr, err := encodeTestAddr(hostport)
	if err != nil {
		return nil, err
	}
	out = append(out, addr...)
	out = append(out, '\r', '\n')
	return out, nil
}

// trojanUDPFrame builds ATYP ADDR PORT LENGTH(2) CRLF PAYLOAD.
func trojanUDPFrame(hostport string, payload []byte) ([]byte, error) {
	addr, err := encodeTestAddr(hostport)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(addr)+4+len(payload))
	out = append(out, addr...)
	out = binary.BigEndian.AppendUint16(out, uint16(len(payload)))
	out = append(out, '\r', '\n')
	out = append(out, payload...)
	return out, nil
}

// readSelfTestUDPFrame parses a Trojan UDP frame and returns target plus payload.
func readSelfTestUDPFrame(br *bufio.Reader) (string, []byte, error) {
	atyp, err := br.ReadByte()
	if err != nil {
		return "", nil, err
	}
	var host string
	switch atyp {
	case 1:
		var b [4]byte
		if _, err := io.ReadFull(br, b[:]); err != nil {
			return "", nil, err
		}
		host = net.IP(b[:]).String()
	case 4:
		var b [16]byte
		if _, err := io.ReadFull(br, b[:]); err != nil {
			return "", nil, err
		}
		host = net.IP(b[:]).String()
	case 3:
		n, err := br.ReadByte()
		if err != nil {
			return "", nil, err
		}
		b := make([]byte, int(n))
		if _, err := io.ReadFull(br, b); err != nil {
			return "", nil, err
		}
		host = string(b)
	default:
		return "", nil, fmt.Errorf("bad atyp %d", atyp)
	}
	var pb [2]byte
	if _, err := io.ReadFull(br, pb[:]); err != nil {
		return "", nil, err
	}
	port := binary.BigEndian.Uint16(pb[:])
	var lh [4]byte
	if _, err := io.ReadFull(br, lh[:]); err != nil {
		return "", nil, err
	}
	if lh[2] != '\r' || lh[3] != '\n' {
		return "", nil, fmt.Errorf("bad frame CRLF")
	}
	n := int(binary.BigEndian.Uint16(lh[:2]))
	payload := make([]byte, n)
	if _, err := io.ReadFull(br, payload); err != nil {
		return "", nil, err
	}
	return net.JoinHostPort(host, strconv.Itoa(int(port))), payload, nil
}

// encodeTestAddr encodes ATYP ADDR PORT for a host:port string.
func encodeTestAddr(hostport string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(hostport)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, err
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
		out = append(out, 3, byte(len(host)))
		out = append(out, host...)
	}
	return binary.BigEndian.AppendUint16(out, uint16(port)), nil
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func tail(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}
