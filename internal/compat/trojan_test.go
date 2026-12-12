package compat

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"testing"
)

const testPassword = "correct horse battery staple"

// buildRequest assembles a complete Trojan request header:
// hex(SHA224(password)) CRLF CMD ATYP ADDR PORT CRLF.
func buildRequest(password string, cmd byte, host string, port int) []byte {
	key := trojanKey(password)
	b := make([]byte, 0, 128)
	b = append(b, key[:]...)
	b = append(b, crlf...)
	b = append(b, cmd)
	b = appendTarget(b, targetForHostPort(host, port))
	b = append(b, crlf...)
	return b
}

// targetForHostPort builds a target from a literal address or domain.
func targetForHostPort(host string, port int) target {
	if ip := net.ParseIP(host); ip != nil {
		if ip.To4() != nil {
			return target{atyp: atypIPv4, host: ip.String(), port: uint16(port)}
		}
		return target{atyp: atypIPv6, host: ip.String(), port: uint16(port)}
	}
	return target{atyp: atypDomain, host: host, port: uint16(port)}
}

func parseRequestBytes(t *testing.T, b []byte, password string) (byte, target, error) {
	t.Helper()
	return readRequest(bufio.NewReader(bytes.NewReader(b)), trojanKey(password))
}

func TestReadRequestValid(t *testing.T) {
	cases := []struct {
		name string
		cmd  byte
		host string
		port int
		atyp byte
	}{
		{"tcp-ipv4", cmdConnect, "192.0.2.10", 443, atypIPv4},
		{"tcp-ipv6", cmdConnect, "2001:db8::1", 8443, atypIPv6},
		{"tcp-domain", cmdConnect, "example.com", 80, atypDomain},
		{"udp-ipv4", cmdUDPAssociate, "127.0.0.1", 53, atypIPv4},
		{"udp-domain", cmdUDPAssociate, "dns.example", 5353, atypDomain},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := buildRequest(testPassword, tc.cmd, tc.host, tc.port)
			// Append a payload to prove the parser leaves the stream after the
			// request header intact.
			raw = append(raw, []byte("PAYLOAD")...)
			br := bufio.NewReader(bytes.NewReader(raw))
			cmd, tgt, err := readRequest(br, trojanKey(testPassword))
			if err != nil {
				t.Fatalf("readRequest: %v", err)
			}
			if cmd != tc.cmd {
				t.Fatalf("cmd = %d, want %d", cmd, tc.cmd)
			}
			if tgt.atyp != tc.atyp {
				t.Fatalf("atyp = %d, want %d", tgt.atyp, tc.atyp)
			}
			if tgt.host != tc.host {
				t.Fatalf("host = %q, want %q", tgt.host, tc.host)
			}
			if int(tgt.port) != tc.port {
				t.Fatalf("port = %d, want %d", tgt.port, tc.port)
			}
			if tgt.String() != net.JoinHostPort(tc.host, itoa(tc.port)) {
				t.Fatalf("target string = %q", tgt.String())
			}
			rest := make([]byte, 7)
			if _, err := br.Read(rest); err != nil || string(rest) != "PAYLOAD" {
				t.Fatalf("payload not preserved: %q err=%v", rest, err)
			}
		})
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

func TestReadRequestWrongPassword(t *testing.T) {
	raw := buildRequest("wrong password", cmdConnect, "example.com", 443)
	_, _, err := parseRequestBytes(t, raw, testPassword)
	if !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("err = %v, want ErrAuthFailed", err)
	}
}

func TestReadRequestUppercaseHexRejected(t *testing.T) {
	raw := buildRequest(testPassword, cmdConnect, "example.com", 443)
	for i := 0; i < keyLength; i++ {
		if raw[i] >= 'a' && raw[i] <= 'f' {
			raw[i] -= 'a' - 'A'
		}
	}
	if _, _, err := parseRequestBytes(t, raw, testPassword); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("uppercase digest accepted or wrong error: %v", err)
	}
}

func TestReadRequestShortDigestRejected(t *testing.T) {
	raw := buildRequest(testPassword, cmdConnect, "example.com", 443)
	// Drop three digest bytes: the line is still a valid CRLF line but not
	// the expected digest.
	raw = append(raw[:keyLength-3], raw[keyLength:]...)
	if _, _, err := parseRequestBytes(t, raw, testPassword); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("short digest: err = %v, want ErrAuthFailed", err)
	}
}

func TestReadRequestTooLong(t *testing.T) {
	raw := bytes.Repeat([]byte("a"), maxGreetingLine+10)
	raw = append(raw, crlf...)
	_, _, err := parseRequestBytes(t, raw, testPassword)
	if !errors.Is(err, ErrHeaderTooLong) {
		t.Fatalf("err = %v, want ErrHeaderTooLong", err)
	}
}

func TestReadRequestMissingCRLF(t *testing.T) {
	key := trojanKey(testPassword)
	cases := []struct {
		name string
		raw  []byte
	}{
		{"bare-lf", append(append([]byte{}, key[:]...), '\n')},
		{"no-terminator", append([]byte{}, key[:]...)},
		{"crlf-only", append(append([]byte{}, key[:]...), crlf...)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := parseRequestBytes(t, tc.raw, testPassword); err == nil {
				t.Fatalf("expected an error for %s", tc.name)
			} else if errors.Is(err, ErrAuthFailed) {
				t.Fatalf("malformed header reported as auth failure: %v", err)
			}
		})
	}
}

func TestReadRequestBadATYP(t *testing.T) {
	key := trojanKey(testPassword)
	raw := append([]byte{}, key[:]...)
	raw = append(raw, crlf...)
	raw = append(raw, cmdConnect, 0x05, 1, 2, 3, 4, 0, 80)
	_, _, err := parseRequestBytes(t, raw, testPassword)
	if !errors.Is(err, ErrBadATYP) {
		t.Fatalf("err = %v, want ErrBadATYP", err)
	}
}

func TestReadRequestTruncated(t *testing.T) {
	key := trojanKey(testPassword)
	prefix := append([]byte{}, key[:]...)
	prefix = append(prefix, crlf...)
	prefix = append(prefix, cmdConnect, atypIPv4, 192, 0, 2)
	if _, _, err := parseRequestBytes(t, prefix, testPassword); err == nil {
		t.Fatal("expected an error for a truncated IPv4 address")
	}

	// Missing the final request CRLF.
	full := buildRequest(testPassword, cmdConnect, "192.0.2.1", 443)
	if _, _, err := parseRequestBytes(t, full[:len(full)-2], testPassword); err == nil {
		t.Fatal("expected an error for a missing trailing CRLF")
	}

	// Zero port.
	fullZeroPort := buildRequest(testPassword, cmdConnect, "192.0.2.1", 443)
	binary.BigEndian.PutUint16(fullZeroPort[len(fullZeroPort)-4:], 0)
	if _, _, err := parseRequestBytes(t, fullZeroPort, testPassword); err == nil {
		t.Fatal("expected an error for a zero target port")
	}
}

func TestTrojanKeyFormat(t *testing.T) {
	key := trojanKey("password")
	if len(key) != keyLength {
		t.Fatalf("key length = %d", len(key))
	}
	if strings.ToLower(string(key[:])) != string(key[:]) {
		t.Fatalf("key is not lowercase hex: %q", key)
	}
}

func TestUDPFrameRoundTrip(t *testing.T) {
	tgt := targetForHostPort("192.0.2.7", 53)
	payload := []byte("query-bytes")
	frame := appendUDPFrame(nil, tgt, payload)
	gotTarget, gotPayload, err := readUDPFrame(bufio.NewReader(bytes.NewReader(frame)))
	if err != nil {
		t.Fatalf("readUDPFrame: %v", err)
	}
	if gotTarget != tgt {
		t.Fatalf("target = %+v, want %+v", gotTarget, tgt)
	}
	if !bytes.Equal(gotPayload, payload) {
		t.Fatalf("payload = %q, want %q", gotPayload, payload)
	}
}

func TestUDPFrameRejectsBadLength(t *testing.T) {
	tgt := targetForHostPort("192.0.2.7", 53)
	b := appendTarget(nil, tgt)
	b = binary.BigEndian.AppendUint16(b, maxUDPPacket+1)
	b = append(b, crlf...)
	if _, _, err := readUDPFrame(bufio.NewReader(bytes.NewReader(b))); !errors.Is(err, ErrHeaderTooLong) {
		t.Fatalf("err = %v, want ErrHeaderTooLong", err)
	}

	// Wrong CRLF separator.
	b = appendTarget(nil, tgt)
	b = binary.BigEndian.AppendUint16(b, 1)
	b = append(b, 'X', 'Y', 'z')
	if _, _, err := readUDPFrame(bufio.NewReader(bytes.NewReader(b))); !errors.Is(err, ErrMalformedHeader) {
		t.Fatalf("err = %v, want ErrMalformedHeader", err)
	}
}
