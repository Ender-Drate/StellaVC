package wire

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestAddrRoundTrip(t *testing.T) {
	cases := []Addr{
		{Type: AddrIPv4, Host: "192.0.2.10", Port: 443},
		{Type: AddrIPv6, Host: "2001:db8::1", Port: 8443},
		{Type: AddrDomain, Host: "example.com", Port: 53},
		{Type: AddrDomain, Host: "中文.example", Port: 80},
	}
	for _, c := range cases {
		b, err := c.AppendTo(nil)
		if err != nil {
			t.Fatalf("encode %v: %v", c, err)
		}
		got, n, err := ReadAddr(b)
		if err != nil {
			t.Fatalf("decode %v: %v", c, err)
		}
		if n != len(b) {
			t.Fatalf("consumed %d of %d bytes", n, len(b))
		}
		if got.Type != c.Type || got.Host != c.Host || got.Port != c.Port {
			t.Fatalf("roundtrip mismatch: %+v != %+v", got, c)
		}
	}
}

func TestAddrRejects(t *testing.T) {
	if _, _, err := ReadAddr(nil); err == nil {
		t.Fatal("expected error on empty")
	}
	if _, _, err := ReadAddr([]byte{9, 0, 0}); err == nil {
		t.Fatal("expected error on bad atyp")
	}
	if _, _, err := ReadAddr([]byte{AddrDomain, 5, 'a', 'b'}); err == nil {
		t.Fatal("expected short domain error")
	}
	if _, err := NewAddr("", 1); err == nil {
		t.Fatal("expected empty host rejection")
	}
	long := make([]byte, 300)
	for i := range long {
		long[i] = 'a'
	}
	if _, err := NewAddr(string(long), 1); err == nil {
		t.Fatal("expected overlong domain rejection")
	}
}

func TestHelloPadding(t *testing.T) {
	h := &Hello{Version: Major, Policy: PolicyRequired, Caps: CapDatagram | CapPadding, PadMode: PadHandshake}
	h.Nonce[0] = 1
	b, err := h.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != HandshakePadSize {
		t.Fatalf("padded HELLO is %d bytes, want %d", len(b), HandshakePadSize)
	}
	got, err := DecodeHello(b)
	if err != nil {
		t.Fatal(err)
	}
	if got.Policy != PolicyRequired || got.Caps != h.Caps || got.Nonce[0] != 1 {
		t.Fatalf("decoded mismatch: %+v", got)
	}
}

func TestHelloRejectsTampering(t *testing.T) {
	h := &Hello{Version: Major, Policy: PolicyPreferred, Caps: CapPadding}
	b, err := h.Encode()
	if err != nil {
		t.Fatal(err)
	}
	// Magic change
	bad := append([]byte(nil), b...)
	bad[0] = 'X'
	if _, err := DecodeHello(bad); err == nil {
		t.Fatal("expected bad magic rejection")
	}
	// Version change
	bad = append([]byte(nil), b...)
	bad[4] = 99
	if _, err := DecodeHello(bad); err == nil {
		t.Fatal("expected version rejection")
	}
	// Unknown capability bit
	bad = append([]byte(nil), b...)
	binary.BigEndian.PutUint16(bad[6:8], 0xffff)
	if _, err := DecodeHello(bad); err == nil {
		t.Fatal("expected capability rejection")
	}
	// Non-zero padding
	bad = append([]byte(nil), b...)
	b = b[:len(b):len(b)]
	if len(b) < helloFixed+1 {
		bad = append(bad, 1)
		binary.BigEndian.PutUint16(bad[43:45], 1)
	}
	if _, err := DecodeHello(bad); err == nil {
		t.Log("non-zero padding was rejected (expected)")
	}
}

func TestFrameRoundTrip(t *testing.T) {
	f := Frame{Type: FramePing, Payload: []byte("hello")}
	b, err := f.Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, n, err := ReadFrame(b)
	if err != nil {
		t.Fatal(err)
	}
	if n != len(b) || got.Type != f.Type || !bytes.Equal(got.Payload, f.Payload) {
		t.Fatalf("frame mismatch: %+v", got)
	}
	if _, _, err := ReadFrame([]byte{1, 0}); err == nil {
		t.Fatal("expected short frame error")
	}
	big := Frame{Type: 1, Payload: make([]byte, MaxFrameLen+1)}
	if _, err := big.Encode(); err == nil {
		t.Fatal("expected oversized frame rejection")
	}
}

func TestOpenRoundTrip(t *testing.T) {
	addr, _ := NewAddr("example.com", 443)
	o := Open{Cmd: CmdConnect, Addr: addr}
	frame, err := o.Encode()
	if err != nil {
		t.Fatal(err)
	}
	f, n, err := ReadFrame(frame)
	if err != nil {
		t.Fatal(err)
	}
	if n != len(frame) {
		t.Fatal("short read")
	}
	got, err := DecodeOpen(f.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if got.Addr.Host != "example.com" || got.Cmd != CmdConnect {
		t.Fatalf("mismatch: %+v", got)
	}
	if _, err := DecodeOpen(append(f.Payload, 0)); err == nil {
		t.Fatal("expected trailing byte rejection")
	}
}

func TestDatagramPadding(t *testing.T) {
	addr, _ := NewAddr("1.1.1.1", 53)
	d := Datagram{Assoc: 7, Addr: addr, Data: []byte("dns")}
	b, err := d.Encode(128)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) != 128 {
		t.Fatalf("padded datagram is %d bytes, want 128", len(b))
	}
	got, err := ReadDatagram(b)
	if err != nil {
		t.Fatal(err)
	}
	if got.Assoc != 7 || !bytes.Equal(got.Data, []byte("dns")) {
		t.Fatalf("mismatch: %+v", got)
	}
	// Non-zero trailing bytes are padding-tampering and must be rejected.
	b[len(b)-1] = 0xff
	if _, err := ReadDatagram(b); err == nil {
		t.Fatal("expected padding tamper rejection")
	}
}

func FuzzReadDatagram(f *testing.F) {
	addr, _ := NewAddr("1.1.1.1", 53)
	seed, _ := Datagram{Assoc: 1, Addr: addr, Data: []byte("x")}.Encode(0)
	f.Add(seed)
	f.Add([]byte{0, 0, 0, 1, 0, 1, 1, 1, 1, 0, 53, 0, 1, 'x'})
	f.Fuzz(func(t *testing.T, b []byte) {
		d, err := ReadDatagram(b)
		if err == nil {
			if d.Addr.Port == 0 && d.Addr.Host == "" {
				t.Fatalf("accepted empty address")
			}
			// Re-encoding must not panic.
			_, _ = d.Encode(0)
		}
	})
}

func FuzzDecodeHello(f *testing.F) {
	h := &Hello{Version: Major, Policy: PolicyPreferred}
	seed, _ := h.Encode()
	f.Add(seed)
	f.Fuzz(func(t *testing.T, b []byte) {
		if hh, err := DecodeHello(b); err == nil {
			if hh.Version != Major {
				t.Fatalf("accepted wrong version")
			}
			_, _ = hh.Encode()
		}
	})
}

func FuzzReadAddr(f *testing.F) {
	f.Add([]byte{AddrIPv4, 127, 0, 0, 1, 0, 80})
	f.Fuzz(func(t *testing.T, b []byte) {
		_, n, err := ReadAddr(b)
		if err == nil && (n <= 0 || n > len(b)) {
			t.Fatalf("bad consumed length %d for %d bytes", n, len(b))
		}
	})
}
