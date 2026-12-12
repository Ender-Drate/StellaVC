package compat

import (
	"net"
	"testing"
	"time"
)

func TestFailureLimiterBlocksAfterLimit(t *testing.T) {
	now := time.Now()
	l := newFailureLimiter(time.Minute, 3, time.Minute)
	l.now = func() time.Time { return now }
	addr := &net.TCPAddr{IP: net.ParseIP("192.0.2.10"), Port: 1000}
	other := &net.TCPAddr{IP: net.ParseIP("192.0.2.11"), Port: 1000}

	for i := 0; i < 3; i++ {
		if !l.allow(addr) {
			t.Fatalf("blocked after %d failures, want %d", i, 3)
		}
		l.fail(addr)
	}
	if l.allow(addr) {
		t.Fatal("limiter did not block after reaching the failure limit")
	}
	if !l.allow(other) {
		t.Fatal("limiter blocked an unrelated IP")
	}

	// The block expires.
	now = now.Add(2 * time.Minute)
	if !l.allow(addr) {
		t.Fatal("limiter did not release the block after the cool-down")
	}
}

func TestFailureLimiterWindowExpiry(t *testing.T) {
	now := time.Now()
	l := newFailureLimiter(time.Minute, 2, time.Minute)
	l.now = func() time.Time { return now }
	addr := &net.TCPAddr{IP: net.ParseIP("2001:db8::1"), Port: 1000}

	l.fail(addr)
	now = now.Add(90 * time.Second) // window expired
	l.fail(addr)
	if !l.allow(addr) {
		t.Fatal("limiter counted failures across two separate windows")
	}
}

func TestFailureLimiterSuccessClears(t *testing.T) {
	l := newFailureLimiter(time.Minute, 2, time.Minute)
	addr := &net.TCPAddr{IP: net.ParseIP("192.0.2.20"), Port: 1000}
	l.fail(addr)
	l.fail(addr)
	if l.allow(addr) {
		t.Fatal("limiter did not block")
	}
	l.success(addr)
	if !l.allow(addr) {
		t.Fatal("successful authentication did not clear the failure state")
	}
}
