package compat

import (
	"net"
	"sync"
	"time"
)

// failureLimiter throttles repeated authentication failures per client IP.
//
// Trojan is password-only: without a limiter an attacker can hammer the
// credential digest offline-style over the wire (the digest is compared online,
// but guesses are cheap for the server's CPU and detectable only by volume).
// The limiter keeps a rolling window of failures per IP and refuses new
// connections from an IP that exceeded the limit for a cool-down period.
//
// It is intentionally small and self-cleaning: entries are pruned whenever the
// map is swept, and the sweep runs at most once per window.
type failureLimiter struct {
	window time.Duration
	limit  int
	block  time.Duration
	now    func() time.Time

	mu      sync.Mutex
	entries map[string]*failureEntry
	lastGC  time.Time
}

type failureEntry struct {
	failures  int
	windowEnd time.Time
	blockedTo time.Time
}

func newFailureLimiter(window time.Duration, limit int, block time.Duration) *failureLimiter {
	if window <= 0 {
		window = time.Minute
	}
	if limit <= 0 {
		limit = 10
	}
	if block <= 0 {
		block = 5 * time.Minute
	}
	return &failureLimiter{
		window:  window,
		limit:   limit,
		block:   block,
		now:     time.Now,
		entries: make(map[string]*failureEntry),
	}
}

// allow reports whether a new connection from remote may proceed.
func (l *failureLimiter) allow(remote net.Addr) bool {
	ip := remoteIP(remote)
	if ip == "" {
		return true
	}
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.gcLocked(now)
	e := l.entries[ip]
	if e == nil {
		return true
	}
	if now.Before(e.blockedTo) {
		return false
	}
	return true
}

// fail records one failure for remote and blocks the IP once the limit is hit.
func (l *failureLimiter) fail(remote net.Addr) {
	ip := remoteIP(remote)
	if ip == "" {
		return
	}
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.gcLocked(now)
	e := l.entries[ip]
	if e == nil || now.After(e.windowEnd) {
		e = &failureEntry{windowEnd: now.Add(l.window)}
		l.entries[ip] = e
	}
	e.failures++
	if e.failures >= l.limit {
		e.blockedTo = now.Add(l.block)
		e.failures = 0
		e.windowEnd = now.Add(l.window)
	}
}

// success clears an IP's failure history after a valid authenticated request.
func (l *failureLimiter) success(remote net.Addr) {
	ip := remoteIP(remote)
	if ip == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.entries, ip)
}

// gcLocked drops expired entries; it runs at most once per failure window.
func (l *failureLimiter) gcLocked(now time.Time) {
	if now.Sub(l.lastGC) < l.window {
		return
	}
	l.lastGC = now
	for ip, e := range l.entries {
		if now.After(e.blockedTo) && now.After(e.windowEnd) {
			delete(l.entries, ip)
		}
	}
}

// remoteIP extracts the textual IP of a net.Addr without the port, so IPv6
// addresses are grouped consistently.
func remoteIP(remote net.Addr) string {
	if remote == nil {
		return ""
	}
	switch a := remote.(type) {
	case *net.TCPAddr:
		return a.IP.String()
	case *net.UDPAddr:
		return a.IP.String()
	}
	host, _, err := net.SplitHostPort(remote.String())
	if err != nil {
		return remote.String()
	}
	return host
}
