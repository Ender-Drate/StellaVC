package admin

import (
	"sync"
	"time"
)

// limiterConfig tunes the in-memory login limiter. The zero fields select safe
// defaults; tests set a fake clock via now and short durations.
type limiterConfig struct {
	// failures is the number of consecutive failures before the first lock.
	failures int
	// base is the first lock duration; it doubles per additional failure.
	base time.Duration
	// max caps the lock duration.
	max time.Duration
	// now is the injectable clock (defaults to time.Now).
	now func() time.Time
}

func (c *limiterConfig) normalize() {
	if c.failures <= 0 {
		c.failures = 5
	}
	if c.base <= 0 {
		c.base = time.Minute
	}
	if c.max <= 0 {
		c.max = time.Hour
	}
	if c.max < c.base {
		c.max = c.base
	}
	if c.now == nil {
		c.now = time.Now
	}
}

// bucket is one dimension's failure state.
type bucket struct {
	failures    int
	lockedUntil time.Time
}

// limiter implements dual-dimension (source IP and account name) exponential
// backoff. It is deliberately in-memory: the management plane is a single
// process bound to loopback, and a restart clearing throttles is acceptable.
type limiter struct {
	mu    sync.Mutex
	cfg   limiterConfig
	ips   map[string]*bucket
	users map[string]*bucket
}

func newLimiter(cfg limiterConfig) *limiter {
	cfg.normalize()
	return &limiter{cfg: cfg, ips: make(map[string]*bucket), users: make(map[string]*bucket)}
}

func (l *limiter) bucketFor(m map[string]*bucket, key string) *bucket {
	if key == "" {
		return nil
	}
	b := m[key]
	if b == nil {
		b = &bucket{}
		m[key] = b
	}
	return b
}

// allow reports whether an attempt may proceed, and if not, the remaining wait.
func (l *limiter) allow(ip, user string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.cfg.now()
	var wait time.Duration
	for _, b := range []*bucket{l.ips[ip], l.users[user]} {
		if b == nil {
			continue
		}
		if now.Before(b.lockedUntil) {
			if d := b.lockedUntil.Sub(now); d > wait {
				wait = d
			}
		}
	}
	if wait > 0 {
		return false, wait
	}
	return true, 0
}

// fail records one failed attempt on both dimensions and returns the effective
// lock duration (zero when not yet locked).
func (l *limiter) fail(ip, user string) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.cfg.now()
	var lock time.Duration
	for _, b := range []*bucket{l.bucketFor(l.ips, ip), l.bucketFor(l.users, user)} {
		if b == nil {
			continue
		}
		b.failures++
		if b.failures >= l.cfg.failures {
			d := l.lockDuration(b.failures)
			b.lockedUntil = now.Add(d)
			if d > lock {
				lock = d
			}
		}
	}
	l.pruneLocked(now)
	return lock
}

// lockDuration returns base<<(failures-threshold) capped at max.
func (l *limiter) lockDuration(failures int) time.Duration {
	shift := failures - l.cfg.failures
	if shift < 0 {
		shift = 0
	}
	if shift > 30 { // avoid overflow; max caps it anyway
		return l.cfg.max
	}
	d := l.cfg.base << uint(shift)
	if d > l.cfg.max || d <= 0 {
		return l.cfg.max
	}
	return d
}

// success clears the counters for the successful principal. The IP counter is
// cleared too: an attacker who eventually authenticates from it is not
// punished forever.
func (l *limiter) success(ip, user string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if ip != "" {
		delete(l.ips, ip)
	}
	if user != "" {
		delete(l.users, user)
	}
	l.pruneLocked(l.cfg.now())
}

// pruneLocked drops expired buckets so the maps cannot grow without bound.
func (l *limiter) pruneLocked(now time.Time) {
	if len(l.ips)+len(l.users) < 4096 {
		return
	}
	for k, b := range l.ips {
		if !now.Before(b.lockedUntil) {
			delete(l.ips, k)
		}
	}
	for k, b := range l.users {
		if !now.Before(b.lockedUntil) {
			delete(l.users, k)
		}
	}
}
