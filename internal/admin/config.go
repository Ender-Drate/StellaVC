// Package admin implements the StellaVC management web UI.
//
// Authentication has exactly two entry paths:
//
//   - A WebAuthn passkey assertion with user verification required.
//   - An Argon2id password that only yields a short-lived signed pre-auth
//     cookie, followed by a TOTP check that finally yields a session.
//
// A password alone never creates a session and TOTP cannot be used without a
// preceding password check. Every state-changing request is protected by an
// exact Origin check plus a double-submit CSRF token. All mutations are
// appended to the store's tamper-evident audit chain without ever recording a
// password, TOTP seed, session token, subscription token or private key.
package admin

import (
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"time"
)

// Common errors.
var (
	// ErrNoStore is returned by New when the store is missing.
	ErrNoStore = errors.New("admin: store is required")
	// ErrNoRP is returned by New when the WebAuthn relying party is unset.
	ErrNoRP = errors.New("admin: RPID and at least one origin are required")
	// ErrBadOrigin is returned when an origin is not an absolute http(s) URL,
	// or does not belong to the configured RP ID.
	ErrBadOrigin = errors.New("admin: origin is not a valid RP origin")
	// ErrBadSessionConfig is returned when session timeouts are inconsistent.
	ErrBadSessionConfig = errors.New("admin: invalid session timeouts")
	// ErrBootstrapTokenInvalid is returned when a bootstrap token is unknown,
	// expired, already consumed, or does not match its stored hash.
	ErrBootstrapTokenInvalid = errors.New("admin: bootstrap token invalid or expired")
)

// Config is the admin plane configuration. Zero timeouts are replaced with the
// secure defaults (30 minute idle, 12 hour absolute).
type Config struct {
	// RPID is the WebAuthn relying party ID (a domain, never an IP).
	RPID string
	// RPOrigin is the exact WebAuthn origin, e.g. https://vpn.example.com.
	RPOrigin string
	// AdminOrigin is the exact origin used for CSRF Origin checks and for
	// building absolute links. When empty RPOrigin is used.
	AdminOrigin string
	// SubscriptionBaseURL is the public base URL prepended to subscription
	// tokens when the hooks do not return a complete URL of their own.
	SubscriptionBaseURL string
	// SessionIdle is the sliding session lifetime (default 30m).
	SessionIdle time.Duration
	// SessionAbsolute is the hard session lifetime from creation (default 12h).
	SessionAbsolute time.Duration
	// SecureCookies sets the Secure flag on cookies; it is forced on when any
	// configured origin is https.
	SecureCookies bool
	// Logger receives operational logs. It must never be handed secrets.
	Logger *slog.Logger
}

// DeviceIssue is the one-time result of provisioning a client device. KeyPEM
// is a private key: it may be shown exactly once and must never be logged,
// audited, or persisted by the admin plane.
type DeviceIssue struct {
	DeviceID          string
	Name              string
	Serial            string
	CertPEM           []byte
	KeyPEM            []byte
	CAPEM             []byte
	Pin               string
	ServerAddr        string
	SubscriptionToken string
	SubscriptionURL   string
}

// Hooks is implemented by internal/server. The admin plane only orchestrates
// the decisions; the server owns PKI material, live sessions and the policy.
type Hooks interface {
	// IssueDevice provisions a device identity and a subscription token.
	IssueDevice(userID, name string, ttl time.Duration) (*DeviceIssue, error)
	// RevokeDevice revokes a device identity and its certificate.
	RevokeDevice(deviceID string) error
	// RotateSubscription mints a fresh subscription token for a device.
	RotateSubscription(deviceID string, ttl time.Duration) (token string, err error)
	// RevokeSubscription revokes a single subscription token by ID.
	RevokeSubscription(id string) error
	// RevokeSessionsForUser terminates live VPN sessions of a user.
	RevokeSessionsForUser(userID string) int
	// RevokeSessionsForDevice terminates live VPN sessions of a device.
	RevokeSessionsForDevice(deviceID string) int
	// ServerStats exposes operator-facing counters.
	ServerStats() map[string]string
	// ServerPolicy returns the effective key-exchange policy string.
	ServerPolicy() string
}

// stubHooks is used when no hooks are supplied (unit tests, degraded mode).
// It fails closed for mutations and reports an unknown policy.
type stubHooks struct{}

func (stubHooks) IssueDevice(string, string, time.Duration) (*DeviceIssue, error) {
	return nil, errors.New("admin: device provisioning is not wired up")
}
func (stubHooks) RevokeDevice(string) error {
	return errors.New("admin: device revocation is not wired up")
}
func (stubHooks) RotateSubscription(string, time.Duration) (string, error) {
	return "", errors.New("admin: subscription rotation is not wired up")
}
func (stubHooks) RevokeSubscription(string) error {
	return errors.New("admin: subscription revocation is not wired up")
}
func (stubHooks) RevokeSessionsForUser(string) int   { return 0 }
func (stubHooks) RevokeSessionsForDevice(string) int { return 0 }
func (stubHooks) ServerStats() map[string]string     { return map[string]string{} }
func (stubHooks) ServerPolicy() string               { return "unknown" }

// normalize validates and completes the configuration.
func (c *Config) normalize() (Config, error) {
	cfg := *c
	cfg.RPID = strings.TrimSpace(cfg.RPID)
	cfg.RPOrigin = strings.TrimRight(strings.TrimSpace(cfg.RPOrigin), "/")
	cfg.AdminOrigin = strings.TrimRight(strings.TrimSpace(cfg.AdminOrigin), "/")
	cfg.SubscriptionBaseURL = strings.TrimRight(strings.TrimSpace(cfg.SubscriptionBaseURL), "/")

	if cfg.RPID == "" {
		return cfg, ErrNoRP
	}
	origins, err := cfg.origins()
	if err != nil {
		return cfg, err
	}
	if len(origins) == 0 {
		return cfg, ErrNoRP
	}

	// A secure origin implies secure cookies. Never silently downgrade.
	for _, o := range origins {
		if strings.HasPrefix(o, "https://") {
			cfg.SecureCookies = true
		}
	}

	if cfg.SessionIdle <= 0 {
		cfg.SessionIdle = 30 * time.Minute
	}
	if cfg.SessionAbsolute <= 0 {
		cfg.SessionAbsolute = 12 * time.Hour
	}
	if cfg.SessionIdle > cfg.SessionAbsolute {
		return cfg, fmt.Errorf("%w: idle %s exceeds absolute %s", ErrBadSessionConfig, cfg.SessionIdle, cfg.SessionAbsolute)
	}
	return cfg, nil
}

// origins returns the deduplicated, validated origins in configured order.
func (c *Config) origins() ([]string, error) {
	var out []string
	seen := make(map[string]bool)
	for _, raw := range []string{c.RPOrigin, c.AdminOrigin} {
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return nil, fmt.Errorf("%w: %q", ErrBadOrigin, raw)
		}
		if u.Path != "" && u.Path != "/" {
			return nil, fmt.Errorf("%w: origin must not carry a path: %q", ErrBadOrigin, raw)
		}
		if u.RawQuery != "" || u.Fragment != "" {
			return nil, fmt.Errorf("%w: origin must not carry query or fragment: %q", ErrBadOrigin, raw)
		}
		host := strings.ToLower(u.Hostname())
		rp := strings.ToLower(c.RPID)
		if host != rp && !strings.HasSuffix(host, "."+rp) {
			return nil, fmt.Errorf("%w: origin host %q is not %q or a subdomain of it", ErrBadOrigin, host, rp)
		}
		if !seen[raw] {
			seen[raw] = true
			out = append(out, raw)
		}
	}
	return out, nil
}

// adminOrigin returns the origin used for CSRF checks and absolute links.
func (c *Config) adminOrigin() string {
	if c.AdminOrigin != "" {
		return c.AdminOrigin
	}
	return c.RPOrigin
}
