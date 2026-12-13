// Package compat implements the optional Nextin compatibility plane: a plain,
// standard Trojan-over-TLS 1.3 server.
//
// It exists because Nextin (and any Clash/mihomo based client) cannot speak
// StellaVC/1; see docs/04-nextin.md. This plane does not invent protocol: the wire
// format is the original Trojan protocol (trojan-gfw/docs/protocol.md, also
// implemented by metacubex/mihomo transport/trojan). It deliberately keeps the
// same TLS key-exchange policy as the native StellaVC plane: when the policy is
// hybrid-required the server offers only the X25519MLKEM768 group, so a client
// that cannot do a post-quantum hybrid handshake fails visibly instead of
// silently falling back to a classical group.
//
// The compatibility plane is strictly weaker than StellaVC: Trojan uses a shared
// password instead of mutual TLS, so there is no per-device identity and no
// certificate revocation. It is an opt-in fallback, never the default.
package compat

import (
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"time"

	"stellavc/internal/svccrypto"
)

const (
	// DefaultIdleTimeout is used when Config.IdleTimeout is zero. It bounds
	// both the TCP relay idle time and the lifetime of an idle UDP
	// association.
	DefaultIdleTimeout = 60 * time.Second

	// DefaultMaxConns is used when Config.MaxConns is zero.
	DefaultMaxConns = 1024

	// handshakeTimeout bounds the TLS handshake of one connection.
	handshakeTimeout = 10 * time.Second

	// dialTimeout bounds the outbound TCP connect to a requested target.
	dialTimeout = 10 * time.Second

	// resolveTimeout bounds DNS resolution for UDP domain targets.
	resolveTimeout = 5 * time.Second

	// maxGreetingLine is the maximum length of the credential line (the
	// hex(SHA224(password)) line). The real value is 56 bytes; the bound is
	// generous only so oversized garbage is rejected without buffering.
	maxGreetingLine = 256

	// maxUDPPacket is the largest UDP payload accepted in one Trojan UDP
	// frame. It matches mihomo's transport/trojan maxLength so a server frame
	// is always readable by the client.
	maxUDPPacket = 8192

	// maxClientUDPDatagram is the read buffer for outbound UDP datagrams.
	maxClientUDPDatagram = 65535

	// failureWindow, failureLimit, failureBlock configure the per-IP
	// authentication failure limiter: after failureLimit failures inside
	// failureWindow, the IP is refused for failureBlock.
	failureWindow = time.Minute
	failureLimit  = 10
	failureBlock  = 5 * time.Minute
)

// Identity is the per-device identity resolved from a Trojan credential. An
// empty DeviceID means the connection used the shared password.
type Identity struct {
	DeviceID string
	// ExpiresAt is the device certificate expiry; zero means no expiry (shared
	// password or legacy device without a certificate lifetime).
	ExpiresAt time.Time
}

// Config configures the compatibility plane.
type Config struct {
	// Listen is the TCP listen address, e.g. "0.0.0.0:443" or "127.0.0.1:0".
	Listen string
	// Password is the optional shared Trojan password. Its hex(SHA224())
	// digest is the on-the-wire credential; the plaintext is never logged.
	// It may be empty when Resolve is set (device-only credentials).
	Password string
	// Resolve maps an on-the-wire credential (56-byte lowercase hex digest)
	// to a device identity. It is consulted before the shared Password, so a
	// deployment can issue one Trojan password per device (subscription) and
	// enforce revocation/expiry per connection. nil disables device auth.
	Resolve func(credential []byte) (Identity, bool)
	// CoverHTML is served to non-Trojan TLS clients (browsers, active probes)
	// so the listener looks like a website instead of dropping the connection.
	// Empty uses the built-in page.
	CoverHTML []byte
	// CertPEM and KeyPEM are the server certificate and private key in PEM.
	// Deployments normally pass state/pki/server.{crt,key}.
	CertPEM, KeyPEM []byte
	// Policy is the TLS key-exchange security policy. It maps directly to the
	// CurvePreferences offered during the handshake.
	Policy svccrypto.Policy
	// IdleTimeout bounds idle TCP relays and idle UDP associations.
	IdleTimeout time.Duration
	// MaxConns is the maximum number of concurrently open TLS connections.
	// Zero means DefaultMaxConns.
	MaxConns int
	// Logger receives operational logs. The plaintext password, the hex
	// credential digest and request headers are never logged.
	Logger *slog.Logger
}

// validate checks the configuration and applies defaults.
func (c *Config) validate() error {
	if c.Listen == "" {
		return errors.New("compat: Listen address required")
	}
	if _, _, err := net.SplitHostPort(c.Listen); err != nil {
		return fmt.Errorf("compat: bad Listen address %q: %w", c.Listen, err)
	}
	if c.Password == "" && c.Resolve == nil {
		return errors.New("compat: Password or Resolve required")
	}
	if len(c.CertPEM) == 0 || len(c.KeyPEM) == 0 {
		return errors.New("compat: CertPEM and KeyPEM required")
	}
	if _, err := tls.X509KeyPair(c.CertPEM, c.KeyPEM); err != nil {
		return fmt.Errorf("compat: bad certificate: %w", err)
	}
	if !c.Policy.Valid() {
		return fmt.Errorf("compat: invalid policy %d", uint8(c.Policy))
	}
	if c.IdleTimeout < 0 {
		return errors.New("compat: IdleTimeout must not be negative")
	}
	if c.MaxConns < 0 {
		return errors.New("compat: MaxConns must not be negative")
	}
	if c.IdleTimeout == 0 {
		c.IdleTimeout = DefaultIdleTimeout
	}
	if c.MaxConns == 0 {
		c.MaxConns = DefaultMaxConns
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	return nil
}

// tlsConfig builds the server TLS configuration for the configured policy.
//
// MinVersion is TLS 1.3. NextProtos advertises http/1.1 so that browsers and
// active probes complete a normal HTTPS handshake (and then receive the cover
// site) instead of failing ALPN; Trojan clients ignore ALPN, so the data plane
// is unaffected.
//
// SessionTicketsDisabled is true so every connection performs a fresh
// key exchange: TLS 1.3 resumption would reuse a PSK and skip the ML-KEM
// encapsulation, which would defeat the hybrid-required policy on later
// connections.
func tlsConfig(cert tls.Certificate, pol svccrypto.Policy) *tls.Config {
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		Certificates:           []tls.Certificate{cert},
		CurvePreferences:       pol.CurvePreferences(),
		NextProtos:             []string{"http/1.1"},
		SessionTicketsDisabled: true,
	}
}
