// Package client implements the StellaVC client: QUIC session management, the
// control handshake, a SOCKS5 server, an HTTP proxy and (where supported) a
// TUN interface.
package client

import (
	"fmt"
	"net"
	"os"
	"strings"

	"gopkg.in/yaml.v3"

	"stellavc/internal/svccrypto"
	"stellavc/internal/wire"
)

// PaddingConfig mirrors the server-side traffic shaping options.
type PaddingConfig struct {
	Mode   string `yaml:"mode" json:"mode"`
	Bucket int    `yaml:"bucket" json:"bucket"`
}

// ShapingConfig configures optional application-level pacing for UDP
// datagrams. It does not shape TCP/QUIC stream packets and does not provide a
// constant bitrate.
type ShapingConfig struct {
	// PacingMs is the minimum interval between proxied UDP datagrams (0..1000).
	PacingMs int `yaml:"pacing_ms" json:"pacing_ms"`
	// JitterMs adds a random 0..JitterMs delay before each datagram (0..1000).
	JitterMs int `yaml:"jitter_ms" json:"jitter_ms"`
}

// Profile is the client configuration. It is also the payload served by the
// subscription endpoint, so it carries the device certificate and key.
type Profile struct {
	// Server is the QUIC endpoint, host:port.
	Server string `yaml:"server" json:"server"`
	// ServerFallbacks are additional host:port endpoints tried in order when
	// the primary server is unreachable (same deployment/CA/pin required).
	ServerFallbacks []string `yaml:"server_fallbacks,omitempty" json:"server_fallbacks,omitempty"`
	// Shaping configures optional UDP pacing/jitter (0 disables).
	Shaping ShapingConfig `yaml:"shaping,omitempty" json:"shaping,omitempty"`
	// ServerName is the TLS server name used for verification.
	ServerName string `yaml:"server_name" json:"server_name"`
	// Pin is the hex SHA-256 SPKI pin of the server certificate.
	Pin string `yaml:"pin" json:"pin"`
	// Policy is hybrid-required, hybrid-preferred or classical-only.
	Policy string `yaml:"policy" json:"policy"`
	// Transport selects the data-plane transport: empty/quic (default) or h3.
	Transport string `yaml:"transport,omitempty" json:"transport,omitempty"`
	// TransportToken authorises the h3 transport for this device. It is a
	// short-lived capability bound to the device certificate serial.
	TransportToken string `yaml:"transport_token,omitempty" json:"transport_token,omitempty"`
	// FallbackURL is the https endpoint used for HTTP/1.1 CONNECT over TLS
	// when the h3 (UDP) transport is unreachable.
	FallbackURL string `yaml:"fallback_url,omitempty" json:"fallback_url,omitempty"`
	// CAPEM is the deployment CA certificate (PEM).
	CAPEM string `yaml:"ca_pem" json:"ca_pem"`
	// CertPEM and KeyPEM are the device certificate and private key (PEM).
	CertPEM string `yaml:"cert_pem" json:"cert_pem"`
	KeyPEM  string `yaml:"key_pem" json:"key_pem"`
	// SocksListen and HTTPListen are local listener addresses (empty disables).
	SocksListen string `yaml:"socks_listen" json:"socks_listen"`
	HTTPListen  string `yaml:"http_listen" json:"http_listen"`
	// UDP enables UDP proxying (QUIC DATAGRAM or stream fallback).
	UDP bool `yaml:"udp" json:"udp"`
	// MTU is the QUIC initial packet size.
	MTU int `yaml:"mtu" json:"mtu"`
	// Flow-control windows in bytes; zero keeps the built-in defaults
	// (512 KiB / 8 MiB / 2 MiB / 32 MiB). Raise them on high-BDP paths.
	InitialStreamWindow uint64 `yaml:"initial_stream_window" json:"initial_stream_window"`
	MaxStreamWindow     uint64 `yaml:"max_stream_window" json:"max_stream_window"`
	InitialConnWindow   uint64 `yaml:"initial_connection_window" json:"initial_connection_window"`
	MaxConnWindow       uint64 `yaml:"max_connection_window" json:"max_connection_window"`
	// Padding configures optional traffic shaping.
	Padding PaddingConfig `yaml:"padding" json:"padding"`
	// DeviceID and DeviceName are informational, filled by the subscription.
	DeviceID   string `yaml:"device_id" json:"device_id"`
	DeviceName string `yaml:"device_name" json:"device_name"`
	// SubscriptionExpires is the RFC3339 expiry of the subscription, if any.
	SubscriptionExpires string `yaml:"subscription_expires" json:"subscription_expires"`
	// RenewURL is the endpoint used to obtain a fresh certificate before the
	// current one expires. Empty when the profile was not issued by a
	// subscription endpoint.
	RenewURL string `yaml:"renew_url" json:"renew_url,omitempty"`
	// RenewHandle is a purpose-bound capability for RenewURL. It rotates when
	// the certificate is renewed; it grants certificate renewal only.
	RenewHandle string `yaml:"renew_handle" json:"renew_handle,omitempty"`
}

// LoadProfile reads a YAML profile.
func LoadProfile(path string) (*Profile, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseProfile(b)
}

// ParseProfile parses and validates profile bytes.
func ParseProfile(b []byte) (*Profile, error) {
	var p Profile
	if err := yaml.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("client: parse profile: %w", err)
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

// Validate checks required fields and normalises defaults.
func (p *Profile) Validate() error {
	if p.Server == "" {
		return fmt.Errorf("client: server required")
	}
	if _, _, err := net.SplitHostPort(p.Server); err != nil {
		return fmt.Errorf("client: server must be host:port: %w", err)
	}
	for _, ep := range p.ServerFallbacks {
		if _, _, err := net.SplitHostPort(ep); err != nil {
			return fmt.Errorf("client: server_fallbacks entry %q must be host:port: %w", ep, err)
		}
	}
	if p.Shaping.PacingMs < 0 || p.Shaping.PacingMs > 1000 || p.Shaping.JitterMs < 0 || p.Shaping.JitterMs > 1000 {
		return fmt.Errorf("client: shaping pacing_ms/jitter_ms must be 0..1000")
	}
	if p.CAPEM == "" || p.CertPEM == "" || p.KeyPEM == "" {
		return fmt.Errorf("client: ca_pem, cert_pem and key_pem are required")
	}
	if p.ServerName == "" {
		h, _, _ := net.SplitHostPort(p.Server)
		p.ServerName = h
	}
	if p.MTU == 0 {
		p.MTU = 1280
	}
	if p.MTU < 1200 || p.MTU > 1452 {
		return fmt.Errorf("client: mtu must be 1200..1452")
	}
	switch strings.ToLower(p.Transport) {
	case "", "quic":
		p.Transport = "quic"
	case "h3", "http3":
		p.Transport = "h3"
	default:
		return fmt.Errorf("client: transport must be quic or h3")
	}
	switch strings.ToLower(strings.TrimSpace(p.Padding.Mode)) {
	case "", "off":
		p.Padding.Mode = "off"
	case "handshake":
		p.Padding.Mode = "handshake"
	case "buckets":
		p.Padding.Mode = "buckets"
		if p.Padding.Bucket < 256 || p.Padding.Bucket > 1400 {
			return fmt.Errorf("client: padding.bucket must be 256..1400")
		}
	case "full":
		// Full mode pads the handshake to a fixed size and every UDP datagram
		// to the protocol maximum, bounded by the MTU.
		p.Padding.Mode = "full"
		bucket := p.MTU
		if bucket > wire.MaxDatagramPayload {
			bucket = wire.MaxDatagramPayload
		}
		p.Padding.Bucket = bucket
	default:
		return fmt.Errorf("client: padding.mode must be off, handshake, buckets or full")
	}
	if _, err := p.PolicyValue(); err != nil {
		return err
	}
	if _, err := svccrypto.ParseFingerprint(p.Pin); err != nil {
		return err
	}
	return nil
}

// PolicyValue converts the profile policy string.
func (p *Profile) PolicyValue() (svccrypto.Policy, error) {
	switch strings.ToLower(strings.TrimSpace(p.Policy)) {
	case "hybrid-required", "required", "":
		return svccrypto.Required, nil
	case "hybrid-preferred", "preferred":
		return svccrypto.Preferred, nil
	case "classical-only", "classical":
		return svccrypto.ClassicalOnly, nil
	default:
		return 0, fmt.Errorf("client: unknown policy %q", p.Policy)
	}
}

// Save writes the profile with 0600 permissions.
func (p *Profile) Save(path string) error {
	b, err := yaml.Marshal(p)
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}
