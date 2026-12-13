package server

import (
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"stellavc/internal/svccrypto"
)

// Duration is a YAML-friendly time.Duration ("1h30m", "500ms").
type Duration time.Duration

func (d Duration) Duration() time.Duration { return time.Duration(d) }
func (d Duration) String() string          { return time.Duration(d).String() }

// UnmarshalYAML implements yaml.Unmarshaler.
func (d *Duration) UnmarshalYAML(node *yaml.Node) error {
	var s string
	if err := node.Decode(&s); err != nil {
		return err
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("server: bad duration %q: %w", s, err)
	}
	*d = Duration(v)
	return nil
}

// MarshalYAML implements yaml.Marshaler.
func (d Duration) MarshalYAML() (any, error) { return time.Duration(d).String(), nil }

// PaddingConfig controls optional traffic shaping.
// ShapingConfig configures optional application-level UDP pacing (advertised to
// clients in the subscription profile).
type ShapingConfig struct {
	PacingMs int `yaml:"pacing_ms"`
	JitterMs int `yaml:"jitter_ms"`
}

type PaddingConfig struct {
	// Mode is off, handshake or buckets.
	Mode string `yaml:"mode"`
	// Bucket is the target datagram size for buckets mode.
	Bucket int `yaml:"bucket"`
}

// Config is the server configuration. The zero value is completed by
// DefaultConfig and Validate.
type Config struct {
	// Listen is the QUIC UDP listen address.
	Listen string `yaml:"listen"`
	// Policy is hybrid-required, hybrid-preferred or classical-only.
	Policy string `yaml:"policy"`
	// StateDir holds the master key, database and PKI material.
	StateDir string `yaml:"state_dir"`
	// AdminListen is the management HTTP listen address (loopback by default).
	AdminListen string `yaml:"admin_listen"`
	// AdminRPID is the WebAuthn RP ID (a domain, never an IP).
	AdminRPID string `yaml:"admin_rpid"`
	// AdminOrigin is the exact WebAuthn origin, e.g. https://vpn.example.com.
	AdminOrigin string `yaml:"admin_origin"`
	// SubscriptionBaseURL is the public base URL for subscription links.
	SubscriptionBaseURL string `yaml:"subscription_base_url"`
	// SubscriptionListen is the local address serving subscription requests.
	SubscriptionListen string `yaml:"subscription_listen"`
	// PublicAddr overrides the advertised host:port clients dial.
	PublicAddr string `yaml:"public_addr"`
	// ClashBridge is the LAN host:port of stellavc-bridge, used to render Clash
	// subscriptions for Nextin in bridge mode.
	ClashBridge string `yaml:"clash_bridge"`
	// ServerName is the public host name clients connect to.
	ServerName string `yaml:"server_name"`
	// ExtraSANs are additional DNS names or IPs for the server certificate.
	ExtraSANs []string `yaml:"extra_sans"`

	// RekeyAfter forces a fresh handshake after this duration (0 disables).
	RekeyAfter Duration `yaml:"rekey_after"`
	// IdleTimeout is the QUIC idle timeout.
	IdleTimeout Duration `yaml:"idle_timeout"`
	// HandshakeTimeout bounds TLS + StellaVC control handshake.
	HandshakeTimeout Duration `yaml:"handshake_timeout"`

	// Padding is the optional traffic shaping configuration.
	Padding PaddingConfig `yaml:"padding"`
	// UDP enables QUIC DATAGRAM based UDP proxying.
	UDP bool `yaml:"udp"`
	// MTU is the initial QUIC packet size (IPv4 path), 1200..1452.
	MTU int `yaml:"mtu"`
	// InitialStreamWindow, MaxStreamWindow, InitialConnWindow and MaxConnWindow
	// configure QUIC flow control in bytes. Zero keeps the built-in defaults
	// (512 KiB / 8 MiB / 2 MiB / 32 MiB). Raise them on high-BDP paths.
	InitialStreamWindow uint64 `yaml:"initial_stream_window"`
	MaxStreamWindow     uint64 `yaml:"max_stream_window"`
	InitialConnWindow   uint64 `yaml:"initial_connection_window"`
	MaxConnWindow       uint64 `yaml:"max_connection_window"`
	// RelayBuffer is the per-stream relay copy buffer in bytes (default 32 KiB).
	RelayBuffer int `yaml:"relay_buffer"`
	// Transport selects the data-plane transport: "quic" (default, StellaVC/1
	// with mTLS) or "h3" (HTTP/3 CONNECT profile, token authenticated).
	Transport string `yaml:"transport"`
	// H3Listen is the UDP listen address for the h3 transport (default
	// 0.0.0.0:443 when transport is h3).
	H3Listen string `yaml:"h3_listen"`
	// FallbackListen enables the HTTP/1.1 CONNECT-over-TLS fallback listener
	// (TCP). Used when UDP is blocked and h3 cannot be reached.
	FallbackListen string `yaml:"fallback_listen"`
	// FallbackPublicAddr is the public https URL advertised to clients for the
	// fallback listener (default: https://<server_name>:<fallback port>).
	FallbackPublicAddr string `yaml:"fallback_public_addr"`
	// ExtraEndpoints are additional public host:port endpoints advertised in
	// profiles as server_fallbacks (same deployment/CA/pin).
	ExtraEndpoints []string `yaml:"extra_endpoints"`
	// Shaping advertises optional client-side UDP pacing/jitter.
	Shaping ShapingConfig `yaml:"shaping"`
	// CoverDir optionally serves a static cover site' from this directory for
	// GET requests on the h3 and fallback listeners.
	CoverDir string `yaml:"cover_dir"`
	// CoverOnQuic serves the h3 cover site on the default QUIC port to h3
	// ALPN probes (default true). The VPN ALPN keeps using mTLS.
	CoverOnQuic bool `yaml:"cover_on_quic"`
	// H3OnQuic additionally allows h3 CONNECT tunnels on the default QUIC
	// port (default false; the dedicated h3 transport is unaffected).
	H3OnQuic bool `yaml:"h3_on_quic"`
	// DeviceCertTTL is the lifetime of a newly issued device certificate
	// (default 30 days). Renewal replaces the certificate in place.
	DeviceCertTTL Duration `yaml:"device_cert_ttl"`
	// DeviceRenewWindow is how close to expiry a device certificate may be
	// renewed (default 7 days); it must not exceed DeviceCertTTL.
	DeviceRenewWindow Duration `yaml:"device_renew_window"`
	// MaxStreams bounds concurrent proxied streams per connection.
	MaxStreams int64 `yaml:"max_streams"`
	// MaxConnections bounds concurrent QUIC connections (0 = unlimited).
	MaxConnections int `yaml:"max_connections"`

	// MetricsListen optionally exposes Prometheus-style text metrics.
	MetricsListen string `yaml:"metrics_listen"`
	// LogLevel is debug, info, warn or error.
	LogLevel string `yaml:"log_level"`

	// TrojanEnable turns on the optional Nextin compatibility plane.
	TrojanEnable bool `yaml:"trojan_enable"`
	// TrojanListen is the TLS TCP listen address for the compatibility plane.
	TrojanListen string `yaml:"trojan_listen"`
	// TrojanPassword is the shared Trojan password for the compatibility plane.
	TrojanPassword string `yaml:"trojan_password"`
}

// DefaultConfig returns the opinionated defaults: hybrid preferred, loopback
// admin, no padding, 1280-byte QUIC packets for IPv6 safety.
const (
	defaultInitialStreamWindow uint64 = 512 << 10
	defaultMaxStreamWindow     uint64 = 8 << 20
	defaultInitialConnWindow   uint64 = 2 << 20
	defaultMaxConnWindow       uint64 = 32 << 20
	defaultRelayBuffer                = 32 << 10
)

func DefaultConfig() *Config {
	return &Config{
		Listen:              "0.0.0.0:8443",
		Policy:              "hybrid-required",
		StateDir:            "state",
		AdminListen:         "127.0.0.1:8081",
		AdminRPID:           "localhost",
		AdminOrigin:         "http://localhost:8081",
		SubscriptionBaseURL: "",
		SubscriptionListen:  "127.0.0.1:8082",
		ServerName:          "localhost",
		RekeyAfter:          Duration(time.Hour),
		IdleTimeout:         Duration(60 * time.Second),
		HandshakeTimeout:    Duration(10 * time.Second),
		Padding:             PaddingConfig{Mode: "off", Bucket: 1280},
		UDP:                 true,
		MTU:                 1280,
		MaxStreams:          512,
		LogLevel:            "info",
		TrojanListen:        "0.0.0.0:443",
		InitialStreamWindow: defaultInitialStreamWindow,
		MaxStreamWindow:     defaultMaxStreamWindow,
		InitialConnWindow:   defaultInitialConnWindow,
		MaxConnWindow:       defaultMaxConnWindow,
		RelayBuffer:         defaultRelayBuffer,
		DeviceCertTTL:       Duration(30 * 24 * time.Hour),
		DeviceRenewWindow:   Duration(7 * 24 * time.Hour),
		Transport:           "quic",
		CoverOnQuic:         true,
	}
}

// LoadConfig reads a YAML config file on top of defaults.
func LoadConfig(path string) (*Config, error) {
	cfg := DefaultConfig()
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if err := yaml.Unmarshal(b, cfg); err != nil {
		return nil, fmt.Errorf("server: parse config: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// PolicyValue converts the configured string to a svccrypto.Policy.
func (c *Config) PolicyValue() (svccrypto.Policy, error) {
	switch strings.ToLower(strings.TrimSpace(c.Policy)) {
	case "hybrid-required", "required", "pq-required":
		return svccrypto.Required, nil
	case "hybrid-preferred", "preferred", "":
		return svccrypto.Preferred, nil
	case "classical-only", "classical":
		return svccrypto.ClassicalOnly, nil
	default:
		return 0, fmt.Errorf("server: unknown policy %q", c.Policy)
	}
}

// Validate checks the configuration for inconsistencies that could silently
// weaken security.
func (c *Config) Validate() error {
	if _, err := c.PolicyValue(); err != nil {
		return err
	}
	if c.Listen == "" {
		return fmt.Errorf("server: listen address required")
	}
	if _, err := net.ResolveUDPAddr("udp", c.Listen); err != nil {
		return fmt.Errorf("server: bad listen address: %w", err)
	}
	if c.StateDir == "" {
		return fmt.Errorf("server: state_dir required")
	}
	switch strings.ToLower(c.Padding.Mode) {
	case "", "off":
		c.Padding.Mode = "off"
	case "handshake", "buckets", "full":
	default:
		return fmt.Errorf("server: padding.mode must be off, handshake, buckets or full")
	}
	if c.Padding.Mode == "buckets" {
		if c.Padding.Bucket < 256 || c.Padding.Bucket > 1400 {
			return fmt.Errorf("server: padding.bucket must be 256..1400")
		}
	}
	if c.MTU < 1200 || c.MTU > 1452 {
		return fmt.Errorf("server: mtu must be 1200..1452")
	}
	// QUIC flow control and relay buffer: zero means "use the default".
	if c.InitialStreamWindow == 0 {
		c.InitialStreamWindow = defaultInitialStreamWindow
	}
	if c.MaxStreamWindow == 0 {
		c.MaxStreamWindow = defaultMaxStreamWindow
	}
	if c.InitialConnWindow == 0 {
		c.InitialConnWindow = defaultInitialConnWindow
	}
	if c.MaxConnWindow == 0 {
		c.MaxConnWindow = defaultMaxConnWindow
	}
	if c.RelayBuffer == 0 {
		c.RelayBuffer = defaultRelayBuffer
	}
	if c.InitialStreamWindow > c.MaxStreamWindow {
		return fmt.Errorf("server: initial_stream_window must not exceed max_stream_window")
	}
	if c.InitialConnWindow > c.MaxConnWindow {
		return fmt.Errorf("server: initial_connection_window must not exceed max_connection_window")
	}
	if c.MaxStreamWindow < 16<<10 || c.MaxStreamWindow > 1<<30 {
		return fmt.Errorf("server: max_stream_window must be 16 KiB..1 GiB")
	}
	if c.MaxConnWindow > 4<<30 {
		return fmt.Errorf("server: max_connection_window must not exceed 4 GiB")
	}
	if c.RelayBuffer < 16<<10 || c.RelayBuffer > 1<<20 {
		return fmt.Errorf("server: relay_buffer must be 16 KiB..1 MiB")
	}
	// Data-plane transport.
	switch strings.ToLower(c.Transport) {
	case "", "quic":
		c.Transport = "quic"
	case "h3", "http3":
		c.Transport = "h3"
		if c.H3Listen == "" {
			c.H3Listen = "0.0.0.0:443"
		}
		if _, err := net.ResolveUDPAddr("udp", c.H3Listen); err != nil {
			return fmt.Errorf("server: bad h3_listen: %w", err)
		}
		if c.FallbackListen != "" {
			if _, err := net.ResolveTCPAddr("tcp", c.FallbackListen); err != nil {
				return fmt.Errorf("server: bad fallback_listen: %w", err)
			}
		}
	default:
		return fmt.Errorf("server: transport must be quic or h3")
	}
	for _, ep := range c.ExtraEndpoints {
		if _, _, err := net.SplitHostPort(ep); err != nil {
			return fmt.Errorf("server: extra_endpoints entry %q must be host:port: %w", ep, err)
		}
	}
	if len(c.ExtraEndpoints) > 16 {
		return fmt.Errorf("server: at most 16 extra_endpoints")
	}
	if c.Shaping.PacingMs < 0 || c.Shaping.PacingMs > 1000 || c.Shaping.JitterMs < 0 || c.Shaping.JitterMs > 1000 {
		return fmt.Errorf("server: shaping pacing_ms/jitter_ms must be 0..1000")
	}
	// Device certificate lifetime and renewal window.
	if c.DeviceCertTTL.Duration() == 0 {
		c.DeviceCertTTL = Duration(30 * 24 * time.Hour)
	}
	if d := c.DeviceCertTTL.Duration(); d < time.Hour || d > 365*24*time.Hour {
		return fmt.Errorf("server: device_cert_ttl must be 1h..365d")
	}
	if c.DeviceRenewWindow.Duration() == 0 {
		c.DeviceRenewWindow = Duration(7 * 24 * time.Hour)
	}
	if w := c.DeviceRenewWindow.Duration(); w < time.Minute || w > c.DeviceCertTTL.Duration() {
		return fmt.Errorf("server: device_renew_window must be 1m..device_cert_ttl")
	}
	if c.MaxStreams <= 0 {
		c.MaxStreams = 512
	}
	if c.RekeyAfter.Duration() > 0 && c.RekeyAfter.Duration() < time.Minute {
		return fmt.Errorf("server: rekey_after must be 0 or >= 1m")
	}
	pol, _ := c.PolicyValue()
	if pol == svccrypto.ClassicalOnly {
		if c.AdminOrigin != "" && !strings.HasPrefix(c.AdminOrigin, "https://") {
			// Classical-only is a compatibility mode; require it to be visible.
			// Nothing else to enforce here, but the server logs a warning at start.
		}
	}
	if c.AdminListen != "" && !isLoopback(c.AdminListen) && c.AdminOrigin == "" {
		return fmt.Errorf("server: admin_listen is not loopback; set admin_origin for WebAuthn")
	}
	if c.TrojanEnable {
		if c.TrojanListen == "" {
			return fmt.Errorf("server: trojan_listen required when enabled")
		}
		if c.TrojanPassword != "" && len(c.TrojanPassword) < 16 {
			return fmt.Errorf("server: trojan_password must be at least 16 characters (or empty for per-device credentials only)")
		}
	}
	return nil
}

func isLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
