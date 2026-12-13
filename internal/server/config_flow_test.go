package server

import (
	"testing"
	"time"
)

func validBase() *Config {
	cfg := DefaultConfig()
	cfg.StateDir = "state"
	cfg.Listen = "127.0.0.1:0"
	return cfg
}

func TestFlowControlDefaults(t *testing.T) {
	cfg := validBase()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("defaults must validate: %v", err)
	}
	if cfg.InitialStreamWindow != defaultInitialStreamWindow ||
		cfg.MaxStreamWindow != defaultMaxStreamWindow ||
		cfg.InitialConnWindow != defaultInitialConnWindow ||
		cfg.MaxConnWindow != defaultMaxConnWindow ||
		cfg.RelayBuffer != defaultRelayBuffer {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}

	// Zero values fall back to the defaults (old config files keep working).
	zero := validBase()
	zero.InitialStreamWindow = 0
	zero.MaxStreamWindow = 0
	zero.InitialConnWindow = 0
	zero.MaxConnWindow = 0
	zero.RelayBuffer = 0
	if err := zero.Validate(); err != nil {
		t.Fatalf("zero windows must fall back: %v", err)
	}
	if zero.MaxStreamWindow != defaultMaxStreamWindow || zero.RelayBuffer != defaultRelayBuffer {
		t.Fatalf("fallback not applied: %+v", zero)
	}
}

func TestFlowControlValidation(t *testing.T) {
	cases := []struct {
		name string
		mod  func(*Config)
	}{
		{"initial stream exceeds max", func(c *Config) {
			c.InitialStreamWindow = 64 << 20
			c.MaxStreamWindow = 8 << 20
		}},
		{"initial conn exceeds max", func(c *Config) {
			c.InitialConnWindow = 256 << 20
			c.MaxConnWindow = 32 << 20
		}},
		{"max stream too small", func(c *Config) { c.MaxStreamWindow = 8 << 10 }},
		{"relay buffer too small", func(c *Config) { c.RelayBuffer = 8 << 10 }},
		{"relay buffer too large", func(c *Config) { c.RelayBuffer = 4 << 20 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validBase()
			tc.mod(cfg)
			if err := cfg.Validate(); err == nil {
				t.Fatalf("expected validation error")
			}
		})
	}
}

func TestDeviceCertLifecycleValidation(t *testing.T) {
	cfg := validBase()
	cfg.DeviceCertTTL = 0
	cfg.DeviceRenewWindow = 0
	if err := cfg.Validate(); err != nil {
		t.Fatalf("defaults must validate: %v", err)
	}
	if cfg.DeviceCertTTL.Duration() != 30*24*time.Hour || cfg.DeviceRenewWindow.Duration() != 7*24*time.Hour {
		t.Fatalf("unexpected lifecycle defaults: %v / %v", cfg.DeviceCertTTL, cfg.DeviceRenewWindow)
	}

	windowTooLong := validBase()
	windowTooLong.DeviceCertTTL = Duration(time.Hour)
	windowTooLong.DeviceRenewWindow = Duration(2 * time.Hour)
	if err := windowTooLong.Validate(); err == nil {
		t.Fatal("renew window larger than TTL must be rejected")
	}

	ttlTooShort := validBase()
	ttlTooShort.DeviceCertTTL = Duration(30 * time.Minute)
	ttlTooShort.DeviceRenewWindow = Duration(time.Minute)
	if err := ttlTooShort.Validate(); err == nil {
		t.Fatal("device_cert_ttl below 1h must be rejected")
	}
}
func TestTransportValidation(t *testing.T) {
	cfg := validBase()
	cfg.Transport = ""
	if err := cfg.Validate(); err != nil || cfg.Transport != "quic" {
		t.Fatalf("empty transport must normalise to quic: %v / %q", err, cfg.Transport)
	}
	cfg = validBase()
	cfg.Transport = "h3"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("h3 transport must validate: %v", err)
	}
	if cfg.H3Listen != "0.0.0.0:443" {
		t.Fatalf("h3_listen default = %q", cfg.H3Listen)
	}
	bad := validBase()
	bad.Transport = "wireguard"
	if err := bad.Validate(); err == nil {
		t.Fatal("unknown transport must be rejected")
	}
	badListen := validBase()
	badListen.Transport = "h3"
	badListen.H3Listen = "no-port"
	if err := badListen.Validate(); err == nil {
		t.Fatal("invalid h3_listen must be rejected")
	}
}
func TestFallbackConfigValidation(t *testing.T) {
	cfg := validBase()
	cfg.Transport = "h3"
	cfg.FallbackListen = "not-a-tcp-addr"
	if err := cfg.Validate(); err == nil {
		t.Fatal("invalid fallback_listen must be rejected")
	}
	cfg.FallbackListen = "127.0.0.1:8444"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid fallback_listen rejected: %v", err)
	}
}