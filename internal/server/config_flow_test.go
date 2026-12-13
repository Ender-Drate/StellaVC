package server

import "testing"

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
