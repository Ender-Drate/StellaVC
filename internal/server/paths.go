package server

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"stellavc/internal/svccrypto"
)

// MasterKeyPath returns the location of the 32-byte at-rest encryption key.
func MasterKeyPath(stateDir string) string { return filepath.Join(stateDir, "master.key") }

// DatabasePath returns the SQLite database path.
func DatabasePath(stateDir string) string { return filepath.Join(stateDir, "db", "stellavc.db") }

// PKIDir returns the directory holding CA and server certificates.
func PKIDir(stateDir string) string { return filepath.Join(stateDir, "pki") }

// LoadMasterKey reads the hex-encoded master key from disk.
func LoadMasterKey(stateDir string) ([]byte, error) {
	b, err := os.ReadFile(MasterKeyPath(stateDir))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: %s missing", ErrNotInitialised, MasterKeyPath(stateDir))
		}
		return nil, err
	}
	s := strings.TrimSpace(string(b))
	key, err := hex.DecodeString(s)
	if err != nil || len(key) != 32 {
		return nil, fmt.Errorf("server: master key file is corrupt")
	}
	return key, nil
}

// generateMasterKey writes a fresh 32-byte key with 0600 permissions.
func generateMasterKey(stateDir string) ([]byte, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(MasterKeyPath(stateDir), []byte(hex.EncodeToString(key)+"\n"), 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

// InitOptions controls state initialisation.
type InitOptions struct {
	// Force overwrites an existing state directory.
	Force bool
	// Hosts are additional SANs (server_name is always included).
	Hosts []string
}

// Initialise creates the state directory: master key, CA, server certificate,
// database and config file. It refuses to overwrite unless opts.Force is set.
func Initialise(cfg *Config, opts InitOptions) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	if _, err := os.Stat(MasterKeyPath(cfg.StateDir)); err == nil {
		if !opts.Force {
			return fmt.Errorf("server: %s already initialised (use --force to overwrite)", cfg.StateDir)
		}
	}
	for _, d := range []string{cfg.StateDir, PKIDir(cfg.StateDir), filepath.Dir(DatabasePath(cfg.StateDir))} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	if _, err := generateMasterKey(cfg.StateDir); err != nil {
		return err
	}
	ca, err := svccrypto.NewCA("StellaVC Deployment CA", 10*365*24*time.Hour)
	if err != nil {
		return err
	}
	hosts := append([]string{}, cfg.ExtraSANs...)
	if cfg.ServerName != "" {
		hosts = append(hosts, cfg.ServerName)
	}
	if h, _, err := net.SplitHostPort(cfg.Listen); err == nil && h != "" && h != "0.0.0.0" && h != "::" {
		hosts = append(hosts, h)
	}
	hosts = append(hosts, "127.0.0.1", "::1", "localhost")
	srvCert, err := ca.IssueServer(hosts, 365*24*time.Hour)
	if err != nil {
		return err
	}
	if err := svccrypto.SavePair(PKIDir(cfg.StateDir), "ca", ca.CertPEM, ca.KeyPEM); err != nil {
		return err
	}
	if err := svccrypto.SavePair(PKIDir(cfg.StateDir), "server", srvCert.CertPEM, srvCert.KeyPEM); err != nil {
		return err
	}
	// Write the config next to the state for reproducibility.
	cfgPath := filepath.Join(cfg.StateDir, "config.yaml")
	out, err := yaml.Marshal(cfg)
	if err != nil {
		return err
	}
	return os.WriteFile(cfgPath, out, 0o600)
}

// ServerPin returns the SPKI fingerprint of the server certificate.
func ServerPin(stateDir string) (string, error) {
	pair, err := svccrypto.LoadPair(PKIDir(stateDir), "server")
	if err != nil {
		return "", err
	}
	return svccrypto.FingerprintHex(svccrypto.SPKIFingerprint(pair.Cert)), nil
}

// ServerCertificatePEM returns the server certificate PEM.
func ServerCertificatePEM(stateDir string) ([]byte, error) {
	pair, err := svccrypto.LoadPair(PKIDir(stateDir), "server")
	if err != nil {
		return nil, err
	}
	return pair.CertPEM, nil
}
