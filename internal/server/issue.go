package server

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"strconv"
	"strings"
	"time"

	"stellavc/internal/client"
	"stellavc/internal/store"
	"stellavc/internal/svccrypto"
)

// IssuedDevice is a freshly provisioned device together with everything a
// client profile needs.
type IssuedDevice struct {
	Device  *store.Device
	CertPEM []byte
	KeyPEM  []byte
	CAPEM   []byte
	Pin     string
}

// CA PEM exposes the deployment CA certificate.
func (s *Server) CAPEM() []byte { return s.ca.CertPEM }

// ServerPin returns the SPKI pin clients must verify.
func (s *Server) ServerPin() string {
	return svccrypto.FingerprintHex(svccrypto.SPKIFingerprint(s.identity.Cert))
}

// PublicAddr returns the address advertised to clients.
func (s *Server) PublicAddr() string {
	if s.cfg.PublicAddr != "" {
		return s.cfg.PublicAddr
	}
	_, port, err := net.SplitHostPort(s.cfg.Listen)
	if err != nil {
		port = "8443"
	}
	if s.cfg.ServerName == "" {
		return net.JoinHostPort("localhost", port)
	}
	return net.JoinHostPort(s.cfg.ServerName, port)
}

// IssueDevice mints a device certificate and stores the device. The private
// key is returned once and stored encrypted for later subscription delivery.
func (s *Server) IssueDevice(userID, name string, ttl time.Duration) (*IssuedDevice, error) {
	if ttl <= 0 {
		ttl = s.cfg.DeviceCertTTL.Duration()
	}
	if ttl <= 0 {
		ttl = 30 * 24 * time.Hour
	}
	pair, err := s.ca.IssueClient(store.NewID(), ttl)
	if err != nil {
		return nil, err
	}
	serial := hex.EncodeToString(pair.Cert.SerialNumber.Bytes())
	dev, err := s.st.CreateDevice(userID, name, serial, pair.CertPEM, pair.KeyPEM, ttl)
	if err != nil {
		return nil, err
	}
	return &IssuedDevice{
		Device: dev, CertPEM: pair.CertPEM, KeyPEM: pair.KeyPEM,
		CAPEM: s.ca.CertPEM, Pin: s.ServerPin(),
	}, nil
}

// DeviceBundle loads a device's certificate and decrypts its private key.
func (s *Server) DeviceBundle(dev *store.Device) (certPEM, keyPEM []byte, err error) {
	keyPEM, err = s.st.DeviceKey(dev.ID)
	if err != nil {
		return nil, nil, err
	}
	return dev.CertPEM, keyPEM, nil
}

// BuildProfile renders a client profile for a device.
func (s *Server) BuildProfile(dev *store.Device, subExpires time.Time) (*client.Profile, error) {
	certPEM, keyPEM, err := s.DeviceBundle(dev)
	if err != nil {
		return nil, err
	}
	pol, err := s.cfg.PolicyValue()
	if err != nil {
		return nil, err
	}
	prof := &client.Profile{
		Server:     s.PublicAddr(),
		ServerName: s.cfg.ServerName,
		Pin:        s.ServerPin(),
		Policy:     pol.String(),
		CAPEM:      string(s.ca.CertPEM),
		CertPEM:    string(certPEM),
		KeyPEM:     string(keyPEM),
		UDP:        s.cfg.UDP,
		MTU:        s.cfg.MTU,
		Padding:    client.PaddingConfig{Mode: s.cfg.Padding.Mode, Bucket: s.cfg.Padding.Bucket},
		DeviceID:   dev.ID,
		DeviceName: dev.Name,
	}
	if !subExpires.IsZero() {
		prof.SubscriptionExpires = subExpires.UTC().Format(time.RFC3339)
	}
	// Renewal authorisation is a master-key derived capability, not the
	// subscription token, so profiles never contain the long-lived secret.
	prof.RenewURL = s.renewURL(dev.ID)
	prof.RenewHandle = s.st.Capability("renew", dev.ID, dev.Serial)
	prof.Transport = s.cfg.Transport
	prof.TransportToken = s.st.Capability("h3", dev.ID, dev.Serial)
	if len(s.cfg.ExtraEndpoints) > 0 {
		prof.ServerFallbacks = append([]string(nil), s.cfg.ExtraEndpoints...)
	}
	prof.Shaping = client.ShapingConfig{PacingMs: s.cfg.Shaping.PacingMs, JitterMs: s.cfg.Shaping.JitterMs}
	if s.cfg.FallbackListen != "" {
		prof.FallbackURL = s.fallbackURL()
	}
	return prof, nil
}

// Port returns the configured QUIC port as an integer.
func (s *Server) Port() int {
	_, p, err := net.SplitHostPort(s.cfg.Listen)
	if err != nil {
		return 8443
	}
	n, err := strconv.Atoi(p)
	if err != nil {
		return 8443
	}
	return n
}

// TrojanPort returns the compatibility plane port.
func (s *Server) TrojanPort() int {
	_, p, err := net.SplitHostPort(s.cfg.TrojanListen)
	if err != nil {
		return 443
	}
	n, err := strconv.Atoi(p)
	if err != nil {
		return 443
	}
	return n
}

// FullCertFingerprint returns the SHA-256 of the DER certificate, the format
// mihomo/Clash expects for certificate pinning (colon separated uppercase hex).
func (s *Server) FullCertFingerprint() string {
	sum := sha256.Sum256(s.identity.Cert.Raw)
	h := strings.ToUpper(hex.EncodeToString(sum[:]))
	var b strings.Builder
	for i := 0; i < len(h); i += 2 {
		if i > 0 {
			b.WriteByte(':')
		}
		b.WriteString(h[i : i+2])
	}
	return b.String()
}

// TrojanPasswordForDevice returns the per-device Trojan compatibility password
// advertised in this device's subscription. It is derived from the master key
// (stable across certificate renewals) so the compat plane can verify devices
// without storing plaintext passwords.
func (s *Server) TrojanPasswordForDevice(dev *store.Device) string {
	if dev == nil {
		return ""
	}
	return s.st.Capability("trojan", dev.ID)
}