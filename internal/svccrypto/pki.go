package svccrypto

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

// CertPair is a certificate together with its private key and PEM encodings.
type CertPair struct {
	Cert    *x509.Certificate
	CertPEM []byte
	KeyPEM  []byte
	Signer  crypto.Signer
}

// NewSigner returns a fresh Ed25519 private key.
func NewSigner() (crypto.Signer, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return priv, nil
}

func randomSerial() (*big.Int, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	b[0] &= 0x7f
	return new(big.Int).SetBytes(b), nil
}

func encodeCert(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func encodeKey(key crypto.Signer) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// NewCA creates a self-signed Ed25519 certificate authority.
func NewCA(commonName string, ttl time.Duration) (*CertPair, error) {
	return NewCAWith(commonName, ttl, AlgorithmEd25519)
}

// NewCAWith creates a self-signed certificate authority using alg.
func NewCAWith(commonName string, ttl time.Duration, alg KeyAlgorithm) (*CertPair, error) {
	key, err := NewSignerWith(alg)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName, Organization: []string{"StellaVC"}},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(ttl),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	keyPEM, err := encodeKey(key)
	if err != nil {
		return nil, err
	}
	return &CertPair{Cert: cert, CertPEM: encodeCert(der), KeyPEM: keyPEM, Signer: key}, nil
}

func (ca *CertPair) issue(tmpl *x509.Certificate) (*CertPair, error) {
	return ca.issueWith(tmpl, AlgorithmEd25519)
}

// issueWith issues tmpl using a leaf key generated with alg.
func (ca *CertPair) issueWith(tmpl *x509.Certificate, alg KeyAlgorithm) (*CertPair, error) {
	key, err := NewSignerWith(alg)
	if err != nil {
		return nil, err
	}
	tmpl.SerialNumber, err = randomSerial()
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, key.Public(), ca.Signer)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	keyPEM, err := encodeKey(key)
	if err != nil {
		return nil, err
	}
	return &CertPair{Cert: cert, CertPEM: encodeCert(der), KeyPEM: keyPEM, Signer: key}, nil
}

func (ca *CertPair) baseTemplate(cn string, ttl time.Duration, usage x509.ExtKeyUsage) *x509.Certificate {
	now := time.Now()
	return &x509.Certificate{
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"StellaVC"}},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(ttl),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{usage},
		BasicConstraintsValid: true,
	}
}

// IssueServer issues a server certificate for the given hosts (DNS names or IP
// literals).
func (ca *CertPair) IssueServer(hosts []string, ttl time.Duration) (*CertPair, error) {
	return ca.IssueServerWith(hosts, ttl, AlgorithmEd25519)
}

// IssueServerWith issues a server certificate whose leaf key uses alg.
func (ca *CertPair) IssueServerWith(hosts []string, ttl time.Duration, alg KeyAlgorithm) (*CertPair, error) {
	tmpl := ca.baseTemplate("stellavc-server", ttl, x509.ExtKeyUsageServerAuth)
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else if h != "" {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	if len(tmpl.IPAddresses) == 0 && len(tmpl.DNSNames) == 0 {
		return nil, errors.New("nvpcrypto: server certificate needs at least one host")
	}
	return ca.issueWith(tmpl, alg)
}

// IssueClient issues a client certificate for a device. The device ID is the
// certificate CN and is what the server authorises against.
func (ca *CertPair) IssueClient(deviceID string, ttl time.Duration) (*CertPair, error) {
	return ca.IssueClientWith(deviceID, ttl, AlgorithmEd25519)
}

// IssueClientWith issues a device certificate whose leaf key uses alg.
func (ca *CertPair) IssueClientWith(deviceID string, ttl time.Duration, alg KeyAlgorithm) (*CertPair, error) {
	if deviceID == "" {
		return nil, errors.New("nvpcrypto: empty device id")
	}
	tmpl := ca.baseTemplate("device:"+deviceID, ttl, x509.ExtKeyUsageClientAuth)
	return ca.issueWith(tmpl, alg)
}

// SelfSignedServer builds a standalone server certificate (no CA), used for
// development and for pinning-only deployments where client certificates are
// issued by a separate CA.
func SelfSignedServer(hosts []string, ttl time.Duration) (*CertPair, error) {
	ca, err := NewCA("stellavc-server-self", ttl)
	if err != nil {
		return nil, err
	}
	// Reuse the CA key material but present it as an end-entity certificate.
	key := ca.Signer
	tmpl := &x509.Certificate{
		Subject:               pkix.Name{CommonName: "stellavc-server", Organization: []string{"StellaVC"}},
		NotBefore:             time.Now().Add(-5 * time.Minute),
		NotAfter:              time.Now().Add(ttl),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	var errSerial error
	tmpl.SerialNumber, errSerial = randomSerial()
	if errSerial != nil {
		return nil, errSerial
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else if h != "" {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &CertPair{Cert: cert, CertPEM: encodeCert(der), KeyPEM: ca.KeyPEM, Signer: key}, nil
}

// ParseCertPEM parses a single PEM certificate.
func ParseCertPEM(pemBytes []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("nvpcrypto: no certificate PEM block")
	}
	return x509.ParseCertificate(block.Bytes)
}

// ParseKeyPEM parses a PKCS#8 Ed25519 private key.
func ParseKeyPEM(pemBytes []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("nvpcrypto: no private key PEM block")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, errors.New("nvpcrypto: key does not implement crypto.Signer")
	}
	return signer, nil
}

// TLSKeyPair builds a tls.Certificate from PEM material.
func TLSKeyPair(certPEM, keyPEM []byte) (tls.Certificate, error) {
	return tls.X509KeyPair(certPEM, keyPEM)
}

// SPKIFingerprint returns SHA-256 over the DER SubjectPublicKeyInfo, the
// stable pinning value used by clients.
func SPKIFingerprint(cert *x509.Certificate) [32]byte {
	return sha256.Sum256(cert.RawSubjectPublicKeyInfo)
}

// FingerprintHex formats a fingerprint for configuration files.
func FingerprintHex(fp [32]byte) string { return hex.EncodeToString(fp[:]) }

// ParseFingerprint accepts 64 hex characters, optionally with colons.
func ParseFingerprint(s string) ([32]byte, error) {
	var out [32]byte
	clean := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == ':' || s[i] == ' ' {
			continue
		}
		clean = append(clean, s[i])
	}
	if len(clean) != 64 {
		return out, fmt.Errorf("nvpcrypto: fingerprint must be 64 hex chars, got %d", len(clean))
	}
	b, err := hex.DecodeString(string(clean))
	if err != nil {
		return out, err
	}
	copy(out[:], b)
	return out, nil
}

// SavePair writes cert and key PEM files with restrictive permissions.
func SavePair(dir, name string, certPEM, keyPEM []byte) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, name+".crt"), certPEM, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, name+".key"), keyPEM, 0o600); err != nil {
		return err
	}
	return nil
}

// LoadPair reads a pair previously written by SavePair.
func LoadPair(dir, name string) (*CertPair, error) {
	certPEM, err := os.ReadFile(filepath.Join(dir, name+".crt"))
	if err != nil {
		return nil, err
	}
	keyPEM, err := os.ReadFile(filepath.Join(dir, name+".key"))
	if err != nil {
		return nil, err
	}
	cert, err := ParseCertPEM(certPEM)
	if err != nil {
		return nil, err
	}
	signer, err := ParseKeyPEM(keyPEM)
	if err != nil {
		return nil, err
	}
	return &CertPair{Cert: cert, CertPEM: certPEM, KeyPEM: keyPEM, Signer: signer}, nil
}

// ClientTLSConfig builds the client side tls.Config. The server is
// authenticated by chain verification against roots plus an explicit SPKI pin,
// and the key-exchange policy is enforced through CurvePreferences.
func ClientTLSConfig(client *CertPair, roots []*x509.Certificate, pin [32]byte, serverName string, pol Policy) (*tls.Config, error) {
	if !pol.Valid() {
		return nil, fmt.Errorf("nvpcrypto: invalid policy")
	}
	if len(roots) == 0 {
		return nil, errors.New("nvpcrypto: at least one root certificate required")
	}
	cert, err := TLSKeyPair(client.CertPEM, client.KeyPEM)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	for _, r := range roots {
		pool.AddCert(r)
	}
	cfg := &tls.Config{
		MinVersion:             tls.VersionTLS13,
		RootCAs:                pool,
		ServerName:             serverName,
		Certificates:           []tls.Certificate{cert},
		NextProtos:             []string{"stellavc/1"},
		CurvePreferences:       pol.CurvePreferences(),
		SessionTicketsDisabled: true, // force fresh ML-KEM encapsulation per connection
		VerifyConnection: func(cs tls.ConnectionState) error {
			// A downgrade is a signal, not a hard failure: the caller decides
			// whether to continue (Preferred) or refuse (device policy).
			if err := pol.EnforceNegotiated(cs.CurveID); err != nil && !IsDowngrade(err) {
				return err
			}
			if len(cs.PeerCertificates) == 0 {
				return errors.New("nvpcrypto: server presented no certificate")
			}
			if got := SPKIFingerprint(cs.PeerCertificates[0]); got != pin {
				return fmt.Errorf("nvpcrypto: server pin mismatch (got %s)", FingerprintHex(got))
			}
			return nil
		},
	}
	return cfg, nil
}

// ServerTLSConfig builds the server side tls.Config. Clients must present a
// certificate chaining to ca; check is called with the verified leaf and the
// negotiated connection state for revocation and per-device policy decisions.
func ServerTLSConfig(server *CertPair, ca *x509.Certificate, pol Policy, check func(*x509.Certificate, tls.ConnectionState) error) (*tls.Config, error) {
	if !pol.Valid() {
		return nil, fmt.Errorf("nvpcrypto: invalid policy")
	}
	cert, err := TLSKeyPair(server.CertPEM, server.KeyPEM)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	cfg := &tls.Config{
		MinVersion:             tls.VersionTLS13,
		Certificates:           []tls.Certificate{cert},
		ClientAuth:             tls.RequireAndVerifyClientCert,
		ClientCAs:              pool,
		NextProtos:             []string{"stellavc/1"},
		CurvePreferences:       pol.CurvePreferences(),
		SessionTicketsDisabled: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if err := pol.EnforceNegotiated(cs.CurveID); err != nil && !IsDowngrade(err) {
				return err
			}
			if len(cs.PeerCertificates) == 0 {
				return errors.New("nvpcrypto: client presented no certificate")
			}
			if check != nil {
				return check(cs.PeerCertificates[0], cs)
			}
			return nil
		},
	}
	return cfg, nil
}
