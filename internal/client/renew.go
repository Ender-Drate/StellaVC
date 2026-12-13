package client

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"gopkg.in/yaml.v3"
)

// Renewal errors.
var (
	// ErrRenewalNotDue is returned when the server refuses an early renewal;
	// the client can keep using the current certificate.
	ErrRenewalNotDue = errors.New("client: certificate renewal not due yet")
	// ErrRenewalRejected covers revoked devices/subscriptions and answered
	// 401/403 responses.
	ErrRenewalRejected = errors.New("client: certificate renewal rejected")
	// ErrNoRenewalMaterial means the profile was not issued by a subscription
	// endpoint (or the renewal fields were stripped).
	ErrNoRenewalMaterial = errors.New("client: profile has no renewal material")
)

// CertExpiry returns the NotAfter time of the device certificate.
func (p *Profile) CertExpiry() (time.Time, error) {
	block, _ := pem.Decode([]byte(p.CertPEM))
	if block == nil || block.Type != "CERTIFICATE" {
		return time.Time{}, errors.New("client: no certificate PEM block")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return time.Time{}, fmt.Errorf("client: parse certificate: %w", err)
	}
	return cert.NotAfter, nil
}

// NeedsRenewal reports whether now is past the halfway point of the device
// certificate's lifetime. It also requires the profile to carry renewal
// material; profiles without it never renew automatically.
func (p *Profile) NeedsRenewal(now time.Time) bool {
	if p.RenewURL == "" || p.RenewHandle == "" {
		return false
	}
	block, _ := pem.Decode([]byte(p.CertPEM))
	if block == nil {
		return false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false
	}
	remaining := cert.NotAfter.Sub(now)
	if remaining <= 0 {
		return false // expired: renewal is a manual decision, not automatic
	}
	total := cert.NotAfter.Sub(cert.NotBefore)
	if total <= 0 {
		return false
	}
	return remaining <= total/2
}

// Renew requests a fresh device certificate from the profile's renew_url. The
// response may only replace certificate material: server identity (endpoint,
// name, CA, pin, policy) must be identical, otherwise the whole response is
// rejected. Local listener overrides are preserved.
func Renew(ctx context.Context, prof *Profile, hc *http.Client) (*Profile, error) {
	if prof.RenewURL == "" || prof.RenewHandle == "" {
		return nil, ErrNoRenewalMaterial
	}
	if hc == nil {
		hc = http.DefaultClient
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, prof.RenewURL, nil)
	if err != nil {
		return nil, fmt.Errorf("client: build renewal request: %w", err)
	}
	req.Header.Set("X-Renew-Handle", prof.RenewHandle)
	req.Header.Set("Accept", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("client: renewal request: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("client: read renewal response: %w", err)
	}
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusConflict:
		return nil, ErrRenewalNotDue
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, fmt.Errorf("%w: invalid renewal handle", ErrRenewalRejected)
	case http.StatusGone:
		return nil, fmt.Errorf("%w: device or subscription revoked", ErrRenewalRejected)
	default:
		return nil, fmt.Errorf("client: renewal returned status %d", resp.StatusCode)
	}
	var next Profile
	if err := json.Unmarshal(body, &next); err != nil {
		return nil, fmt.Errorf("client: parse renewal response: %w", err)
	}
	if next.Server != prof.Server || next.ServerName != prof.ServerName ||
		next.Pin != prof.Pin || next.CAPEM != prof.CAPEM || next.Policy != prof.Policy {
		return nil, errors.New("client: renewal response changed server identity")
	}
	if next.CertPEM == "" || next.KeyPEM == "" || next.RenewHandle == "" {
		return nil, errors.New("client: renewal response is incomplete")
	}
	if err := next.Validate(); err != nil {
		return nil, err
	}
	expiry, err := next.CertExpiry()
	if err != nil {
		return nil, err
	}
	if time.Until(expiry) <= 0 {
		return nil, errors.New("client: renewed certificate is already expired")
	}
	// Preserve local listener overrides that the server does not know about.
	if next.SocksListen == "" {
		next.SocksListen = prof.SocksListen
	}
	if next.HTTPListen == "" {
		next.HTTPListen = prof.HTTPListen
	}
	return &next, nil
}

// SaveProfile writes the profile as YAML using an atomic rename. The file is
// created with 0600 permissions because it contains the device private key.
func SaveProfile(path string, p *Profile) error {
	b, err := yaml.Marshal(p)
	if err != nil {
		return fmt.Errorf("client: marshal profile: %w", err)
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".stellavc-profile-*")
	if err != nil {
		return fmt.Errorf("client: create profile temp file: %w", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("client: chmod profile: %w", err)
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("client: write profile: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("client: sync profile: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("client: close profile: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("client: replace profile: %w", err)
	}
	return nil
}
