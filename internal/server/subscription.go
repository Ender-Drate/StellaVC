package server

import (
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"stellavc/internal/store"
	"stellavc/internal/sub"
	"stellavc/internal/svccrypto"
)

// tokenPattern validates the exact subscription token shape. Tokens are
// nvpsub_ followed by 43 base64url characters.
var tokenPattern = regexp.MustCompile(`^nvpsub_[A-Za-z0-9_-]{43}$`)

// subLimiter limits subscription fetches per client IP.
type subLimiter struct {
	mu     sync.Mutex
	window time.Time
	counts map[string]int
	limit  int
	per    time.Duration
}

func newSubLimiter(limit int, per time.Duration) *subLimiter {
	return &subLimiter{counts: make(map[string]int), limit: limit, per: per, window: time.Now()}
}

func (l *subLimiter) allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if time.Since(l.window) > l.per {
		l.window = time.Now()
		l.counts = make(map[string]int)
	}
	if l.counts[ip] >= l.limit {
		return false
	}
	l.counts[ip]++
	return true
}

// SubscriptionHandler serves device profiles and Nextin/Clash bridges.
func (s *Server) SubscriptionHandler() http.Handler {
	mux := http.NewServeMux()
	limiter := newSubLimiter(30, time.Minute)
	renewLimiter := newSubLimiter(6, time.Minute)
	mux.HandleFunc("/api/v1/sub/", func(w http.ResponseWriter, r *http.Request) {
		if !limiter.allow(clientIP(r)) {
			http.Error(w, "rate limited", http.StatusTooManyRequests)
			return
		}
		s.handleSubscription(w, r)
	})
	mux.HandleFunc("/api/v1/renew/", func(w http.ResponseWriter, r *http.Request) {
		if !renewLimiter.allow(clientIP(r)) {
			w.Header().Set("Retry-After", "60")
			http.Error(w, "rate limited", http.StatusTooManyRequests)
			return
		}
		s.handleRenew(w, r)
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write([]byte("ok\n"))
	})
	return mux
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *Server) handleSubscription(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/v1/sub/")
	if rest == "" {
		http.NotFound(w, r)
		return
	}
	format := "yaml"
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		format = rest[i+1:]
		rest = rest[:i]
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !tokenPattern.MatchString(rest) {
		// Never echo the presented value: it may be a mistyped real token.
		s.log.Info("subscription: malformed token", "remote", clientIP(r))
		http.NotFound(w, r)
		return
	}
	subRec, err := s.st.SubscriptionByToken(rest)
	if err != nil {
		s.log.Info("subscription: unknown token", "token", store.TokenDisplay(rest), "remote", clientIP(r))
		http.NotFound(w, r)
		return
	}
	now := time.Now()
	if subRec.Revoked() || subRec.Expired(now) {
		s.log.Info("subscription: revoked or expired", "prefix", subRec.TokenPrefix, "device", subRec.DeviceID)
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "subscription revoked or expired", http.StatusGone)
		return
	}
	dev, err := s.st.GetDevice(subRec.DeviceID)
	if err != nil || dev.Revoked() || dev.Expired(now) {
		s.log.Info("subscription: device unavailable", "device", subRec.DeviceID)
		http.Error(w, "subscription unavailable", http.StatusGone)
		return
	}
	prof, err := s.BuildProfile(dev, subRec.ExpiresAt)
	if err != nil {
		s.log.Error("subscription: build profile failed", "device", dev.ID, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	switch format {
	case "yaml", "":
		b, err := yaml.Marshal(prof)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
		w.Write(b)
	case "json":
		b, err := json.MarshalIndent(prof, "", "  ")
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Write(b)
	case "clash":
		b, err := s.renderClash(dev)
		if err != nil {
			s.log.Info("subscription: clash render unavailable", "device", dev.ID, "err", err)
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
		w.Write(b)
	default:
		http.NotFound(w, r)
	}
}

// handleRenew issues a fresh device certificate when the current one is close
// to expiry. It is authorised by a master-key derived capability supplied in
// the X-Renew-Handle header, so profiles never embed the subscription token.
func (s *Server) handleRenew(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	deviceID := strings.TrimPrefix(r.URL.Path, "/api/v1/renew/")
	if deviceID == "" || strings.Contains(deviceID, "/") {
		http.NotFound(w, r)
		return
	}
	dev, err := s.st.GetDevice(deviceID)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if dev.Revoked() {
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "device revoked", http.StatusGone)
		return
	}
	handle := r.Header.Get("X-Renew-Handle")
	want := s.st.Capability("renew", dev.ID, dev.Serial)
	if handle == "" || subtle.ConstantTimeCompare([]byte(handle), []byte(want)) != 1 {
		s.log.Info("renewal: bad handle", "device", dev.ID, "remote", clientIP(r))
		http.Error(w, "invalid renewal handle", http.StatusUnauthorized)
		return
	}
	active, err := s.st.HasActiveSubscription(dev.ID)
	if err != nil {
		s.log.Error("renewal: subscription lookup failed", "device", dev.ID, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if !active {
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "subscription expired or revoked", http.StatusGone)
		return
	}
	window := s.cfg.DeviceRenewWindow.Duration()
	if window <= 0 {
		window = 7 * 24 * time.Hour
	}
	if time.Until(dev.ExpiresAt) > window {
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "certificate renewal not due yet", http.StatusConflict)
		return
	}
	// Keep the existing Subject CN (the device identity) across renewals.
	cn := "device:" + dev.ID
	if old, perr := svccrypto.ParseCertPEM(dev.CertPEM); perr == nil && old.Subject.CommonName != "" {
		cn = old.Subject.CommonName
	}
	ttl := s.cfg.DeviceCertTTL.Duration()
	if ttl <= 0 {
		ttl = 30 * 24 * time.Hour
	}
	pair, err := s.ca.IssueClient(strings.TrimPrefix(cn, "device:"), ttl)
	if err != nil {
		s.log.Error("renewal: issue certificate failed", "device", dev.ID, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	serial := hex.EncodeToString(pair.Cert.SerialNumber.Bytes())
	dev, err = s.st.RenewDeviceCert(dev.ID, serial, pair.CertPEM, pair.KeyPEM, ttl)
	if err != nil {
		s.log.Error("renewal: store update failed", "device", dev.ID, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	prof, err := s.BuildProfile(dev, time.Time{})
	if err != nil {
		s.log.Error("renewal: build profile failed", "device", dev.ID, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	_ = s.st.AppendAudit("subscription", "device.renew", dev.ID,
		fmt.Sprintf("certificate renewed, serial %s..., expires %s", serial[:8], dev.ExpiresAt.UTC().Format(time.RFC3339)))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(prof)
}

// renderClash builds the Nextin (Clash/mihomo) subscription for a device.
func (s *Server) renderClash(dev *store.Device) ([]byte, error) {
	cfg := sub.Config{MixedPort: sub.DefaultMixedPort, LogLevel: "warning", Mode: "rule"}
	name := dev.Name
	if name == "" {
		name = "stellavc"
	}
	if s.cfg.TrojanEnable {
		cfg.Nodes = append(cfg.Nodes, sub.Node{
			Type:        sub.NodeTrojan,
			Name:        "StellaVC compat " + name,
			Server:      s.cfg.ServerName,
			Port:        s.TrojanPort(),
			Password:    s.TrojanPasswordForDevice(dev),
			SNI:         s.cfg.ServerName,
			Fingerprint: s.FullCertFingerprint(),
			UDP:         true,
		})
	}
	if s.cfg.ClashBridge != "" {
		host, portStr, err := net.SplitHostPort(s.cfg.ClashBridge)
		if err == nil {
			if port, perr := strconv.Atoi(portStr); perr == nil {
				cfg.Nodes = append(cfg.Nodes, sub.Node{
					Type:   sub.NodeSocks5,
					Name:   "StellaVC bridge " + name,
					Server: host,
					Port:   port,
					UDP:    true,
				})
			}
		}
	}
	if len(cfg.Nodes) == 0 {
		return nil, errNoClashTarget
	}
	return cfg.Render()
}

type subError string

func (e subError) Error() string { return string(e) }

const errNoClashTarget subError = "no Nextin target configured: set trojan_enable or clash_bridge"
