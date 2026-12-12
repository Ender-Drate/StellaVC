package admin

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	"stellavc/internal/store"
)

// testOrigin is the exact origin used by all test clients. It is compatible
// with RPID "localhost".
const testOrigin = "http://localhost:8081"

const testPassword = "correct horse battery staple"

// baseTestConfig returns a loopback HTTP configuration (SecureCookies off).
func baseTestConfig() Config {
	return Config{
		RPID:            "localhost",
		RPOrigin:        testOrigin,
		AdminOrigin:     testOrigin,
		SessionIdle:     30 * time.Minute,
		SessionAbsolute: 12 * time.Hour,
		SecureCookies:   false,
	}
}

// newTestAdmin builds an Admin backed by a fresh temporary SQLite database.
func newTestAdmin(t *testing.T, cfg Config, hooks Hooks) (*Admin, *store.Store) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "admin.db"), make([]byte, 32))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	a, err := New(cfg, st, hooks, log)
	if err != nil {
		t.Fatalf("new admin: %v", err)
	}
	return a, st
}

// seedUser creates a user with an optional password and TOTP secret.
func seedUser(t *testing.T, st *store.Store, username, password string, totpEnabled bool) (*store.User, string) {
	t.Helper()
	u, err := st.CreateUser(username)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	if password != "" {
		hash, err := store.HashPassword(password)
		if err != nil {
			t.Fatalf("hash password: %v", err)
		}
		if err := st.SetPassword(u.ID, hash); err != nil {
			t.Fatalf("set password: %v", err)
		}
	}
	var secret string
	if totpEnabled {
		key, err := totp.Generate(totp.GenerateOpts{
			Issuer: "StellaVC", AccountName: username, Period: 30, Digits: otp.DigitsSix, SecretSize: 20,
		})
		if err != nil {
			t.Fatalf("generate totp: %v", err)
		}
		secret = key.Secret()
		sealed, err := st.SealSecret([]byte(secret))
		if err != nil {
			t.Fatalf("seal totp: %v", err)
		}
		if err := st.SetTOTP(u.ID, sealed, true); err != nil {
			t.Fatalf("set totp: %v", err)
		}
	}
	u, err = st.GetUserByID(u.ID)
	if err != nil {
		t.Fatalf("reload user: %v", err)
	}
	return u, secret
}

// fakeHooks is a server stand-in that performs the corresponding store writes.
type fakeHooks struct {
	st *store.Store

	mu           sync.Mutex
	issueCalls   int
	revokeCalls  int
	rotateCalls  int
	revokeSubs   int
	lastToken    string
	stats        map[string]string
	policy       string
	issuedKeyPEM []byte
}

func newFakeHooks(st *store.Store) *fakeHooks {
	return &fakeHooks{
		st:           st,
		stats:        map[string]string{"connections": "7", "hybrid_handshakes": "5"},
		policy:       "hybrid-preferred",
		issuedKeyPEM: []byte("PRIVATE-KEY-MATERIAL-DO-NOT-LOG"),
	}
}

func (f *fakeHooks) IssueDevice(userID, name string, ttl time.Duration) (*DeviceIssue, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.issueCalls++
	dev, err := f.st.CreateDevice(userID, name, "serial-"+randomToken(6),
		[]byte("CERTIFICATE-PEM"), f.issuedKeyPEM, ttl)
	if err != nil {
		return nil, err
	}
	return &DeviceIssue{
		DeviceID:          dev.ID,
		Name:              name,
		Serial:            dev.Serial,
		CertPEM:           dev.CertPEM,
		KeyPEM:            f.issuedKeyPEM,
		CAPEM:             []byte("CA-CERTIFICATE-PEM"),
		Pin:               "123456",
		ServerAddr:        "localhost:8443",
		SubscriptionToken: "nvpsub_issuedtoken" + dev.ID,
		SubscriptionURL:   "https://localhost:8443/api/v1/sub/nvpsub_issuedtoken" + dev.ID,
	}, nil
}

func (f *fakeHooks) RevokeDevice(deviceID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.revokeCalls++
	return f.st.RevokeDevice(deviceID)
}

func (f *fakeHooks) RotateSubscription(deviceID string, ttl time.Duration) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rotateCalls++
	token, _, err := f.st.CreateSubscription(deviceID, "stellavc", ttl, "")
	f.lastToken = token
	return token, err
}

func (f *fakeHooks) RevokeSubscription(id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.revokeSubs++
	return f.st.RevokeSubscription(id)
}

func (f *fakeHooks) RevokeSessionsForUser(string) int   { return 0 }
func (f *fakeHooks) RevokeSessionsForDevice(string) int { return 0 }
func (f *fakeHooks) ServerStats() map[string]string     { return f.stats }
func (f *fakeHooks) ServerPolicy() string               { return f.policy }

// testClient is a minimal cookie-jar HTTP client for the admin handler.
type testClient struct {
	t      *testing.T
	a      *Admin
	h      http.Handler
	jar    map[string]string
	origin string
}

func newClient(t *testing.T, a *Admin) *testClient {
	t.Helper()
	return newClientAt(t, a, testOrigin)
}

func newClientAt(t *testing.T, a *Admin, origin string) *testClient {
	t.Helper()
	return &testClient{t: t, a: a, h: a.Handler(), jar: make(map[string]string), origin: origin}
}

func (c *testClient) cookieHeader() string {
	parts := make([]string, 0, len(c.jar))
	for k, v := range c.jar {
		parts = append(parts, k+"="+v)
	}
	return strings.Join(parts, "; ")
}

func (c *testClient) absorb(rec *httptest.ResponseRecorder) {
	for _, sc := range rec.Result().Cookies() {
		if sc.MaxAge < 0 {
			delete(c.jar, sc.Name)
			continue
		}
		c.jar[sc.Name] = sc.Value
	}
}

func (c *testClient) request(method, target string, form url.Values, mutate func(*http.Request)) *httptest.ResponseRecorder {
	c.t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	r := httptest.NewRequest(method, target, body)
	r.RemoteAddr = "127.0.0.1:54321"
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if c.origin != "" {
		r.Header.Set("Origin", c.origin)
	}
	if ch := c.cookieHeader(); ch != "" {
		r.Header.Set("Cookie", ch)
	}
	if mutate != nil {
		mutate(r)
	}
	rec := httptest.NewRecorder()
	c.h.ServeHTTP(rec, r)
	c.absorb(rec)
	return rec
}

func (c *testClient) get(target string) *httptest.ResponseRecorder {
	return c.request(http.MethodGet, target, nil, nil)
}

func (c *testClient) postForm(target string, form url.Values) *httptest.ResponseRecorder {
	return c.request(http.MethodPost, target, form, nil)
}

// postJSON sends a JSON body with the CSRF header required by the API routes.
func (c *testClient) postJSON(target string, value any) *httptest.ResponseRecorder {
	c.t.Helper()
	body, err := json.Marshal(value)
	if err != nil {
		c.t.Fatalf("marshal json: %v", err)
	}
	return c.request(http.MethodPost, target, nil, func(r *http.Request) {
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-CSRF-Token", c.csrf())
		r.Header.Set("Accept", "application/json")
	})
}

func (c *testClient) csrf() string { return c.jar[c.a.cookieName(cookieCSRF)] }

func (c *testClient) csrfForm(extra url.Values) url.Values {
	form := url.Values{"csrf": {c.csrf()}}
	for k, v := range extra {
		form[k] = v
	}
	return form
}

// withCSRF sends a form POST including a valid CSRF token.
func (c *testClient) withCSRF(target string, extra url.Values) *httptest.ResponseRecorder {
	return c.postForm(target, c.csrfForm(extra))
}

// passwordStep submits the password factor and returns the response.
func (c *testClient) passwordStep(username, password string) *httptest.ResponseRecorder {
	c.get("/login")
	return c.postForm("/auth/password", c.csrfForm(url.Values{
		"username": {username},
		"password": {password},
	}))
}

// fullPasswordLogin completes both factors.
func (c *testClient) fullPasswordLogin(username, password, secret string) *httptest.ResponseRecorder {
	rec := c.passwordStep(username, password)
	if rec.Code != http.StatusFound {
		return rec
	}
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		c.t.Fatalf("generate code: %v", err)
	}
	return c.withCSRF("/auth/totp", url.Values{"code": {code}})
}

// wrongTOTPCode returns a 6 digit code that is not valid in the current window.
func wrongTOTPCode(t *testing.T, secret string, now time.Time) string {
	t.Helper()
	code, err := totp.GenerateCode(secret, now)
	if err != nil {
		t.Fatalf("generate code: %v", err)
	}
	digits := []byte(code)
	for attempt := 0; attempt < 10; attempt++ {
		digits[0] = '0' + (digits[0]-'0'+1)%10
		candidate := string(digits)
		if _, ok := matchTOTPStep(secret, candidate, now); !ok {
			return candidate
		}
	}
	t.Fatalf("could not build an invalid TOTP code")
	return ""
}

// auditActions returns the action names recorded so far.
func auditActions(t *testing.T, st *store.Store) []string {
	t.Helper()
	entries, err := st.ListAudit(5000)
	if err != nil {
		t.Fatalf("list audit: %v", err)
	}
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.Action)
	}
	return out
}

func hasAction(actions []string, want string) bool {
	for _, a := range actions {
		if a == want {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Configuration

func TestNewConfigValidation(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "cfg.db"), make([]byte, 32))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	cases := []struct {
		name string
		cfg  Config
		ok   bool
	}{
		{"missing RPID", Config{RPOrigin: testOrigin}, false},
		{"missing origins", Config{RPID: "localhost"}, false},
		{"IP origin with domain RPID", Config{RPID: "localhost", RPOrigin: "http://127.0.0.1:8081"}, false},
		{"mismatched origin host", Config{RPID: "example.com", RPOrigin: "https://example.org"}, false},
		{"origin with path", Config{RPID: "localhost", RPOrigin: "http://localhost:8081/app"}, false},
		{"valid", baseTestConfig(), true},
		{"https forces secure cookies", Config{RPID: "localhost", RPOrigin: "https://localhost:8443"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, err := New(tc.cfg, st, nil, log)
			if tc.ok {
				if err != nil {
					t.Fatalf("expected success, got %v", err)
				}
				if a.cfg.SessionIdle != 30*time.Minute || a.cfg.SessionAbsolute != 12*time.Hour {
					t.Fatalf("defaults not applied: %+v", a.cfg)
				}
				if strings.HasPrefix(tc.cfg.RPOrigin, "https://") && !a.cfg.SecureCookies {
					t.Fatalf("https origin must force SecureCookies")
				}
				return
			}
			if err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}

	// Inconsistent session windows are rejected.
	bad := baseTestConfig()
	bad.SessionIdle = 24 * time.Hour
	bad.SessionAbsolute = time.Hour
	if _, err := New(bad, st, nil, log); err == nil {
		t.Fatalf("expected idle>absolute to be rejected")
	}
}

// ---------------------------------------------------------------------------
// Unauthenticated access matrix

func TestUnauthenticatedRoutesRejected(t *testing.T) {
	a, _ := newTestAdmin(t, baseTestConfig(), nil)
	c := newClient(t, a)

	if len(a.routes) == 0 {
		t.Fatal("no routes registered")
	}
	checkedPages, checkedAPIs := 0, 0
	for _, rt := range a.routes {
		target := strings.ReplaceAll(rt.Pattern, "{id}", "does-not-matter")
		rec := c.request(rt.Method, target, nil, nil)
		switch rt.Kind {
		case routePage:
			checkedPages++
			if rec.Code != http.StatusFound {
				t.Errorf("%s %s: unauthenticated status = %d, want 302", rt.Method, rt.Pattern, rec.Code)
			}
			if loc := rec.Header().Get("Location"); loc != "/login" {
				t.Errorf("%s %s: redirect %q, want /login", rt.Method, rt.Pattern, loc)
			}
		case routeAPI:
			checkedAPIs++
			if rec.Code != http.StatusUnauthorized {
				t.Errorf("%s %s: unauthenticated status = %d, want 401", rt.Method, rt.Pattern, rec.Code)
			}
		}
	}
	if checkedPages == 0 || checkedAPIs == 0 {
		t.Fatalf("route matrix incomplete: pages=%d apis=%d", checkedPages, checkedAPIs)
	}

	// The login page and static asset are deliberately public.
	if rec := c.get("/login"); rec.Code != http.StatusOK {
		t.Errorf("GET /login = %d, want 200", rec.Code)
	}
	if rec := c.get("/static/webauthn.js"); rec.Code != http.StatusOK {
		t.Errorf("GET /static/webauthn.js = %d, want 200", rec.Code)
	} else if !strings.Contains(rec.Body.String(), "navigator.credentials") {
		t.Errorf("static JS is missing the WebAuthn calls")
	}
}

// ---------------------------------------------------------------------------
// Security headers

func TestSecurityHeaders(t *testing.T) {
	a, _ := newTestAdmin(t, baseTestConfig(), nil)
	c := newClient(t, a)
	rec := c.get("/login")

	csp := rec.Header().Get("Content-Security-Policy")
	for _, want := range []string{
		"default-src 'self'",
		"script-src 'self' 'nonce-",
		"style-src 'self' 'unsafe-inline'",
		"frame-ancestors 'none'",
	} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP %q missing %q", csp, want)
		}
	}
	// The nonce in the header must be a fresh random value on every response.
	if csp == c.get("/login").Header().Get("Content-Security-Policy") {
		t.Errorf("CSP nonce was reused between requests")
	}
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q, want nosniff", got)
	}
	if got := rec.Header().Get("Referrer-Policy"); got != "no-referrer" {
		t.Errorf("Referrer-Policy = %q, want no-referrer", got)
	}
	if got := rec.Header().Get("X-Frame-Options"); got != "DENY" {
		t.Errorf("X-Frame-Options = %q, want DENY", got)
	}
	if got := rec.Header().Get("Server"); got != "" {
		t.Errorf("Server header leaked: %q", got)
	}
	if got := rec.Header().Get("Strict-Transport-Security"); got != "" {
		t.Errorf("HSTS must not be sent over plain HTTP: %q", got)
	}

	// HTTPS deployments must send HSTS and the __Host- cookie prefix.
	secureCfg := baseTestConfig()
	secureCfg.RPOrigin = "https://localhost:8443"
	secureCfg.AdminOrigin = "https://localhost:8443"
	secureCfg.SecureCookies = true
	sa, _ := newTestAdmin(t, secureCfg, nil)
	sc := newClientAt(t, sa, "https://localhost:8443")
	srec := sc.get("/login")
	if got := srec.Header().Get("Strict-Transport-Security"); !strings.Contains(got, "max-age=") {
		t.Errorf("HSTS missing on HTTPS config: %q", got)
	}
	if !hasCookieNamed(srec, "__Host-stellavc_csrf") {
		t.Errorf("expected __Host-stellavc_csrf cookie, got %v", cookieNames(srec))
	}
}

func cookieNames(rec *httptest.ResponseRecorder) []string {
	var out []string
	for _, c := range rec.Result().Cookies() {
		out = append(out, c.Name)
	}
	return out
}

func hasCookieNamed(rec *httptest.ResponseRecorder, name string) bool {
	for _, c := range rec.Result().Cookies() {
		if c.Name == name {
			return true
		}
	}
	return false
}

// The login page must issue exactly one CSRF cookie and embed the very same
// token in the form; two conflicting Set-Cookie headers used to be emitted.
func TestLoginPageIssuesSingleCSRFCookie(t *testing.T) {
	a, _ := newTestAdmin(t, baseTestConfig(), nil)
	c := newClient(t, a)
	rec := c.get("/login")
	var csrfCookies []*http.Cookie
	for _, ck := range rec.Result().Cookies() {
		if ck.Name == a.cookieName(cookieCSRF) {
			csrfCookies = append(csrfCookies, ck)
		}
	}
	if len(csrfCookies) != 1 {
		t.Fatalf("CSRF Set-Cookie count = %d, want 1", len(csrfCookies))
	}
	want := `name="csrf" value="` + csrfCookies[0].Value + `"`
	if !strings.Contains(rec.Body.String(), want) {
		t.Fatalf("rendered form CSRF token does not match the issued cookie")
	}
}

// ---------------------------------------------------------------------------
// Session deadlines

func TestSessionIdleAndAbsoluteTimeouts(t *testing.T) {
	a, st := newTestAdmin(t, baseTestConfig(), nil)
	u, secret := seedUser(t, st, "alice", testPassword, true)
	_ = u
	c := newClient(t, a)
	if rec := c.fullPasswordLogin("alice", testPassword, secret); rec.Code != http.StatusFound {
		t.Fatalf("login status = %d, body=%s", rec.Code, rec.Body.String())
	}

	// Idle expiry: move the stored idle deadline into the past.
	past := time.Now().Add(-time.Hour).Unix()
	if _, err := st.DB().Exec(`UPDATE admin_sessions SET expires_at=?`, past); err != nil {
		t.Fatalf("update session: %v", err)
	}
	if rec := c.get("/dashboard"); rec.Code != http.StatusFound || rec.Header().Get("Location") != "/login" {
		t.Fatalf("idle-expired session: status=%d loc=%q", rec.Code, rec.Header().Get("Location"))
	}

	// Absolute expiry: a session whose created_at is older than the absolute
	// limit must be refused even though its idle deadline is still in the
	// future. It is created directly to avoid reusing the consumed TOTP step.
	c2 := newClient(t, a)
	raw := randomToken(32)
	csrf := randomToken(32)
	if _, err := st.CreateSession(u.ID, sha256Sum([]byte(raw)), sha256Sum([]byte(csrf)),
		"passkey", "127.0.0.1", "ua", time.Hour); err != nil {
		t.Fatalf("seed session: %v", err)
	}
	c2.jar[a.cookieName(cookieSession)] = raw
	c2.jar[a.cookieName(cookieCSRF)] = csrf
	old := time.Now().Add(-13 * time.Hour).Unix()
	if _, err := st.DB().Exec(`UPDATE admin_sessions SET created_at=?, expires_at=?`, old, time.Now().Add(time.Hour).Unix()); err != nil {
		t.Fatalf("update session: %v", err)
	}
	if rec := c2.get("/dashboard"); rec.Code != http.StatusFound || rec.Header().Get("Location") != "/login" {
		t.Fatalf("absolute-expired session: status=%d loc=%q", rec.Code, rec.Header().Get("Location"))
	}
	// Expired sessions are removed from the store, not just ignored.
	n, err := st.CountSessions(u.ID)
	if err != nil {
		t.Fatalf("count sessions: %v", err)
	}
	if n != 0 {
		t.Fatalf("expired sessions remain in store: %d", n)
	}
}
