package admin

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"stellavc/internal/store"
)

// ---------------------------------------------------------------------------
// Password factor

func TestWrongPasswordCreatesNoSession(t *testing.T) {
	a, st := newTestAdmin(t, baseTestConfig(), nil)
	seedUser(t, st, "alice", testPassword, true)
	c := newClient(t, a)

	rec := c.passwordStep("alice", "definitely-not-the-password")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong password status = %d, want 401", rec.Code)
	}
	assertNoSession(t, a, c, st)
	if !hasAction(auditActions(t, st), "auth.password.fail") {
		t.Errorf("missing auth.password.fail audit entry")
	}
}

// A correct password for an account without TOTP must never yield a session:
// the password path requires a second factor.
func TestPasswordCorrectButNoTOTPEnrolledStillNoSession(t *testing.T) {
	a, st := newTestAdmin(t, baseTestConfig(), nil)
	seedUser(t, st, "bob", testPassword, false)
	c := newClient(t, a)

	rec := c.passwordStep("bob", testPassword)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 for account without a second factor", rec.Code)
	}
	assertNoSession(t, a, c, st)
	if c.jar[a.cookieName(cookiePreAuth)] != "" {
		t.Errorf("pre-auth cookie must not be issued without a second factor")
	}
	if !hasAction(auditActions(t, st), "auth.password.nofactor") {
		t.Errorf("missing auth.password.nofactor audit entry")
	}
}

// A correct password only produces the short-lived pre-auth cookie. It must not
// create a session.
func TestPasswordCorrectOnlyCreatesPreAuth(t *testing.T) {
	a, st := newTestAdmin(t, baseTestConfig(), nil)
	seedUser(t, st, "alice", testPassword, true)
	c := newClient(t, a)

	rec := c.passwordStep("alice", testPassword)
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302 to 2FA", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "/login/2fa" {
		t.Fatalf("redirect = %q, want /login/2fa", loc)
	}
	pre := findCookie(rec, a.cookieName(cookiePreAuth))
	if pre == nil {
		t.Fatalf("pre-auth cookie missing; got %v", cookieNames(rec))
	}
	if !pre.HttpOnly || pre.SameSite != http.SameSiteStrictMode || pre.Path != "/" || pre.MaxAge != 300 {
		t.Fatalf("pre-auth cookie attributes unsafe: %+v", pre)
	}
	assertNoSession(t, a, c, st)

	// The 2FA page itself is reachable, the dashboard is not.
	if rec := c.get("/login/2fa"); rec.Code != http.StatusOK {
		t.Errorf("GET /login/2fa = %d, want 200", rec.Code)
	}
	if rec := c.get("/dashboard"); rec.Code != http.StatusFound {
		t.Errorf("GET /dashboard = %d, want redirect while pre-auth only", rec.Code)
	}
}

func findCookie(rec *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// TOTP factor

func TestWrongTOTPCreatesNoSession(t *testing.T) {
	a, st := newTestAdmin(t, baseTestConfig(), nil)
	_, secret := seedUser(t, st, "alice", testPassword, true)
	c := newClient(t, a)
	if rec := c.passwordStep("alice", testPassword); rec.Code != http.StatusFound {
		t.Fatalf("password step = %d", rec.Code)
	}
	rec := c.withCSRF("/auth/totp", url.Values{"code": {wrongTOTPCode(t, secret, a.now())}})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong TOTP status = %d, want 401", rec.Code)
	}
	assertNoSession(t, a, c, st)
	if !hasAction(auditActions(t, st), "auth.totp.fail") {
		t.Errorf("missing auth.totp.fail audit entry")
	}
}

// TOTP cannot be used on its own: without a valid pre-auth cookie the endpoint
// returns 401 before checking any code.
func TestTOTPWithoutPreAuthRejected(t *testing.T) {
	a, st := newTestAdmin(t, baseTestConfig(), nil)
	_, secret := seedUser(t, st, "alice", testPassword, true)
	c := newClient(t, a)
	c.get("/login")
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatalf("code: %v", err)
	}
	rec := c.withCSRF("/auth/totp", url.Values{"code": {code}})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("TOTP without pre-auth = %d, want 401", rec.Code)
	}
	assertNoSession(t, a, c, st)
}

// A TOTP time step can be consumed exactly once.
func TestTOTPReplayRejected(t *testing.T) {
	a, st := newTestAdmin(t, baseTestConfig(), nil)
	_, secret := seedUser(t, st, "alice", testPassword, true)
	fixed := time.Now()
	a.now = func() time.Time { return fixed }
	code, err := totp.GenerateCode(secret, fixed)
	if err != nil {
		t.Fatalf("code: %v", err)
	}

	c := newClient(t, a)
	if rec := c.passwordStep("alice", testPassword); rec.Code != http.StatusFound {
		t.Fatalf("password step = %d", rec.Code)
	}
	if rec := c.withCSRF("/auth/totp", url.Values{"code": {code}}); rec.Code != http.StatusFound {
		t.Fatalf("first TOTP login = %d, want 302", rec.Code)
	}
	if rec := c.withCSRF("/logout", nil); rec.Code != http.StatusFound {
		t.Fatalf("logout = %d", rec.Code)
	}

	c2 := newClient(t, a)
	if rec := c2.passwordStep("alice", testPassword); rec.Code != http.StatusFound {
		t.Fatalf("second password step = %d", rec.Code)
	}
	rec := c2.withCSRF("/auth/totp", url.Values{"code": {code}})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("replayed code status = %d, want 401", rec.Code)
	}
	assertNoSession(t, a, c2, st)
	if !hasAction(auditActions(t, st), "auth.totp.replay") {
		t.Errorf("missing auth.totp.replay audit entry")
	}
}

// ---------------------------------------------------------------------------
// Successful login

func TestCorrectPasswordAndTOTPEstablishesSession(t *testing.T) {
	a, st := newTestAdmin(t, baseTestConfig(), nil)
	user, secret := seedUser(t, st, "alice", testPassword, true)
	c := newClient(t, a)
	rec := c.fullPasswordLogin("alice", testPassword, secret)
	if rec.Code != http.StatusFound {
		t.Fatalf("login = %d, body=%s", rec.Code, rec.Body.String())
	}
	if loc := rec.Header().Get("Location"); loc != "/dashboard" {
		t.Fatalf("login redirect = %q, want /dashboard", loc)
	}

	sessCookie := findCookie(rec, a.cookieName(cookieSession))
	if sessCookie == nil {
		t.Fatalf("session cookie missing: %v", cookieNames(rec))
	}
	if !sessCookie.HttpOnly {
		t.Errorf("session cookie must be HttpOnly")
	}
	if sessCookie.SameSite != http.SameSiteStrictMode {
		t.Errorf("session cookie SameSite = %v, want Strict", sessCookie.SameSite)
	}
	if sessCookie.Path != "/" {
		t.Errorf("session cookie Path = %q, want /", sessCookie.Path)
	}
	if sessCookie.MaxAge != int(a.cfg.SessionIdle.Seconds()) {
		t.Errorf("session cookie MaxAge = %d, want %d", sessCookie.MaxAge, int(a.cfg.SessionIdle.Seconds()))
	}
	if sessCookie.Secure {
		t.Errorf("session cookie must not be Secure over plain HTTP")
	}

	csrfCookie := findCookie(rec, a.cookieName(cookieCSRF))
	if csrfCookie == nil || csrfCookie.HttpOnly {
		t.Errorf("csrf cookie missing or HttpOnly: %+v", csrfCookie)
	}

	// The raw token is tracked by the store only as a SHA-256 digest.
	raw := c.jar[a.cookieName(cookieSession)]
	sess, err := st.SessionByTokenHash(sha256Sum([]byte(raw)))
	if err != nil {
		t.Fatalf("session not stored: %v", err)
	}
	if sess.UserID != user.ID {
		t.Errorf("session user = %q, want %q", sess.UserID, user.ID)
	}
	if sess.AuthMethod != "password+totp" {
		t.Errorf("auth method = %q", sess.AuthMethod)
	}
	if sess.ExpiresAt.Before(time.Now().Add(25 * time.Minute)) {
		t.Errorf("session idle deadline too short: %v", sess.ExpiresAt)
	}

	// Authenticated pages now render.
	if rec := c.get("/dashboard"); rec.Code != http.StatusOK {
		t.Fatalf("GET /dashboard = %d, body=%s", rec.Code, rec.Body.String())
	}
	actions := auditActions(t, st)
	for _, want := range []string{"auth.password.ok", "auth.totp.ok", "auth.login"} {
		if !hasAction(actions, want) {
			t.Errorf("missing audit action %q", want)
		}
	}
}

func TestLoginRevokesPriorSessions(t *testing.T) {
	a, st := newTestAdmin(t, baseTestConfig(), nil)
	user, secret := seedUser(t, st, "alice", testPassword, true)
	rawOld := randomToken(32)
	if _, err := st.CreateSession(user.ID, sha256Sum([]byte(rawOld)), sha256Sum([]byte("csrf")), "passkey", "127.0.0.1", "ua", time.Hour); err != nil {
		t.Fatalf("seed session: %v", err)
	}
	c := newClient(t, a)
	if rec := c.fullPasswordLogin("alice", testPassword, secret); rec.Code != http.StatusFound {
		t.Fatalf("login = %d", rec.Code)
	}
	if _, err := st.SessionByTokenHash(sha256Sum([]byte(rawOld))); err == nil {
		t.Fatalf("prior session still valid after login")
	}
	n, err := st.CountSessions(user.ID)
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	if n != 1 {
		t.Fatalf("session count = %d, want 1", n)
	}
}

// When SecureCookies is enabled the cookies must carry the __Host- prefix and
// the Secure flag.
func TestSecureSessionCookieAttributes(t *testing.T) {
	cfg := baseTestConfig()
	cfg.RPOrigin = "https://localhost:8443"
	cfg.AdminOrigin = "https://localhost:8443"
	cfg.SecureCookies = true
	a, st := newTestAdmin(t, cfg, nil)
	_, secret := seedUser(t, st, "alice", testPassword, true)
	c := newClientAt(t, a, "https://localhost:8443")
	rec := c.fullPasswordLogin("alice", testPassword, secret)
	if rec.Code != http.StatusFound {
		t.Fatalf("login = %d", rec.Code)
	}
	sc := findCookie(rec, "__Host-stellavc_session")
	if sc == nil {
		t.Fatalf("__Host-stellavc_session missing: %v", cookieNames(rec))
	}
	if !sc.Secure || !sc.HttpOnly || sc.SameSite != http.SameSiteStrictMode {
		t.Fatalf("insecure session cookie: %+v", sc)
	}
}

// ---------------------------------------------------------------------------
// CSRF

// csrfSeedLogin creates a user and completes a full password+TOTP login.
func csrfSeedLogin(t *testing.T, a *Admin, st *store.Store) *testClient {
	t.Helper()
	_, secret := seedUser(t, st, "csrfuser", testPassword, true)
	c := newClient(t, a)
	rec := c.fullPasswordLogin("csrfuser", testPassword, secret)
	if rec.Code != http.StatusFound {
		t.Fatalf("login = %d, body=%s", rec.Code, rec.Body.String())
	}
	return c
}

func TestCSRFProtectionMatrix(t *testing.T) {
	a, st := newTestAdmin(t, baseTestConfig(), nil)
	c := csrfSeedLogin(t, a, st)

	// 1. Missing csrf field.
	rec := c.postForm("/sessions/revoke-all", url.Values{})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("missing csrf field = %d, want 403", rec.Code)
	}

	// 2. Wrong Origin with a valid token.
	rec = c.request(http.MethodPost, "/sessions/revoke-all", c.csrfForm(nil), func(r *http.Request) {
		r.Header.Set("Origin", "http://evil.example")
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("wrong origin = %d, want 403", rec.Code)
	}

	// 3. Missing Origin.
	rec = c.request(http.MethodPost, "/sessions/revoke-all", c.csrfForm(nil), func(r *http.Request) {
		r.Header.Del("Origin")
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("missing origin = %d, want 403", rec.Code)
	}

	// 4. Cookie/token mismatch (double submit fails even though the form field
	// could match the session digest only via the cookie).
	rec = c.postForm("/sessions/revoke-all", url.Values{"csrf": {"not-the-cookie-token"}})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("token mismatch = %d, want 403", rec.Code)
	}

	// 5. The unauthenticated login POST is CSRF protected as well.
	fresh := newClient(t, a)
	fresh.get("/login")
	rec = fresh.postForm("/auth/password", url.Values{
		"username": {"alice"}, "password": {testPassword},
	}) // no csrf field
	if rec.Code != http.StatusForbidden {
		t.Fatalf("login without csrf = %d, want 403", rec.Code)
	}

	// None of the rejected requests mutated state: the session is still live.
	if rec := c.get("/dashboard"); rec.Code != http.StatusOK {
		t.Fatalf("session lost after CSRF rejections: %d", rec.Code)
	}
	actions := auditActions(t, st)
	count := 0
	for _, action := range actions {
		if action == "security.csrf.reject" {
			count++
		}
	}
	if count < 4 {
		t.Fatalf("csrf reject audit entries = %d, want >= 4", count)
	}
}

// ---------------------------------------------------------------------------
// Rate limiting / lockout

func TestRateLimitExponentialLockout(t *testing.T) {
	a, st := newTestAdmin(t, baseTestConfig(), nil)
	seedUser(t, st, "alice", testPassword, true)
	secret := mustSecret(t, st, "alice")
	c := newClient(t, a)

	now := time.Now()
	a.limiter = newLimiter(limiterConfig{
		failures: 3,
		base:     time.Minute,
		max:      time.Hour,
		now:      func() time.Time { return now },
	})

	for i := 0; i < 3; i++ {
		if rec := c.passwordStep("alice", "wrong-password"); rec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d = %d, want 401", i+1, rec.Code)
		}
	}
	// Now locked: even a correct password is rejected with 429.
	rec := c.passwordStep("alice", testPassword)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("locked attempt = %d, want 429", rec.Code)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Errorf("missing Retry-After header")
	}
	assertNoSession(t, a, c, st)
	actions := auditActions(t, st)
	for _, want := range []string{"auth.lockout", "auth.rate_limited"} {
		if !hasAction(actions, want) {
			t.Errorf("missing audit action %q", want)
		}
	}

	// Exponential backoff: the next failure after unlock locks for 2 minutes.
	now = now.Add(61 * time.Second)
	if ok, _ := a.limiter.allow("127.0.0.1", "alice"); !ok {
		t.Fatalf("limiter still locked immediately after the first lock window")
	}
	if rec := c.passwordStep("alice", "wrong-again"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("post-unlock failure = %d, want 401", rec.Code)
	}
	ok, wait := a.limiter.allow("127.0.0.1", "alice")
	if ok {
		t.Fatalf("limiter should be locked after another failure")
	}
	if wait < 110*time.Second {
		t.Fatalf("backoff did not double: wait=%s, want >= 110s", wait)
	}

	// A successful full login clears the counters.
	now = now.Add(10 * time.Minute)
	code, err := totp.GenerateCode(secret, time.Now())
	if err != nil {
		t.Fatalf("code: %v", err)
	}
	if rec := c.passwordStep("alice", testPassword); rec.Code != http.StatusFound {
		t.Fatalf("password after unlock = %d", rec.Code)
	}
	if rec := c.withCSRF("/auth/totp", url.Values{"code": {code}}); rec.Code != http.StatusFound {
		t.Fatalf("totp after unlock = %d", rec.Code)
	}
	if ok, _ := a.limiter.allow("127.0.0.1", "alice"); !ok {
		t.Fatalf("limiter not cleared after successful login")
	}
}

// ---------------------------------------------------------------------------
// Audit contents

func TestAuditEntriesContainNoSecrets(t *testing.T) {
	a, st := newTestAdmin(t, baseTestConfig(), nil)
	seedUser(t, st, "alice", testPassword, true)
	secret := mustSecret(t, st, "alice")
	hooks := newFakeHooks(st)
	a.hooks = hooks

	c := newClient(t, a)
	if rec := c.fullPasswordLogin("alice", testPassword, secret); rec.Code != http.StatusFound {
		t.Fatalf("login = %d", rec.Code)
	}
	rawSession := c.jar[a.cookieName(cookieSession)]
	rawCSRF := c.jar[a.cookieName(cookieCSRF)]

	// Device creation (one-time material) and subscription rotation.
	rec := c.withCSRF("/devices", url.Values{"name": {"audit-test-device"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("device create = %d, body=%s", rec.Code, rec.Body.String())
	}
	deviceID := ""
	for _, d := range mustDevices(t, st) {
		if d.Name == "audit-test-device" {
			deviceID = d.ID
		}
	}
	if deviceID == "" {
		t.Fatalf("device was not created")
	}
	if rec := c.withCSRF("/devices/"+deviceID+"/config", nil); rec.Code != http.StatusOK {
		t.Fatalf("config download = %d", rec.Code)
	}
	if rec := c.withCSRF("/devices/"+deviceID+"/subscriptions/rotate", nil); rec.Code != http.StatusOK {
		t.Fatalf("subscription rotate = %d", rec.Code)
	}
	rotated := hooks.lastToken
	if rotated == "" {
		t.Fatalf("hook did not record a rotated token")
	}

	entries, err := st.ListAudit(5000)
	if err != nil {
		t.Fatalf("list audit: %v", err)
	}
	secrets := map[string]string{
		"password":           testPassword,
		"totp secret":        secret,
		"session token":      rawSession,
		"csrf token":         rawCSRF,
		"device private key": "PRIVATE-KEY-MATERIAL-DO-NOT-LOG",
		"subscription token": rotated,
		"issued sub token":   "nvpsub_issuedtoken",
	}
	for _, e := range entries {
		blob := e.Actor + " " + e.Action + " " + e.Target + " " + e.Detail
		for label, secretValue := range secrets {
			if secretValue == "" {
				continue
			}
			if strings.Contains(blob, secretValue) {
				t.Errorf("audit entry leaks %s: seq=%d action=%s detail=%q", label, e.Seq, e.Action, e.Detail)
			}
		}
	}
	for _, want := range []string{"auth.login", "device.issue", "device.config.download", "sub.rotate"} {
		if !hasAction(auditActions(t, st), want) {
			t.Errorf("missing audit action %q", want)
		}
	}
}

// ---------------------------------------------------------------------------
// Helpers used by this file

func assertNoSession(t *testing.T, a *Admin, c *testClient, st *store.Store) {
	t.Helper()
	if raw := c.jar[a.cookieName(cookieSession)]; raw != "" {
		t.Fatalf("unexpected session cookie %q", raw)
	}
	n := 0
	users, _ := st.ListUsers()
	for _, u := range users {
		count, err := st.CountSessions(u.ID)
		if err != nil {
			t.Fatalf("count sessions: %v", err)
		}
		n += count
	}
	if n != 0 {
		t.Fatalf("session rows = %d, want 0", n)
	}
}

func mustSecret(t *testing.T, st *store.Store, username string) string {
	t.Helper()
	u, err := st.GetUserByName(username)
	if err != nil {
		t.Fatalf("lookup user: %v", err)
	}
	secret, err := st.TOTPSecret(u.ID)
	if err != nil {
		t.Fatalf("totp secret: %v", err)
	}
	return string(secret)
}

func mustDevices(t *testing.T, st *store.Store) []*store.Device {
	t.Helper()
	devices, err := st.ListDevices()
	if err != nil {
		t.Fatalf("list devices: %v", err)
	}
	return devices
}
