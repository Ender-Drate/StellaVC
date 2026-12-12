package admin

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"
)

// bootstrapToken extracts the token from a CreateBootstrap path.
func bootstrapToken(t *testing.T, path string) string {
	t.Helper()
	u, err := url.Parse(path)
	if err != nil {
		t.Fatalf("parse bootstrap path: %v", err)
	}
	token := u.Query().Get("token")
	if token == "" {
		t.Fatalf("bootstrap path has no token: %q", path)
	}
	return token
}

// The bootstrap flow forces a password and a second factor before it consumes
// the one-time token and only then creates a session.
func TestBootstrapFlow(t *testing.T) {
	a, st := newTestAdmin(t, baseTestConfig(), nil)
	user, err := st.CreateUser("bootstrap-admin")
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	path, err := a.CreateBootstrap(user.ID)
	if err != nil {
		t.Fatalf("CreateBootstrap: %v", err)
	}
	token := bootstrapToken(t, path)

	// Only the token hash is stored; the raw token never touches the database.
	key, _ := bootstrapKeys(token)
	value, found, err := st.GetSetting(key)
	if err != nil || !found {
		t.Fatalf("bootstrap record missing: found=%v err=%v", found, err)
	}
	if !strings.Contains(value, user.ID) {
		t.Fatalf("bootstrap record does not name the user: %q", value)
	}
	if strings.Contains(value, token) || strings.Contains(key, token) {
		t.Fatalf("bootstrap record leaks the raw token")
	}

	c := newClient(t, a)
	rec := c.get(path)
	if rec.Code != http.StatusOK {
		t.Fatalf("bootstrap page = %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "设置密码") {
		t.Fatalf("password stage not rendered: %s", rec.Body.String())
	}

	// Step 1: password. No session may exist afterwards.
	rec = c.withCSRF("/bootstrap", url.Values{
		"token": {token}, "action": {"password"},
		"password": {"bootstrap-password-1"}, "password_confirm": {"bootstrap-password-1"},
	})
	if rec.Code != http.StatusFound {
		t.Fatalf("password step = %d, body=%s", rec.Code, rec.Body.String())
	}
	if n, _ := st.CountSessions(user.ID); n != 0 {
		t.Fatalf("session created before the second factor: %d", n)
	}
	reloaded, _ := st.GetUserByID(user.ID)
	if reloaded.PasswordHash == "" {
		t.Fatalf("password hash not stored")
	}

	// Finishing before the second factor must be refused.
	rec = c.withCSRF("/bootstrap", url.Values{"token": {token}, "action": {"finish"}})
	if rec.Code != http.StatusFound {
		t.Fatalf("premature finish = %d", rec.Code)
	}
	if n, _ := st.CountSessions(user.ID); n != 0 {
		t.Fatalf("session created without a second factor")
	}

	// Step 2: TOTP.
	if rec := c.get(path); !strings.Contains(rec.Body.String(), "绑定第二因素") {
		t.Fatalf("second-factor stage not rendered: %s", rec.Body.String())
	}
	if rec := c.withCSRF("/bootstrap", url.Values{"token": {token}, "action": {"totp-begin"}}); rec.Code != http.StatusFound {
		t.Fatalf("totp-begin = %d", rec.Code)
	}
	pending := a.getPendingTOTP(token)
	if pending == nil {
		t.Fatalf("pending TOTP secret missing")
	}
	code, err := totp.GenerateCode(pending.secret, a.now())
	if err != nil {
		t.Fatalf("generate code: %v", err)
	}
	if rec := c.withCSRF("/bootstrap", url.Values{
		"token": {token}, "action": {"totp-confirm"}, "code": {code},
	}); rec.Code != http.StatusFound {
		t.Fatalf("totp-confirm = %d", rec.Code)
	}
	reloaded, _ = st.GetUserByID(user.ID)
	if !reloaded.TOTPEnabled {
		t.Fatalf("TOTP not enabled after confirmation")
	}

	// Step 3: finish consumes the token and only now creates the session.
	if rec := c.get(path); !strings.Contains(rec.Body.String(), "完成并登录") {
		t.Fatalf("finish stage not rendered: %s", rec.Body.String())
	}
	rec = c.withCSRF("/bootstrap", url.Values{"token": {token}, "action": {"finish"}})
	if rec.Code != http.StatusFound {
		t.Fatalf("finish = %d, body=%s", rec.Code, rec.Body.String())
	}
	if loc := rec.Header().Get("Location"); loc != "/dashboard" {
		t.Fatalf("finish redirect = %q", loc)
	}
	if n, _ := st.CountSessions(user.ID); n != 1 {
		t.Fatalf("sessions after bootstrap = %d, want 1", n)
	}
	if rec := c.get("/dashboard"); rec.Code != http.StatusOK {
		t.Fatalf("dashboard after bootstrap = %d", rec.Code)
	}

	// One-time: the record is deleted, so the URL no longer works.
	if _, found, _ := st.GetSetting(key); found {
		t.Fatalf("bootstrap record still present after consumption")
	}
	second := newClient(t, a)
	if rec := second.get(path); rec.Code != http.StatusUnauthorized {
		t.Fatalf("consumed bootstrap token = %d, want 401", rec.Code)
	}

	actions := auditActions(t, st)
	for _, want := range []string{
		"auth.bootstrap.create", "auth.bootstrap.password",
		"auth.bootstrap.totp.enable", "auth.bootstrap.complete",
	} {
		if !hasAction(actions, want) {
			t.Errorf("missing audit action %q", want)
		}
	}
	// No secret material from the bootstrap flow may reach the audit log.
	entries, _ := st.ListAudit(5000)
	for _, e := range entries {
		blob := e.Actor + " " + e.Action + " " + e.Target + " " + e.Detail
		if strings.Contains(blob, "bootstrap-password-1") || strings.Contains(blob, pending.secret) {
			t.Errorf("bootstrap audit leaks a secret: %q", blob)
		}
	}
}

func TestBootstrapTokenExpiry(t *testing.T) {
	a, st := newTestAdmin(t, baseTestConfig(), nil)
	user, _ := st.CreateUser("expiring-admin")
	path, err := a.CreateBootstrap(user.ID)
	if err != nil {
		t.Fatalf("CreateBootstrap: %v", err)
	}
	fixed := time.Now()
	a.now = func() time.Time { return fixed }
	// Created with the real clock, so the record expires 10 minutes later.
	c := newClient(t, a)
	if rec := c.get(path); rec.Code != http.StatusOK {
		t.Fatalf("fresh token = %d", rec.Code)
	}
	a.now = func() time.Time { return fixed.Add(11 * time.Minute) }
	if rec := newClient(t, a).get(path); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expired token = %d, want 401", rec.Code)
	}
}

func TestCreateBootstrapUnknownUser(t *testing.T) {
	a, _ := newTestAdmin(t, baseTestConfig(), nil)
	if _, err := a.CreateBootstrap("does-not-exist"); err == nil {
		t.Fatalf("CreateBootstrap for unknown user must fail")
	}
}

// The bootstrap token is single use: a refused finish keeps it usable, while a
// successful finish deletes it for good.
func TestBootstrapTokenIsSingleUse(t *testing.T) {
	a, st := newTestAdmin(t, baseTestConfig(), nil)
	user, _ := st.CreateUser("single-use")
	path, _ := a.CreateBootstrap(user.ID)
	token := bootstrapToken(t, path)
	c := newClient(t, a)
	c.get(path)
	// Finish without the factors is refused and must not consume the token.
	c.withCSRF("/bootstrap", url.Values{"token": {token}, "action": {"finish"}})
	rec := c.postForm("/bootstrap", c.csrfForm(url.Values{
		"token": {token}, "action": {"password"},
		"password": {"single-use-password"}, "password_confirm": {"single-use-password"},
	}))
	if rec.Code != http.StatusFound {
		t.Fatalf("password step after refused finish = %d", rec.Code)
	}
	// Set TOTP directly so the finish step succeeds, then verify reuse fails.
	key, err := totp.Generate(totp.GenerateOpts{Issuer: "StellaVC", AccountName: "single-use", Period: 30, Digits: 6, SecretSize: 20})
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	sealed, _ := st.SealSecret([]byte(key.Secret()))
	if err := st.SetTOTP(user.ID, sealed, true); err != nil {
		t.Fatalf("set totp: %v", err)
	}
	if rec := c.withCSRF("/bootstrap", url.Values{"token": {token}, "action": {"finish"}}); rec.Code != http.StatusFound {
		t.Fatalf("finish = %d", rec.Code)
	}
	if n, _ := st.CountSessions(user.ID); n != 1 {
		t.Fatalf("sessions after finish = %d, want 1", n)
	}
	if loc := c.withCSRF("/bootstrap", url.Values{"token": {token}, "action": {"finish"}}).Header().Get("Location"); loc == "/dashboard" {
		t.Fatalf("bootstrap token was reusable")
	}
}
