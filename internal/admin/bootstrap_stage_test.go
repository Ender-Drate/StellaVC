package admin

import (
	"net/http"
	"net/url"
	"testing"
)

// TestBootstrapStageOrder verifies that the onboarding steps are enforced
// server-side: a bootstrap token alone must not be able to enrol a second
// factor before the password is set, nor to consume the record early.
func TestBootstrapStageOrder(t *testing.T) {
	a, st := newTestAdmin(t, baseTestConfig(), nil)
	user, err := st.CreateUser("stage-admin")
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	path, err := a.CreateBootstrap(user.ID)
	if err != nil {
		t.Fatalf("CreateBootstrap: %v", err)
	}
	token := bootstrapToken(t, path)
	c := newClient(t, a)
	if rec := c.get(path); rec.Code != http.StatusOK {
		t.Fatalf("bootstrap page = %d", rec.Code)
	}

	// totp-begin must be refused before the password and must not mint a secret.
	if rec := c.withCSRF("/bootstrap", url.Values{"token": {token}, "action": {"totp-begin"}}); rec.Code != http.StatusFound {
		t.Fatalf("totp-begin before password = %d", rec.Code)
	}
	if a.getPendingTOTP(token) != nil {
		t.Fatal("pending TOTP secret created before the password was set")
	}

	// totp-confirm must be refused as well.
	if rec := c.withCSRF("/bootstrap", url.Values{
		"token": {token}, "action": {"totp-confirm"}, "code": {"123456"},
	}); rec.Code != http.StatusFound {
		t.Fatalf("totp-confirm before password = %d", rec.Code)
	}

	// Passkey registration is a second factor too: 409 until the password is set.
	if rec := c.withCSRF("/bootstrap/passkey/begin", url.Values{"token": {token}}); rec.Code != http.StatusConflict {
		t.Fatalf("passkey begin before password = %d, body=%s", rec.Code, rec.Body.String())
	}

	// finish must not create a session.
	if rec := c.withCSRF("/bootstrap", url.Values{"token": {token}, "action": {"finish"}}); rec.Code != http.StatusFound {
		t.Fatalf("finish before password = %d", rec.Code)
	}
	if n, _ := st.CountSessions(user.ID); n != 0 {
		t.Fatalf("session created out of order: %d", n)
	}

	// Every rejection is audited.
	entries, err := st.ListAudit(50)
	if err != nil {
		t.Fatal(err)
	}
	rejected := 0
	for _, e := range entries {
		if e.Action == "auth.bootstrap.stage_reject" {
			rejected++
		}
	}
	if rejected < 3 {
		t.Fatalf("expected stage_reject audit entries, got %d", rejected)
	}

	// The token is still usable for the correct order.
	if rec := c.withCSRF("/bootstrap", url.Values{
		"token": {token}, "action": {"password"},
		"password": {"stage-password-1"}, "password_confirm": {"stage-password-1"},
	}); rec.Code != http.StatusFound {
		t.Fatalf("password step after rejections = %d", rec.Code)
	}
	reloaded, err := st.GetUserByID(user.ID)
	if err != nil || reloaded.PasswordHash == "" {
		t.Fatalf("password was not stored: %v", err)
	}
}
