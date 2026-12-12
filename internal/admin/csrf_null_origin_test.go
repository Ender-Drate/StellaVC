package admin

import (
	"net/http"
	"net/url"
	"testing"
)

// TestCSRFNullOriginFallsBackToToken covers browsers that serialise an opaque
// origin as "null": the double-submit token must still be enforced, and the
// relaxation must be audited.
func TestCSRFNullOriginFallsBackToToken(t *testing.T) {
	a, st := newTestAdmin(t, baseTestConfig(), nil)
	seedUser(t, st, "null-admin", testPassword, false)

	c := newClientAt(t, a, "null")
	c.get("/login")

	// Valid cookie + form token: CSRF passes, authentication fails (non-403).
	rec := c.withCSRF("/auth/password", url.Values{
		"username": {"null-admin"}, "password": {"wrong-password-1"},
	})
	if rec.Code == http.StatusForbidden {
		t.Fatalf("null origin with a valid token was rejected: %s", rec.Body.String())
	}
	if !hasAction(auditActions(t, st), "security.csrf.null_origin_allowed") {
		t.Fatal("null-origin relaxation was not audited")
	}

	// Missing token: still refused.
	rec = c.postForm("/auth/password", url.Values{
		"username": {"null-admin"}, "password": {"wrong-password-1"},
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("null origin without a token = %d, want 403", rec.Code)
	}

	// A concrete but non-matching origin is still refused, token or not.
	evil := newClientAt(t, a, "https://evil.example")
	evil.get("/login")
	if rec := evil.withCSRF("/auth/password", url.Values{
		"username": {"null-admin"}, "password": {"wrong-password-1"},
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("evil origin with a token = %d, want 403", rec.Code)
	}
}
