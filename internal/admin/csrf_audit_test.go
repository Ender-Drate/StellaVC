package admin

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"stellavc/internal/store"
)

// TestCSRFRejectAuditsOrigin verifies that a rejection records the received
// Origin (or "<missing>") and never the CSRF token or cookie value.
func TestCSRFRejectAuditsOrigin(t *testing.T) {
	a, st := newTestAdmin(t, baseTestConfig(), nil)

	c := newClientAt(t, a, "https://evil.example")
	c.get("/login")
	rec := c.withCSRF("/auth/password", url.Values{
		"username": {"nobody"}, "password": {"whatever-1"},
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("mismatched origin = %d, want 403", rec.Code)
	}
	detail := lastRejectDetail(t, st)
	if !strings.Contains(detail, "reason=origin mismatch") {
		t.Fatalf("audit detail = %q", detail)
	}
	if !strings.Contains(detail, "origin=https://evil.example") {
		t.Fatalf("audit detail does not record the origin: %q", detail)
	}
	if tok := c.csrf(); tok != "" && strings.Contains(detail, tok) {
		t.Fatalf("audit leaked the csrf token: %q", detail)
	}

	noOrigin := newClientAt(t, a, "")
	noOrigin.get("/login")
	if rec := noOrigin.withCSRF("/auth/password", url.Values{
		"username": {"nobody"}, "password": {"whatever-1"},
	}); rec.Code != http.StatusForbidden {
		t.Fatalf("missing origin = %d, want 403", rec.Code)
	}
	if detail := lastRejectDetail(t, st); !strings.Contains(detail, "origin=<missing>") {
		t.Fatalf("audit detail does not record the missing origin: %q", detail)
	}
}

func lastRejectDetail(t *testing.T, st *store.Store) string {
	t.Helper()
	entries, err := st.ListAudit(50)
	if err != nil {
		t.Fatalf("list audit: %v", err)
	}
	for _, e := range entries {
		if e.Action == "security.csrf.reject" {
			return e.Detail
		}
	}
	t.Fatal("no security.csrf.reject audit entry")
	return ""
}
