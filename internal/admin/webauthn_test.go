package admin

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"stellavc/internal/store"
)

// coseES256 encodes an ECDSA P-256 public key as a COSE_Key map:
// {1:2, 3:-7, -1:1, -2:x, -3:y}. Hand-encoded to avoid an extra module
// dependency in tests.
func coseES256(pub *ecdsa.PublicKey) []byte {
	x := pub.X.FillBytes(make([]byte, 32))
	y := pub.Y.FillBytes(make([]byte, 32))
	out := []byte{0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20}
	out = append(out, x...)
	out = append(out, 0x22, 0x58, 0x20)
	out = append(out, y...)
	return out
}

// seedPasskey generates an ES256 key pair and stores the credential row.
func seedPasskey(t *testing.T, st *store.Store, userID string) (*ecdsa.PrivateKey, []byte, *store.Credential) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	credID := make([]byte, 32)
	if _, err := rand.Read(credID); err != nil {
		t.Fatalf("cred id: %v", err)
	}
	cred := &store.Credential{
		UserID:       userID,
		CredentialID: credID,
		PublicKey:    coseES256(&priv.PublicKey),
		Name:         "test-passkey",
		SignCount:    0,
	}
	if err := st.AddCredential(cred); err != nil {
		t.Fatalf("add credential: %v", err)
	}
	return priv, credID, cred
}

type beginOptions struct {
	PublicKey struct {
		Challenge          string `json:"challenge"`
		RPID               string `json:"rpId"`
		UserVerification   string `json:"userVerification"`
		AllowedCredentials []struct {
			ID string `json:"id"`
		} `json:"allowCredentials"`
	} `json:"publicKey"`
}

func parseBeginOptions(t *testing.T, rec *httptest.ResponseRecorder) beginOptions {
	t.Helper()
	var opts beginOptions
	if err := json.Unmarshal(rec.Body.Bytes(), &opts); err != nil {
		t.Fatalf("parse begin options: %v (body=%s)", err, rec.Body.String())
	}
	return opts
}

// buildES256Assertion constructs the JSON assertion a browser would return.
func buildES256Assertion(t *testing.T, priv *ecdsa.PrivateKey, credID []byte, challenge, origin string, userHandle []byte, counter uint32) map[string]any {
	t.Helper()
	rpIDHash := sha256.Sum256([]byte("localhost"))
	authData := make([]byte, 0, 37)
	authData = append(authData, rpIDHash[:]...)
	authData = append(authData, 0x01|0x04) // UP | UV
	var counterBuf [4]byte
	binary.BigEndian.PutUint32(counterBuf[:], counter)
	authData = append(authData, counterBuf[:]...)

	clientData := map[string]any{
		"type":        "webauthn.get",
		"challenge":   challenge,
		"origin":      origin,
		"crossOrigin": false,
	}
	clientDataJSON, err := json.Marshal(clientData)
	if err != nil {
		t.Fatalf("client data: %v", err)
	}
	clientDataHash := sha256.Sum256(clientDataJSON)
	signed := append(append([]byte{}, authData...), clientDataHash[:]...)
	digest := sha256.Sum256(signed)
	sig, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	id := base64.RawURLEncoding.EncodeToString(credID)
	body := map[string]any{
		"id":    id,
		"rawId": id,
		"type":  "public-key",
		"response": map[string]any{
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientDataJSON),
			"authenticatorData": base64.RawURLEncoding.EncodeToString(authData),
			"signature":         base64.RawURLEncoding.EncodeToString(sig),
		},
	}
	if len(userHandle) > 0 {
		body["response"].(map[string]any)["userHandle"] = base64.RawURLEncoding.EncodeToString(userHandle)
	}
	return body
}

// ---------------------------------------------------------------------------
// Tests

// The registration begin endpoint is authenticated; the login begin endpoint is
// public by design (it is the first factor) but still CSRF protected.
func TestPasskeyBeginRequiresAuthenticationForRegistration(t *testing.T) {
	a, st := newTestAdmin(t, baseTestConfig(), nil)
	seedUser(t, st, "alice", testPassword, true)

	anon := newClient(t, a)
	anon.get("/login")
	rec := anon.postJSON("/passkeys/begin", map[string]any{})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /passkeys/begin = %d, want 401", rec.Code)
	}

	// Authenticated but without the CSRF header: still rejected.
	c := newClient(t, a)
	if rec := c.fullPasswordLogin("alice", testPassword, mustSecret(t, st, "alice")); rec.Code != http.StatusFound {
		t.Fatalf("login = %d", rec.Code)
	}
	body, _ := json.Marshal(map[string]any{})
	rec = c.request(http.MethodPost, "/passkeys/begin", nil, func(r *http.Request) {
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
		r.Header.Set("Content-Type", "application/json")
	})
	if rec.Code != http.StatusForbidden {
		t.Fatalf("/passkeys/begin without csrf header = %d, want 403", rec.Code)
	}
	// With CSRF it succeeds and returns creation options.
	rec = c.postJSON("/passkeys/begin", map[string]any{})
	if rec.Code != http.StatusOK {
		t.Fatalf("/passkeys/begin = %d, body=%s", rec.Code, rec.Body.String())
	}
	var creation struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
			RP        struct {
				ID string `json:"id"`
			} `json:"rp"`
			AuthenticatorSelection struct {
				UserVerification string `json:"userVerification"`
			} `json:"authenticatorSelection"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &creation); err != nil {
		t.Fatalf("parse creation options: %v", err)
	}
	if creation.PublicKey.Challenge == "" || creation.PublicKey.RP.ID != "localhost" {
		t.Fatalf("bad creation options: %+v", creation)
	}
	if creation.PublicKey.AuthenticatorSelection.UserVerification != "required" {
		t.Fatalf("registration user verification = %q, want required", creation.PublicKey.AuthenticatorSelection.UserVerification)
	}
}

// Full WebAuthn assertion: the library validates RP ID, origin, challenge and
// the ES256 signature; the admin plane then creates a session and persists the
// signature counter.
func TestPasskeyLoginES256FullFlow(t *testing.T) {
	a, st := newTestAdmin(t, baseTestConfig(), nil)
	user, _ := seedUser(t, st, "passkeyuser", testPassword, false)
	priv, credID, _ := seedPasskey(t, st, user.ID)
	userHandle, err := hex.DecodeString(user.ID)
	if err != nil {
		t.Fatalf("decode user id: %v", err)
	}

	c := newClient(t, a)
	c.get("/login")
	rec := c.postJSON("/auth/passkey/begin", map[string]any{})
	if rec.Code != http.StatusOK {
		t.Fatalf("begin = %d, body=%s", rec.Code, rec.Body.String())
	}
	opts := parseBeginOptions(t, rec)
	if opts.PublicKey.Challenge == "" {
		t.Fatalf("missing challenge")
	}
	if opts.PublicKey.RPID != "localhost" {
		t.Fatalf("rpId = %q", opts.PublicKey.RPID)
	}
	if opts.PublicKey.UserVerification != "required" {
		t.Fatalf("userVerification = %q, want required (UV must be mandatory)", opts.PublicKey.UserVerification)
	}
	if len(opts.PublicKey.AllowedCredentials) != 0 {
		t.Fatalf("discoverable login should not pin allowCredentials, got %d", len(opts.PublicKey.AllowedCredentials))
	}

	body := buildES256Assertion(t, priv, credID, opts.PublicKey.Challenge, testOrigin, userHandle, 2)
	rec = c.postJSON("/auth/passkey/finish", body)
	if rec.Code != http.StatusOK {
		t.Fatalf("finish = %d, body=%s", rec.Code, rec.Body.String())
	}
	var result map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatalf("parse finish: %v", err)
	}
	if result["redirect"] != "/dashboard" {
		t.Fatalf("redirect = %q", result["redirect"])
	}
	if rec := c.get("/dashboard"); rec.Code != http.StatusOK {
		t.Fatalf("GET /dashboard after passkey login = %d", rec.Code)
	}
	n, err := st.CountSessions(user.ID)
	if err != nil {
		t.Fatalf("count sessions: %v", err)
	}
	if n != 1 {
		t.Fatalf("sessions = %d, want 1", n)
	}
	sess, err := st.SessionByTokenHash(sha256Sum([]byte(c.jar[a.cookieName(cookieSession)])))
	if err != nil {
		t.Fatalf("session lookup: %v", err)
	}
	if sess.AuthMethod != "passkey" {
		t.Fatalf("auth method = %q, want passkey", sess.AuthMethod)
	}

	// The signature counter is persisted through UpdateCredentialCounter.
	creds, err := st.ListCredentials(user.ID)
	if err != nil {
		t.Fatalf("list creds: %v", err)
	}
	if len(creds) != 1 {
		t.Fatalf("credentials = %d", len(creds))
	}
	if creds[0].SignCount != 2 {
		t.Fatalf("signature counter = %d, want 2 (persisted)", creds[0].SignCount)
	}
	if !hasAction(auditActions(t, st), "auth.passkey.ok") {
		t.Errorf("missing auth.passkey.ok audit entry")
	}
}

// A counter regression means the same credential was used by another
// authenticator; the admin plane must fail closed and audit it.
func TestPasskeyCounterRegressionRejected(t *testing.T) {
	a, st := newTestAdmin(t, baseTestConfig(), nil)
	user, _ := seedUser(t, st, "cloneuser", testPassword, false)
	priv, credID, _ := seedPasskey(t, st, user.ID)
	userHandle, _ := hex.DecodeString(user.ID)

	login := func(counter uint32) *httptest.ResponseRecorder {
		c := newClient(t, a)
		c.get("/login")
		rec := c.postJSON("/auth/passkey/begin", map[string]any{})
		if rec.Code != http.StatusOK {
			t.Fatalf("begin = %d", rec.Code)
		}
		opts := parseBeginOptions(t, rec)
		body := buildES256Assertion(t, priv, credID, opts.PublicKey.Challenge, testOrigin, userHandle, counter)
		return c.postJSON("/auth/passkey/finish", body)
	}

	if rec := login(2); rec.Code != http.StatusOK {
		t.Fatalf("first login = %d, body=%s", rec.Code, rec.Body.String())
	}
	rec := login(2) // same counter => clone warning
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("counter regression = %d, want 401", rec.Code)
	}
	if !hasAction(auditActions(t, st), "security.passkey.clone_warning") {
		t.Errorf("missing clone warning audit entry")
	}
	n, _ := st.CountSessions(user.ID)
	if n != 1 { // only the first login's session remains
		t.Fatalf("sessions = %d, want 1", n)
	}
}

// A tampered assertion (wrong origin) must be rejected by the library before
// any session is created.
func TestPasskeyWrongOriginRejected(t *testing.T) {
	a, st := newTestAdmin(t, baseTestConfig(), nil)
	user, _ := seedUser(t, st, "originuser", testPassword, false)
	priv, credID, _ := seedPasskey(t, st, user.ID)
	userHandle, _ := hex.DecodeString(user.ID)

	c := newClient(t, a)
	c.get("/login")
	rec := c.postJSON("/auth/passkey/begin", map[string]any{})
	if rec.Code != http.StatusOK {
		t.Fatalf("begin = %d", rec.Code)
	}
	opts := parseBeginOptions(t, rec)
	body := buildES256Assertion(t, priv, credID, opts.PublicKey.Challenge, "http://evil.example", userHandle, 2)
	rec = c.postJSON("/auth/passkey/finish", body)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong-origin assertion = %d, want 401", rec.Code)
	}
	assertNoSession(t, a, c, st)
}
