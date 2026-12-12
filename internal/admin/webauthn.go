package admin

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"stellavc/internal/store"
)

// waRP is the WebAuthn relying party plus the raw RP parameters kept for
// assertions in tests and logs.
type waRP struct {
	w       *webauthn.WebAuthn
	rpID    string
	origins []string
}

// newWebAuthn builds the relying party. User verification is REQUIRED for both
// ceremonies, so an assertion only succeeds after the authenticator verified
// the user (biometric/PIN); discoverable credentials are required so the
// usernameless passkey button works.
func newWebAuthn(cfg *Config) (waRP, error) {
	origins, err := cfg.origins()
	if err != nil {
		return waRP{}, err
	}
	uv := protocol.VerificationRequired
	w, err := webauthn.New(&webauthn.Config{
		RPID:                  cfg.RPID,
		RPDisplayName:         "StellaVC Admin",
		RPOrigins:             origins,
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			UserVerification:   uv,
			ResidentKey:        protocol.ResidentKeyRequirementRequired,
			RequireResidentKey: protocol.ResidentKeyRequired(),
		},
		Timeouts: webauthn.TimeoutsConfig{
			Login: webauthn.TimeoutConfig{
				Enforce:    true,
				Timeout:    challengeTTL,
				TimeoutUVD: challengeTTL,
			},
			Registration: webauthn.TimeoutConfig{
				Enforce:    true,
				Timeout:    challengeTTL,
				TimeoutUVD: challengeTTL,
			},
		},
	})
	if err != nil {
		return waRP{}, fmt.Errorf("admin: webauthn config: %w", err)
	}
	return waRP{w: w, rpID: cfg.RPID, origins: origins}, nil
}

// ---------------------------------------------------------------------------
// User adapter

// waUser adapts a store.User plus its credentials to webauthn.User.
type waUser struct {
	id    []byte
	name  string
	creds []webauthn.Credential
}

func (u *waUser) WebAuthnID() []byte                         { return u.id }
func (u *waUser) WebAuthnName() string                       { return u.name }
func (u *waUser) WebAuthnDisplayName() string                { return u.name }
func (u *waUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

// waUserFor loads the WebAuthn view of a store user.
func (a *Admin) waUserFor(user *store.User) (*waUser, error) {
	creds, err := a.st.ListCredentials(user.ID)
	if err != nil {
		return nil, err
	}
	handle, err := hex.DecodeString(user.ID)
	if err != nil || len(handle) == 0 {
		// Non-hex IDs are not produced by this store, but never panic: fall
		// back to a stable hash-derived handle.
		sum := sha256.Sum256([]byte(user.ID))
		handle = sum[:]
	}
	wu := &waUser{id: handle, name: user.Username, creds: make([]webauthn.Credential, 0, len(creds))}
	for _, c := range creds {
		wu.creds = append(wu.creds, toWebAuthnCredential(c))
	}
	return wu, nil
}

// toWebAuthnCredential converts a stored credential record.
func toWebAuthnCredential(c *store.Credential) webauthn.Credential {
	var transports []protocol.AuthenticatorTransport
	if c.Transports != "" {
		for _, t := range strings.Split(c.Transports, ",") {
			if t = strings.TrimSpace(t); t != "" {
				transports = append(transports, protocol.AuthenticatorTransport(t))
			}
		}
	}
	return webauthn.Credential{
		ID:        c.CredentialID,
		PublicKey: c.PublicKey,
		Authenticator: webauthn.Authenticator{
			AAGUID:    c.AAGUID,
			SignCount: c.SignCount,
		},
		Flags: webauthn.CredentialFlags{
			// The store does not keep a per-credential UP/UV latch; every
			// ceremony here requires both, so records are marked verified.
			UserPresent:    true,
			UserVerified:   true,
			BackupEligible: c.BackupEligible,
			BackupState:    c.BackupState,
		},
		Transport: transports,
	}
}

// credentialFromWebAuthn converts a verified registration result into a store
// record under userID.
func credentialFromWebAuthn(userID, name string, c *webauthn.Credential) *store.Credential {
	transports := make([]string, 0, len(c.Transport))
	for _, t := range c.Transport {
		transports = append(transports, string(t))
	}
	return &store.Credential{
		UserID:         userID,
		CredentialID:   c.ID,
		PublicKey:      c.PublicKey,
		SignCount:      c.Authenticator.SignCount,
		AAGUID:         c.Authenticator.AAGUID,
		Transports:     strings.Join(transports, ","),
		Name:           name,
		BackupEligible: c.Flags.BackupEligible,
		BackupState:    c.Flags.BackupState,
	}
}

// persistCounter writes the signature counter back to the store after a
// successful assertion. It also reports whether the authenticator signalled a
// possible clone (counter regression) so the caller can fail closed.
func (a *Admin) persistCounter(userID string, cred *webauthn.Credential) (clone bool, err error) {
	creds, err := a.st.ListCredentials(userID)
	if err != nil {
		return false, err
	}
	for _, c := range creds {
		if constantTimeEqual(c.CredentialID, cred.ID) {
			if err := a.st.UpdateCredentialCounter(c.ID, cred.Authenticator.SignCount, cred.Flags.BackupState); err != nil {
				return cred.Authenticator.CloneWarning, err
			}
			return cred.Authenticator.CloneWarning, nil
		}
	}
	return cred.Authenticator.CloneWarning, store.ErrNotFound
}

// userByHandle resolves a WebAuthn user handle (hex user ID) to a live user.
func (a *Admin) userByHandle(userHandle []byte) (*store.User, error) {
	id := hex.EncodeToString(userHandle)
	u, err := a.st.GetUserByID(id)
	if err != nil {
		return nil, errors.New("admin: unknown user handle")
	}
	if u.Disabled {
		return nil, errors.New("admin: user disabled")
	}
	return u, nil
}

// discoverableHandler is the callback for usernameless passkey logins. It
// records the resolved user so the handler that created it does not need a
// second lookup.
func (a *Admin) discoverableHandler(resolved **store.User) webauthn.DiscoverableUserHandler {
	return func(rawID, userHandle []byte) (webauthn.User, error) {
		u, err := a.userByHandle(userHandle)
		if err != nil {
			return nil, err
		}
		wu, err := a.waUserFor(u)
		if err != nil {
			return nil, err
		}
		*resolved = u
		return wu, nil
	}
}

// ---------------------------------------------------------------------------
// Challenge store
//
// Challenges are held in memory with a short TTL and are consumed exactly
// once. The management plane is a single process; a restart simply invalidates
// in-flight ceremonies, which is the fail-closed behaviour.

type challengeEntry struct {
	data    webauthn.SessionData
	purpose string
	userID  string
	nonce   string // bootstrap token hash binding, when applicable
	expires time.Time
}

type challengeStore struct {
	mu sync.Mutex
	m  map[string]*challengeEntry
}

func newChallengeStore() *challengeStore {
	return &challengeStore{m: make(map[string]*challengeEntry)}
}

// issue stores data under a fresh random identifier and returns it.
func (cs *challengeStore) issue(purpose, userID, nonce string, data webauthn.SessionData, ttl time.Duration, now time.Time) string {
	id := randomToken(24)
	cs.mu.Lock()
	defer cs.mu.Unlock()
	cs.prune(now)
	cs.m[id] = &challengeEntry{data: data, purpose: purpose, userID: userID, nonce: nonce, expires: now.Add(ttl)}
	return id
}

// take consumes the entry (one-time use) and validates purpose/expiry.
func (cs *challengeStore) take(id, purpose string, now time.Time) (*challengeEntry, bool) {
	if id == "" {
		return nil, false
	}
	cs.mu.Lock()
	defer cs.mu.Unlock()
	e := cs.m[id]
	if e == nil {
		return nil, false
	}
	delete(cs.m, id)
	if e.purpose != purpose || !now.Before(e.expires) {
		return nil, false
	}
	return e, true
}

func (cs *challengeStore) prune(now time.Time) {
	for k, e := range cs.m {
		if !now.Before(e.expires) {
			delete(cs.m, k)
		}
	}
}

// ---------------------------------------------------------------------------
// WebAuthn cookie carrying the challenge identifier.

func (a *Admin) setWACookie(w http.ResponseWriter, id string) {
	http.SetCookie(w, &http.Cookie{
		Name:     a.cookieName(cookieWA),
		Value:    id,
		Path:     "/",
		MaxAge:   int(challengeTTL.Seconds()),
		HttpOnly: true,
		Secure:   a.cfg.SecureCookies,
		SameSite: http.SameSiteStrictMode,
	})
}

// readWACookie returns the challenge identifier from the WebAuthn cookie.
func (a *Admin) readWACookie(r *http.Request) string {
	if c, err := r.Cookie(a.cookieName(cookieWA)); err == nil {
		return c.Value
	}
	return ""
}

func (a *Admin) clearWACookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     a.cookieName(cookieWA),
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   a.cfg.SecureCookies,
		SameSite: http.SameSiteStrictMode,
	})
}

// challengeFromOrigin normalises an origin for logging/binding purposes.
func challengeFromOrigin(origin string) string { return strings.TrimRight(origin, "/") }
