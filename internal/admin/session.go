package admin

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"stellavc/internal/store"
)

// ---------------------------------------------------------------------------
// Cookie policy
//
// All cookies are HttpOnly except the CSRF token (the page script must read it
// to set the double-submit header), SameSite=Strict, Path=/ and carry Secure
// when the deployment uses HTTPS. With Secure enabled the names use the
// __Host- prefix, which browsers only accept for Secure, Path=/ and no Domain.

func (a *Admin) setSessionCookie(w http.ResponseWriter, raw string) {
	http.SetCookie(w, &http.Cookie{
		Name:     a.cookieName(cookieSession),
		Value:    raw,
		Path:     "/",
		MaxAge:   int(a.cfg.SessionIdle.Seconds()),
		HttpOnly: true,
		Secure:   a.cfg.SecureCookies,
		SameSite: http.SameSiteStrictMode,
	})
}

func (a *Admin) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     a.cookieName(cookieSession),
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   a.cfg.SecureCookies,
		SameSite: http.SameSiteStrictMode,
	})
}

func (a *Admin) setCSRFCookie(w http.ResponseWriter, token string, ttl time.Duration) {
	if ttl <= 0 {
		ttl = a.cfg.SessionIdle
	}
	http.SetCookie(w, &http.Cookie{
		Name:     a.cookieName(cookieCSRF),
		Value:    token,
		Path:     "/",
		MaxAge:   int(ttl.Seconds()),
		HttpOnly: false,
		Secure:   a.cfg.SecureCookies,
		SameSite: http.SameSiteStrictMode,
	})
}

func (a *Admin) clearCSRFCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     a.cookieName(cookieCSRF),
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: false,
		Secure:   a.cfg.SecureCookies,
		SameSite: http.SameSiteStrictMode,
	})
}

func (a *Admin) setPreAuthCookie(w http.ResponseWriter, userID string) {
	payload := preAuthPayload{UserID: userID, Expires: a.now().Add(preAuthTTL).Unix()}
	body, err := json.Marshal(payload)
	if err != nil {
		return
	}
	enc := base64.RawURLEncoding.EncodeToString(body)
	mac := hmac.New(sha256.New, a.preKey)
	mac.Write([]byte(enc))
	value := enc + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	http.SetCookie(w, &http.Cookie{
		Name:     a.cookieName(cookiePreAuth),
		Value:    value,
		Path:     "/",
		MaxAge:   int(preAuthTTL.Seconds()),
		HttpOnly: true,
		Secure:   a.cfg.SecureCookies,
		SameSite: http.SameSiteStrictMode,
	})
}

func (a *Admin) clearPreAuthCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     a.cookieName(cookiePreAuth),
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   a.cfg.SecureCookies,
		SameSite: http.SameSiteStrictMode,
	})
}

// preAuthPayload is the HMAC-signed content of the pre-auth cookie. It carries
// no secret: it only names the user whose password was verified and when the
// intermediate state expires.
type preAuthPayload struct {
	UserID  string `json:"u"`
	Expires int64  `json:"e"`
}

// readPreAuth validates the signed pre-auth cookie and returns the user.
func (a *Admin) readPreAuth(r *http.Request) (*store.User, bool) {
	c, err := r.Cookie(a.cookieName(cookiePreAuth))
	if err != nil || c.Value == "" {
		return nil, false
	}
	enc, sigB64, ok := strings.Cut(c.Value, ".")
	if !ok || enc == "" || sigB64 == "" {
		return nil, false
	}
	sig, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil {
		return nil, false
	}
	mac := hmac.New(sha256.New, a.preKey)
	mac.Write([]byte(enc))
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return nil, false
	}
	body, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		return nil, false
	}
	var p preAuthPayload
	if err := json.Unmarshal(body, &p); err != nil {
		return nil, false
	}
	if p.UserID == "" || a.now().Unix() >= p.Expires {
		return nil, false
	}
	user, err := a.st.GetUserByID(p.UserID)
	if err != nil || user.Disabled || !user.TOTPEnabled {
		return nil, false
	}
	return user, true
}

// ---------------------------------------------------------------------------
// Session lifecycle

// authenticate resolves the session cookie into a live session and user,
// enforcing both the sliding idle deadline stored in the database and the
// absolute deadline computed from created_at. Expired sessions are deleted on
// sight.
func (a *Admin) authenticate(r *http.Request) (*sessionInfo, bool) {
	c, err := r.Cookie(a.cookieName(cookieSession))
	if err != nil || c.Value == "" {
		return nil, false
	}
	sess, err := a.st.SessionByTokenHash(sha256Sum([]byte(c.Value)))
	if err != nil {
		return nil, false
	}
	now := a.now()
	if !now.Before(sess.ExpiresAt) {
		_ = a.st.DeleteSession(sess.ID)
		return nil, false
	}
	if !now.Before(sess.CreatedAt.Add(a.cfg.SessionAbsolute)) {
		// Absolute lifetime exceeded regardless of activity.
		_ = a.st.DeleteSession(sess.ID)
		return nil, false
	}
	user, err := a.st.GetUserByID(sess.UserID)
	if err != nil || user.Disabled {
		_ = a.st.DeleteSession(sess.ID)
		return nil, false
	}
	if err := a.st.TouchSession(sess.ID, a.cfg.SessionIdle); err != nil {
		a.log.Warn("admin: session touch failed", "session", sess.ID, "err", err)
	}
	sess.ExpiresAt = now.Add(a.cfg.SessionIdle)
	return &sessionInfo{sess: sess, user: user}, true
}

// refreshCookies extends the browser-side cookie lifetimes on every
// authenticated request so the sliding window survives client-side Max-Age.
func (a *Admin) refreshCookies(w http.ResponseWriter, r *http.Request, info *sessionInfo) {
	if info == nil {
		return
	}
	if c, err := r.Cookie(a.cookieName(cookieSession)); err == nil && c.Value != "" {
		a.setSessionCookie(w, c.Value)
	}
	if c, err := r.Cookie(a.cookieName(cookieCSRF)); err == nil && c.Value != "" {
		a.setCSRFCookie(w, c.Value, a.cfg.SessionIdle)
	}
}

// createSession mints a fresh session for user, rotating away every previous
// session of that user (session fixation / stale session defence). The raw
// token and CSRF value exist only in the Set-Cookie headers; the store keeps
// their SHA-256 digests. The returned count is the number of prior sessions
// that were terminated.
func (a *Admin) createSession(w http.ResponseWriter, r *http.Request, user *store.User, method string) (*store.Session, int64, error) {
	revoked, err := a.st.DeleteSessionsForUser(user.ID)
	if err != nil {
		return nil, 0, err
	}
	raw := randomToken(32)
	csrf := randomToken(32)
	sess, err := a.st.CreateSession(user.ID, sha256Sum([]byte(raw)), sha256Sum([]byte(csrf)),
		method, clientIP(r), r.UserAgent(), a.cfg.SessionIdle)
	if err != nil {
		return nil, 0, err
	}
	a.setSessionCookie(w, raw)
	a.setCSRFCookie(w, csrf, a.cfg.SessionIdle)
	return sess, revoked, nil
}

// ---------------------------------------------------------------------------
// CSRF
//
// Protection is layered: (1) an exact Origin match against the configured
// admin origin, (2) a double-submit token matching the CSRF cookie, and
// (3) for authenticated requests, the token's SHA-256 must equal the digest
// stored with the session. Failures are audited without recording the token.
func (a *Admin) csrfToken(r *http.Request) string {
	if c, err := r.Cookie(a.cookieName(cookieCSRF)); err == nil {
		return c.Value
	}
	return ""
}

// ensureCSRFCookie returns the existing CSRF cookie value or issues a new one.
func (a *Admin) ensureCSRFCookie(w http.ResponseWriter, r *http.Request) string {
	if token := a.csrfToken(r); token != "" {
		return token
	}
	token := randomToken(32)
	a.setCSRFCookie(w, token, a.cfg.SessionIdle)
	return token
}

// originAllowed reports whether origin is one of the exact configured origins.
func (a *Admin) originAllowed(origin string) bool {
	if origin == "" {
		return false
	}
	origins, err := a.cfg.origins()
	if err != nil {
		return false
	}
	for _, o := range origins {
		if o == origin {
			return true
		}
	}
	return false
}

// checkCSRF validates Origin and the double-submit token. info is nil for the
// unauthenticated login endpoints, where only the double submit applies.
func (a *Admin) checkCSRF(w http.ResponseWriter, r *http.Request, info *sessionInfo) bool {
	if !isMutating(r.Method) {
		return true
	}
	origin := r.Header.Get("Origin")
	// Browsers serialise an opaque origin as the literal "null" (sandboxed
	// documents, some extension-injected UIs, unusual proxies). Such requests
	// still have to satisfy the double-submit token below; the Origin check is
	// an additional layer, not the only one. A missing Origin stays refused, and
	// any *other* mismatching origin is still refused.
	weakOrigin := origin == "null"
	if !weakOrigin && !a.originAllowed(origin) {
		a.rejectCSRF(w, r, info, "origin mismatch")
		return false
	}
	token := r.Header.Get("X-CSRF-Token")
	if token == "" {
		// Reading the form is safe for JSON handlers because ParseForm leaves
		// non-form bodies untouched; those handlers use the header instead.
		if err := r.ParseForm(); err == nil {
			token = r.PostForm.Get("csrf")
		}
	}
	if token == "" {
		a.rejectCSRF(w, r, info, "missing token")
		return false
	}
	c, err := r.Cookie(a.cookieName(cookieCSRF))
	if err != nil || c.Value == "" {
		a.rejectCSRF(w, r, info, "missing csrf cookie")
		return false
	}
	if !constantTimeEqual([]byte(token), []byte(c.Value)) {
		a.rejectCSRF(w, r, info, "cookie mismatch")
		return false
	}
	if info != nil {
		if !constantTimeEqual(sha256Sum([]byte(token)), info.sess.CSRFHash) {
			a.rejectCSRF(w, r, info, "session mismatch")
			return false
		}
	}
	if weakOrigin {
		actor := "anonymous"
		if info != nil {
			actor = info.actor()
		}
		shown := origin
		if shown == "" {
			shown = "<missing>"
		}
		a.audit(r, actor, "security.csrf.null_origin_allowed", r.URL.Path,
			"origin="+sanitizeOrigin(shown)+" ip="+clientIP(r))
	}
	return true
}

// rejectCSRF audits the refusal (path, reason and the received Origin) and
// answers 403. The Origin is not secret and is the only way an operator can
// tell why a same-origin request was rejected; tokens and cookies are never
// recorded.
func (a *Admin) rejectCSRF(w http.ResponseWriter, r *http.Request, info *sessionInfo, reason string) {
	actor := "anonymous"
	if info != nil {
		actor = info.actor()
	}
	origin := sanitizeOrigin(r.Header.Get("Origin"))
	if origin == "" {
		origin = "<missing>"
	}
	a.audit(r, actor, "security.csrf.reject", r.URL.Path,
		"reason="+reason+" origin="+origin+" ip="+clientIP(r))
	if strings.Contains(r.Header.Get("Accept"), "application/json") || r.Header.Get("X-CSRF-Token") != "" || strings.HasPrefix(r.URL.Path, "/passkeys/") {
		writeJSONError(w, http.StatusForbidden, "csrf validation failed")
		return
	}
	http.Error(w, "csrf validation failed", http.StatusForbidden)
}

// sanitizeOrigin keeps printable ASCII and truncates, so a hostile Origin
// cannot inject control characters or bloat the audit log.
func sanitizeOrigin(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r > 0x7e {
			continue
		}
		if b.Len() >= 120 {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}
