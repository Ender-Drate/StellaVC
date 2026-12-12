package admin

import (
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	"stellavc/internal/store"
)

// ---------------------------------------------------------------------------
// Login page

// loginPage renders the password form and the passkey button.
func (a *Admin) loginPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.authenticate(r); ok {
		http.Redirect(w, r, "/dashboard", http.StatusFound)
		return
	}
	a.render(w, r, http.StatusOK, "login.html", "登录", "", map[string]any{
		"PasskeyAvailable": true,
	})
}

// twoFactorPage renders the TOTP step. It is only reachable with a valid
// pre-auth cookie produced by a successful password check.
func (a *Admin) twoFactorPage(w http.ResponseWriter, r *http.Request) {
	if info, ok := a.authenticate(r); ok {
		_ = info
		http.Redirect(w, r, "/dashboard", http.StatusFound)
		return
	}
	user, ok := a.readPreAuth(r)
	if !ok {
		a.clearPreAuthCookie(w)
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	creds, _ := a.st.ListCredentials(user.ID)
	a.render(w, r, http.StatusOK, "twofa.html", "两步验证", "", map[string]any{
		"Username":         user.Username,
		"PasskeyAvailable": len(creds) > 0,
	})
}

// ---------------------------------------------------------------------------
// Password → pre-auth cookie (first factor)

func (a *Admin) passwordLogin(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.authenticate(r); ok {
		http.Redirect(w, r, "/dashboard", http.StatusFound)
		return
	}
	ip := clientIP(r)
	username := strings.TrimSpace(r.PostFormValue("username"))
	key := strings.ToLower(username)
	password := r.PostFormValue("password")

	if ok, wait := a.limiter.allow(ip, key); !ok {
		a.rateLimited(w, r, ip, key, wait, "auth.password")
		return
	}

	user, lookupErr := a.st.GetUserByName(username)
	// Always burn an Argon2 verification, even for unknown users: otherwise
	// response timing reveals which usernames exist.
	hash := a.dummyHash
	if lookupErr == nil && user != nil && user.PasswordHash != "" {
		hash = user.PasswordHash
	}
	passwordOK := store.VerifyPassword(hash, password)

	if lookupErr != nil || user == nil || !passwordOK {
		lock := a.limiter.fail(ip, key)
		a.audit(r, "anonymous", "auth.password.fail", username, "ip="+ip)
		a.passwordFailureAuditLock(r, ip, key, lock)
		a.renderPage(w, r, http.StatusUnauthorized, "login.html", "登录", "",
			"", "用户名或密码错误", map[string]any{"PasskeyAvailable": true})
		return
	}
	if user.Disabled {
		a.audit(r, "anonymous", "auth.password.disabled", user.ID, "ip="+ip)
		a.renderPage(w, r, http.StatusForbidden, "login.html", "登录", "",
			"", "账户已被禁用", map[string]any{"PasskeyAvailable": true})
		return
	}
	if !user.TOTPEnabled {
		// A password alone must never produce a session. Without a second
		// factor this account has to use a passkey (or finish bootstrap).
		a.audit(r, "anonymous", "auth.password.nofactor", user.ID, "ip="+ip)
		a.renderPage(w, r, http.StatusForbidden, "login.html", "登录", "",
			"", "账户尚未绑定 TOTP，无法使用密码登录；请使用 Passkey 或完成引导流程", map[string]any{"PasskeyAvailable": true})
		return
	}

	a.setPreAuthCookie(w, user.ID)
	a.audit(r, "anonymous", "auth.password.ok", user.ID, "ip="+ip)
	http.Redirect(w, r, "/login/2fa", http.StatusFound)
}

// ---------------------------------------------------------------------------
// TOTP (second factor) → session

func (a *Admin) totpLogin(w http.ResponseWriter, r *http.Request) {
	user, ok := a.readPreAuth(r)
	if !ok {
		a.clearPreAuthCookie(w)
		writeJSONError(w, http.StatusUnauthorized, "pre-authentication required")
		return
	}
	ip := clientIP(r)
	key := strings.ToLower(user.Username)
	if ok, wait := a.limiter.allow(ip, key); !ok {
		a.rateLimited(w, r, ip, key, wait, "auth.totp")
		return
	}
	code := r.PostFormValue("code")
	_, result := a.verifyTOTP(user, code)
	switch result {
	case totpReplay:
		a.limiter.fail(ip, key)
		a.audit(r, "anonymous", "auth.totp.replay", user.ID, "ip="+ip)
		a.renderTwoFactorFailure(w, r, user, http.StatusUnauthorized, "验证码已被使用，请等待下一个验证码")
		return
	case totpInvalid:
		lock := a.limiter.fail(ip, key)
		a.audit(r, "anonymous", "auth.totp.fail", user.ID, "ip="+ip)
		a.passwordFailureAuditLock(r, ip, key, lock)
		a.renderTwoFactorFailure(w, r, user, http.StatusUnauthorized, "验证码错误")
		return
	}

	a.limiter.success(ip, key)
	if _, _, err := a.completeLogin(w, r, user, "password+totp"); err != nil {
		a.log.Error("admin: create session failed", "err", err)
		a.renderTwoFactorFailure(w, r, user, http.StatusInternalServerError, "无法建立会话")
		return
	}
	a.audit(r, "admin:"+user.ID, "auth.totp.ok", user.ID, "ip="+ip)
	http.Redirect(w, r, "/dashboard", http.StatusFound)
}

func (a *Admin) renderTwoFactorFailure(w http.ResponseWriter, r *http.Request, user *store.User, status int, msg string) {
	creds, _ := a.st.ListCredentials(user.ID)
	a.renderPage(w, r, status, "twofa.html", "两步验证", "", "", msg, map[string]any{
		"Username":         user.Username,
		"PasskeyAvailable": len(creds) > 0,
	})
}

// ---------------------------------------------------------------------------
// Passkey login (discoverable, user verification required)

func (a *Admin) passkeyLoginBegin(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if ok, wait := a.limiter.allow(ip, ""); !ok {
		w.Header().Set("Retry-After", retryAfterSeconds(wait))
		a.audit(r, "anonymous", "auth.rate_limited", "passkey.begin", "ip="+ip)
		writeJSONError(w, http.StatusTooManyRequests, "too many attempts")
		return
	}
	assertion, sessionData, err := a.wa.w.BeginDiscoverableLogin(
		webauthn.WithUserVerification(protocol.VerificationRequired),
	)
	if err != nil {
		a.log.Error("admin: passkey begin failed", "err", err)
		writeJSONError(w, http.StatusInternalServerError, "cannot start passkey ceremony")
		return
	}
	id := a.challenges.issue("login", "", "", *sessionData, challengeTTL, a.now())
	a.setWACookie(w, id)
	writeJSON(w, http.StatusOK, assertion)
}

func (a *Admin) passkeyLoginFinish(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if ok, wait := a.limiter.allow(ip, ""); !ok {
		w.Header().Set("Retry-After", retryAfterSeconds(wait))
		a.audit(r, "anonymous", "auth.rate_limited", "passkey.finish", "ip="+ip)
		writeJSONError(w, http.StatusTooManyRequests, "too many attempts")
		return
	}
	id := a.readWACookie(r)
	a.clearWACookie(w)
	entry, ok := a.challenges.take(id, "login", a.now())
	if !ok {
		a.limiter.fail(ip, "")
		a.audit(r, "anonymous", "auth.passkey.fail", "unknown-challenge", "ip="+ip)
		writeJSONError(w, http.StatusUnauthorized, "unknown or expired challenge")
		return
	}
	var resolved *store.User
	_, cred, err := a.wa.w.FinishPasskeyLogin(a.discoverableHandler(&resolved), entry.data, r)
	if err != nil || resolved == nil || cred == nil {
		a.limiter.fail(ip, "")
		a.audit(r, "anonymous", "auth.passkey.fail", "assertion", "ip="+ip)
		writeJSONError(w, http.StatusUnauthorized, "passkey assertion failed")
		return
	}
	clone, err := a.persistCounter(resolved.ID, cred)
	if err != nil {
		a.log.Error("admin: persist passkey counter failed", "err", err)
		writeJSONError(w, http.StatusInternalServerError, "cannot persist credential state")
		return
	}
	if clone {
		// Counter regression means two authenticators share the private key.
		// Fail closed rather than accepting a possibly cloned credential.
		a.limiter.fail(ip, "")
		a.audit(r, "anonymous", "security.passkey.clone_warning", resolved.ID, "ip="+ip)
		writeJSONError(w, http.StatusUnauthorized, "passkey signature counter regression")
		return
	}
	a.limiter.success(ip, strings.ToLower(resolved.Username))
	if _, _, err := a.completeLogin(w, r, resolved, "passkey"); err != nil {
		a.log.Error("admin: create session failed", "err", err)
		writeJSONError(w, http.StatusInternalServerError, "cannot create session")
		return
	}
	a.audit(r, "admin:"+resolved.ID, "auth.passkey.ok", resolved.ID, "ip="+ip)
	writeJSON(w, http.StatusOK, map[string]string{"redirect": "/dashboard"})
}

// ---------------------------------------------------------------------------
// Logout

func (a *Admin) logout(w http.ResponseWriter, r *http.Request) {
	info := sessionFrom(r.Context())
	if info != nil {
		_ = a.st.DeleteSession(info.sess.ID)
		a.audit(r, info.actor(), "auth.logout", info.user.ID, "ip="+clientIP(r))
	}
	a.clearSessionCookie(w)
	a.clearCSRFCookie(w)
	a.clearPreAuthCookie(w)
	a.clearWACookie(w)
	http.Redirect(w, r, "/login", http.StatusFound)
}

// ---------------------------------------------------------------------------
// Shared helpers

// completeLogin revokes every prior session of the user, creates the new one,
// clears the pre-auth state and audits the login. The audit detail holds no
// token, only method, source and the count of terminated sessions.
func (a *Admin) completeLogin(w http.ResponseWriter, r *http.Request, user *store.User, method string) (*store.Session, int64, error) {
	sess, revoked, err := a.createSession(w, r, user, method)
	if err != nil {
		return nil, 0, err
	}
	a.clearPreAuthCookie(w)
	a.audit(r, "admin:"+user.ID, "auth.login", user.ID,
		fmt.Sprintf("method=%s ip=%s prior_sessions_revoked=%d", method, clientIP(r), revoked))
	return sess, revoked, nil
}

// rateLimited answers 429 with a Retry-After header and audits the refusal.
func (a *Admin) rateLimited(w http.ResponseWriter, r *http.Request, ip, user string, wait time.Duration, phase string) {
	w.Header().Set("Retry-After", retryAfterSeconds(wait))
	a.audit(r, "anonymous", "auth.rate_limited", user,
		fmt.Sprintf("phase=%s ip=%s retry_after=%s", phase, ip, wait.Round(time.Second)))
	if isAPIRequest(r) {
		writeJSONError(w, http.StatusTooManyRequests, "too many attempts, try again later")
		return
	}
	a.renderPage(w, r, http.StatusTooManyRequests, "login.html", "登录", "",
		"", "尝试次数过多，请稍后再试", map[string]any{"PasskeyAvailable": true})
}

func retryAfterSeconds(wait time.Duration) string {
	secs := int(math.Ceil(wait.Seconds()))
	if secs < 1 {
		secs = 1
	}
	return strconv.Itoa(secs)
}

// passwordFailureAuditLock records the lockout transition, including the
// duration, when this failure crossed the threshold.
func (a *Admin) passwordFailureAuditLock(r *http.Request, ip, user string, lock time.Duration) {
	if lock > 0 {
		a.audit(r, "anonymous", "auth.lockout", user,
			fmt.Sprintf("ip=%s lock_for=%s", ip, lock.Round(time.Second)))
	}
}

func isAPIRequest(r *http.Request) bool {
	return strings.HasPrefix(r.URL.Path, "/passkeys/") ||
		strings.HasPrefix(r.URL.Path, "/auth/passkey")
}

// ---------------------------------------------------------------------------
// TOTP verification

// totpResult classifies a TOTP attempt.
type totpResult int

const (
	totpOK totpResult = iota
	totpInvalid
	totpReplay
)

// verifyTOTP checks code against the stored seed with a ±1 step window and
// rejects replay of an already accepted time step. It holds a process-wide
// mutex so two concurrent requests cannot both consume the same step.
func (a *Admin) verifyTOTP(user *store.User, code string) (int64, totpResult) {
	a.totpMu.Lock()
	defer a.totpMu.Unlock()

	secret, err := a.st.TOTPSecret(user.ID)
	if err != nil {
		return 0, totpInvalid
	}
	step, ok := matchTOTPStep(string(secret), code, a.now())
	if !ok {
		return 0, totpInvalid
	}
	last, err := a.st.TOTPStep(user.ID)
	if err == nil && step <= last {
		return step, totpReplay
	}
	if err := a.st.MarkTOTPStep(user.ID, step); err != nil {
		return 0, totpInvalid
	}
	return step, totpOK
}

// matchTOTPStep returns the time step whose code matches, within ±1 step.
func matchTOTPStep(secret, code string, now time.Time) (int64, bool) {
	code = strings.TrimSpace(code)
	if len(code) != 6 || !digitsOnly(code) {
		return 0, false
	}
	opts := totp.ValidateOpts{Period: 30, Skew: 1, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1}
	current := now.Unix() / 30
	for delta := int64(-1); delta <= 1; delta++ {
		step := current + delta
		want, err := totp.GenerateCodeCustom(secret, time.Unix(step*30, 0), opts)
		if err != nil {
			continue
		}
		if constantTimeEqual([]byte(want), []byte(code)) {
			return step, true
		}
	}
	return 0, false
}

func digitsOnly(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// verifyTOTPSecret validates a code against an unconfirmed enrollment secret.
func verifyTOTPSecret(secret, code string, now time.Time) bool {
	_, ok := matchTOTPStep(secret, code, now)
	return ok
}
