package admin

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	"stellavc/internal/store"
)

// bootstrapRecord is the JSON value stored at the bootstrap settings key. It
// intentionally contains no token material: the key is derived from the token
// hash and the token itself is only ever held by the caller that printed it.
type bootstrapRecord struct {
	UserID  string `json:"user_id"`
	Expires int64  `json:"expires_unix"`
}

// CreateBootstrap mints a single-use administrator onboarding token. The raw
// token is returned exactly once inside the path (for a CLI to print); the
// store keeps only SHA-256(token) and the record expires after 10 minutes.
//
// The token is never logged, audited, or written anywhere but the returned
// path.
func (a *Admin) CreateBootstrap(userID string) (path string, err error) {
	user, err := a.st.GetUserByID(userID)
	if err != nil {
		return "", err
	}
	if user.Disabled {
		return "", errors.New("admin: cannot bootstrap a disabled account")
	}
	token := randomToken(32)
	key, _ := bootstrapKeys(token)
	body, err := json.Marshal(bootstrapRecord{
		UserID:  user.ID,
		Expires: a.now().Add(bootstrapTTL).Unix(),
	})
	if err != nil {
		return "", err
	}
	if err := a.st.SetSetting(key, string(body)); err != nil {
		return "", err
	}
	a.audit(nil, "cli", "auth.bootstrap.create", user.ID,
		fmt.Sprintf("expires_in=%s", bootstrapTTL))
	return "/bootstrap?token=" + url.QueryEscape(token), nil
}

func bootstrapKeys(token string) (settingKey, tokenHashHex string) {
	sum := sha256.Sum256([]byte(token))
	h := hex.EncodeToString(sum[:])
	return bootstrapSettingPrefix + h, h
}

// lookupBootstrap validates a presented token and returns its record plus the
// settings key so the caller can consume it.
func (a *Admin) lookupBootstrap(token string) (*bootstrapRecord, string, error) {
	if len(token) < 32 || len(token) > 128 {
		return nil, "", ErrBootstrapTokenInvalid
	}
	key, _ := bootstrapKeys(token)
	value, found, err := a.st.GetSetting(key)
	if err != nil {
		return nil, "", err
	}
	if !found || value == "" {
		return nil, "", ErrBootstrapTokenInvalid
	}
	var rec bootstrapRecord
	if err := json.Unmarshal([]byte(value), &rec); err != nil {
		return nil, "", ErrBootstrapTokenInvalid
	}
	if rec.UserID == "" || a.now().Unix() >= rec.Expires {
		return nil, "", ErrBootstrapTokenInvalid
	}
	user, err := a.st.GetUserByID(rec.UserID)
	if err != nil || user.Disabled {
		return nil, "", ErrBootstrapTokenInvalid
	}
	return &rec, key, nil
}

// consumeBootstrap removes the bootstrap record so the token is single-use.
func (a *Admin) consumeBootstrap(key string) {
	if err := a.st.DeleteSetting(key); err != nil {
		a.log.Error("admin: delete bootstrap record failed", "err", err)
		// Fail closed: overwrite with a tombstone that lookupBootstrap rejects.
		_ = a.st.SetSetting(key, "")
	}
}

// bootstrapStage computes where an account is in the forced-onboarding flow:
//
//	password     – no password set yet (Argon2id required)
//	secondfactor – password set, but neither TOTP nor a passkey exists
//	finish       – both requirements satisfied, token may be consumed
func bootstrapStage(user *store.User, hasPasskey bool) string {
	switch {
	case user.PasswordHash == "":
		return "password"
	case !user.TOTPEnabled && !hasPasskey:
		return "secondfactor"
	default:
		return "finish"
	}
}

// bootstrapState loads the current onboarding stage for a user.
func (a *Admin) bootstrapState(user *store.User) (string, error) {
	creds, err := a.st.ListCredentials(user.ID)
	if err != nil {
		return "", err
	}
	return bootstrapStage(user, len(creds) > 0), nil
}

// ---------------------------------------------------------------------------
// GET /bootstrap

func (a *Admin) bootstrapPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := a.authenticate(r); ok {
		http.Redirect(w, r, "/dashboard", http.StatusFound)
		return
	}
	token := r.URL.Query().Get("token")
	rec, _, err := a.lookupBootstrap(token)
	if err != nil {
		a.renderPage(w, r, http.StatusUnauthorized, "error.html", "引导令牌无效", "",
			"", "引导令牌无效或已过期，请联系管理员重新生成", nil)
		return
	}
	user, err := a.st.GetUserByID(rec.UserID)
	if err != nil {
		a.renderPage(w, r, http.StatusUnauthorized, "error.html", "引导令牌无效", "",
			"", "引导令牌无效或已过期，请联系管理员重新生成", nil)
		return
	}
	creds, _ := a.st.ListCredentials(user.ID)
	stage := bootstrapStage(user, len(creds) > 0)

	data := map[string]any{
		"Token":        token,
		"Username":     user.Username,
		"Stage":        stage,
		"PasskeyCount": len(creds),
	}
	if pending := a.getPendingTOTP(token); pending != nil && stage == "secondfactor" {
		data["OTPAuthURL"] = pending.uri
		data["TOTPSecret"] = pending.secret
	}
	a.render(w, r, http.StatusOK, "bootstrap.html", "管理员引导", "", data)
}

// ---------------------------------------------------------------------------
// POST /bootstrap

func (a *Admin) bootstrapSubmit(w http.ResponseWriter, r *http.Request) {
	token := orFormQuery(r, "token")
	rec, key, err := a.lookupBootstrap(token)
	if err != nil {
		a.renderPage(w, r, http.StatusUnauthorized, "error.html", "引导令牌无效", "",
			"", "引导令牌无效或已过期，请联系管理员重新生成", nil)
		return
	}
	user, err := a.st.GetUserByID(rec.UserID)
	if err != nil {
		a.renderPage(w, r, http.StatusUnauthorized, "error.html", "引导令牌无效", "",
			"", "引导令牌无效或已过期，请联系管理员重新生成", nil)
		return
	}
	action := r.PostFormValue("action")
	backPath := "/bootstrap?token=" + url.QueryEscape(token)

	// Enforce the onboarding order server-side, not only in the UI: the token
	// alone must not be able to enrol a second factor before the password, or
	// to consume the bootstrap record out of order.
	stage, err := a.bootstrapState(user)
	if err != nil {
		a.renderPage(w, r, http.StatusInternalServerError, "error.html", "引导失败", "",
			"", "无法读取账号状态", nil)
		return
	}
	rejectStage := func(want, msg string) {
		a.audit(r, "admin:"+user.ID, "auth.bootstrap.stage_reject", user.ID,
			"stage="+stage+" want="+want+" ip="+clientIP(r))
		a.redirectErr(w, r, backPath, msg)
	}

	switch action {
	case "password":
		if stage != "password" {
			rejectStage("password", "密码已设置，如需重置请在本机用 stellavcctl 操作")
			return
		}
		password := r.PostFormValue("password")
		confirm := r.PostFormValue("password_confirm")
		if len(password) < 8 {
			a.redirectErr(w, r, backPath, "密码至少 8 个字符")
			return
		}
		if password != confirm {
			a.redirectErr(w, r, backPath, "两次输入的密码不一致")
			return
		}
		hash, err := store.HashPassword(password)
		if err != nil {
			a.redirectErr(w, r, backPath, "密码强度不足")
			return
		}
		if err := a.st.SetPassword(user.ID, hash); err != nil {
			a.redirectErr(w, r, backPath, "无法保存密码")
			return
		}
		a.audit(r, "admin:"+user.ID, "auth.bootstrap.password", user.ID,
			"ip="+clientIP(r))
		a.redirectOK(w, r, backPath, "密码已设置，请继续绑定第二因素")
		return

	case "totp-begin":
		if stage != "secondfactor" {
			rejectStage("secondfactor", "请先设置密码，再绑定 TOTP")
			return
		}
		key, err := totp.Generate(totp.GenerateOpts{
			Issuer:      "StellaVC",
			AccountName: user.Username,
			Period:      30,
			Digits:      otp.DigitsSix,
			SecretSize:  20,
		})
		if err != nil {
			a.redirectErr(w, r, backPath, "无法生成 TOTP 密钥")
			return
		}
		a.setPendingTOTP(token, key.Secret(), key.URL())
		a.audit(r, "admin:"+user.ID, "auth.bootstrap.totp.begin", user.ID,
			"ip="+clientIP(r))
		http.Redirect(w, r, backPath, http.StatusFound)
		return

	case "totp-confirm":
		if stage != "secondfactor" {
			rejectStage("secondfactor", "请先设置密码，再绑定 TOTP")
			return
		}
		pending := a.getPendingTOTP(token)
		if pending == nil {
			a.redirectErr(w, r, backPath, "请先生成 TOTP 密钥")
			return
		}
		if !verifyTOTPSecret(pending.secret, r.PostFormValue("code"), a.now()) {
			a.audit(r, "admin:"+user.ID, "auth.bootstrap.totp.fail", user.ID,
				"ip="+clientIP(r))
			a.redirectErr(w, r, backPath, "验证码错误")
			return
		}
		sealed, err := a.st.SealSecret([]byte(pending.secret))
		if err != nil {
			a.redirectErr(w, r, backPath, "无法保存 TOTP 密钥")
			return
		}
		if err := a.st.SetTOTP(user.ID, sealed, true); err != nil {
			a.redirectErr(w, r, backPath, "无法保存 TOTP 密钥")
			return
		}
		a.dropPendingTOTP(token)
		a.audit(r, "admin:"+user.ID, "auth.bootstrap.totp.enable", user.ID,
			"ip="+clientIP(r))
		a.redirectOK(w, r, backPath, "TOTP 绑定成功")
		return

	case "finish":
		// Only now may a session be created: password and a second factor must
		// both be present.
		if stage != "finish" {
			rejectStage("finish", "请先设置密码并绑定第二因素")
			return
		}
		a.consumeBootstrap(key)
		a.dropPendingTOTP(token)
		if _, _, err := a.completeLogin(w, r, user, "bootstrap"); err != nil {
			a.log.Error("admin: bootstrap session failed", "err", err)
			a.renderPage(w, r, http.StatusInternalServerError, "error.html", "引导失败", "",
				"", "无法建立会话", nil)
			return
		}
		a.audit(r, "admin:"+user.ID, "auth.bootstrap.complete", user.ID,
			"ip="+clientIP(r))
		http.Redirect(w, r, "/dashboard", http.StatusFound)
		return

	default:
		a.renderPage(w, r, http.StatusBadRequest, "error.html", "无效操作", "",
			"", "未知的引导步骤", nil)
	}
}

// ---------------------------------------------------------------------------
// Bootstrap passkey registration (no session yet; the token is the credential)

func (a *Admin) bootstrapPasskeyBegin(w http.ResponseWriter, r *http.Request) {
	token := orFormQuery(r, "token")
	rec, _, err := a.lookupBootstrap(token)
	if err != nil {
		writeJSONError(w, http.StatusUnauthorized, "bootstrap token invalid")
		return
	}
	user, err := a.st.GetUserByID(rec.UserID)
	if err != nil {
		writeJSONError(w, http.StatusUnauthorized, "bootstrap token invalid")
		return
	}
	// The password is the first factor; a passkey may only be registered once
	// it is set.
	stage, err := a.bootstrapState(user)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "cannot load account state")
		return
	}
	if stage != "secondfactor" {
		a.audit(r, "admin:"+user.ID, "auth.bootstrap.stage_reject", user.ID,
			"stage="+stage+" want=secondfactor ip="+clientIP(r))
		writeJSONError(w, http.StatusConflict, "set the password before registering a passkey")
		return
	}
	wu, err := a.waUserFor(user)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "cannot load account")
		return
	}
	_, tokenHash := bootstrapKeys(token)
	creation, sessionData, err := a.wa.w.BeginRegistration(wu, a.registrationOptions(wu)...)
	if err != nil {
		a.log.Error("admin: bootstrap passkey begin failed", "err", err)
		writeJSONError(w, http.StatusInternalServerError, "cannot start registration")
		return
	}
	id := a.challenges.issue("bootstrap", user.ID, tokenHash, *sessionData, challengeTTL, a.now())
	a.setWACookie(w, id)
	writeJSON(w, http.StatusOK, creation)
}

func (a *Admin) bootstrapPasskeyFinish(w http.ResponseWriter, r *http.Request) {
	token := orFormQuery(r, "token")
	rec, _, err := a.lookupBootstrap(token)
	if err != nil {
		writeJSONError(w, http.StatusUnauthorized, "bootstrap token invalid")
		return
	}
	user, err := a.st.GetUserByID(rec.UserID)
	if err != nil {
		writeJSONError(w, http.StatusUnauthorized, "bootstrap token invalid")
		return
	}
	stage, err := a.bootstrapState(user)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "cannot load account state")
		return
	}
	if stage != "secondfactor" {
		a.audit(r, "admin:"+user.ID, "auth.bootstrap.stage_reject", user.ID,
			"stage="+stage+" want=secondfactor ip="+clientIP(r))
		writeJSONError(w, http.StatusConflict, "set the password before registering a passkey")
		return
	}
	_, tokenHash := bootstrapKeys(token)
	id := a.readWACookie(r)
	a.clearWACookie(w)
	entry, ok := a.challenges.take(id, "bootstrap", a.now())
	if !ok || entry.nonce != tokenHash || entry.userID != user.ID {
		a.audit(r, "anonymous", "auth.bootstrap.passkey.fail", user.ID, "ip="+clientIP(r))
		writeJSONError(w, http.StatusUnauthorized, "unknown or expired challenge")
		return
	}
	wu, err := a.waUserFor(user)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "cannot load account")
		return
	}
	cred, err := a.wa.w.FinishRegistration(wu, entry.data, r)
	if err != nil {
		a.audit(r, "anonymous", "auth.bootstrap.passkey.fail", user.ID, "ip="+clientIP(r))
		writeJSONError(w, http.StatusUnauthorized, "passkey registration failed")
		return
	}
	name := "bootstrap-passkey"
	if n := r.URL.Query().Get("name"); n != "" {
		name = n
	}
	if err := a.st.AddCredential(credentialFromWebAuthn(user.ID, name, cred)); err != nil {
		a.log.Error("admin: store passkey failed", "err", err)
		writeJSONError(w, http.StatusInternalServerError, "cannot store credential")
		return
	}
	a.audit(r, "admin:"+user.ID, "auth.bootstrap.passkey.add", user.ID,
		"ip="+clientIP(r))
	writeJSON(w, http.StatusOK, map[string]string{
		"redirect": "/bootstrap?token=" + url.QueryEscape(token),
	})
}

// ---------------------------------------------------------------------------
// Pending TOTP enrollment secrets (memory only, never persisted unsealed)

func (a *Admin) putPendingTOTP(key, secret, uri string) {
	a.totpMu.Lock()
	defer a.totpMu.Unlock()
	a.totpPending[key] = &pendingTOTP{secret: secret, uri: uri, expires: a.now().Add(bootstrapTTL)}
}

func (a *Admin) peekPendingTOTP(key string) *pendingTOTP {
	a.totpMu.Lock()
	defer a.totpMu.Unlock()
	p := a.totpPending[key]
	if p == nil || a.now().After(p.expires) {
		return nil
	}
	return p
}

func (a *Admin) deletePendingTOTP(key string) {
	a.totpMu.Lock()
	defer a.totpMu.Unlock()
	delete(a.totpPending, key)
}

func (a *Admin) setPendingTOTP(token, secret, uri string) {
	_, h := bootstrapKeys(token)
	a.putPendingTOTP(h, secret, uri)
}

func (a *Admin) getPendingTOTP(token string) *pendingTOTP {
	_, h := bootstrapKeys(token)
	return a.peekPendingTOTP(h)
}

func (a *Admin) dropPendingTOTP(token string) {
	_, h := bootstrapKeys(token)
	a.deletePendingTOTP(h)
}

// orFormQuery reads a value from the submitted form first, then the query.
func orFormQuery(r *http.Request, key string) string {
	if v := r.PostFormValue(key); v != "" {
		return v
	}
	return r.URL.Query().Get(key)
}

// registrationOptions builds the standard registration options: user
// verification required, resident (discoverable) credentials, and an exclusion
// list of already registered credentials.
func (a *Admin) registrationOptions(wu *waUser) []webauthn.RegistrationOption {
	opts := []webauthn.RegistrationOption{
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			UserVerification:   protocol.VerificationRequired,
			ResidentKey:        protocol.ResidentKeyRequirementRequired,
			RequireResidentKey: protocol.ResidentKeyRequired(),
		}),
	}
	if creds := wu.WebAuthnCredentials(); len(creds) > 0 {
		opts = append(opts, webauthn.WithExclusions(webauthn.Credentials(creds).CredentialDescriptors()))
	}
	return opts
}
