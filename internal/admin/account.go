package admin

import (
	"fmt"
	"net/http"
	"strconv"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
)

// ---------------------------------------------------------------------------
// Passkeys

func (a *Admin) passkeysPage(w http.ResponseWriter, r *http.Request) {
	info := sessionFrom(r.Context())
	creds, err := a.st.ListCredentials(info.user.ID)
	if err != nil {
		a.log.Error("admin: list credentials", "err", err)
		a.fail(w, r, http.StatusInternalServerError, "错误", "无法读取 Passkey 列表")
		return
	}
	a.render(w, r, http.StatusOK, "passkeys.html", "Passkey", "passkeys", map[string]any{
		"Credentials": creds,
	})
}

// passkeyRegisterBegin returns WebAuthn creation options for the session user.
func (a *Admin) passkeyRegisterBegin(w http.ResponseWriter, r *http.Request) {
	info := sessionFrom(r.Context())
	wu, err := a.waUserFor(info.user)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "cannot load account")
		return
	}
	creation, sessionData, err := a.wa.w.BeginRegistration(wu, a.registrationOptions(wu)...)
	if err != nil {
		a.log.Error("admin: passkey registration begin failed", "err", err)
		writeJSONError(w, http.StatusInternalServerError, "cannot start registration")
		return
	}
	id := a.challenges.issue("reg", info.user.ID, "", *sessionData, challengeTTL, a.now())
	a.setWACookie(w, id)
	writeJSON(w, http.StatusOK, creation)
}

// passkeyRegisterFinish verifies and stores a new credential.
func (a *Admin) passkeyRegisterFinish(w http.ResponseWriter, r *http.Request) {
	info := sessionFrom(r.Context())
	id := a.readWACookie(r)
	a.clearWACookie(w)
	entry, ok := a.challenges.take(id, "reg", a.now())
	if !ok || entry.userID != info.user.ID {
		writeJSONError(w, http.StatusUnauthorized, "unknown or expired challenge")
		return
	}
	wu, err := a.waUserFor(info.user)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "cannot load account")
		return
	}
	cred, err := a.wa.w.FinishRegistration(wu, entry.data, r)
	if err != nil {
		a.audit(r, info.actor(), "passkey.add.fail", info.user.ID, "ip="+clientIP(r))
		writeJSONError(w, http.StatusUnauthorized, "passkey registration failed")
		return
	}
	name := r.URL.Query().Get("name")
	if name == "" {
		name = "passkey-" + randomToken(3)
	}
	if len(name) > 64 {
		name = name[:64]
	}
	if err := a.st.AddCredential(credentialFromWebAuthn(info.user.ID, name, cred)); err != nil {
		a.log.Error("admin: store credential failed", "err", err)
		writeJSONError(w, http.StatusInternalServerError, "cannot store credential")
		return
	}
	a.audit(r, info.actor(), "passkey.add", info.user.ID,
		fmt.Sprintf("name=%s backup_eligible=%t ip=%s", name, cred.Flags.BackupEligible, clientIP(r)))
	writeJSON(w, http.StatusOK, map[string]string{"redirect": "/passkeys"})
}

func (a *Admin) passkeyDelete(w http.ResponseWriter, r *http.Request) {
	info := sessionFrom(r.Context())
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		a.redirectErr(w, r, "/passkeys", "无效的 Passkey")
		return
	}
	if err := a.st.DeleteCredential(info.user.ID, id); err != nil {
		a.redirectErr(w, r, "/passkeys", "删除 Passkey 失败")
		return
	}
	a.audit(r, info.actor(), "passkey.delete", info.user.ID,
		fmt.Sprintf("credential_row=%d ip=%s", id, clientIP(r)))
	a.redirectOK(w, r, "/passkeys", "Passkey 已删除")
}

// ---------------------------------------------------------------------------
// TOTP

func (a *Admin) totpPage(w http.ResponseWriter, r *http.Request) {
	info := sessionFrom(r.Context())
	pending := a.peekPendingTOTP(userTOTPKey(info.user.ID))
	data := map[string]any{
		"TOTPEnabled": info.user.TOTPEnabled,
	}
	if pending != nil {
		data["PendingSecret"] = pending.secret
		data["PendingURI"] = pending.uri
	}
	a.render(w, r, http.StatusOK, "totp.html", "TOTP", "totp", data)
}

func userTOTPKey(userID string) string { return "user:" + userID }

func (a *Admin) totpEnable(w http.ResponseWriter, r *http.Request) {
	info := sessionFrom(r.Context())
	if info.user.TOTPEnabled {
		a.redirectErr(w, r, "/totp", "TOTP 已启用")
		return
	}
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      "StellaVC",
		AccountName: info.user.Username,
		Period:      30,
		Digits:      otp.DigitsSix,
		SecretSize:  20,
	})
	if err != nil {
		a.redirectErr(w, r, "/totp", "无法生成 TOTP 密钥")
		return
	}
	a.putPendingTOTP(userTOTPKey(info.user.ID), key.Secret(), key.URL())
	a.audit(r, info.actor(), "totp.enroll.begin", info.user.ID, "ip="+clientIP(r))
	a.redirectOK(w, r, "/totp", "已生成密钥，请用验证器扫描并输入验证码确认")
}

func (a *Admin) totpConfirm(w http.ResponseWriter, r *http.Request) {
	info := sessionFrom(r.Context())
	pending := a.peekPendingTOTP(userTOTPKey(info.user.ID))
	if pending == nil {
		a.redirectErr(w, r, "/totp", "没有待确认的 TOTP 密钥，请重新生成")
		return
	}
	if !verifyTOTPSecret(pending.secret, r.PostFormValue("code"), a.now()) {
		a.audit(r, info.actor(), "totp.enroll.fail", info.user.ID, "ip="+clientIP(r))
		a.redirectErr(w, r, "/totp", "验证码错误")
		return
	}
	sealed, err := a.st.SealSecret([]byte(pending.secret))
	if err != nil {
		a.redirectErr(w, r, "/totp", "无法保存 TOTP 密钥")
		return
	}
	if err := a.st.SetTOTP(info.user.ID, sealed, true); err != nil {
		a.redirectErr(w, r, "/totp", "无法保存 TOTP 密钥")
		return
	}
	a.deletePendingTOTP(userTOTPKey(info.user.ID))
	a.audit(r, info.actor(), "totp.enable", info.user.ID, "ip="+clientIP(r))
	a.redirectOK(w, r, "/totp", "TOTP 已启用")
}

func (a *Admin) totpDisable(w http.ResponseWriter, r *http.Request) {
	info := sessionFrom(r.Context())
	if !info.user.TOTPEnabled {
		a.redirectErr(w, r, "/totp", "TOTP 未启用")
		return
	}
	// Removing a second factor is itself sensitive: require a fresh valid code.
	_, result := a.verifyTOTP(info.user, r.PostFormValue("code"))
	if result != totpOK {
		a.audit(r, info.actor(), "totp.disable.fail", info.user.ID, "ip="+clientIP(r))
		a.redirectErr(w, r, "/totp", "验证码错误，无法关闭 TOTP")
		return
	}
	if err := a.st.SetTOTP(info.user.ID, nil, false); err != nil {
		a.redirectErr(w, r, "/totp", "无法关闭 TOTP")
		return
	}
	a.deletePendingTOTP(userTOTPKey(info.user.ID))
	a.audit(r, info.actor(), "totp.disable", info.user.ID, "ip="+clientIP(r))
	a.redirectOK(w, r, "/totp", "TOTP 已关闭")
}
