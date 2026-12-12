package admin

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"stellavc/internal/store"
)

// loginAs seeds (if needed) and logs in through the password+TOTP path.
func loginAs(t *testing.T, a *Admin, st *store.Store, username string) *testClient {
	t.Helper()
	secret := mustSecret(t, st, username)
	c := newClient(t, a)
	if rec := c.fullPasswordLogin(username, testPassword, secret); rec.Code != http.StatusFound {
		t.Fatalf("login %s = %d, body=%s", username, rec.Code, rec.Body.String())
	}
	return c
}

func TestDeviceLifecycle(t *testing.T) {
	a, st := newTestAdmin(t, baseTestConfig(), nil)
	seedUser(t, st, "alice", testPassword, true)
	hooks := newFakeHooks(st)
	a.hooks = hooks
	c := loginAs(t, a, st, "alice")

	// Create: the response shows the one-time subscription URL and config link.
	rec := c.withCSRF("/devices", url.Values{"name": {"my-laptop"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("create device = %d, body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "设备签发成功") || !strings.Contains(body, "api/v1/sub/nvpsub_issuedtoken") {
		t.Fatalf("one-time subscription URL missing from response")
	}
	if !strings.Contains(body, "/config") {
		t.Fatalf("config download form missing")
	}
	devices := mustDevices(t, st)
	if len(devices) != 1 {
		t.Fatalf("devices = %d, want 1", len(devices))
	}
	device := devices[0]
	if device.Name != "my-laptop" {
		t.Fatalf("device name = %q", device.Name)
	}

	// One-time config download contains the private key exactly once.
	rec = c.withCSRF("/devices/"+device.ID+"/config", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("config download = %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "PRIVATE-KEY-MATERIAL-DO-NOT-LOG") {
		t.Fatalf("config bundle missing key material")
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, "attachment") {
		t.Fatalf("config bundle not an attachment: %q", cd)
	}
	rec = c.withCSRF("/devices/"+device.ID+"/config", nil)
	if rec.Code != http.StatusFound {
		t.Fatalf("second config download = %d, want redirect (one-time)", rec.Code)
	}

	// Listing and detail pages render.
	if rec := c.get("/devices"); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "my-laptop") {
		t.Fatalf("device list page = %d", rec.Code)
	}
	if rec := c.get("/devices/" + device.ID); rec.Code != http.StatusOK {
		t.Fatalf("device detail = %d", rec.Code)
	}

	// Revoke.
	rec = c.withCSRF("/devices/"+device.ID+"/revoke", nil)
	if rec.Code != http.StatusFound {
		t.Fatalf("revoke device = %d", rec.Code)
	}
	hooks.mu.Lock()
	revokes := hooks.revokeCalls
	hooks.mu.Unlock()
	if revokes != 1 {
		t.Fatalf("RevokeDevice hook calls = %d, want 1", revokes)
	}
	reloaded, err := st.GetDevice(device.ID)
	if err != nil || !reloaded.Revoked() {
		t.Fatalf("device not revoked in store: %v", err)
	}
	if !hasAction(auditActions(t, st), "device.revoke") {
		t.Errorf("missing device.revoke audit entry")
	}
}

func TestSubscriptionRotateAndRevoke(t *testing.T) {
	a, st := newTestAdmin(t, baseTestConfig(), nil)
	seedUser(t, st, "alice", testPassword, true)
	hooks := newFakeHooks(st)
	a.hooks = hooks
	c := loginAs(t, a, st, "alice")

	// Create a device through the console so the hooks own it in the store.
	if rec := c.withCSRF("/devices", url.Values{"name": {"sub-device"}}); rec.Code != http.StatusOK {
		t.Fatalf("create device = %d", rec.Code)
	}
	device := mustDevices(t, st)[0]

	if rec := c.get("/devices/" + device.ID + "/subscriptions"); rec.Code != http.StatusOK {
		t.Fatalf("subscriptions page = %d", rec.Code)
	}

	// Rotate: the fresh token is displayed exactly once, and audited only as a
	// prefix.
	rec := c.withCSRF("/devices/"+device.ID+"/subscriptions/rotate", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("rotate = %d, body=%s", rec.Code, rec.Body.String())
	}
	hooks.mu.Lock()
	token := hooks.lastToken
	hooks.mu.Unlock()
	if token == "" {
		t.Fatalf("RotateSubscription hook not called")
	}
	if !strings.Contains(rec.Body.String(), token) {
		t.Fatalf("rotated token not displayed")
	}
	if strings.Contains(rec.Body.String(), "订阅管理") == false {
		t.Fatalf("subscriptions template not rendered")
	}
	entries, _ := st.ListAudit(5000)
	for _, e := range entries {
		if e.Action == "sub.rotate" && strings.Contains(e.Detail, token) {
			t.Fatalf("rotate audit contains the full token")
		}
	}

	subs, err := st.ListSubscriptionsByDevice(device.ID)
	if err != nil || len(subs) != 1 {
		t.Fatalf("subscriptions = %d (%v)", len(subs), err)
	}
	// Revoke the token.
	if rec := c.withCSRF("/subscriptions/"+subs[0].ID+"/revoke", nil); rec.Code != http.StatusFound {
		t.Fatalf("revoke subscription = %d", rec.Code)
	}
	subs, _ = st.ListSubscriptionsByDevice(device.ID)
	if !subs[0].Revoked() {
		t.Fatalf("subscription not revoked in store")
	}
	hooks.mu.Lock()
	revokeSubs := hooks.revokeSubs
	hooks.mu.Unlock()
	if revokeSubs != 1 {
		t.Fatalf("RevokeSubscription hook calls = %d, want 1", revokeSubs)
	}
}

func TestDashboardClassicalOnlyWarning(t *testing.T) {
	a, st := newTestAdmin(t, baseTestConfig(), nil)
	seedUser(t, st, "alice", testPassword, true)
	hooks := newFakeHooks(st)
	hooks.policy = "classical-only"
	a.hooks = hooks
	c := loginAs(t, a, st, "alice")

	rec := c.get("/dashboard")
	if rec.Code != http.StatusOK {
		t.Fatalf("dashboard = %d", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "classical-only") {
		t.Fatalf("policy not shown")
	}
	if !strings.Contains(body, "alert-danger") || !strings.Contains(body, "风险警告") {
		t.Fatalf("classical-only warning not rendered: %s", body)
	}
	if !strings.Contains(body, "connections") {
		t.Fatalf("server stats not rendered")
	}
}

func TestTOTPEnrollmentAndDisable(t *testing.T) {
	a, st := newTestAdmin(t, baseTestConfig(), nil)
	user, secret := seedUser(t, st, "alice", testPassword, true)

	// Freeze the TOTP clock so each re-authentication uses a distinct step and
	// the login step is not replayed when disabling.
	fixed := time.Now()
	a.now = func() time.Time { return fixed }
	c := newClient(t, a)
	if rec := c.passwordStep("alice", testPassword); rec.Code != http.StatusFound {
		t.Fatalf("password step = %d", rec.Code)
	}
	code, err := totp.GenerateCode(secret, fixed)
	if err != nil {
		t.Fatalf("code: %v", err)
	}
	if rec := c.withCSRF("/auth/totp", url.Values{"code": {code}}); rec.Code != http.StatusFound {
		t.Fatalf("login = %d", rec.Code)
	}

	// Advance one step for the re-authentication.
	next := fixed.Add(31 * time.Second)
	a.now = func() time.Time { return next }

	// Disabling requires a valid current code.
	if rec := c.withCSRF("/totp/disable", url.Values{"code": {"000000"}}); rec.Code != http.StatusFound {
		t.Fatalf("disable with wrong code = %d", rec.Code)
	}
	reloaded, _ := st.GetUserByID(user.ID)
	if !reloaded.TOTPEnabled {
		t.Fatalf("TOTP disabled with a wrong code")
	}

	code, _ = totp.GenerateCode(secret, next)
	if rec := c.withCSRF("/totp/disable", url.Values{"code": {code}}); rec.Code != http.StatusFound {
		t.Fatalf("disable = %d", rec.Code)
	}
	reloaded, _ = st.GetUserByID(user.ID)
	if reloaded.TOTPEnabled {
		t.Fatalf("TOTP still enabled after disable")
	}

	// Re-enroll.
	if rec := c.get("/totp"); rec.Code != http.StatusOK {
		t.Fatalf("totp page = %d", rec.Code)
	}
	if rec := c.withCSRF("/totp/enable", nil); rec.Code != http.StatusFound {
		t.Fatalf("enable = %d", rec.Code)
	}
	pending := a.peekPendingTOTP(userTOTPKey(user.ID))
	if pending == nil {
		t.Fatalf("pending TOTP secret missing after enable")
	}
	code, _ = totp.GenerateCode(pending.secret, next)
	if rec := c.withCSRF("/totp/confirm", url.Values{"code": {code}}); rec.Code != http.StatusFound {
		t.Fatalf("confirm = %d", rec.Code)
	}
	reloaded, _ = st.GetUserByID(user.ID)
	if !reloaded.TOTPEnabled {
		t.Fatalf("TOTP not enabled after confirmation")
	}
	actions := auditActions(t, st)
	for _, want := range []string{"totp.disable", "totp.enable"} {
		if !hasAction(actions, want) {
			t.Errorf("missing audit action %q", want)
		}
	}
}

func TestPasskeyDeleteFromConsole(t *testing.T) {
	a, st := newTestAdmin(t, baseTestConfig(), nil)
	user, _ := seedUser(t, st, "alice", testPassword, true)
	c := loginAs(t, a, st, "alice")
	_, _, cred := seedPasskey(t, st, user.ID)

	rec := c.get("/passkeys")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "test-passkey") {
		t.Fatalf("passkeys page = %d", rec.Code)
	}
	if rec := c.withCSRF("/passkeys/"+itoa(cred.ID)+"/delete", nil); rec.Code != http.StatusFound {
		t.Fatalf("delete passkey = %d", rec.Code)
	}
	creds, _ := st.ListCredentials(user.ID)
	if len(creds) != 0 {
		t.Fatalf("credentials after delete = %d", len(creds))
	}
	if !hasAction(auditActions(t, st), "passkey.delete") {
		t.Errorf("missing passkey.delete audit entry")
	}
}

func TestNilHooksDegradeSafely(t *testing.T) {
	a, st := newTestAdmin(t, baseTestConfig(), nil) // nil hooks -> stubHooks
	seedUser(t, st, "alice", testPassword, true)
	c := loginAs(t, a, st, "alice")

	rec := c.withCSRF("/devices", url.Values{"name": {"cannot-create"}})
	if rec.Code != http.StatusFound {
		t.Fatalf("device create with stub hooks = %d, want redirect with error", rec.Code)
	}
	if loc := rec.Header().Get("Location"); !strings.HasPrefix(loc, "/devices/new") || !strings.Contains(loc, "err=") {
		t.Fatalf("unexpected redirect: %q", loc)
	}
	if rec := c.get("/dashboard"); rec.Code != http.StatusOK {
		t.Fatalf("dashboard with stub hooks = %d", rec.Code)
	}
}

func TestAuditPageRenders(t *testing.T) {
	a, st := newTestAdmin(t, baseTestConfig(), nil)
	seedUser(t, st, "alice", testPassword, true)
	c := loginAs(t, a, st, "alice")
	// Produce more than a page worth of entries.
	for i := 0; i < auditPageSize+5; i++ {
		if err := st.AppendAudit("system", "test.event", "target", "detail"); err != nil {
			t.Fatalf("append audit: %v", err)
		}
	}
	rec := c.get("/audit")
	if rec.Code != http.StatusOK {
		t.Fatalf("audit page = %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "第 1 页") {
		t.Fatalf("audit pagination missing")
	}
	rec = c.get("/audit?page=2")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "第 2 页") {
		t.Fatalf("audit page 2 = %d", rec.Code)
	}
}

func itoa(n int64) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
