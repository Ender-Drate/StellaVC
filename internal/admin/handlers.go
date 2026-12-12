package admin

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"stellavc/internal/store"
)

// deviceTTL is the default lifetime of a provisioned device certificate.
const deviceTTL = 365 * 24 * time.Hour

// subscriptionTTL is the default lifetime of a subscription token.
const subscriptionTTL = 90 * 24 * time.Hour

// auditPageSize is the number of audit entries rendered per page.
const auditPageSize = 50

// pendingIssueTTL bounds how long one-time device material stays available for
// the download link.
const pendingIssueTTL = 10 * time.Minute

// ---------------------------------------------------------------------------
// Dashboard

func (a *Admin) dashboard(w http.ResponseWriter, r *http.Request) {
	policy := a.hooks.ServerPolicy()
	stats := a.hooks.ServerStats()
	devices, err := a.st.ListDevices()
	if err != nil {
		a.log.Error("admin: list devices", "err", err)
	}
	users, err := a.st.ListUsers()
	if err != nil {
		a.log.Error("admin: list users", "err", err)
	}
	recent, err := a.st.ListAudit(8)
	if err != nil {
		a.log.Error("admin: list audit", "err", err)
	}
	a.render(w, r, http.StatusOK, "dashboard.html", "仪表盘", "dashboard", map[string]any{
		"Policy":        policy,
		"ClassicalOnly": strings.EqualFold(policy, "classical-only"),
		"Hybrid":        strings.Contains(strings.ToLower(policy), "hybrid"),
		"Stats":         stats,
		"DeviceCount":   len(devices),
		"AdminCount":    len(users),
		"RecentAudit":   recent,
		"PolicyHint":    policyHint(policy),
	})
}

func policyHint(policy string) string {
	switch strings.ToLower(strings.TrimSpace(policy)) {
	case "classical-only":
		return "当前策略为 classical-only：密钥交换仅使用经典算法，不具备后量子保护。请仅在明确需要兼容旧客户端时使用。"
	case "hybrid-preferred":
		return "当前策略为 hybrid-preferred：优先使用混合后量子密钥交换，但允许可见的经典回退。"
	case "hybrid-required":
		return "当前策略为 hybrid-required：仅允许混合后量子密钥交换，经典客户端握手会失败。"
	default:
		return "策略未知，请检查服务端配置。"
	}
}

// ---------------------------------------------------------------------------
// Administrators

func (a *Admin) adminsPage(w http.ResponseWriter, r *http.Request) {
	users, err := a.st.ListUsers()
	if err != nil {
		a.log.Error("admin: list users", "err", err)
		a.fail(w, r, http.StatusInternalServerError, "错误", "无法读取管理员列表")
		return
	}
	type adminRow struct {
		User        *store.User
		Credentials int
		Sessions    int
	}
	rows := make([]adminRow, 0, len(users))
	for _, u := range users {
		creds, _ := a.st.ListCredentials(u.ID)
		sessions, _ := a.st.CountSessions(u.ID)
		rows = append(rows, adminRow{User: u, Credentials: len(creds), Sessions: sessions})
	}
	a.render(w, r, http.StatusOK, "admins.html", "管理员", "admins", map[string]any{
		"Rows":  rows,
		"Total": len(rows),
	})
}

// ---------------------------------------------------------------------------
// Devices

func (a *Admin) devicesPage(w http.ResponseWriter, r *http.Request) {
	devices, err := a.st.ListDevices()
	if err != nil {
		a.log.Error("admin: list devices", "err", err)
		a.fail(w, r, http.StatusInternalServerError, "错误", "无法读取设备列表")
		return
	}
	a.render(w, r, http.StatusOK, "devices.html", "设备", "devices", map[string]any{
		"Devices": devices,
		"Now":     a.now(),
	})
}

func (a *Admin) deviceNewPage(w http.ResponseWriter, r *http.Request) {
	a.render(w, r, http.StatusOK, "device_new.html", "签建设备", "devices", map[string]any{
		"TTLDays": int(deviceTTL.Hours() / 24),
	})
}

func (a *Admin) deviceCreate(w http.ResponseWriter, r *http.Request) {
	info := sessionFrom(r.Context())
	name := strings.TrimSpace(r.PostFormValue("name"))
	if name == "" {
		name = "device-" + randomToken(3)
	}
	if len(name) > 64 {
		a.redirectErr(w, r, "/devices/new", "设备名称过长")
		return
	}
	issue, err := a.hooks.IssueDevice(info.user.ID, name, deviceTTL)
	if err != nil {
		a.log.Error("admin: issue device", "err", err)
		a.redirectErr(w, r, "/devices/new", "签建设备失败："+err.Error())
		return
	}
	if issue == nil {
		a.redirectErr(w, r, "/devices/new", "签建设备失败：服务端未返回结果")
		return
	}
	a.putIssue(issue)
	// The audit only records identifiers, never key material.
	a.audit(r, info.actor(), "device.issue", issue.DeviceID,
		fmt.Sprintf("name=%s serial=%s user=%s ttl=%s ip=%s", issue.Name, issue.Serial, info.user.ID, deviceTTL, clientIP(r)))
	a.render(w, r, http.StatusOK, "device_show.html", "设备签发成功", "devices", map[string]any{
		"Issue":           issue,
		"SubscriptionURL": a.subscriptionURL(issue),
		"ConfigAvailable": true,
	})
}

func (a *Admin) devicePage(w http.ResponseWriter, r *http.Request) {
	dev, err := a.st.GetDevice(r.PathValue("id"))
	if err != nil {
		a.fail(w, r, http.StatusNotFound, "未找到", "设备不存在")
		return
	}
	subs, _ := a.st.ListSubscriptionsByDevice(dev.ID)
	a.render(w, r, http.StatusOK, "devices.html", "设备详情", "devices", map[string]any{
		"Devices":       []*store.Device{dev},
		"Device":        dev,
		"Subscriptions": subs,
		"Now":           a.now(),
	})
}

// deviceConfigDownload returns the one-time configuration bundle. The private
// key is served exactly once and then dropped from memory.
func (a *Admin) deviceConfigDownload(w http.ResponseWriter, r *http.Request) {
	info := sessionFrom(r.Context())
	deviceID := r.PathValue("id")
	issue := a.popIssue(deviceID)
	if issue == nil {
		a.redirectErr(w, r, "/devices", "配置已过期或已下载；如需重新获取请重新签建设备")
		return
	}
	bundle := map[string]any{
		"device_id":        issue.DeviceID,
		"name":             issue.Name,
		"serial":           issue.Serial,
		"cert_pem":         string(issue.CertPEM),
		"key_pem":          string(issue.KeyPEM),
		"ca_pem":           string(issue.CAPEM),
		"pin":              issue.Pin,
		"server_addr":      issue.ServerAddr,
		"subscription_url": a.subscriptionURL(issue),
	}
	body, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		a.fail(w, r, http.StatusInternalServerError, "错误", "无法生成配置")
		return
	}
	// The audit records that a download happened, never its contents.
	a.audit(r, info.actor(), "device.config.download", deviceID, "ip="+clientIP(r))
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="`+safeFileName(issue.Name)+`.stellavc.json"`)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func (a *Admin) deviceRevoke(w http.ResponseWriter, r *http.Request) {
	info := sessionFrom(r.Context())
	deviceID := r.PathValue("id")
	if _, err := a.st.GetDevice(deviceID); err != nil {
		a.fail(w, r, http.StatusNotFound, "未找到", "设备不存在")
		return
	}
	if err := a.hooks.RevokeDevice(deviceID); err != nil {
		a.redirectErr(w, r, "/devices/"+deviceID, "吊销设备失败："+err.Error())
		return
	}
	closed := a.hooks.RevokeSessionsForDevice(deviceID)
	a.dropIssue(deviceID)
	a.audit(r, info.actor(), "device.revoke", deviceID,
		fmt.Sprintf("closed_sessions=%d ip=%s", closed, clientIP(r)))
	a.redirectOK(w, r, "/devices", "设备已吊销")
}

// ---------------------------------------------------------------------------
// Subscriptions

func (a *Admin) subscriptionsPage(w http.ResponseWriter, r *http.Request) {
	deviceID := r.PathValue("id")
	dev, err := a.st.GetDevice(deviceID)
	if err != nil {
		a.fail(w, r, http.StatusNotFound, "未找到", "设备不存在")
		return
	}
	subs, err := a.st.ListSubscriptionsByDevice(deviceID)
	if err != nil {
		a.log.Error("admin: list subscriptions", "err", err)
		a.fail(w, r, http.StatusInternalServerError, "错误", "无法读取订阅列表")
		return
	}
	a.render(w, r, http.StatusOK, "subscriptions.html", "订阅管理", "devices", map[string]any{
		"Device":        dev,
		"Subscriptions": subs,
		"Now":           a.now(),
	})
}

func (a *Admin) subscriptionRotate(w http.ResponseWriter, r *http.Request) {
	info := sessionFrom(r.Context())
	deviceID := r.PathValue("id")
	dev, err := a.st.GetDevice(deviceID)
	if err != nil {
		a.fail(w, r, http.StatusNotFound, "未找到", "设备不存在")
		return
	}
	token, err := a.hooks.RotateSubscription(deviceID, subscriptionTTL)
	if err != nil || token == "" {
		a.redirectErr(w, r, "/devices/"+deviceID+"/subscriptions", "轮换订阅失败")
		return
	}
	// Audit only the token prefix, never the token.
	a.audit(r, info.actor(), "sub.rotate", deviceID,
		fmt.Sprintf("prefix=%s ttl=%s ip=%s", store.TokenDisplay(token), subscriptionTTL, clientIP(r)))
	subs, _ := a.st.ListSubscriptionsByDevice(deviceID)
	a.render(w, r, http.StatusOK, "subscriptions.html", "订阅已轮换", "devices", map[string]any{
		"Device":          dev,
		"Subscriptions":   subs,
		"OneTimeToken":    token,
		"OneTimeURL":      a.subscriptionURLToken(token),
		"SubscriptionTTL": subscriptionTTL,
	})
}

func (a *Admin) subscriptionRevoke(w http.ResponseWriter, r *http.Request) {
	info := sessionFrom(r.Context())
	id := r.PathValue("id")
	if err := a.hooks.RevokeSubscription(id); err != nil {
		a.redirectErr(w, r, "/devices", "撤销订阅失败")
		return
	}
	a.audit(r, info.actor(), "sub.revoke", id, "ip="+clientIP(r))
	a.redirectOK(w, r, "/devices", "订阅令牌已撤销")
}

func (a *Admin) subscriptionURL(issue *DeviceIssue) string {
	if issue.SubscriptionURL != "" {
		return issue.SubscriptionURL
	}
	return a.subscriptionURLToken(issue.SubscriptionToken)
}

func (a *Admin) subscriptionURLToken(token string) string {
	if token == "" {
		return ""
	}
	if strings.Contains(token, "://") {
		return token
	}
	if a.cfg.SubscriptionBaseURL == "" {
		return "/api/v1/sub/" + token
	}
	return a.cfg.SubscriptionBaseURL + "/api/v1/sub/" + token
}

// ---------------------------------------------------------------------------
// One-time device material stash

func (a *Admin) putIssue(issue *DeviceIssue) {
	a.issuesMu.Lock()
	defer a.issuesMu.Unlock()
	for k, v := range a.issues {
		if a.now().After(v.expires) {
			delete(a.issues, k)
		}
	}
	a.issues[issue.DeviceID] = &pendingIssue{issue: issue, expires: a.now().Add(pendingIssueTTL)}
}

func (a *Admin) popIssue(deviceID string) *DeviceIssue {
	a.issuesMu.Lock()
	defer a.issuesMu.Unlock()
	v := a.issues[deviceID]
	if v == nil {
		return nil
	}
	delete(a.issues, deviceID)
	if a.now().After(v.expires) {
		return nil
	}
	return v.issue
}

func (a *Admin) dropIssue(deviceID string) {
	a.issuesMu.Lock()
	defer a.issuesMu.Unlock()
	delete(a.issues, deviceID)
}

// safeFileName keeps only a conservative subset for Content-Disposition.
func safeFileName(name string) string {
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "._")
	if out == "" {
		return "device"
	}
	if len(out) > 48 {
		out = out[:48]
	}
	return out
}

// ---------------------------------------------------------------------------
// Sessions

func (a *Admin) revokeAllSessions(w http.ResponseWriter, r *http.Request) {
	info := sessionFrom(r.Context())
	if _, err := a.st.DeleteSessionsForUser(info.user.ID); err != nil {
		a.redirectErr(w, r, "/dashboard", "撤销会话失败")
		return
	}
	closed := a.hooks.RevokeSessionsForUser(info.user.ID)
	a.audit(r, info.actor(), "sessions.revoke_all", info.user.ID,
		fmt.Sprintf("vpn_sessions=%d ip=%s", closed, clientIP(r)))
	a.clearSessionCookie(w)
	a.clearCSRFCookie(w)
	a.clearPreAuthCookie(w)
	a.clearWACookie(w)
	http.Redirect(w, r, "/login", http.StatusFound)
}

// ---------------------------------------------------------------------------
// Audit log

func (a *Admin) auditPage(w http.ResponseWriter, r *http.Request) {
	page := 1
	if raw := r.URL.Query().Get("page"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 1000 {
			page = n
		}
	}
	limit := page * auditPageSize
	if limit > 5000 {
		limit = 5000
	}
	entries, err := a.st.ListAudit(limit)
	if err != nil {
		a.log.Error("admin: list audit", "err", err)
		a.fail(w, r, http.StatusInternalServerError, "错误", "无法读取审计日志")
		return
	}
	start := (page - 1) * auditPageSize
	if start > len(entries) {
		start = len(entries)
	}
	pageEntries := entries[start:]
	hasNext := len(entries) == limit && len(entries) >= auditPageSize
	a.render(w, r, http.StatusOK, "audit.html", "审计日志", "audit", map[string]any{
		"Entries": pageEntries,
		"Page":    page,
		"HasNext": hasNext,
		"HasPrev": page > 1,
	})
}
