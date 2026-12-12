package server

import (
	"fmt"
	"time"

	"stellavc/internal/admin"
	"stellavc/internal/store"
)

// adminHooks adapts the server to the admin plane's Hooks interface. The admin
// plane never touches PKI material or live sessions directly.
type adminHooks struct{ s *Server }

// AdminHooks returns the adapter used by the management backend.
func (s *Server) AdminHooks() admin.Hooks { return &adminHooks{s: s} }

func (h *adminHooks) IssueDevice(userID, name string, ttl time.Duration) (*admin.DeviceIssue, error) {
	issued, err := h.s.IssueDevice(userID, name, ttl)
	if err != nil {
		return nil, err
	}
	token, _, err := h.s.st.CreateSubscription(issued.Device.ID, "stellavc", 90*24*time.Hour, "")
	if err != nil {
		return nil, err
	}
	_ = h.s.st.AppendAudit("admin", "device.create", issued.Device.ID, "device provisioned via admin UI")
	return &admin.DeviceIssue{
		DeviceID:          issued.Device.ID,
		Name:              issued.Device.Name,
		Serial:            issued.Device.Serial,
		CertPEM:           issued.CertPEM,
		KeyPEM:            issued.KeyPEM,
		CAPEM:             issued.CAPEM,
		Pin:               issued.Pin,
		ServerAddr:        h.s.PublicAddr(),
		SubscriptionToken: token,
		SubscriptionURL:   h.s.subscriptionURL(token),
	}, nil
}

func (h *adminHooks) RevokeDevice(deviceID string) error {
	if err := h.s.st.RevokeDevice(deviceID); err != nil {
		return err
	}
	h.s.RevokeSessionsForDevice(deviceID)
	if _, err := h.s.st.RevokeSubscriptionsByDevice(deviceID); err != nil {
		return err
	}
	_ = h.s.st.AppendAudit("admin", "device.revoke", deviceID, "device revoked via admin UI")
	return nil
}

func (h *adminHooks) RotateSubscription(deviceID string, ttl time.Duration) (string, error) {
	if ttl <= 0 {
		ttl = 90 * 24 * time.Hour
	}
	if _, err := h.s.st.RevokeSubscriptionsByDevice(deviceID); err != nil {
		return "", err
	}
	token, subRec, err := h.s.st.CreateSubscription(deviceID, "stellavc", ttl, "")
	if err != nil {
		return "", err
	}
	_ = h.s.st.AppendAudit("admin", "sub.rotate", deviceID, "subscription rotated via admin UI "+subRec.TokenPrefix)
	return token, nil
}

func (h *adminHooks) RevokeSubscription(id string) error {
	if err := h.s.st.RevokeSubscription(id); err != nil {
		return err
	}
	_ = h.s.st.AppendAudit("admin", "sub.revoke", id, "subscription revoked via admin UI")
	return nil
}

func (h *adminHooks) RevokeSessionsForUser(userID string) int {
	return h.s.RevokeSessionsForUser(userID)
}

func (h *adminHooks) RevokeSessionsForDevice(deviceID string) int {
	return h.s.RevokeSessionsForDevice(deviceID)
}

func (h *adminHooks) ServerStats() map[string]string {
	st := h.s.Stats()
	return map[string]string{
		"connections":          fmt.Sprintf("%d", st.Connections),
		"active_sessions":      fmt.Sprintf("%d", st.ActiveSessions),
		"hybrid_handshakes":    fmt.Sprintf("%d", st.HybridHandshakes),
		"classical_handshakes": fmt.Sprintf("%d", st.ClassicHandshakes),
		"downgrades":           fmt.Sprintf("%d", st.Downgrades),
		"streams_open":         fmt.Sprintf("%d", st.StreamsOpen),
		"streams_total":        fmt.Sprintf("%d", st.StreamsTotal),
		"bytes_in":             fmt.Sprintf("%d", st.BytesIn),
		"bytes_out":            fmt.Sprintf("%d", st.BytesOut),
		"udp_datagrams":        fmt.Sprintf("%d", st.UDPDatagrams),
		"auth_failures":        fmt.Sprintf("%d", st.AuthFailures),
	}
}

func (h *adminHooks) ServerPolicy() string { return h.s.policyString() }

// Compile-time assertion that the adapter satisfies the interface.
var _ admin.Hooks = (*adminHooks)(nil)

// ensure store stays imported for the audit calls above
var _ = store.TokenPrefix
