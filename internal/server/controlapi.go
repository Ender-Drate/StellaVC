package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"sort"
	"time"

	"stellavc/internal/control"
	"stellavc/internal/store"
)

// AdminBootstrap is implemented by the admin plane; it mints a one-time
// bootstrap link for a newly created administrator.
type AdminBootstrap interface {
	CreateBootstrap(userID string) (path string, err error)
}

// SetAdminBootstrap wires the admin plane into the control channel.
func (s *Server) SetAdminBootstrap(b AdminBootstrap) { s.bootstrap = b }

type initAdminArgs struct {
	Username string `json:"username"`
}

type usernameArgs struct {
	Username string `json:"username"`
}

type deviceArgs struct {
	Username string `json:"username"`
	Name     string `json:"name"`
	TTLHours int    `json:"ttl_hours"`
}

type deviceIDArgs struct {
	DeviceID string `json:"device_id"`
}

type auditArgs struct {
	Limit int `json:"limit"`
}

// ControlRouter builds the command table for stellavcctl.
func (s *Server) ControlRouter() *control.Router {
	r := control.NewRouter()

	r.Handle("status", func(ctx context.Context, _ json.RawMessage) (any, error) {
		st := s.Stats()
		return map[string]any{
			"listen":    s.Addr(),
			"public":    s.PublicAddr(),
			"policy":    s.policyString(),
			"pin":       s.ServerPin(),
			"sessions":  st.ActiveSessions,
			"hybrid":    st.HybridHandshakes,
			"classical": st.ClassicHandshakes,
			"downgrade": st.Downgrades,
			"bytes_in":  st.BytesIn,
			"bytes_out": st.BytesOut,
			"state_dir": s.cfg.StateDir,
		}, nil
	})

	r.Handle("admin.init", func(ctx context.Context, raw json.RawMessage) (any, error) {
		var a initAdminArgs
		if err := decodeArgs(raw, &a); err != nil {
			return nil, err
		}
		if a.Username == "" {
			return nil, errors.New("username required")
		}
		if s.bootstrap == nil {
			return nil, errors.New("admin plane is not enabled")
		}
		u, err := s.st.GetUserByName(a.Username)
		if errors.Is(err, store.ErrNotFound) {
			u, err = s.st.CreateUser(a.Username)
		}
		if err != nil {
			return nil, err
		}
		path, err := s.bootstrap.CreateBootstrap(u.ID)
		if err != nil {
			return nil, err
		}
		_ = s.st.AppendAudit("stellavcctl", "admin.bootstrap", a.Username, "one-time bootstrap link issued")
		base := s.cfg.AdminOrigin
		return map[string]string{"url": base + path, "username": u.Username, "expires": "10m"}, nil
	})

	r.Handle("admin.list", func(ctx context.Context, _ json.RawMessage) (any, error) {
		users, err := s.st.ListUsers()
		if err != nil {
			return nil, err
		}
		out := make([]map[string]any, 0, len(users))
		for _, u := range users {
			creds, _ := s.st.ListCredentials(u.ID)
			nsess, _ := s.st.CountSessions(u.ID)
			out = append(out, map[string]any{
				"username": u.Username, "disabled": u.Disabled,
				"password": u.PasswordHash != "", "totp": u.TOTPEnabled,
				"passkeys": len(creds), "sessions": nsess,
				"require_hybrid": u.RequireHybrid,
				"created":        u.CreatedAt.Format(time.RFC3339),
			})
		}
		return out, nil
	})

	r.Handle("auth.show", func(ctx context.Context, raw json.RawMessage) (any, error) {
		var a usernameArgs
		if err := decodeArgs(raw, &a); err != nil {
			return nil, err
		}
		u, err := s.st.GetUserByName(a.Username)
		if err != nil {
			return nil, err
		}
		creds, err := s.st.ListCredentials(u.ID)
		if err != nil {
			return nil, err
		}
		pk := make([]map[string]any, 0, len(creds))
		for _, c := range creds {
			pk = append(pk, map[string]any{"id": c.ID, "name": c.Name, "created": c.CreatedAt.Format(time.RFC3339)})
		}
		return map[string]any{
			"username": u.Username, "disabled": u.Disabled,
			"password_set": u.PasswordHash != "", "totp_enabled": u.TOTPEnabled,
			"passkeys": pk, "require_hybrid": u.RequireHybrid,
		}, nil
	})

	r.Handle("auth.reset-totp", func(ctx context.Context, raw json.RawMessage) (any, error) {
		var a usernameArgs
		if err := decodeArgs(raw, &a); err != nil {
			return nil, err
		}
		u, err := s.st.GetUserByName(a.Username)
		if err != nil {
			return nil, err
		}
		if err := s.st.SetTOTP(u.ID, nil, false); err != nil {
			return nil, err
		}
		n, _ := s.st.DeleteSessionsForUser(u.ID)
		_ = s.st.AppendAudit("stellavcctl", "auth.reset_totp", u.Username, fmt.Sprintf("totp cleared, %d sessions revoked", n))
		return map[string]any{"sessions_revoked": n}, nil
	})

	r.Handle("auth.reset-passkeys", func(ctx context.Context, raw json.RawMessage) (any, error) {
		var a usernameArgs
		if err := decodeArgs(raw, &a); err != nil {
			return nil, err
		}
		u, err := s.st.GetUserByName(a.Username)
		if err != nil {
			return nil, err
		}
		n, err := s.st.DeleteCredentialsForUser(u.ID)
		if err != nil {
			return nil, err
		}
		sess, _ := s.st.DeleteSessionsForUser(u.ID)
		_ = s.st.AppendAudit("stellavcctl", "auth.reset_passkeys", u.Username, fmt.Sprintf("%d passkeys removed, %d sessions revoked", n, sess))
		return map[string]any{"passkeys_removed": n, "sessions_revoked": sess}, nil
	})

	r.Handle("auth.reset-all", func(ctx context.Context, raw json.RawMessage) (any, error) {
		var a usernameArgs
		if err := decodeArgs(raw, &a); err != nil {
			return nil, err
		}
		u, err := s.st.GetUserByName(a.Username)
		if err != nil {
			return nil, err
		}
		if err := s.st.SetPassword(u.ID, ""); err != nil {
			return nil, err
		}
		if err := s.st.SetTOTP(u.ID, nil, false); err != nil {
			return nil, err
		}
		if _, err := s.st.DeleteCredentialsForUser(u.ID); err != nil {
			return nil, err
		}
		n, err := s.st.DeleteSessionsForUser(u.ID)
		if err != nil {
			return nil, err
		}
		_ = s.st.AppendAudit("stellavcctl", "auth.reset_all", u.Username, fmt.Sprintf("all factors cleared, %d sessions revoked", n))
		return map[string]any{"sessions_revoked": n, "note": "run 'stellavcctl admin init' again to re-enrol"}, nil
	})

	r.Handle("admin.disable", func(ctx context.Context, raw json.RawMessage) (any, error) {
		return s.setDisabled(raw, true)
	})
	r.Handle("admin.enable", func(ctx context.Context, raw json.RawMessage) (any, error) {
		return s.setDisabled(raw, false)
	})

	r.Handle("sessions.revoke", func(ctx context.Context, raw json.RawMessage) (any, error) {
		var a usernameArgs
		if err := decodeArgs(raw, &a); err != nil {
			return nil, err
		}
		if a.Username == "" {
			n, err := s.st.DB().Exec(`DELETE FROM admin_sessions`)
			if err != nil {
				return nil, err
			}
			c, _ := n.RowsAffected()
			_ = s.st.AppendAudit("stellavcctl", "sessions.revoke_all", "*", fmt.Sprintf("%d sessions revoked", c))
			return map[string]any{"sessions_revoked": c}, nil
		}
		u, err := s.st.GetUserByName(a.Username)
		if err != nil {
			return nil, err
		}
		n, err := s.st.DeleteSessionsForUser(u.ID)
		if err != nil {
			return nil, err
		}
		_ = s.st.AppendAudit("stellavcctl", "sessions.revoke", u.Username, fmt.Sprintf("%d sessions revoked", n))
		return map[string]any{"sessions_revoked": n}, nil
	})

	r.Handle("device.create", func(ctx context.Context, raw json.RawMessage) (any, error) {
		var a deviceArgs
		if err := decodeArgs(raw, &a); err != nil {
			return nil, err
		}
		u, err := s.st.GetUserByName(a.Username)
		if err != nil {
			return nil, err
		}
		ttl := time.Duration(a.TTLHours) * time.Hour
		issued, err := s.IssueDevice(u.ID, a.Name, ttl)
		if err != nil {
			return nil, err
		}
		token, subRec, err := s.st.CreateSubscription(issued.Device.ID, "stellavc", 90*24*time.Hour, "")
		if err != nil {
			return nil, err
		}
		_ = s.st.AppendAudit("stellavcctl", "device.create", issued.Device.ID, "device provisioned, subscription minted "+subRec.TokenPrefix)
		return map[string]any{
			"device_id": issued.Device.ID, "name": issued.Device.Name,
			"server": s.PublicAddr(), "server_name": s.cfg.ServerName,
			"pin": issued.Pin, "ca_pem": string(issued.CAPEM),
			"cert_pem": string(issued.CertPEM), "key_pem": string(issued.KeyPEM),
			"subscription_token": token, "subscription_url": s.subscriptionURL(token),
		}, nil
	})

	r.Handle("device.list", func(ctx context.Context, _ json.RawMessage) (any, error) {
		devs, err := s.st.ListDevices()
		if err != nil {
			return nil, err
		}
		out := make([]map[string]any, 0, len(devs))
		for _, d := range devs {
			out = append(out, map[string]any{
				"id": d.ID, "name": d.Name, "user_id": d.UserID,
				"revoked": d.Revoked(), "expires": d.ExpiresAt.Format(time.RFC3339),
				"last_seen": d.LastSeen.Format(time.RFC3339), "last_group": d.LastGroup,
				"last_hybrid": d.LastHybrid,
			})
		}
		return out, nil
	})

	r.Handle("device.revoke", func(ctx context.Context, raw json.RawMessage) (any, error) {
		var a deviceIDArgs
		if err := decodeArgs(raw, &a); err != nil {
			return nil, err
		}
		if err := s.st.RevokeDevice(a.DeviceID); err != nil {
			return nil, err
		}
		live := s.RevokeSessionsForDevice(a.DeviceID)
		if _, err := s.st.RevokeSubscriptionsByDevice(a.DeviceID); err != nil {
			return nil, err
		}
		_ = s.st.AppendAudit("stellavcctl", "device.revoke", a.DeviceID, fmt.Sprintf("%d live sessions closed, subscriptions revoked", live))
		return map[string]any{"sessions_closed": live}, nil
	})

	r.Handle("sub.rotate", func(ctx context.Context, raw json.RawMessage) (any, error) {
		var a deviceIDArgs
		if err := decodeArgs(raw, &a); err != nil {
			return nil, err
		}
		dev, err := s.st.GetDevice(a.DeviceID)
		if err != nil {
			return nil, err
		}
		if _, err := s.st.RevokeSubscriptionsByDevice(dev.ID); err != nil {
			return nil, err
		}
		token, subRec, err := s.st.CreateSubscription(dev.ID, "stellavc", 90*24*time.Hour, "")
		if err != nil {
			return nil, err
		}
		_ = s.st.AppendAudit("stellavcctl", "sub.rotate", dev.ID, "subscription rotated "+subRec.TokenPrefix)
		return map[string]any{"subscription_token": token, "subscription_url": s.subscriptionURL(token)}, nil
	})

	r.Handle("sub.revoke", func(ctx context.Context, raw json.RawMessage) (any, error) {
		var a struct {
			SubscriptionID string `json:"subscription_id"`
			DeviceID       string `json:"device_id"`
		}
		if err := decodeArgs(raw, &a); err != nil {
			return nil, err
		}
		if a.SubscriptionID != "" {
			if err := s.st.RevokeSubscription(a.SubscriptionID); err != nil {
				return nil, err
			}
			_ = s.st.AppendAudit("stellavcctl", "sub.revoke", a.SubscriptionID, "token revoked")
			return map[string]any{"revoked": 1}, nil
		}
		n, err := s.st.RevokeSubscriptionsByDevice(a.DeviceID)
		if err != nil {
			return nil, err
		}
		_ = s.st.AppendAudit("stellavcctl", "sub.revoke", a.DeviceID, fmt.Sprintf("%d tokens revoked", n))
		return map[string]any{"revoked": n}, nil
	})

	r.Handle("audit.verify", func(ctx context.Context, _ json.RawMessage) (any, error) {
		if err := s.st.VerifyAuditChain(); err != nil {
			return nil, err
		}
		return map[string]bool{"ok": true}, nil
	})

	r.Handle("audit.tail", func(ctx context.Context, raw json.RawMessage) (any, error) {
		var a auditArgs
		if err := decodeArgs(raw, &a); err != nil {
			return nil, err
		}
		entries, err := s.st.ListAudit(a.Limit)
		if err != nil {
			return nil, err
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Seq > entries[j].Seq })
		return entries, nil
	})

	return r
}

func (s *Server) setDisabled(raw json.RawMessage, disabled bool) (any, error) {
	var a usernameArgs
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	u, err := s.st.GetUserByName(a.Username)
	if err != nil {
		return nil, err
	}
	if err := s.st.SetDisabled(u.ID, disabled); err != nil {
		return nil, err
	}
	revoked, _ := s.st.DeleteSessionsForUser(u.ID)
	live := s.RevokeSessionsForUser(u.ID)
	action := "admin.enable"
	if disabled {
		action = "admin.disable"
	}
	_ = s.st.AppendAudit("stellavcctl", action, u.Username, fmt.Sprintf("%d admin sessions revoked, %d VPN sessions closed", revoked, live))
	return map[string]any{"disabled": disabled, "sessions_revoked": revoked, "vpn_sessions_closed": live}, nil
}

func (s *Server) subscriptionURL(token string) string {
	return s.subscriptionBase() + "/api/v1/sub/" + token
}

// subscriptionBase returns the public base URL of the subscription listener.
func (s *Server) subscriptionBase() string {
	base := s.cfg.SubscriptionBaseURL
	if base == "" {
		host, port, err := net.SplitHostPort(s.cfg.SubscriptionListen)
		if err != nil {
			host, port = "127.0.0.1", "8082"
		}
		base = "https://" + host
		if port != "443" {
			base += ":" + port
		}
	}
	return base
}

// renewURL is the per-device certificate renewal endpoint. It deliberately
// carries no secret: the request is authorised by the capability handle in the
// profile.
func (s *Server) renewURL(deviceID string) string {
	return s.subscriptionBase() + "/api/v1/renew/" + deviceID
}

func decodeArgs(raw json.RawMessage, v any) error {
	if len(raw) == 0 {
		return errors.New("arguments required")
	}
	return json.Unmarshal(raw, v)
}

func (s *Server) policyString() string {
	return s.pol.String()
}
