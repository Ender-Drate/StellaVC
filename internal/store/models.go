package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// User is an administrator account.
type User struct {
	ID            string
	Username      string
	PasswordHash  string
	TOTPEnabled   bool
	Disabled      bool
	RequireHybrid bool
	IsAdmin       bool
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// Session is an authenticated management session.
type Session struct {
	ID         string
	UserID     string
	TokenHash  []byte
	CSRFHash   []byte
	AuthMethod string
	IP         string
	UserAgent  string
	CreatedAt  time.Time
	LastSeen   time.Time
	ExpiresAt  time.Time
}

// Device is a provisioned client identity.
type Device struct {
	ID         string
	UserID     string
	Name       string
	Serial     string
	CertPEM    []byte
	ListenHint string
	CreatedAt  time.Time
	ExpiresAt  time.Time
	RevokedAt  time.Time
	LastSeen   time.Time
	LastGroup  string
	LastHybrid bool
}

// Revoked reports whether the device has been revoked.
func (d *Device) Revoked() bool { return !d.RevokedAt.IsZero() }

// Expired reports whether the device certificate has expired.
func (d *Device) Expired(now time.Time) bool { return !now.Before(d.ExpiresAt) }

// Subscription is a revocable subscription token bound to a device.
type Subscription struct {
	ID          string
	DeviceID    string
	TokenPrefix string
	Kind        string
	CreatedAt   time.Time
	ExpiresAt   time.Time
	RevokedAt   time.Time
	RotatedFrom string
}

// Expired reports whether the subscription is past its expiry.
func (s *Subscription) Expired(now time.Time) bool { return !now.Before(s.ExpiresAt) }

// Revoked reports whether the subscription was revoked.
func (s *Subscription) Revoked() bool { return !s.RevokedAt.IsZero() }

// AuditEntry is one record of the append-only audit log.
type AuditEntry struct {
	Seq      int64
	Time     time.Time
	Actor    string
	Action   string
	Target   string
	Detail   string
	PrevHash []byte
	Hash     []byte
}

func scanUser(sc interface{ Scan(...any) error }) (*User, error) {
	var u User
	var created, updated int64
	var totp, disabled, hybrid, admin int
	if err := sc.Scan(&u.ID, &u.Username, &u.PasswordHash, &totp, &disabled, &hybrid, &admin, &created, &updated); err != nil {
		return nil, err
	}
	u.TOTPEnabled = totp != 0
	u.Disabled = disabled != 0
	u.RequireHybrid = hybrid != 0
	u.IsAdmin = admin != 0
	u.CreatedAt = time.Unix(created, 0).UTC()
	u.UpdatedAt = time.Unix(updated, 0).UTC()
	return &u, nil
}

const userCols = "id, username, password_hash, totp_enabled, disabled, require_hybrid, is_admin, created_at, updated_at"

// CreateUser inserts a user with no password and no second factor.
func (s *Store) CreateUser(username string) (*User, error) {
	if username == "" {
		return nil, errors.New("store: empty username")
	}
	id := NewID()
	now := unix(Now())
	if _, err := s.db.Exec(`INSERT INTO users(id, username, created_at, updated_at) VALUES(?,?,?,?)`,
		id, username, now, now); err != nil {
		if isUnique(err) {
			return nil, ErrExists
		}
		return nil, err
	}
	return s.GetUserByID(id)
}

// GetUserByID loads a user by id.
func (s *Store) GetUserByID(id string) (*User, error) {
	u, err := scanUser(s.db.QueryRow(`SELECT `+userCols+` FROM users WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return u, err
}

// GetUserByName loads a user by (case-insensitive) username.
func (s *Store) GetUserByName(name string) (*User, error) {
	u, err := scanUser(s.db.QueryRow(`SELECT `+userCols+` FROM users WHERE username=?`, name))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return u, err
}

// ListUsers returns all users ordered by creation time.
func (s *Store) ListUsers() ([]*User, error) {
	rows, err := s.db.Query(`SELECT ` + userCols + ` FROM users ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// SetPassword updates the password hash.
func (s *Store) SetPassword(userID, hash string) error {
	_, err := s.db.Exec(`UPDATE users SET password_hash=?, updated_at=? WHERE id=?`, hash, unix(Now()), userID)
	return err
}

// SetTOTP stores (or clears, when disabled) the TOTP secret.
func (s *Store) SetTOTP(userID string, secretEnc []byte, enabled bool) error {
	var enc any
	if secretEnc != nil {
		enc = secretEnc
	}
	_, err := s.db.Exec(`UPDATE users SET totp_secret_enc=?, totp_enabled=?, updated_at=? WHERE id=?`,
		enc, boolInt(enabled), unix(Now()), userID)
	return err
}

// TOTPSecret decrypts and returns the TOTP secret for a user.
func (s *Store) TOTPSecret(userID string) ([]byte, error) {
	var enc []byte
	if err := s.db.QueryRow(`SELECT totp_secret_enc FROM users WHERE id=?`, userID).Scan(&enc); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if len(enc) == 0 {
		return nil, ErrNotFound
	}
	return s.open(enc)
}

// SealSecret encrypts a secret for storage (used for TOTP secrets).
func (s *Store) SealSecret(plain []byte) ([]byte, error) { return s.seal(plain) }

// SetDisabled enables or disables a user.
func (s *Store) SetDisabled(userID string, disabled bool) error {
	_, err := s.db.Exec(`UPDATE users SET disabled=?, updated_at=? WHERE id=?`, boolInt(disabled), unix(Now()), userID)
	return err
}

// SetRequireHybrid sets the per-user downgrade guard.
func (s *Store) SetRequireHybrid(userID string, require bool) error {
	_, err := s.db.Exec(`UPDATE users SET require_hybrid=?, updated_at=? WHERE id=?`, boolInt(require), unix(Now()), userID)
	return err
}

// MarkTOTPStep records the last accepted TOTP time step to prevent replays.
func (s *Store) MarkTOTPStep(userID string, step int64) error {
	_, err := s.db.Exec(`UPDATE users SET totp_used_step=? WHERE id=? AND totp_used_step<?`, step, userID, step)
	return err
}

// TOTPStep returns the last accepted TOTP step.
func (s *Store) TOTPStep(userID string) (int64, error) {
	var step int64
	err := s.db.QueryRow(`SELECT totp_used_step FROM users WHERE id=?`, userID).Scan(&step)
	return step, err
}

// ---------------------------------------------------------------------------
// Sessions

// CreateSession stores a new session. tokenHash and csrfHash are SHA-256
// digests; the raw values are only ever held by the client.
func (s *Store) CreateSession(userID string, tokenHash, csrfHash []byte, method, ip, ua string, ttl time.Duration) (*Session, error) {
	now := Now()
	sess := &Session{
		ID: NewID(), UserID: userID, TokenHash: tokenHash, CSRFHash: csrfHash,
		AuthMethod: method, IP: ip, UserAgent: ua,
		CreatedAt: now.UTC(), LastSeen: now.UTC(), ExpiresAt: now.Add(ttl).UTC(),
	}
	_, err := s.db.Exec(`INSERT INTO admin_sessions(id,user_id,token_hash,csrf_hash,auth_method,ip,user_agent,created_at,last_seen,expires_at)
		VALUES(?,?,?,?,?,?,?,?,?,?)`,
		sess.ID, sess.UserID, sess.TokenHash, sess.CSRFHash, sess.AuthMethod, sess.IP, sess.UserAgent,
		unix(sess.CreatedAt), unix(sess.LastSeen), unix(sess.ExpiresAt))
	if err != nil {
		return nil, err
	}
	return sess, nil
}

// SessionByTokenHash looks up a live session by the SHA-256 of its cookie.
func (s *Store) SessionByTokenHash(hash []byte) (*Session, error) {
	var sess Session
	var created, seen, expires int64
	err := s.db.QueryRow(`SELECT id,user_id,token_hash,csrf_hash,auth_method,ip,user_agent,created_at,last_seen,expires_at
		FROM admin_sessions WHERE token_hash=?`, hash).
		Scan(&sess.ID, &sess.UserID, &sess.TokenHash, &sess.CSRFHash, &sess.AuthMethod, &sess.IP, &sess.UserAgent, &created, &seen, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	sess.CreatedAt = time.Unix(created, 0).UTC()
	sess.LastSeen = time.Unix(seen, 0).UTC()
	sess.ExpiresAt = time.Unix(expires, 0).UTC()
	return &sess, nil
}

// TouchSession updates last_seen and extends expiry (idle timeout sliding).
func (s *Store) TouchSession(id string, ttl time.Duration) error {
	now := Now()
	_, err := s.db.Exec(`UPDATE admin_sessions SET last_seen=?, expires_at=? WHERE id=?`,
		unix(now), unix(now.Add(ttl)), id)
	return err
}

// DeleteSession removes one session.
func (s *Store) DeleteSession(id string) error {
	_, err := s.db.Exec(`DELETE FROM admin_sessions WHERE id=?`, id)
	return err
}

// DeleteSessionsForUser removes every session of a user and returns the count.
func (s *Store) DeleteSessionsForUser(userID string) (int64, error) {
	res, err := s.db.Exec(`DELETE FROM admin_sessions WHERE user_id=?`, userID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// CountSessions returns the number of live sessions for a user.
func (s *Store) CountSessions(userID string) (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM admin_sessions WHERE user_id=? AND expires_at>?`, userID, unix(Now())).Scan(&n)
	return n, err
}

// ---------------------------------------------------------------------------
// Devices

const deviceCols = "id,user_id,name,serial,cert_pem,listen_hint,created_at,expires_at,revoked_at,last_seen,last_group,last_hybrid"

func scanDevice(sc interface{ Scan(...any) error }) (*Device, error) {
	var d Device
	var created, expires, revoked, seen int64
	var hybrid int
	if err := sc.Scan(&d.ID, &d.UserID, &d.Name, &d.Serial, &d.CertPEM, &d.ListenHint,
		&created, &expires, &revoked, &seen, &d.LastGroup, &hybrid); err != nil {
		return nil, err
	}
	d.CreatedAt = time.Unix(created, 0).UTC()
	d.ExpiresAt = time.Unix(expires, 0).UTC()
	if revoked > 0 {
		d.RevokedAt = time.Unix(revoked, 0).UTC()
	}
	if seen > 0 {
		d.LastSeen = time.Unix(seen, 0).UTC()
	}
	d.LastHybrid = hybrid != 0
	return &d, nil
}

// CreateDevice stores a device and its encrypted private key.
func (s *Store) CreateDevice(userID, name, serial string, certPEM, keyPEM []byte, ttl time.Duration) (*Device, error) {
	keyEnc, err := s.seal(keyPEM)
	if err != nil {
		return nil, err
	}
	now := Now()
	d := &Device{
		ID: NewID(), UserID: userID, Name: name, Serial: serial,
		CertPEM: certPEM, CreatedAt: now.UTC(), ExpiresAt: now.Add(ttl).UTC(),
	}
	_, err = s.db.Exec(`INSERT INTO devices(id,user_id,name,serial,cert_pem,key_enc,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?)`,
		d.ID, d.UserID, d.Name, d.Serial, d.CertPEM, keyEnc, unix(d.CreatedAt), unix(d.ExpiresAt))
	if err != nil {
		if isUnique(err) {
			return nil, ErrExists
		}
		return nil, err
	}
	return d, nil
}

// RenewDeviceCert replaces a device certificate in place. The device keeps its
// ID while the serial, certificate, encrypted key and expiry are replaced, so
// the previous certificate stops authenticating immediately.
func (s *Store) RenewDeviceCert(id, serial string, certPEM, keyPEM []byte, ttl time.Duration) (*Device, error) {
	keyEnc, err := s.seal(keyPEM)
	if err != nil {
		return nil, err
	}
	expires := Now().Add(ttl).UTC()
	res, err := s.db.Exec(`UPDATE devices SET serial=?, cert_pem=?, key_enc=?, expires_at=? WHERE id=? AND revoked_at=0`,
		serial, certPEM, keyEnc, unix(expires), id)
	if err != nil {
		if isUnique(err) {
			return nil, ErrExists
		}
		return nil, err
	}
	if n, err := res.RowsAffected(); err != nil {
		return nil, err
	} else if n == 0 {
		return nil, ErrNotFound
	}
	return s.GetDevice(id)
}

// HasActiveSubscription reports whether the device has a subscription that is
// neither revoked nor expired.
func (s *Store) HasActiveSubscription(deviceID string) (bool, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(1) FROM subscriptions WHERE device_id=? AND revoked_at=0 AND expires_at>?`,
		deviceID, unix(Now())).Scan(&n)
	return n > 0, err
}

// GetDevice loads a device by id.
func (s *Store) GetDevice(id string) (*Device, error) {
	d, err := scanDevice(s.db.QueryRow(`SELECT `+deviceCols+` FROM devices WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return d, err
}

// GetDeviceBySerial loads a device by its certificate serial (hex).
func (s *Store) GetDeviceBySerial(serial string) (*Device, error) {
	d, err := scanDevice(s.db.QueryRow(`SELECT `+deviceCols+` FROM devices WHERE serial=?`, serial))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return d, err
}

// DeviceKey decrypts the device private key PEM.
func (s *Store) DeviceKey(id string) ([]byte, error) {
	var enc []byte
	if err := s.db.QueryRow(`SELECT key_enc FROM devices WHERE id=?`, id).Scan(&enc); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return s.open(enc)
}

// ListDevicesByUser returns devices owned by a user.
func (s *Store) ListDevicesByUser(userID string) ([]*Device, error) {
	rows, err := s.db.Query(`SELECT `+deviceCols+` FROM devices WHERE user_id=? ORDER BY created_at`, userID)
	if err != nil {
		return nil, err
	}
	return scanDevices(rows)
}

// ListDevices returns every device.
func (s *Store) ListDevices() ([]*Device, error) {
	rows, err := s.db.Query(`SELECT ` + deviceCols + ` FROM devices ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	return scanDevices(rows)
}

func scanDevices(rows *sql.Rows) ([]*Device, error) {
	defer rows.Close()
	var out []*Device
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// RevokeDevice revokes a device immediately.
func (s *Store) RevokeDevice(id string) error {
	_, err := s.db.Exec(`UPDATE devices SET revoked_at=? WHERE id=? AND revoked_at=0`, unix(Now()), id)
	return err
}

// RestoreDevice clears a revocation.
func (s *Store) RestoreDevice(id string) error {
	_, err := s.db.Exec(`UPDATE devices SET revoked_at=0 WHERE id=?`, id)
	return err
}

// TouchDevice records activity and the negotiated security group.
func (s *Store) TouchDevice(id, group string, hybrid bool) error {
	if group != "" {
		_, err := s.db.Exec(`UPDATE devices SET last_seen=?, last_group=?, last_hybrid=? WHERE id=?`,
			unix(Now()), group, boolInt(hybrid), id)
		return err
	}
	_, err := s.db.Exec(`UPDATE devices SET last_seen=? WHERE id=?`, unix(Now()), id)
	return err
}

// ---------------------------------------------------------------------------
// Subscriptions

// CreateSubscription mints a new subscription token for a device. The raw
// token is returned exactly once and never stored.
func (s *Store) CreateSubscription(deviceID, kind string, ttl time.Duration, rotatedFrom string) (string, *Subscription, error) {
	token, hash := NewToken()
	now := Now()
	sub := &Subscription{
		ID: NewID(), DeviceID: deviceID, TokenPrefix: TokenDisplay(token), Kind: kind,
		CreatedAt: now.UTC(), ExpiresAt: now.Add(ttl).UTC(), RotatedFrom: rotatedFrom,
	}
	_, err := s.db.Exec(`INSERT INTO subscriptions(id,device_id,token_hash,token_prefix,kind,created_at,expires_at,rotated_from)
		VALUES(?,?,?,?,?,?,?,?)`,
		sub.ID, sub.DeviceID, hash, sub.TokenPrefix, sub.Kind, unix(sub.CreatedAt), unix(sub.ExpiresAt), sub.RotatedFrom)
	if err != nil {
		return "", nil, err
	}
	return token, sub, nil
}

// SubscriptionByToken resolves a presented token to a live subscription.
func (s *Store) SubscriptionByToken(token string) (*Subscription, error) {
	return s.SubscriptionByHash(HashToken(token))
}

// SubscriptionByHash resolves the SHA-256 token hash.
func (s *Store) SubscriptionByHash(hash []byte) (*Subscription, error) {
	var sub Subscription
	var created, expires, revoked int64
	err := s.db.QueryRow(`SELECT id,device_id,token_prefix,kind,created_at,expires_at,revoked_at,rotated_from
		FROM subscriptions WHERE token_hash=?`, hash).
		Scan(&sub.ID, &sub.DeviceID, &sub.TokenPrefix, &sub.Kind, &created, &expires, &revoked, &sub.RotatedFrom)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	sub.CreatedAt = time.Unix(created, 0).UTC()
	sub.ExpiresAt = time.Unix(expires, 0).UTC()
	if revoked > 0 {
		sub.RevokedAt = time.Unix(revoked, 0).UTC()
	}
	return &sub, nil
}

// ListSubscriptionsByDevice returns all tokens of a device.
func (s *Store) ListSubscriptionsByDevice(deviceID string) ([]*Subscription, error) {
	rows, err := s.db.Query(`SELECT id,device_id,token_prefix,kind,created_at,expires_at,revoked_at,rotated_from
		FROM subscriptions WHERE device_id=? ORDER BY created_at DESC`, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Subscription
	for rows.Next() {
		var sub Subscription
		var created, expires, revoked int64
		if err := rows.Scan(&sub.ID, &sub.DeviceID, &sub.TokenPrefix, &sub.Kind, &created, &expires, &revoked, &sub.RotatedFrom); err != nil {
			return nil, err
		}
		sub.CreatedAt = time.Unix(created, 0).UTC()
		sub.ExpiresAt = time.Unix(expires, 0).UTC()
		if revoked > 0 {
			sub.RevokedAt = time.Unix(revoked, 0).UTC()
		}
		out = append(out, &sub)
	}
	return out, rows.Err()
}

// RevokeSubscription revokes a single token.
func (s *Store) RevokeSubscription(id string) error {
	_, err := s.db.Exec(`UPDATE subscriptions SET revoked_at=? WHERE id=? AND revoked_at=0`, unix(Now()), id)
	return err
}

// RevokeSubscriptionsByDevice revokes every live token of a device.
func (s *Store) RevokeSubscriptionsByDevice(deviceID string) (int64, error) {
	res, err := s.db.Exec(`UPDATE subscriptions SET revoked_at=? WHERE device_id=? AND revoked_at=0`, unix(Now()), deviceID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ---------------------------------------------------------------------------
// Audit

// AppendAudit appends one entry, chaining it to the previous hash.
func (s *Store) AppendAudit(actor, action, target, detail string) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	prev := []byte{}
	if err := tx.QueryRow(`SELECT hash FROM audit ORDER BY seq DESC LIMIT 1`).Scan(&prev); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	ts := unix(Now())
	var nextSeq int64
	if err := tx.QueryRow(`SELECT COALESCE(MAX(seq),0)+1 FROM audit`).Scan(&nextSeq); err != nil {
		return err
	}
	h := auditHash(prev, nextSeq, ts, actor, action, target, detail)
	if _, err := tx.Exec(`INSERT INTO audit(seq,ts,actor,action,target,detail,prev_hash,hash) VALUES(?,?,?,?,?,?,?,?)`,
		nextSeq, ts, actor, action, target, detail, prev, h); err != nil {
		return err
	}
	return tx.Commit()
}

func auditHash(prev []byte, seq int64, ts int64, actor, action, target, detail string) []byte {
	h := sha256.New()
	h.Write(prev)
	fmt.Fprintf(h, "\x00%d\x00%d\x00%s\x00%s\x00%s\x00%s", seq, ts, actor, action, target, detail)
	return h.Sum(nil)
}

// ListAudit returns the newest entries first.
func (s *Store) ListAudit(limit int) ([]*AuditEntry, error) {
	if limit <= 0 || limit > 5000 {
		limit = 200
	}
	rows, err := s.db.Query(`SELECT seq,ts,actor,action,target,detail,prev_hash,hash FROM audit ORDER BY seq DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*AuditEntry
	for rows.Next() {
		var e AuditEntry
		var ts int64
		if err := rows.Scan(&e.Seq, &ts, &e.Actor, &e.Action, &e.Target, &e.Detail, &e.PrevHash, &e.Hash); err != nil {
			return nil, err
		}
		e.Time = time.Unix(ts, 0).UTC()
		out = append(out, &e)
	}
	return out, rows.Err()
}

// VerifyAuditChain recomputes every link and returns the first broken seq.
func (s *Store) VerifyAuditChain() error {
	rows, err := s.db.Query(`SELECT seq,ts,actor,action,target,detail,prev_hash,hash FROM audit ORDER BY seq`)
	if err != nil {
		return err
	}
	defer rows.Close()
	var prev []byte
	for rows.Next() {
		var seq, ts int64
		var actor, action, target, detail string
		var pHash, hash []byte
		if err := rows.Scan(&seq, &ts, &actor, &action, &target, &detail, &pHash, &hash); err != nil {
			return err
		}
		if !bytesEqual(prev, pHash) {
			return fmt.Errorf("store: audit chain broken at seq %d (prev hash mismatch)", seq)
		}
		want := auditHash(prev, seq, ts, actor, action, target, detail)
		if !bytesEqual(want, hash) {
			return fmt.Errorf("store: audit chain broken at seq %d (hash mismatch)", seq)
		}
		prev = hash
	}
	return rows.Err()
}

// ---------------------------------------------------------------------------
// Settings

// GetSetting reads a settings value.
func (s *Store) GetSetting(key string) (string, bool, error) {
	var v string
	err := s.db.QueryRow(`SELECT v FROM settings WHERE k=?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return v, err == nil, err
}

// SetSetting writes a settings value.
func (s *Store) SetSetting(key, value string) error {
	_, err := s.db.Exec(`INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, key, value)
	return err
}

// DeleteSetting removes a settings value.
func (s *Store) DeleteSetting(key string) error {
	_, err := s.db.Exec(`DELETE FROM settings WHERE k=?`, key)
	return err
}

// ---------------------------------------------------------------------------
// WebAuthn credentials

// Credential is a stored WebAuthn credential.
type Credential struct {
	ID             int64
	UserID         string
	CredentialID   []byte
	PublicKey      []byte
	SignCount      uint32
	AAGUID         []byte
	Transports     string
	Name           string
	BackupEligible bool
	BackupState    bool
	CreatedAt      time.Time
	LastUsedAt     time.Time
}

// AddCredential stores a new WebAuthn credential.
func (s *Store) AddCredential(c *Credential) error {
	c.CreatedAt = Now().UTC()
	res, err := s.db.Exec(`INSERT INTO webauthn_credentials(user_id,credential_id,public_key,sign_count,aaguid,transports,name,backup_eligible,backup_state,created_at)
		VALUES(?,?,?,?,?,?,?,?,?,?)`,
		c.UserID, c.CredentialID, c.PublicKey, c.SignCount, c.AAGUID, c.Transports, c.Name,
		boolInt(c.BackupEligible), boolInt(c.BackupState), unix(c.CreatedAt))
	if err != nil {
		if isUnique(err) {
			return ErrExists
		}
		return err
	}
	c.ID, _ = res.LastInsertId()
	return nil
}

// ListCredentials returns a user's credentials.
func (s *Store) ListCredentials(userID string) ([]*Credential, error) {
	rows, err := s.db.Query(`SELECT rowid_pk,user_id,credential_id,public_key,sign_count,aaguid,transports,name,backup_eligible,backup_state,created_at,last_used_at
		FROM webauthn_credentials WHERE user_id=? ORDER BY created_at`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Credential
	for rows.Next() {
		var c Credential
		var created, used int64
		var be, bs int
		if err := rows.Scan(&c.ID, &c.UserID, &c.CredentialID, &c.PublicKey, &c.SignCount, &c.AAGUID, &c.Transports, &c.Name, &be, &bs, &created, &used); err != nil {
			return nil, err
		}
		c.BackupEligible = be != 0
		c.BackupState = bs != 0
		c.CreatedAt = time.Unix(created, 0).UTC()
		if used > 0 {
			c.LastUsedAt = time.Unix(used, 0).UTC()
		}
		out = append(out, &c)
	}
	return out, rows.Err()
}

// UpdateCredentialCounter persists a new signature counter and last-used time.
func (s *Store) UpdateCredentialCounter(id int64, count uint32, backupState bool) error {
	_, err := s.db.Exec(`UPDATE webauthn_credentials SET sign_count=?, backup_state=?, last_used_at=? WHERE rowid_pk=?`,
		count, boolInt(backupState), unix(Now()), id)
	return err
}

// DeleteCredential removes one credential.
func (s *Store) DeleteCredential(userID string, id int64) error {
	_, err := s.db.Exec(`DELETE FROM webauthn_credentials WHERE rowid_pk=? AND user_id=?`, id, userID)
	return err
}

// DeleteCredentialsForUser removes every credential of a user.
func (s *Store) DeleteCredentialsForUser(userID string) (int64, error) {
	res, err := s.db.Exec(`DELETE FROM webauthn_credentials WHERE user_id=?`, userID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ---------------------------------------------------------------------------

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func isUnique(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return contains(msg, "UNIQUE constraint failed") || contains(msg, "constraint failed: UNIQUE")
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	})()
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// SerialHex formats certificate serial bytes for storage lookups.
func SerialHex(b []byte) string { return hex.EncodeToString(b) }
