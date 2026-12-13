// Package store is the persistence layer for StellaVC: administrators, WebAuthn
// credentials, TOTP secrets, sessions, devices, subscriptions and the
// tamper-evident audit log.
//
// All secrets at rest (TOTP secret, device private keys) are encrypted with
// AES-256-GCM under a master key that is never stored in the database.
package store

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
	_ "modernc.org/sqlite"
)

// Common errors.
var (
	ErrNotFound  = errors.New("store: not found")
	ErrExists    = errors.New("store: already exists")
	ErrRevoked   = errors.New("store: revoked")
	ErrExpired   = errors.New("store: expired")
	ErrNoMasterK = errors.New("store: master key must be 32 bytes")
)

// Store wraps the SQLite database and the at-rest encryption key.
type Store struct {
	db     *sql.DB
	aead   cipher.AEAD
	master []byte
}

// Subscription token prefix. Tokens look like nvpsub_<43 base64url chars>.
const TokenPrefix = "nvpsub_"

// Open opens (and migrates) the database at path. masterKey must be 32 bytes.
func Open(path string, masterKey []byte) (*Store, error) {
	if len(masterKey) != 32 {
		return nil, ErrNoMasterK
	}
	block, err := aes.NewCipher(masterKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	dsn := "file:" + filepath.ToSlash(path) + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_time_format=sqlite"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(8)
	db.SetMaxIdleConns(8)
	s := &Store{db: db, aead: aead, master: append([]byte(nil), masterKey...)}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// Capability derives a purpose-bound token from the master key. It is used for
// narrow authorisations (such as certificate renewal) so the long-lived
// subscription token never has to be copied into client profiles. Deriving a
// new capability from a changed input (e.g. a new certificate serial)
// invalidates the previous one.
func (s *Store) Capability(scope string, parts ...string) string {
	h := hmac.New(sha256.New, s.master)
	h.Write([]byte(scope))
	for _, p := range parts {
		h.Write([]byte{0})
		h.Write([]byte(p))
	}
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

// DB exposes the underlying handle for backup tooling.
func (s *Store) DB() *sql.DB { return s.db }

const schema = `
CREATE TABLE IF NOT EXISTS users (
  id                TEXT PRIMARY KEY,
  username          TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash     TEXT NOT NULL DEFAULT '',
  totp_secret_enc   BLOB,
  totp_enabled      INTEGER NOT NULL DEFAULT 0,
  totp_used_step    INTEGER NOT NULL DEFAULT 0,
  disabled          INTEGER NOT NULL DEFAULT 0,
  require_hybrid    INTEGER NOT NULL DEFAULT 1,
  is_admin          INTEGER NOT NULL DEFAULT 1,
  created_at        INTEGER NOT NULL,
  updated_at        INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS webauthn_credentials (
  rowid_pk          INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id           TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  credential_id     BLOB NOT NULL UNIQUE,
  public_key        BLOB NOT NULL,
  sign_count        INTEGER NOT NULL DEFAULT 0,
  aaguid            BLOB,
  transports        TEXT NOT NULL DEFAULT '',
  name              TEXT NOT NULL DEFAULT '',
  backup_eligible   INTEGER NOT NULL DEFAULT 0,
  backup_state      INTEGER NOT NULL DEFAULT 0,
  created_at        INTEGER NOT NULL,
  last_used_at      INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_cred_user ON webauthn_credentials(user_id);

CREATE TABLE IF NOT EXISTS admin_sessions (
  id            TEXT PRIMARY KEY,
  user_id       TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash    BLOB NOT NULL UNIQUE,
  csrf_hash     BLOB NOT NULL,
  auth_method   TEXT NOT NULL,
  ip            TEXT NOT NULL DEFAULT '',
  user_agent    TEXT NOT NULL DEFAULT '',
  created_at    INTEGER NOT NULL,
  last_seen     INTEGER NOT NULL,
  expires_at    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sess_user ON admin_sessions(user_id);

CREATE TABLE IF NOT EXISTS devices (
  id           TEXT PRIMARY KEY,
  user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name         TEXT NOT NULL,
  serial       TEXT NOT NULL UNIQUE,
  cert_pem     BLOB NOT NULL,
  key_enc      BLOB NOT NULL,
  listen_hint  TEXT NOT NULL DEFAULT '',
  created_at   INTEGER NOT NULL,
  expires_at   INTEGER NOT NULL,
  revoked_at   INTEGER NOT NULL DEFAULT 0,
  last_seen    INTEGER NOT NULL DEFAULT 0,
  last_group   TEXT NOT NULL DEFAULT '',
  last_hybrid  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_dev_user ON devices(user_id);

CREATE TABLE IF NOT EXISTS subscriptions (
  id           TEXT PRIMARY KEY,
  device_id    TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  token_hash   BLOB NOT NULL UNIQUE,
  token_prefix TEXT NOT NULL,
  kind         TEXT NOT NULL DEFAULT 'stellavc',
  created_at   INTEGER NOT NULL,
  expires_at   INTEGER NOT NULL,
  revoked_at   INTEGER NOT NULL DEFAULT 0,
  rotated_from TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_sub_device ON subscriptions(device_id);

CREATE TABLE IF NOT EXISTS audit (
  seq        INTEGER PRIMARY KEY AUTOINCREMENT,
  ts         INTEGER NOT NULL,
  actor      TEXT NOT NULL,
  action     TEXT NOT NULL,
  target     TEXT NOT NULL,
  detail     TEXT NOT NULL,
  prev_hash  BLOB NOT NULL,
  hash       BLOB NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
  k TEXT PRIMARY KEY,
  v TEXT NOT NULL
);
`

func (s *Store) migrate() error {
	if _, err := s.db.Exec(schema); err != nil {
		return err
	}
	// Seed the audit chain with a genesis record so that the first real entry
	// has a well-defined predecessor and prev_hash is never NULL.
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM audit`).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		ts := unix(Now())
		h := auditHash([]byte{}, 1, ts, "system", "audit.genesis", "chain", "audit chain initialised")
		if _, err := s.db.Exec(`INSERT INTO audit(seq,ts,actor,action,target,detail,prev_hash,hash) VALUES(1,?,?,?,?,?,?,?)`,
			ts, "system", "audit.genesis", "chain", "audit chain initialised", []byte{}, h); err != nil {
			return err
		}
	}
	return nil
}

// Now is indirected for tests.
var Now = func() time.Time { return time.Now() }

func unix(t time.Time) int64 { return t.UTC().Unix() }

// ---------------------------------------------------------------------------
// At-rest encryption

func (s *Store) seal(plain []byte) ([]byte, error) {
	nonce := make([]byte, s.aead.NonceSize(), s.aead.NonceSize()+len(plain)+s.aead.Overhead())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return s.aead.Seal(nonce, nonce, plain, nil), nil
}

func (s *Store) open(sealed []byte) ([]byte, error) {
	ns := s.aead.NonceSize()
	if len(sealed) < ns {
		return nil, errors.New("store: ciphertext too short")
	}
	return s.aead.Open(nil, sealed[:ns], sealed[ns:], nil)
}

// ---------------------------------------------------------------------------
// Password hashing (Argon2id, RFC 9106 recommendation for interactive login)

const (
	argonMem   = 64 * 1024
	argonTime  = 3
	argonPar   = 4
	argonKeyLn = 32
)

// HashPassword returns a PHC-formatted Argon2id hash.
func HashPassword(password string) (string, error) {
	if len(password) < 8 {
		return "", errors.New("store: password must be at least 8 characters")
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(password), salt, argonTime, argonMem, argonPar, argonKeyLn)
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s",
		argonMem, argonTime, argonPar,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key)), nil
}

// VerifyPassword performs a constant-time check of password against hash.
func VerifyPassword(hash, password string) bool {
	parts := strings.Split(hash, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false
	}
	var m, t, p int
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false
	}
	got := argon2.IDKey([]byte(password), salt, uint32(t), uint32(m), uint8(p), uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}

// ---------------------------------------------------------------------------
// Helpers

// NewID returns a 128-bit random identifier in hex.
func NewID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// NewToken returns a new subscription token and its SHA-256 hash.
func NewToken() (token string, hash []byte) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	token = TokenPrefix + base64.RawURLEncoding.EncodeToString(b)
	sum := sha256.Sum256([]byte(token))
	return token, sum[:]
}

// HashToken hashes a presented token for lookup.
func HashToken(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

// TokenDisplay returns the log-safe prefix of a token.
func TokenDisplay(token string) string {
	if len(token) <= len(TokenPrefix)+8 {
		return TokenPrefix + "…"
	}
	return token[:len(TokenPrefix)+8] + "…"
}
