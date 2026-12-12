package store

import (
	"bytes"
	"path/filepath"
	"testing"
	"time"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	key := bytes.Repeat([]byte{0x42}, 32)
	s, err := Open(filepath.Join(t.TempDir(), "stellavc.db"), key)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestAuditChainAndGenesis(t *testing.T) {
	s := newTestStore(t)
	if err := s.VerifyAuditChain(); err != nil {
		t.Fatalf("fresh db chain invalid: %v", err)
	}
	// The genesis entry must exist so the first real append has a predecessor.
	entries, err := s.ListAudit(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Action != "audit.genesis" {
		t.Fatalf("expected genesis entry, got %+v", entries)
	}
	if err := s.AppendAudit("tester", "test.action", "target", "detail"); err != nil {
		t.Fatalf("append after genesis: %v", err)
	}
	if err := s.AppendAudit("tester", "test.action2", "target", "detail2"); err != nil {
		t.Fatal(err)
	}
	if err := s.VerifyAuditChain(); err != nil {
		t.Fatalf("chain invalid: %v", err)
	}
}

func TestAuditTamperDetected(t *testing.T) {
	s := newTestStore(t)
	if err := s.AppendAudit("a", "b", "c", "d"); err != nil {
		t.Fatal(err)
	}
	// Mutate a row behind the API's back; the chain must notice.
	if _, err := s.db.Exec(`UPDATE audit SET detail='tampered' WHERE seq=2`); err != nil {
		t.Fatal(err)
	}
	if err := s.VerifyAuditChain(); err == nil {
		t.Fatal("tampered audit entry was not detected")
	}
}

func TestSecretsEncryptedAtRest(t *testing.T) {
	s := newTestStore(t)
	u, err := s.CreateUser("alice")
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("totp-seed-plaintext")
	enc, err := s.SealSecret(secret)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(enc, secret) {
		t.Fatal("sealed secret contains plaintext")
	}
	if err := s.SetTOTP(u.ID, enc, true); err != nil {
		t.Fatal(err)
	}
	got, err := s.TOTPSecret(u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, secret) {
		t.Fatalf("secret roundtrip mismatch: %q", got)
	}
}

func TestSubscriptionTokenHashed(t *testing.T) {
	s := newTestStore(t)
	u, _ := s.CreateUser("bob")
	dev, err := s.CreateDevice(u.ID, "laptop", "01", []byte("cert"), []byte("key"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	token, rec, err := s.CreateSubscription(dev.ID, "stellavc", time.Hour, "")
	if err != nil {
		t.Fatal(err)
	}
	if rec.TokenPrefix == token || len(token) < 32 {
		t.Fatalf("bad token/prefix: %q %q", token, rec.TokenPrefix)
	}
	// The raw token must not be stored anywhere in the database file.
	var count int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM subscriptions WHERE token_prefix=?`, token).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatal("raw token stored as prefix")
	}
	found, err := s.SubscriptionByToken(token)
	if err != nil || found.ID != rec.ID {
		t.Fatalf("lookup failed: %v", err)
	}
	if err := s.RevokeSubscription(rec.ID); err != nil {
		t.Fatal(err)
	}
	again, err := s.SubscriptionByToken(token)
	if err != nil {
		t.Fatal(err)
	}
	if !again.Revoked() {
		t.Fatal("revocation not persisted")
	}
}

func TestDeviceKeyEncrypted(t *testing.T) {
	s := newTestStore(t)
	u, _ := s.CreateUser("carol")
	dev, err := s.CreateDevice(u.ID, "phone", "02", []byte("cert"), []byte("PRIVATE-KEY-PEM"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var enc []byte
	if err := s.db.QueryRow(`SELECT key_enc FROM devices WHERE id=?`, dev.ID).Scan(&enc); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(enc, []byte("PRIVATE-KEY-PEM")) {
		t.Fatal("device private key stored in plaintext")
	}
	key, err := s.DeviceKey(dev.ID)
	if err != nil || string(key) != "PRIVATE-KEY-PEM" {
		t.Fatalf("device key roundtrip: %v %q", err, key)
	}
}

func TestPasswordHashing(t *testing.T) {
	hash, err := HashPassword("correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyPassword(hash, "correct horse battery staple") {
		t.Fatal("correct password rejected")
	}
	if VerifyPassword(hash, "wrong password") {
		t.Fatal("wrong password accepted")
	}
	if _, err := HashPassword("short"); err == nil {
		t.Fatal("weak password accepted")
	}
}

func TestSessionLifecycle(t *testing.T) {
	s := newTestStore(t)
	u, _ := s.CreateUser("dave")
	tok := HashToken("session-token")
	csrf := HashToken("csrf-token")
	sess, err := s.CreateSession(u.ID, tok, csrf, "totp", "127.0.0.1", "ua", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.SessionByTokenHash(tok)
	if err != nil || got.ID != sess.ID {
		t.Fatalf("session lookup: %v", err)
	}
	if n, _ := s.CountSessions(u.ID); n != 1 {
		t.Fatalf("count = %d", n)
	}
	n, err := s.DeleteSessionsForUser(u.ID)
	if err != nil || n != 1 {
		t.Fatalf("delete: %v n=%d", err, n)
	}
	if _, err := s.SessionByTokenHash(tok); err == nil {
		t.Fatal("deleted session still resolvable")
	}
}

func TestSettingsDelete(t *testing.T) {
	s := newTestStore(t)
	if err := s.SetSetting("k", "v"); err != nil {
		t.Fatal(err)
	}
	if v, ok, err := s.GetSetting("k"); err != nil || !ok || v != "v" {
		t.Fatalf("get: %v %v %q", err, ok, v)
	}
	if err := s.DeleteSetting("k"); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := s.GetSetting("k"); err != nil || ok {
		t.Fatalf("delete failed: %v ok=%v", err, ok)
	}
}
