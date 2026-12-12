package admin

import (
	"net/url"
	"path/filepath"
	"testing"

	"stellavc/internal/store"
)

// A brand-new store must already have a valid genesis link, and the first real
// AppendAudit must succeed and leave the chained hash verifiable. This is the
// regression test for the store bug where the first audit entry inserted a NULL
// prev_hash.
func TestFirstAppendAuditOnNewStoreSucceeds(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "audit.db"), make([]byte, 32))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	entries, err := st.ListAudit(10)
	if err != nil {
		t.Fatalf("list audit: %v", err)
	}
	if len(entries) == 0 {
		t.Fatalf("new store has no genesis audit record")
	}
	genesis := entries[len(entries)-1] // newest first
	if genesis.Action != "audit.genesis" {
		t.Fatalf("first audit action = %q, want audit.genesis", genesis.Action)
	}
	if len(genesis.PrevHash) != 0 {
		t.Fatalf("genesis prev_hash = %x, want empty", genesis.PrevHash)
	}
	if len(genesis.Hash) != 32 {
		t.Fatalf("genesis hash length = %d, want 32", len(genesis.Hash))
	}

	// First real append must succeed (previously failed with NOT NULL).
	if err := st.AppendAudit("system", "test.first", "target-1", "detail-1"); err != nil {
		t.Fatalf("first AppendAudit failed: %v", err)
	}
	if err := st.VerifyAuditChain(); err != nil {
		t.Fatalf("audit chain invalid after first append: %v", err)
	}
	entries, _ = st.ListAudit(10)
	if len(entries) != 2 {
		t.Fatalf("audit entries = %d, want 2", len(entries))
	}
}

// The admin plane must only ever write through store.AppendAudit and the
// resulting chain must verify after a real console session.
func TestAdminAuditChainVerifies(t *testing.T) {
	a, st := newTestAdmin(t, baseTestConfig(), nil)
	seedUser(t, st, "alice", testPassword, true)
	hooks := newFakeHooks(st)
	a.hooks = hooks
	c := loginAs(t, a, st, "alice")

	if rec := c.withCSRF("/devices", url.Values{"name": {"chain-device"}}); rec.Code != 200 {
		t.Fatalf("create device = %d", rec.Code)
	}
	if err := st.VerifyAuditChain(); err != nil {
		t.Fatalf("audit chain broken after admin actions: %v", err)
	}
}
