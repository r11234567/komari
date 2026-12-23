package enrollment

import (
	"testing"
	"time"
)

func TestPreauthLifecycle(t *testing.T) {
	origNow := preauthStore.now
	now := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	preauthStore.now = func() time.Time { return now }
	t.Cleanup(func() {
		preauthStore.now = origNow
		RevokePreauthByAdmin("admin-1")
		RevokePreauthByAdmin("admin-2")
	})

	tok, exp, err := IssuePreauth("admin-1", 7)
	if err != nil {
		t.Fatalf("IssuePreauth failed: %v", err)
	}
	if exp.Sub(now) != PreauthTTL {
		t.Fatalf("TTL = %v, want %v", exp.Sub(now), PreauthTTL)
	}
	if _, ok := ConsumePreauth(tok, 8); ok {
		t.Fatal("expected epoch mismatch to reject and revoke token")
	}
	if _, ok := ConsumePreauth(tok, 7); ok {
		t.Fatal("expected revoked token to fail subsequent consume")
	}

	tok2, _, err := IssuePreauth("admin-1", 7)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < maxPreauthUses; i++ {
		admin, ok := ConsumePreauth(tok2, 7)
		if !ok || admin != "admin-1" {
			t.Fatalf("consume %d failed: ok=%v admin=%q", i+1, ok, admin)
		}
	}
	if _, ok := ConsumePreauth(tok2, 7); ok {
		t.Fatal("expected token to be exhausted after maxPreauthUses")
	}

	tok3, _, err := IssuePreauth("admin-2", 7)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(PreauthTTL)
	if _, ok := ConsumePreauth(tok3, 7); ok {
		t.Fatal("expected expired token to be rejected")
	}

	tok4, _, err := IssuePreauth("admin-2", 7)
	if err != nil {
		t.Fatal(err)
	}
	RevokePreauthByAdmin("admin-2")
	if _, ok := ConsumePreauth(tok4, 7); ok {
		t.Fatal("expected admin-revoked token to be rejected")
	}
}
