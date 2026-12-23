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

	// Re-issuing a token for admin-1 must immediately invalidate admin-1's old token
	// without affecting admin-2's active token.
	otherAdminTok, _, err := IssuePreauth("admin-2", 7)
	if err != nil {
		t.Fatal(err)
	}
	firstTok, _, err := IssuePreauth("admin-1", 7)
	if err != nil {
		t.Fatal(err)
	}
	secondTok, _, err := IssuePreauth("admin-1", 7)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := ConsumePreauth(firstTok, 7); ok {
		t.Fatal("expected regenerated token to revoke previous token for same admin")
	}
	if admin, ok := ConsumePreauth(otherAdminTok, 7); !ok || admin != "admin-2" {
		t.Fatalf("expected admin-2 token to remain active, got ok=%v admin=%q", ok, admin)
	}
	RecordPreauthNode(secondTok, "node-0", "host-0")
	if admin, ok := ConsumePreauth(secondTok, 7); !ok || admin != "admin-1" {
		t.Fatalf("expected new admin-1 token to succeed, got ok=%v admin=%q", ok, admin)
	}
	status, ok := GetActivePreauthStatus("admin-1", 7)
	if !ok || !status.Active || status.UsedCount != 1 || status.RemainingUses != MaxPreauthUses-1 || status.MaxUses != MaxPreauthUses {
		t.Fatalf("unexpected status after 1 consume: ok=%v status=%+v", ok, status)
	}
	if len(status.EnrolledNodes) != 1 || status.EnrolledNodes[0].AgentID != "node-0" || status.EnrolledNodes[0].Name != "host-0" {
		t.Fatalf("unexpected enrolled nodes: %+v", status.EnrolledNodes)
	}
	RevokePreauthByAdmin("admin-1")
	RevokePreauthByAdmin("admin-2")

	// Exhaustion should reject further consumes while preserving status until expiration.
	tok2, _, err := IssuePreauth("admin-1", 7)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < MaxPreauthUses; i++ {
		admin, ok := ConsumePreauth(tok2, 7)
		if !ok || admin != "admin-1" {
			t.Fatalf("consume %d failed: ok=%v admin=%q", i+1, ok, admin)
		}
	}
	if _, ok := ConsumePreauth(tok2, 7); ok {
		t.Fatal("expected token to be exhausted after MaxPreauthUses")
	}
	exhaustedStatus, ok := GetActivePreauthStatus("admin-1", 7)
	if !ok || exhaustedStatus.UsedCount != MaxPreauthUses || exhaustedStatus.RemainingUses != 0 {
		t.Fatalf("expected exhausted token status to remain visible until expiry: ok=%v status=%+v", ok, exhaustedStatus)
	}

	tok3, _, err := IssuePreauth("admin-2", 7)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(PreauthTTL)
	if _, ok := ConsumePreauth(tok3, 7); ok {
		t.Fatal("expected expired token to be rejected")
	}
	if _, ok := GetActivePreauthStatus("admin-1", 7); ok {
		t.Fatal("expected expired token status to be swept")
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
