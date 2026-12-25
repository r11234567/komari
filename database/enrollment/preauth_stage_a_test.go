package enrollment

import "testing"

func TestValidateAndRefundPreauth(t *testing.T) {
	const admin = "admin-stage-a"
	const epoch = uint64(42)
	tok, _, err := IssuePreauth(admin, epoch)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { RevokePreauthByAdmin(admin) })

	if gotAdmin, ok := ValidatePreauth(tok, epoch); !ok || gotAdmin != admin {
		t.Fatalf("ValidatePreauth failed: admin=%q ok=%v", gotAdmin, ok)
	}
	// ValidatePreauth must not decrement remaining uses.
	status, ok := GetActivePreauthStatus(admin, epoch)
	if !ok || !status.Active || status.UsedCount != 0 || status.RemainingUses != MaxPreauthUses {
		t.Fatalf("unexpected status after ValidatePreauth: %+v ok=%v", status, ok)
	}

	// Consume one and refund it.
	if _, ok := ConsumePreauth(tok, epoch); !ok {
		t.Fatal("ConsumePreauth failed")
	}
	RefundPreauth(tok)
	status, ok = GetActivePreauthStatus(admin, epoch)
	if !ok || status.UsedCount != 0 || status.RemainingUses != MaxPreauthUses {
		t.Fatalf("unexpected status after RefundPreauth: %+v ok=%v", status, ok)
	}

	// Exhaust all uses; Active must become false.
	for i := 0; i < MaxPreauthUses; i++ {
		if _, ok := ConsumePreauth(tok, epoch); !ok {
			t.Fatalf("ConsumePreauth failed at %d", i)
		}
	}
	status, ok = GetActivePreauthStatus(admin, epoch)
	if !ok || status.Active || status.RemainingUses != 0 {
		t.Fatalf("exhausted preauth must report Active=false: %+v ok=%v", status, ok)
	}
	if _, ok := ValidatePreauth(tok, epoch); ok {
		t.Fatal("ValidatePreauth must reject exhausted token")
	}
}
