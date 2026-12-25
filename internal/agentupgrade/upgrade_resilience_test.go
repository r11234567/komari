package agentupgrade

import (
	"crypto/ed25519"
	"encoding/base64"
	"testing"
	"time"

	"github.com/r11234567/komari-proto/signatures"
)

func TestStatusMonotonicityAndCompletedAbsorbing(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	agentID := "agent-mono-test"
	nonce := "nonce-mono-1"

	makeReport := func(phase, msg string) UpgradeStatusReport {
		r := UpgradeStatusReport{
			AgentID:       agentID,
			Nonce:         nonce,
			TargetVersion: "v2.5.0",
			Phase:         phase,
			Message:       msg,
			ReportedAt:    now.Format(time.RFC3339),
			Algorithm:     "Ed25519",
		}
		payload, err := StatusSigningBytes(r)
		if err != nil {
			t.Fatal(err)
		}
		r.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, payload))
		return r
	}

	resolveKey := func(string) ([]byte, int32, error) {
		return pub, int32(signatures.Ed25519), nil
	}
	expectNonce := func(string) (string, bool) {
		return nonce, true
	}

	clearAgentStatus(agentID)
	t.Cleanup(func() { clearAgentStatus(agentID) })
	recordScheduledNonce(agentID, nonce, now.Add(time.Hour))

	if err := VerifyAndRecordStatus(makeReport("completed", "done"), now, resolveKey, expectNonce); err != nil {
		t.Fatalf("record completed: %v", err)
	}
	// Stale/replayed non-terminal or failed reports must not regress completed.
	if err := VerifyAndRecordStatus(makeReport("downloading", "late"), now, resolveKey, expectNonce); err != nil {
		t.Fatalf("ignore late downloading: %v", err)
	}
	if err := VerifyAndRecordStatus(makeReport("failed", "late fail"), now, resolveKey, expectNonce); err != nil {
		t.Fatalf("ignore late failed: %v", err)
	}
	got, ok := ListStatuses()[agentID]
	if !ok || got.Phase != "completed" {
		t.Fatalf("expected completed terminal phase to remain intact, got ok=%v phase=%q", ok, got.Phase)
	}

	// Non-terminal must not overwrite failed for the same nonce either.
	nonce2 := "nonce-mono-2"
	nonce = nonce2
	recordScheduledNonce(agentID, nonce2, now.Add(time.Hour))
	if err := VerifyAndRecordStatus(makeReport("failed", "boom"), now, resolveKey, expectNonce); err != nil {
		t.Fatalf("record failed: %v", err)
	}
	if err := VerifyAndRecordStatus(makeReport("applying", "stale"), now, resolveKey, expectNonce); err != nil {
		t.Fatalf("ignore stale applying: %v", err)
	}
	if got := ListStatuses()[agentID]; got.Phase != "failed" {
		t.Fatalf("expected failed phase to stay intact against non-terminal regression, got %q", got.Phase)
	}
}
