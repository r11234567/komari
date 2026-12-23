package agentupgrade

import (
	"encoding/base64"
	"testing"
	"time"

	"github.com/r11234567/komari-proto/signatures"
)

func TestSignIntentRoundTripAndValidation(t *testing.T) {
	now := time.Date(2026, 12, 23, 6, 0, 0, 0, time.UTC)

	pub, priv, err := signatures.Generate(signatures.MLDSA65)
	if err != nil {
		t.Fatalf("generate ML-DSA-65 key: %v", err)
	}
	intent, err := SignIntent("agent-abc", "v2.4.11", now, func(_ string, payload []byte) (string, int32, []byte, error) {
		sig, signErr := signatures.Sign(signatures.MLDSA65, priv, payload)
		return "pq-1", int32(signatures.MLDSA65), sig, signErr
	})
	if err != nil {
		t.Fatalf("SignIntent failed: %v", err)
	}
	if intent.Algorithm != "ML-DSA-65" || intent.KeyID != "pq-1" || intent.AgentID != "agent-abc" {
		t.Fatalf("unexpected intent metadata: %+v", intent)
	}
	msg, err := SigningBytes(intent)
	if err != nil {
		t.Fatalf("SigningBytes failed: %v", err)
	}
	sig, err := base64.StdEncoding.DecodeString(intent.Signature)
	if err != nil {
		t.Fatalf("decode signature: %v", err)
	}
	if !signatures.Verify(signatures.MLDSA65, pub, msg, sig) {
		t.Fatal("signature failed verification")
	}

	for _, bad := range []string{"", "latest", ".", "v1..2", "v1/2"} {
		if _, err := SignIntent("agent-abc", bad, now, func(_ string, payload []byte) (string, int32, []byte, error) {
			return "pq-1", int32(signatures.MLDSA65), []byte("sig"), nil
		}); err == nil {
			t.Fatalf("expected invalid tag %q to fail", bad)
		}
	}

	if NormalizeVersion("v2.4.11") != NormalizeVersion("2.4.11") {
		t.Fatal("expected normalized versions to match")
	}
}
