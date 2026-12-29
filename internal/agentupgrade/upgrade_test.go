package agentupgrade

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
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

func TestVerifyAndRecordStatusAndFallback(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	t.Cleanup(func() {
		clearAgentStatus("agent-pq")
		clearAgentStatus("agent-ed")
	})

	for _, tc := range []struct {
		name    string
		agentID string
		algName string
		algCode int32
	}{
		{"ML-DSA-65", "agent-pq", "ML-DSA-65", int32(signatures.MLDSA65)},
		{"Ed25519", "agent-ed", "Ed25519", int32(signatures.Ed25519)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pub, priv, err := signatures.Generate(signatures.MLDSA65)
			if tc.algName == "Ed25519" {
				pub, priv, err = signatures.Generate(signatures.Ed25519)
			}
			if err != nil {
				t.Fatal(err)
			}
			report := UpgradeStatusReport{
				AgentID:       tc.agentID,
				Nonce:         "nonce-ok",
				TargetVersion: "1.2.101",
				Phase:         "downloading",
				Message:       "Downloading signed release binaries",
				ReportedAt:    now.Format(time.RFC3339),
				Algorithm:     tc.algName,
			}
			payload, err := StatusSigningBytes(report)
			if err != nil {
				t.Fatal(err)
			}
			alg, err := parseAlgorithmName(tc.algName)
			if err != nil {
				t.Fatal(err)
			}
			sig, err := signatures.Sign(alg, priv, payload)
			if err != nil {
				t.Fatal(err)
			}
			report.Signature = base64.StdEncoding.EncodeToString(sig)

			resolve := func(string) ([]byte, int32, error) { return pub, tc.algCode, nil }
			expect := func(string) (string, string, bool) { return "nonce-ok", "1.2.101", true }

			if err := VerifyAndRecordStatus(report, now, resolve, expect); err != nil {
				t.Fatalf("expected valid status report, got %v", err)
			}
			statuses := ListStatuses()
			got, ok := statuses[tc.agentID]
			if !ok || got.Phase != "downloading" || got.TargetVersion != "1.2.101" {
				t.Fatalf("unexpected stored status: ok=%v got=%+v", ok, got)
			}

			// Mismatched nonce must be rejected.
			badNonce := report
			badNonce.Nonce = "nonce-wrong"
			badPayload, _ := StatusSigningBytes(badNonce)
			badSig, _ := signatures.Sign(alg, priv, badPayload)
			badNonce.Signature = base64.StdEncoding.EncodeToString(badSig)
			if err := VerifyAndRecordStatus(badNonce, now, resolve, expect); err == nil {
				t.Fatal("expected mismatched nonce to be rejected")
			}

			// Tampered message must fail signature verification.
			tampered := report
			tampered.Message = "forged"
			if err := VerifyAndRecordStatus(tampered, now, resolve, expect); err == nil {
				t.Fatal("expected tampered status report to be rejected")
			}

			clearAgentStatus(tc.agentID)
			if _, still := ListStatuses()[tc.agentID]; still {
				t.Fatal("expected clearAgentStatus to remove status")
			}
		})
	}

	t.Setenv("KOMARI_AGENT_DEFAULT_VERSION", "")
	if got := selectFallbackAgentVersion(map[string]string{
		"a": "1.2.98",
		"b": "1.2.101",
		"c": "Snapshot-2612230953",
		"d": "1.2.100",
	}); got != "1.2.101" {
		t.Fatalf("fallback = %q, want 1.2.101", got)
	}
	t.Setenv("KOMARI_AGENT_DEFAULT_VERSION", "1.2.105")
	if got := selectFallbackAgentVersion(map[string]string{"a": "1.2.101"}); got != "1.2.105" {
		t.Fatalf("env fallback = %q, want 1.2.105", got)
	}
}

func TestLatestAgentReleaseHandlesLargePayloadAndShortErrorCache(t *testing.T) {
	origStableURL := latestStableReleaseURL
	origURL := latestReleaseURL
	origClient := latestReleaseClient
	resetCache := func() {
		latestCache.mu.Lock()
		latestCache.tag = ""
		latestCache.snapshotTag = ""
		latestCache.checkedAt = time.Time{}
		latestCache.lastSuccess = false
		latestCache.mu.Unlock()
	}
	t.Cleanup(func() {
		latestStableReleaseURL = origStableURL
		latestReleaseURL = origURL
		latestReleaseClient = origClient
		resetCache()
	})
	resetCache()

	largeBody := fmt.Sprintf(`[{"tag_name":"1.2.101","draft":false,"prerelease":false,"assets":[{"name":"%s"}]}]`, strings.Repeat("a", 300*1024))
	failNext := false
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/latest") {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		hits++
		if failNext {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(largeBody))
	}))
	t.Cleanup(srv.Close)

	latestStableReleaseURL = srv.URL + "/latest"
	latestReleaseURL = srv.URL + "/list"
	latestReleaseClient = srv.Client()

	latest, source, _, _ := LatestReleaseInfo(t.Context(), nil)
	if latest != "1.2.101" || source != "github" {
		t.Fatalf("got latest=%q source=%q, want 1.2.101/github", latest, source)
	}
	if hits != 1 {
		t.Fatalf("expected 1 HTTP hit, got %d", hits)
	}

	// Simulate failure and verify negative cache uses latestErrorCacheTTL instead of latestCacheTTL.
	resetCache()
	failNext = true
	latest, source, _, _ = LatestReleaseInfo(t.Context(), nil)
	if latest != "" || source != "unavailable" {
		t.Fatalf("got latest=%q source=%q on failure, want empty/unavailable", latest, source)
	}
	if hits != 2 {
		t.Fatalf("expected 2 HTTP hits after failure, got %d", hits)
	}

	// Within error cache TTL, no retry should happen.
	latest, _, _, _ = LatestReleaseInfo(t.Context(), nil)
	if latest != "" || hits != 2 {
		t.Fatalf("expected cached failure with 2 hits, got latest=%q hits=%d", latest, hits)
	}

	// Once past latestErrorCacheTTL (still well below latestCacheTTL), it should retry and recover.
	latestCache.mu.Lock()
	latestCache.checkedAt = time.Now().Add(-(latestErrorCacheTTL + time.Second))
	latestCache.mu.Unlock()
	failNext = false
	latest, source, _, _ = LatestReleaseInfo(t.Context(), nil)
	if latest != "1.2.101" || source != "github" {
		t.Fatalf("expected recovery after error TTL, got latest=%q source=%q", latest, source)
	}
	if hits != 3 {
		t.Fatalf("expected 3 HTTP hits after recovery, got %d", hits)
	}
}

func TestValidateTargetForNodeWithReleaseTimesAndCatalog(t *testing.T) {
	published := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	times := map[string]time.Time{"1.3.0": published}
	node := NodeInfo{UUID: "node-1", OS: "Debian GNU/Linux 12", Virtualization: "kvm", Version: "1.3.0"}

	if err := ValidateTargetForNodeWithReleaseTimes(node, "Snapshot-2612290514", times); err != nil {
		t.Fatalf("expected newer snapshot to be allowed: %v", err)
	}
	if err := ValidateTargetForNodeWithReleaseTimes(node, "Snapshot-2612270514", times); err == nil || !strings.Contains(err.Error(), "older snapshot") {
		t.Fatalf("expected older snapshot to be rejected as downgrade, got: %v", err)
	}
	if err := ValidateTargetForNodeWithReleaseTimes(node, "Snapshot-2612290514", nil); err == nil || !strings.Contains(err.Error(), "refusing to switch") {
		t.Fatalf("expected missing release time to keep conservative refusal, got: %v", err)
	}

	origStableURL := latestStableReleaseURL
	origListURL := latestReleaseURL
	origTagBase := latestReleaseTagURLBase
	origClient := latestReleaseClient
	t.Cleanup(func() {
		latestStableReleaseURL = origStableURL
		latestReleaseURL = origListURL
		latestReleaseTagURLBase = origTagBase
		latestReleaseClient = origClient
		latestCache.mu.Lock()
		latestCache.tag = ""
		latestCache.snapshotTag = ""
		latestCache.releaseTimes = nil
		latestCache.tagMissAt = nil
		latestCache.checkedAt = time.Time{}
		latestCache.lastSuccess = false
		latestCache.mu.Unlock()
	})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/latest":
			_, _ = w.Write([]byte(`{"tag_name":"1.3.0","published_at":"2026-12-28T12:00:00Z"}`))
		case "/list":
			_, _ = w.Write([]byte(`[
				{"tag_name":"Snapshot-2612290514","prerelease":true,"published_at":"2026-12-29T05:14:00Z"},
				{"tag_name":"1.3.0","published_at":"2026-12-28T12:00:00Z"}
			]`))
		case "/tags/1.2.105", "/tags/v1.2.105":
			_, _ = w.Write([]byte(`{"tag_name":"1.2.105","published_at":"2026-12-25T08:00:00Z"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	latestStableReleaseURL = srv.URL + "/latest"
	latestReleaseURL = srv.URL + "/list"
	latestReleaseTagURLBase = srv.URL + "/tags/"
	latestReleaseClient = srv.Client()

	latestCache.mu.Lock()
	latestCache.tag = ""
	latestCache.snapshotTag = ""
	latestCache.releaseTimes = nil
	latestCache.tagMissAt = nil
	latestCache.checkedAt = time.Time{}
	latestCache.lastSuccess = false
	latestCache.mu.Unlock()

	cat := GetReleaseCatalog(t.Context(), map[string]string{"n1": "1.3.0", "n2": "1.2.105"})
	if cat.Source != "github" {
		t.Fatalf("got source=%q, want github", cat.Source)
	}
	if cat.ReleaseTimes["1.3.0"] != "2026-12-28T12:00:00Z" {
		t.Fatalf("missing/wrong 1.3.0 release time: %+v", cat.ReleaseTimes)
	}
	if cat.ReleaseTimes["1.2.105"] != "2026-12-25T08:00:00Z" {
		t.Fatalf("missing/wrong 1.2.105 release time: %+v", cat.ReleaseTimes)
	}
}
