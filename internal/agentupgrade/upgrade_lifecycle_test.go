package agentupgrade

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	reportv1 "github.com/r11234567/komari-proto/gen/go/komari/report/v1"
)

func TestLatestReleaseCatalogDualChannelAndDraftFiltering(t *testing.T) {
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
		latestReleaseURL = origURL
		latestReleaseClient = origClient
		resetCache()
	})
	resetCache()

	body := `[
		{"tag_name":"v9.9.9","draft":true,"prerelease":false},
		{"tag_name":"Snapshot-2612290000","draft":true,"prerelease":true},
		{"tag_name":"Snapshot-2612240900","draft":false,"prerelease":true},
		{"tag_name":"Snapshot-2612261200","draft":false,"prerelease":true},
		{"tag_name":"v2.0.0-rc.1","draft":false,"prerelease":true},
		{"tag_name":"1.2.105","draft":false,"prerelease":false},
		{"tag_name":"1.2.103","draft":false,"prerelease":false},
		{"tag_name":"not-valid-tag!","draft":false,"prerelease":false}
	]`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)

	latestReleaseURL = srv.URL
	latestReleaseClient = srv.Client()

	stable, snapshot, source, _, _ := LatestReleaseCatalog(t.Context(), map[string]string{
		"a": "Snapshot-2612250100",
	})
	if source != "github" {
		t.Fatalf("source = %q, want github", source)
	}
	if stable != "1.2.105" {
		t.Fatalf("stable = %q, want 1.2.105", stable)
	}
	if snapshot != "Snapshot-2612261200" {
		t.Fatalf("snapshot = %q, want Snapshot-2612261200", snapshot)
	}

	// Fleet snapshot fallback when GitHub returns no Snapshot releases.
	resetCache()
	body = `[{"tag_name":"1.2.105","draft":false,"prerelease":false}]`
	stable, snapshot, source, _, _ = LatestReleaseCatalog(t.Context(), map[string]string{
		"a": "Snapshot-2612250100",
		"b": "Snapshot-2612250900",
	})
	if source != "github" || stable != "1.2.105" || snapshot != "Snapshot-2612250900" {
		t.Fatalf("got stable=%q snapshot=%q source=%q", stable, snapshot, source)
	}
}

func TestEvaluateNodeReadinessMatrix(t *testing.T) {
	baseNode := NodeInfo{
		UUID:           "n1",
		OS:             "Debian GNU/Linux 12",
		Virtualization: "kvm",
		Version:        "1.2.101",
	}
	obsReady := &reportv1.InstallationObservation{
		ServiceName:     "komari-agent",
		ServiceManifest: "/etc/komari/services/komari-agent.json",
		PanelUpgrade: &reportv1.PanelUpgradeReadiness{
			Ready:           true,
			Reason:          "ok",
			HostToolPresent: true,
			TrustConfigured: true,
			TimerInstalled:  true,
			TimerActive:     true,
		},
	}

	r := EvaluateNodeReadiness(baseNode, true, obsReady)
	if !r.Ready || !r.Observed || r.Reason != "ok" || r.ServiceManifest != "/etc/komari/services/komari-agent.json" {
		t.Fatalf("unexpected ready result: %+v", r)
	}

	rOff := EvaluateNodeReadiness(baseNode, false, obsReady)
	if rOff.Ready || rOff.Reason != "offline" || rOff.Online {
		t.Fatalf("expected offline rejection, got %+v", rOff)
	}

	for _, reason := range []string{"container", "missing_manifest", "non_systemd", "missing_host_tool", "missing_trust", "missing_timer", "timer_inactive"} {
		obs := &reportv1.InstallationObservation{
			ServiceName:     "komari-edge",
			ServiceManifest: "/etc/komari/services/komari-edge.json",
			PanelUpgrade:    &reportv1.PanelUpgradeReadiness{Ready: false, Reason: reason},
		}
		got := EvaluateNodeReadiness(baseNode, true, obs)
		if got.Ready || got.Reason != reason || !got.Observed {
			t.Fatalf("reason %s: got %+v", reason, got)
		}
	}

	// Unobserved older 1.2.101+ agent remains schedulable with observed=false warning.
	unobs := EvaluateNodeReadiness(baseNode, true, nil)
	if !unobs.Ready || unobs.Observed || unobs.Reason != "unobserved" {
		t.Fatalf("expected unobserved ready fallback, got %+v", unobs)
	}

	// Unobserved legacy / Windows / container nodes stay blocked.
	if got := EvaluateNodeReadiness(NodeInfo{UUID: "n2", OS: "Windows 2022", Version: "1.2.101"}, true, nil); got.Ready || got.Reason != "non_linux" {
		t.Fatalf("expected non_linux, got %+v", got)
	}
	if got := EvaluateNodeReadiness(NodeInfo{UUID: "n3", OS: "Alpine", Virtualization: "docker", Version: "1.2.101"}, true, nil); got.Ready || got.Reason != "container" {
		t.Fatalf("expected container, got %+v", got)
	}
	if got := EvaluateNodeReadiness(NodeInfo{UUID: "n4", OS: "Debian 12", Version: "1.2.100"}, true, nil); got.Ready || got.Reason != "legacy_version" {
		t.Fatalf("expected legacy_version, got %+v", got)
	}
}

func TestEnrichIntentPollTrackingAndStallDiagnosis(t *testing.T) {
	resetPollStoreForTest()
	t.Cleanup(resetPollStoreForTest)

	base := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	intent := SignedUpgradeIntent{
		AgentID:       "a1",
		TargetVersion: "1.2.105",
		Nonce:         "nonce-1",
		IssuedAt:      base.Format(time.RFC3339),
	}

	// Before 5m with no poll -> not stalled.
	v := EnrichIntent(intent, nil, base.Add(4*time.Minute))
	if v.PollStalled || v.LastPolledAt != "" {
		t.Fatalf("expected not stalled before 5m, got %+v", v)
	}

	// At 5m with no poll and no status -> stalled.
	v = EnrichIntent(intent, nil, base.Add(PollStallThreshold))
	if !v.PollStalled {
		t.Fatalf("expected poll_stalled=true after %v, got %+v", PollStallThreshold, v)
	}

	// Once status arrives for this nonce -> not stalled.
	v = EnrichIntent(intent, &UpgradeStatus{AgentID: "a1", Nonce: "nonce-1", Phase: "downloading"}, base.Add(10*time.Minute))
	if v.PollStalled {
		t.Fatalf("expected status report to clear stall, got %+v", v)
	}

	// Once agent polls this nonce -> records timestamp and clears stall.
	recordPoll("a1", "nonce-1", base.Add(6*time.Minute))
	v = EnrichIntent(intent, nil, base.Add(10*time.Minute))
	if v.PollStalled || v.LastPolledAt == "" {
		t.Fatalf("expected poll to clear stall and populate LastPolledAt, got %+v", v)
	}

	// Different nonce does not inherit previous poll timestamp.
	intent2 := intent
	intent2.Nonce = "nonce-2"
	v2 := EnrichIntent(intent2, nil, base.Add(10*time.Minute))
	if !v2.PollStalled || v2.LastPolledAt != "" {
		t.Fatalf("expected new nonce not to inherit old poll, got %+v", v2)
	}
}
