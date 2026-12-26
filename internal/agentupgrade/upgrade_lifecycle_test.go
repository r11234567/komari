package agentupgrade

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/komari-monitor/komari/pkg/config"
	reportv1 "github.com/r11234567/komari-proto/gen/go/komari/report/v1"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestLatestReleaseCatalogDualChannelAndDraftFiltering(t *testing.T) {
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

	listBody := `[
		{"tag_name":"v9.9.9","draft":true,"prerelease":false},
		{"tag_name":"Snapshot-2612290000","draft":true,"prerelease":true},
		{"tag_name":"Snapshot-2612240900","draft":false,"prerelease":true},
		{"tag_name":"Snapshot-2612261200","draft":false,"prerelease":true},
		{"tag_name":"v2.0.0-rc.1","draft":false,"prerelease":true},
		{"tag_name":"1.2.105","draft":false,"prerelease":false},
		{"tag_name":"1.2.103","draft":false,"prerelease":false},
		{"tag_name":"not-valid-tag!","draft":false,"prerelease":false}
	]`
	latestBody := `{"tag_name":"1.2.105","draft":false,"prerelease":false}`
	listStatus := http.StatusOK
	latestStatus := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/latest" {
			w.WriteHeader(latestStatus)
			if latestStatus == http.StatusOK {
				_, _ = w.Write([]byte(latestBody))
			}
			return
		}
		w.WriteHeader(listStatus)
		if listStatus == http.StatusOK {
			_, _ = w.Write([]byte(listBody))
		}
	}))
	t.Cleanup(srv.Close)

	latestStableReleaseURL = srv.URL + "/latest"
	latestReleaseURL = srv.URL + "/list"
	latestReleaseClient = srv.Client()

	cat := GetReleaseCatalog(t.Context(), map[string]string{
		"a": "Snapshot-2612250100",
	})
	if cat.Source != "github" || cat.LatestVersion != "1.2.105" || cat.LatestSnapshotVersion != "Snapshot-2612261200" {
		t.Fatalf("unexpected catalog: %+v", cat)
	}

	// Issue #3: Even when 25 Snapshot releases push stable off page 1 of /releases,
	// /releases/latest keeps LatestVersion accurate.
	resetCache()
	var items []string
	for i := 0; i < 25; i++ {
		items = append(items, fmt.Sprintf(`{"tag_name":"Snapshot-261226%04d","draft":false,"prerelease":true}`, 1000+i))
	}
	listBody = "[" + strings.Join(items, ",") + "]"
	latestBody = `{"tag_name":"1.2.106","draft":false,"prerelease":false}`
	cat = GetReleaseCatalog(t.Context(), nil)
	if cat.Source != "github" || cat.LatestVersion != "1.2.106" || cat.LatestSnapshotVersion != "Snapshot-2612261024" {
		t.Fatalf("expected stable preserved despite 25 snapshots, got %+v", cat)
	}

	// Issue #1: When GitHub is unreachable and cache is empty, local Snapshot fleet version
	// MUST be returned in FallbackSnapshotVersion with Source="fallback" (never "cache").
	resetCache()
	latestStatus = http.StatusBadGateway
	listStatus = http.StatusBadGateway
	cat = GetReleaseCatalog(t.Context(), map[string]string{
		"a": "Snapshot-2612250100",
		"b": "Snapshot-2612250900",
	})
	if cat.Source != "fallback" {
		t.Fatalf("expected source=fallback when GitHub unreachable and cache empty, got %+v", cat)
	}
	if cat.LatestVersion != "" || cat.LatestSnapshotVersion != "" {
		t.Fatalf("expected empty remote versions on fallback, got %+v", cat)
	}
	if cat.FallbackSnapshotVersion != "Snapshot-2612250900" {
		t.Fatalf("expected fallback_snapshot_version=Snapshot-2612250900, got %+v", cat)
	}

	// Cache preservation: valid GitHub fetch followed by outage reports Source="cache".
	resetCache()
	latestStatus = http.StatusOK
	listStatus = http.StatusOK
	latestBody = `{"tag_name":"1.2.106","draft":false,"prerelease":false}`
	listBody = `[{"tag_name":"Snapshot-2612261200","draft":false,"prerelease":true}]`
	_ = GetReleaseCatalog(t.Context(), nil)
	latestCache.mu.Lock()
	latestCache.checkedAt = time.Now().Add(-(latestCacheTTL + time.Second))
	latestCache.mu.Unlock()
	latestStatus = http.StatusBadGateway
	listStatus = http.StatusBadGateway
	cat = GetReleaseCatalog(t.Context(), nil)
	if cat.Source != "cache" || cat.LatestVersion != "1.2.106" || cat.LatestSnapshotVersion != "Snapshot-2612261200" {
		t.Fatalf("expected cached remote values on outage after success, got %+v", cat)
	}
}

func TestFetchReleaseListHandlesMultiMegabytePayloadAndStreamingTruncation(t *testing.T) {
	origStableURL := latestStableReleaseURL
	origURL := latestReleaseURL
	origClient := latestReleaseClient
	origMax := latestReleaseMaxBytes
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
		latestReleaseMaxBytes = origMax
		resetCache()
	})
	resetCache()

	// Real GitHub releases payload exceeds 2 MiB (~3.9 MiB for 30 releases).
	// Build a >4.5 MiB 10-release payload with Snapshot-2612260428 first and legacy 1.2.100 second.
	bigAsset := strings.Repeat("x", 450*1024)
	var listItems []string
	listItems = append(listItems, fmt.Sprintf(`{"tag_name":"Snapshot-2612260428","draft":false,"prerelease":true,"assets":[{"name":"%s"}]}`, bigAsset))
	listItems = append(listItems, fmt.Sprintf(`{"tag_name":"1.2.100","draft":false,"prerelease":false,"assets":[{"name":"%s"}]}`, bigAsset))
	for i := 0; i < 8; i++ {
		listItems = append(listItems, fmt.Sprintf(`{"tag_name":"1.2.%d","draft":false,"prerelease":false,"assets":[{"name":"%s"}]}`, 98-i, bigAsset))
	}
	listBody := "[" + strings.Join(listItems, ",") + "]"
	if len(listBody) <= 4<<20 {
		t.Fatalf("expected test payload > 4 MiB, got %d bytes", len(listBody))
	}
	latestBody := `{"tag_name":"1.2.100","draft":false,"prerelease":false}`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/latest" {
			_, _ = w.Write([]byte(latestBody))
			return
		}
		_, _ = w.Write([]byte(listBody))
	}))
	t.Cleanup(srv.Close)

	latestStableReleaseURL = srv.URL + "/latest"
	latestReleaseURL = srv.URL + "/list"
	latestReleaseClient = srv.Client()

	cat := GetReleaseCatalog(t.Context(), map[string]string{"legacy": "1.2.100"})
	if cat.Source != "github" {
		t.Fatalf("expected source=github for >4 MiB payload, got %+v", cat)
	}
	if cat.LatestSnapshotVersion != "Snapshot-2612260428" {
		t.Fatalf("expected LatestSnapshotVersion=Snapshot-2612260428, got %+v", cat)
	}
	if cat.LatestVersion != "1.2.100" || cat.FallbackVersion != "" {
		t.Fatalf("expected LatestVersion=1.2.100 visible for display and legacy filtered from FallbackVersion, got %+v", cat)
	}

	// Simulate hitting the byte cap mid-array after item #0: streaming decoder must preserve item #0.
	resetCache()
	latestReleaseMaxBytes = 600 * 1024
	cat = GetReleaseCatalog(t.Context(), nil)
	if cat.Source != "github" || cat.LatestSnapshotVersion != "Snapshot-2612260428" {
		t.Fatalf("expected streaming decoder to preserve item #0 under cap truncation, got %+v", cat)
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
	origStart := processStartedAt
	t.Cleanup(func() {
		processStartedAt = origStart
		resetPollStoreForTest()
	})

	base := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	processStartedAt = base.Add(-10 * time.Minute)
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

	// At 5m with no poll and no status -> never_polled.
	v = EnrichIntent(intent, nil, base.Add(PollStallThreshold))
	if !v.PollStalled || v.PollStallReason != "never_polled" {
		t.Fatalf("expected poll_stalled=true/never_polled after %v, got %+v", PollStallThreshold, v)
	}

	// Fresh panel restart grants grace before flagging never_polled.
	processStartedAt = base.Add(4 * time.Minute)
	v = EnrichIntent(intent, nil, base.Add(PollStallThreshold))
	if v.PollStalled {
		t.Fatalf("expected restart grace to suppress never_polled, got %+v", v)
	}
	processStartedAt = base.Add(-10 * time.Minute)

	// Once status arrives for this nonce -> not stalled.
	v = EnrichIntent(intent, &UpgradeStatus{AgentID: "a1", Nonce: "nonce-1", Phase: "downloading"}, base.Add(10*time.Minute))
	if v.PollStalled || v.PollStallReason != "" {
		t.Fatalf("expected status report to clear stall, got %+v", v)
	}

	// Single poll records timestamp and is not immediately stalled.
	firstPoll := base.Add(6 * time.Minute)
	recordPoll("a1", "nonce-1", firstPoll)
	v = EnrichIntent(intent, nil, firstPoll.Add(30*time.Second))
	if v.PollStalled || v.LastPolledAt == "" {
		t.Fatalf("expected single fresh poll not to stall, got %+v", v)
	}

	// Still no status after PollNoStatusThreshold -> polled_no_status.
	v = EnrichIntent(intent, nil, firstPoll.Add(PollNoStatusThreshold))
	if !v.PollStalled || v.PollStallReason != "polled_no_status" {
		t.Fatalf("expected polled_no_status after %v, got %+v", PollNoStatusThreshold, v)
	}

	// Repeat poll does NOT reset FirstPolledAt and PollCount >= 2 immediately marks polled_no_status.
	recordPoll("a1", "nonce-1", firstPoll.Add(2*time.Minute))
	v = EnrichIntent(intent, nil, firstPoll.Add(2*time.Minute+5*time.Second))
	if !v.PollStalled || v.PollStallReason != "polled_no_status" {
		t.Fatalf("expected repeated poll with no status to stay polled_no_status, got %+v", v)
	}

	// Different nonce does not inherit previous poll timestamp.
	intent2 := intent
	intent2.Nonce = "nonce-2"
	v2 := EnrichIntent(intent2, nil, base.Add(10*time.Minute))
	if !v2.PollStalled || v2.PollStallReason != "never_polled" || v2.LastPolledAt != "" {
		t.Fatalf("expected new nonce not to inherit old poll, got %+v", v2)
	}
}

func TestPollStorePersistsAcrossSimulatedRestart(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	config.SetDb(db)
	resetPollStoreForTest()
	t.Cleanup(resetPollStoreForTest)

	base := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	recordPoll("persist-agent", "nonce-p1", base)
	recordPoll("persist-agent", "nonce-p1", base.Add(2*time.Minute))

	// Simulate panel restart by clearing in-memory pollStore without touching SQLite.
	resetPollStoreForTest()
	rec, found := lookupPollRecord("persist-agent", "nonce-p1")
	if !found {
		t.Fatal("expected poll record to survive simulated restart")
	}
	if !rec.FirstPolledAt.Equal(base) {
		t.Fatalf("FirstPolledAt = %v, want %v", rec.FirstPolledAt, base)
	}
	if rec.PollCount != 2 {
		t.Fatalf("PollCount = %d, want 2", rec.PollCount)
	}
}
