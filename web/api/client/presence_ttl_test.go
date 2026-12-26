package client

import (
	"testing"
	"time"
)

func TestPresenceTTLForTracksConfiguredReportInterval(t *testing.T) {
	t.Cleanup(func() {
		ForgetAgentPresence("node-default")
		ForgetAgentPresence("node-30s")
		ForgetAgentPresence("node-huge")
	})

	if got := presenceTTLFor("node-default"); got != postPresenceTTL {
		t.Fatalf("default TTL = %v, want %v", got, postPresenceTTL)
	}
	SetAgentReportInterval("node-30s", 30*time.Second)
	if got := presenceTTLFor("node-30s"); got != 105*time.Second {
		t.Fatalf("30s interval TTL = %v, want 105s", got)
	}
	SetAgentReportInterval("node-huge", 15*time.Minute)
	if got := presenceTTLFor("node-huge"); got != maxPostPresenceTTL {
		t.Fatalf("capped TTL = %v, want %v", got, maxPostPresenceTTL)
	}
}

func TestPresenceTTLTracksObservedGapAndForgetClearsState(t *testing.T) {
	const id = "node-observed"
	t.Cleanup(func() { ForgetAgentPresence(id) })

	base := time.Date(2026, 12, 26, 8, 0, 0, 0, time.UTC)
	postPresenceMu.Lock()
	recordObservedReportGapLocked(id, base)
	recordObservedReportGapLocked(id, base.Add(60*time.Second))
	postPresenceMu.Unlock()

	// Observed 60s gap -> 60s*3 + 15s = 195s.
	if got := presenceTTLFor(id); got != 195*time.Second {
		t.Fatalf("observed 60s TTL = %v, want 195s", got)
	}

	// Out-of-range gaps (>10m or <=10s) must not overwrite valid observed cadence.
	postPresenceMu.Lock()
	recordObservedReportGapLocked(id, base.Add(30*time.Minute))
	recordObservedReportGapLocked(id, base.Add(30*time.Minute+2*time.Second))
	postPresenceMu.Unlock()
	if got := presenceTTLFor(id); got != 195*time.Second {
		t.Fatalf("out-of-range gap mutated observed TTL to %v", got)
	}

	// Configured interval larger than observed takes precedence.
	SetAgentReportInterval(id, 2*time.Minute)
	if got := presenceTTLFor(id); got != 375*time.Second {
		t.Fatalf("configured 2m TTL = %v, want 375s", got)
	}

	// Attach a dummy live timer and ensure ForgetAgentPresence stops and deletes everything.
	timer := time.NewTimer(time.Hour)
	postPresenceMu.Lock()
	postPresenceStates[id] = &postPresenceEntry{connID: 1, timer: timer}
	postPresenceMu.Unlock()

	ForgetAgentPresence(id)

	postPresenceMu.Lock()
	_, hasState := postPresenceStates[id]
	_, hasObs := agentObservedIntervals[id]
	postPresenceMu.Unlock()
	_, hasCfg := agentReportIntervals.Load(id)
	if hasState || hasObs || hasCfg {
		t.Fatalf("ForgetAgentPresence left state behind: state=%v obs=%v cfg=%v", hasState, hasObs, hasCfg)
	}
	if got := presenceTTLFor(id); got != postPresenceTTL {
		t.Fatalf("after forget TTL = %v, want default %v", got, postPresenceTTL)
	}
}
