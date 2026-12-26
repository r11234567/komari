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

func TestPresenceTTLObservedJitterDecayAndConfigReset(t *testing.T) {
	base := time.Date(2026, 12, 26, 8, 0, 0, 0, time.UTC)

	t.Run("single 60s jitter on 5s agent does not inflate TTL", func(t *testing.T) {
		const id = "node-jitter"
		t.Cleanup(func() { ForgetAgentPresence(id) })

		now := base
		postPresenceMu.Lock()
		recordObservedReportGapLocked(id, now)
		now = now.Add(5 * time.Second)
		recordObservedReportGapLocked(id, now)
		now = now.Add(5 * time.Second)
		recordObservedReportGapLocked(id, now)
		now = now.Add(60 * time.Second) // single network stall
		recordObservedReportGapLocked(id, now)
		postPresenceMu.Unlock()

		// Sliding median of [5s, 5s, 60s] stays 5s -> default 35s TTL.
		if got := presenceTTLFor(id); got != postPresenceTTL {
			t.Fatalf("jittered 5s agent TTL = %v, want default %v", got, postPresenceTTL)
		}
	})

	t.Run("60s agent keeps TTL across bursts and decays when lowered to 5s", func(t *testing.T) {
		const id = "node-observed"
		t.Cleanup(func() { ForgetAgentPresence(id) })

		now := base
		postPresenceMu.Lock()
		recordObservedReportGapLocked(id, now)
		now = now.Add(60 * time.Second)
		recordObservedReportGapLocked(id, now)
		postPresenceMu.Unlock()

		// First valid gap immediately tracks 60s -> 60s*3 + 15s = 195s.
		if got := presenceTTLFor(id); got != 195*time.Second {
			t.Fatalf("observed 60s TTL = %v, want 195s", got)
		}

		// Second 60s gap, then one out-of-range (>10m) gap and one <1s burst must not disturb 195s.
		postPresenceMu.Lock()
		now = now.Add(60 * time.Second)
		recordObservedReportGapLocked(id, now)
		now = now.Add(30 * time.Minute)
		recordObservedReportGapLocked(id, now)
		now = now.Add(500 * time.Millisecond)
		recordObservedReportGapLocked(id, now)
		postPresenceMu.Unlock()
		if got := presenceTTLFor(id); got != 195*time.Second {
			t.Fatalf("out-of-range gaps mutated observed TTL to %v", got)
		}

		// One isolated 2s report among 60s samples keeps median at 60s.
		postPresenceMu.Lock()
		now = now.Add(2 * time.Second)
		recordObservedReportGapLocked(id, now)
		postPresenceMu.Unlock()
		if got := presenceTTLFor(id); got != 195*time.Second {
			t.Fatalf("single 2s interleaved report dropped TTL to %v, want 195s", got)
		}

		// Switching agent back to 5s decays TTL back to 35s after two 5s reports (median [2s, 5s, 5s] -> 5s).
		postPresenceMu.Lock()
		now = now.Add(5 * time.Second)
		recordObservedReportGapLocked(id, now)
		now = now.Add(5 * time.Second)
		recordObservedReportGapLocked(id, now)
		postPresenceMu.Unlock()
		if got := presenceTTLFor(id); got != postPresenceTTL {
			t.Fatalf("decayed 5s agent TTL = %v, want default %v", got, postPresenceTTL)
		}
	})

	t.Run("explicit SetAgentReportInterval clears stale observed interval immediately", func(t *testing.T) {
		const id = "node-config-reset"
		t.Cleanup(func() { ForgetAgentPresence(id) })

		postPresenceMu.Lock()
		recordObservedReportGapLocked(id, base)
		recordObservedReportGapLocked(id, base.Add(60*time.Second))
		postPresenceMu.Unlock()
		if got := presenceTTLFor(id); got != 195*time.Second {
			t.Fatalf("observed 60s TTL = %v, want 195s", got)
		}

		SetAgentReportInterval(id, 5*time.Second)
		if got := presenceTTLFor(id); got != postPresenceTTL {
			t.Fatalf("explicit 5s config should clear stale 60s observation, got %v", got)
		}
	})

	t.Run("ForgetAgentPresence stops timer and clears all cached maps", func(t *testing.T) {
		const id = "node-forget"
		SetAgentReportInterval(id, 2*time.Minute)
		postPresenceMu.Lock()
		recordObservedReportGapLocked(id, base)
		recordObservedReportGapLocked(id, base.Add(60*time.Second))
		postPresenceStates[id] = &postPresenceEntry{connID: 1, timer: time.NewTimer(time.Hour)}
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
	})
}
