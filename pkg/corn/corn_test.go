package corn

import (
	"context"
	"testing"
	"time"
)

func TestCronScheduleUsesSystemLocalWallClock(t *testing.T) {
	originalLocal := time.Local
	time.Local = time.FixedZone("UTC+8", 8*60*60)
	t.Cleanup(func() { time.Local = originalLocal })

	schedule, err := Parse("0 0 9 * * *")
	if err != nil {
		t.Fatalf("parse schedule: %v", err)
	}
	after := time.Date(2026, 7, 17, 0, 30, 0, 0, time.UTC)
	want := time.Date(2026, 7, 17, 1, 0, 0, 0, time.UTC)
	if got := schedule.Next(after); !got.Equal(want) {
		t.Fatalf("next run = %s, want %s", got, want)
	} else if got.Location() != time.UTC {
		t.Fatalf("next run location = %s, want UTC", got.Location())
	}
}

func TestEverySchedulePreservesElapsedDuration(t *testing.T) {
	schedule, err := Parse("@every 90s")
	if err != nil {
		t.Fatalf("parse schedule: %v", err)
	}
	after := time.Now()
	if got := schedule.Next(after); got.Sub(after) != 90*time.Second {
		t.Fatalf("interval = %s, want 90s", got.Sub(after))
	}
}

func TestPhasedScheduleUsesSameSlotOnReloadAndAfterDelay(t *testing.T) {
	s := phasedSchedule{interval: time.Minute, phase: 2857 * time.Millisecond}
	at := time.Unix(120, 0)
	want := at.Add(s.phase)
	for _, prior := range []time.Time{at, at.Add(2 * time.Second), at.Add(-4 * time.Second)} {
		if got := s.Next(prior); !got.Equal(want) {
			t.Fatalf("next from %v = %v, want %v", prior, got, want)
		}
	}
	if got := s.Next(want.Add(2*time.Minute + time.Second)); !got.Equal(want.Add(3 * time.Minute)) {
		t.Fatalf("next after delay = %v", got)
	}
}

func TestCronScheduleCanUseExplicitLocation(t *testing.T) {
	originalLocal := time.Local
	time.Local = time.FixedZone("UTC-7", -7*60*60)
	t.Cleanup(func() { time.Local = originalLocal })

	beijing := time.FixedZone("Asia/Shanghai", 8*60*60)
	schedule, err := ParseInLocation("0 30 9 * * *", beijing)
	if err != nil {
		t.Fatalf("parse schedule: %v", err)
	}
	after := time.Date(2026, 7, 17, 1, 29, 59, 0, time.UTC)
	want := time.Date(2026, 7, 17, 1, 30, 0, 0, time.UTC)
	if got := schedule.Next(after); !got.Equal(want) {
		t.Fatalf("next run = %s, want %s", got, want)
	}
}

func TestCronScheduleSkipsDSTFallBackDuplicate(t *testing.T) {
	ny, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatalf("load America/New_York: %v", err)
	}
	schedule, err := ParseInLocation("0 30 1 * * *", ny)
	if err != nil {
		t.Fatalf("parse schedule: %v", err)
	}
	// 2026-11-01 01:30 occurs twice in America/New_York (EDT then EST).
	first := time.Date(2026, 11, 1, 5, 30, 0, 0, time.UTC) // 01:30 EDT
	next := schedule.Next(first)
	want := time.Date(2026, 11, 2, 6, 30, 0, 0, time.UTC) // 2026-11-02 01:30 EST
	if !next.Equal(want) {
		t.Fatalf("next after DST fall-back = %s, want %s", next, want)
	}
}

func TestCronScheduleHandlesDSTFallBackHighFrequency(t *testing.T) {
	ny, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatalf("load America/New_York: %v", err)
	}
	every5m, err := ParseInLocation("0 */5 * * * *", ny)
	if err != nil {
		t.Fatalf("parse 5m schedule: %v", err)
	}
	// 2026-11-01 05:50 UTC is 01:50 EDT; 06:00 UTC is 01:00 EST; 07:00 UTC is 02:00 EST.
	cur := time.Date(2026, 11, 1, 5, 50, 0, 0, time.UTC)
	for i := 1; i <= 14; i++ {
		next := every5m.Next(cur)
		want := cur.Add(5 * time.Minute)
		if !next.Equal(want) {
			t.Fatalf("step %d: next(%s) = %s, want %s", i, cur.Format(time.RFC3339), next.Format(time.RFC3339), want.Format(time.RFC3339))
		}
		cur = next
	}

	hourly, err := ParseInLocation("0 0 * * * *", ny)
	if err != nil {
		t.Fatalf("parse hourly schedule: %v", err)
	}
	h0 := time.Date(2026, 11, 1, 5, 0, 0, 0, time.UTC) // 01:00 EDT
	h1 := hourly.Next(h0)
	h2 := hourly.Next(h1)
	if !h1.Equal(h0.Add(time.Hour)) || !h2.Equal(h0.Add(2*time.Hour)) {
		t.Fatalf("hourly across fall-back: h0=%s h1=%s h2=%s", h0, h1, h2)
	}
}

func TestCronScheduleFindsLeapDayBeyond366Days(t *testing.T) {
	schedule, err := ParseInLocation("0 0 0 29 2 *", time.UTC)
	if err != nil {
		t.Fatalf("parse leap day: %v", err)
	}
	after := time.Date(2024, 3, 1, 0, 0, 0, 0, time.UTC)
	want := time.Date(2028, 2, 29, 0, 0, 0, 0, time.UTC)
	if got := schedule.Next(after); !got.Equal(want) {
		t.Fatalf("leap day next = %s, want %s", got, want)
	}
}

func TestCronScheduleImpossibleDateReturnsZero(t *testing.T) {
	schedule, err := ParseInLocation("0 0 0 31 2 *", time.UTC)
	if err != nil {
		t.Fatalf("parse impossible date: %v", err)
	}
	if got := schedule.Next(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)); !got.IsZero() {
		t.Fatalf("expected zero time for Feb 31, got %s", got)
	}
}

func TestNonPhasedJobReschedulesFromNowWithoutBurst(t *testing.T) {
	m := NewManager()
	t.Cleanup(m.StopAll)
	runs := make(chan time.Time, 8)
	if err := m.AddContextFunc("slow-every", "@every 40ms", false, func(context.Context) {
		runs <- time.Now()
		time.Sleep(120 * time.Millisecond)
	}); err != nil {
		t.Fatalf("add job: %v", err)
	}
	first := <-runs
	second := <-runs
	if gap := second.Sub(first); gap < 30*time.Millisecond {
		t.Fatalf("expected no immediate catch-up burst, got gap=%v", gap)
	}
}
