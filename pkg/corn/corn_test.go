package corn

import (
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
