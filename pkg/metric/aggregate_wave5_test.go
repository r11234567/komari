package metric

import (
	"testing"
	"time"
)

func TestAlignTimeNonPositiveIntervalDoesNotPanic(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 34, 56, 789, time.FixedZone("UTC+8", 8*3600))
	if got := TelemetryBucketStart(now, 0); !got.Equal(now.UTC()) {
		t.Fatalf("interval=0 got %v, want %v", got, now.UTC())
	}
	if got := TelemetryBucketStart(now, -time.Second); !got.Equal(now.UTC()) {
		t.Fatalf("interval<0 got %v, want %v", got, now.UTC())
	}
}
