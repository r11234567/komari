package trafficevidence

import (
	"context"
	"testing"
	"time"
)

func TestHourWindowRejectsNonPositiveBuckets(t *testing.T) {
	s := &Store{}
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	for _, buckets := range []int{0, -1, -24} {
		if _, err := s.HourWindow(context.Background(), "agent-1", now, buckets); err == nil {
			t.Fatalf("expected error for buckets=%d", buckets)
		}
	}
}
