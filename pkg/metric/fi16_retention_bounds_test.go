package metric

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"
)

func TestFI16RetentionBoundsAndDuration(t *testing.T) {
	// ValidateRetentionDays and Definition.Validate.
	for _, days := range []int{0, 1, 30, MaxRetentionDays} {
		if err := ValidateRetentionDays(days); err != nil {
			t.Fatalf("ValidateRetentionDays(%d) unexpected error: %v", days, err)
		}
		def := Definition{Name: "cpu.usage", Type: TypeGauge, RetentionDays: days}
		if err := def.Validate(); err != nil {
			t.Fatalf("Definition.Validate(%d) unexpected error: %v", days, err)
		}
	}
	for _, days := range []int{-1, MaxRetentionDays + 1, 106752, math.MaxInt32} {
		if err := ValidateRetentionDays(days); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("ValidateRetentionDays(%d) = %v, want ErrInvalidArgument", days, err)
		}
		def := Definition{Name: "cpu.usage", Type: TypeGauge, RetentionDays: days}
		if err := def.Validate(); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("Definition.Validate(%d) = %v, want ErrInvalidArgument", days, err)
		}
	}

	// RetentionDuration must never overflow int64 or return negative values.
	if got := RetentionDuration(-5); got != 0 {
		t.Fatalf("RetentionDuration(-5) = %v, want 0", got)
	}
	if got := RetentionDuration(0); got != 0 {
		t.Fatalf("RetentionDuration(0) = %v, want 0", got)
	}
	if got := RetentionDuration(30); got != 30*24*time.Hour {
		t.Fatalf("RetentionDuration(30) = %v, want %v", got, 30*24*time.Hour)
	}
	wantMax := time.Duration(MaxRetentionDays) * 24 * time.Hour
	if got := RetentionDuration(MaxRetentionDays); got != wantMax {
		t.Fatalf("RetentionDuration(%d) = %v, want %v", MaxRetentionDays, got, wantMax)
	}
	for _, huge := range []int{MaxRetentionDays + 1, 106752, math.MaxInt32} {
		if got := RetentionDuration(huge); got != wantMax || got <= 0 {
			t.Fatalf("RetentionDuration(%d) = %v, want %v", huge, got, wantMax)
		}
	}

	// Store.UpdateMetricRetention and Store.SetMetricRetention enforce bounds without mutating stored value.
	ctx := context.Background()
	store := newMemStore(t)
	const name = "fi16.metric"
	if err := store.CreateMetric(ctx, Definition{Name: name, Type: TypeGauge, RetentionDays: 7}); err != nil {
		t.Fatalf("CreateMetric failed: %v", err)
	}
	for _, bad := range []int{-1, MaxRetentionDays + 1, 106752, math.MaxInt32} {
		if _, err := store.UpdateMetricRetention(ctx, name, bad); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("UpdateMetricRetention(%d) = %v, want ErrInvalidArgument", bad, err)
		}
		if _, err := store.SetMetricRetention(ctx, name, bad); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("SetMetricRetention(%d) = %v, want ErrInvalidArgument", bad, err)
		}
	}
	got, err := store.GetMetric(ctx, name)
	if err != nil {
		t.Fatalf("GetMetric failed: %v", err)
	}
	if got.RetentionDays != 7 {
		t.Fatalf("stored retention = %d, want unchanged 7", got.RetentionDays)
	}
	if _, err := store.UpdateMetricRetention(ctx, name, MaxRetentionDays); err != nil {
		t.Fatalf("UpdateMetricRetention(%d) failed: %v", MaxRetentionDays, err)
	}
	got, err = store.GetMetric(ctx, name)
	if err != nil {
		t.Fatalf("GetMetric failed: %v", err)
	}
	if got.RetentionDays != MaxRetentionDays {
		t.Fatalf("stored retention = %d, want %d", got.RetentionDays, MaxRetentionDays)
	}
	if _, err := store.SetMetricRetention(ctx, name, 0); err != nil {
		t.Fatalf("SetMetricRetention(0) failed: %v", err)
	}
}
