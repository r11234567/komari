package billing

import (
	"testing"
	"time"

	"github.com/komari-monitor/komari/database/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFI19BillingCycleBoundsAndOverflowGuards(t *testing.T) {
	existing := models.Client{UUID: "c1", Price: 10, BillingCycle: 30, Currency: "USD"}

	// Accepted values: -1 (one-time), 0, 30, MaxBillingCycleDays.
	for _, cycle := range []int{-1, 0, 30, MaxBillingCycleDays} {
		next, _, err := clientAfterBillingUpdate(existing, map[string]any{"billing_cycle": cycle})
		require.NoError(t, err, "cycle=%d should be allowed", cycle)
		assert.Equal(t, cycle, next.BillingCycle)
	}

	// Rejected values: exceeding MaxBillingCycleDays, including int64 overflow boundary and float64(math.MaxInt) rounding.
	for _, bad := range []any{MaxBillingCycleDays + 1, 106752, 200000, float64(9223372036854775808)} {
		_, _, err := clientAfterBillingUpdate(existing, map[string]any{"billing_cycle": bad})
		require.Error(t, err, "cycle=%v must be rejected", bad)
	}

	// accrualEntryForInterval returns an explicit range error instead of overflowing into "invalid ratio".
	start := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	end := start.Add(24 * time.Hour)
	version := models.BillingPriceVersion{
		ID:               42,
		Client:           "c1",
		ClientName:       "Node",
		PriceMicros:      10_000_000,
		Currency:         "USD",
		CurrencyValid:    true,
		BillingCycleDays: 200000,
		EffectiveFrom:    start.Add(-time.Hour),
	}
	_, _, err := accrualEntryForInterval(nil, version, start, end)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "out of range")
	assert.NotContains(t, err.Error(), "invalid ratio")

	// remainingValue skips oversized legacy rows without overflowing.
	expiry := end.Add(10 * 24 * time.Hour)
	version.ExpiredAt = &expiry
	val, days := remainingValue(version, "USD", nil, start)
	assert.Nil(t, val)
	assert.Nil(t, days)
}
