package trafficledger

import (
	"context"
	"testing"
	"time"

	"github.com/komari-monitor/komari/pkg/metric"
	"github.com/stretchr/testify/require"
)

func TestTelemetryPublicSeriesAlignedHourlyAndMinuteBuckets(t *testing.T) {
	db := openLedgerTestDB(t, "telemetry-public-series")
	require.NoError(t, db.AutoMigrate(TelemetryModels()...))
	ctx := context.Background()

	// Align with Asia/Shanghai midnight (16:00 UTC) as queried by Emerald Insights.
	start := time.Date(2026, 12, 1, 16, 0, 0, 0, time.UTC)
	events := []struct {
		at   time.Time
		up   int64
		down int64
	}{
		{start.Add(15 * time.Minute), 100, 200},
		{start.Add(45 * time.Minute), 50, 75},
		{start.Add(2*time.Hour + 10*time.Minute), 300, 400},
		// Falls in an incomplete hour after end (end = start + 3h + 20m) and must be excluded.
		{start.Add(3*time.Hour + 5*time.Minute), 999, 999},
	}
	var totalUp, totalDown int64
	for i, ev := range events {
		totalUp += ev.up
		totalDown += ev.down
		require.NoError(t, ApplyTelemetry(ctx, db, metric.TelemetryTrafficEvent{
			StoreID:  "public-series",
			Source:   "client-a",
			IngestID: int64(i + 1),
			Observed: ev.at,
			Received: ev.at,
			Traffic:  metric.TelemetryTraffic{TotalUp: totalUp, TotalDown: totalDown, HasDelta: true, DeltaUp: ev.up, DeltaDown: ev.down},
		}))
	}

	end := start.Add(3*time.Hour + 20*time.Minute)
	series, interval, err := telemetryPublicSeries(ctx, db, []string{"client-a", "node-missing"}, start, end, time.Hour)
	require.NoError(t, err)
	require.Equal(t, time.Hour, interval)
	require.Empty(t, series["node-missing"])
	require.Len(t, series["client-a"], 2)
	require.Equal(t, start, series["client-a"][0].Hour)
	require.Equal(t, Usage{Up: 150, Down: 275}, series["client-a"][0].Usage)
	require.Equal(t, start.Add(2*time.Hour), series["client-a"][1].Hour)
	require.Equal(t, Usage{Up: 300, Down: 400}, series["client-a"][1].Usage)

	// Sub-hour intervals use minute buckets when covered by minute retention (3h20m yields 6 complete 30m buckets, 3 non-empty).
	minuteSeries, minuteInterval, err := telemetryPublicSeries(ctx, db, []string{"client-a"}, start, end, 30*time.Minute)
	require.NoError(t, err)
	require.Equal(t, 30*time.Minute, minuteInterval)
	require.Len(t, minuteSeries["client-a"], 3)
	require.Equal(t, Usage{Up: 100, Down: 200}, minuteSeries["client-a"][0].Usage)
	require.Equal(t, Usage{Up: 50, Down: 75}, minuteSeries["client-a"][1].Usage)
	require.Equal(t, Usage{Up: 300, Down: 400}, minuteSeries["client-a"][2].Usage)

	// Multi-day query older than retention still returns available slices without coverage error.
	sevenDayStart := start.Add(-7 * 24 * time.Hour)
	multiDay, multiInterval, err := telemetryPublicSeries(ctx, db, []string{"client-a"}, sevenDayStart, end, time.Hour)
	require.NoError(t, err)
	require.Equal(t, time.Hour, multiInterval)
	require.Len(t, multiDay["client-a"], 2)
}
