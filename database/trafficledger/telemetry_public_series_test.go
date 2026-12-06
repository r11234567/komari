package trafficledger

import (
	"context"
	"testing"
	"time"

	"github.com/komari-monitor/komari/database/models"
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
		// Falls inside the in-progress current hour/minute bucket [start+3h, end).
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
	require.Len(t, series["client-a"], 3)
	require.Equal(t, start, series["client-a"][0].Hour)
	require.Equal(t, Usage{Up: 150, Down: 275}, series["client-a"][0].Usage)
	require.Equal(t, start.Add(2*time.Hour), series["client-a"][1].Hour)
	require.Equal(t, Usage{Up: 300, Down: 400}, series["client-a"][1].Usage)
	require.Equal(t, start.Add(3*time.Hour), series["client-a"][2].Hour)
	require.Equal(t, Usage{Up: 999, Down: 999}, series["client-a"][2].Usage)

	// Short sub-hour window falling back to hourly slice must still include the active hour bucket.
	require.NoError(t, db.Model(&models.TelemetryTrafficState{}).Where("client = ?", "client-a").Update("minute_since", 0).Error)
	shortSeries, shortInterval, err := telemetryPublicSeries(ctx, db, []string{"client-a"}, start.Add(10*time.Minute), start.Add(40*time.Minute), time.Minute)
	require.NoError(t, err)
	require.Equal(t, time.Hour, shortInterval)
	require.Len(t, shortSeries["client-a"], 1)
	require.Equal(t, start, shortSeries["client-a"][0].Hour)
	require.Equal(t, Usage{Up: 150, Down: 275}, shortSeries["client-a"][0].Usage)

	// Restore minute_since to verify sub-hour minute aggregation including the current window.
	require.NoError(t, db.Model(&models.TelemetryTrafficState{}).Where("client = ?", "client-a").Update("minute_since", events[0].at.Truncate(time.Minute).UnixNano()).Error)
	minuteSeries, minuteInterval, err := telemetryPublicSeries(ctx, db, []string{"client-a"}, start, end, 30*time.Minute)
	require.NoError(t, err)
	require.Equal(t, 30*time.Minute, minuteInterval)
	require.Len(t, minuteSeries["client-a"], 4)
	require.Equal(t, Usage{Up: 100, Down: 200}, minuteSeries["client-a"][0].Usage)
	require.Equal(t, Usage{Up: 50, Down: 75}, minuteSeries["client-a"][1].Usage)
	require.Equal(t, Usage{Up: 300, Down: 400}, minuteSeries["client-a"][2].Usage)
	require.Equal(t, Usage{Up: 999, Down: 999}, minuteSeries["client-a"][3].Usage)

	// Multi-day query <= 35d still returns available slices without coverage error.
	sevenDayStart := start.Add(-7 * 24 * time.Hour)
	multiDay, multiInterval, err := telemetryPublicSeries(ctx, db, []string{"client-a"}, sevenDayStart, end, time.Hour)
	require.NoError(t, err)
	require.Equal(t, time.Hour, multiInterval)
	require.Len(t, multiDay["client-a"], 3)
}

func TestTelemetryPublicSeriesFallsBackToDailyLedgerOver35Days(t *testing.T) {
	db := openLedgerTestDB(t, "telemetry-public-series-daily")
	require.NoError(t, db.AutoMigrate(append([]any{&models.Client{}, &models.TrafficDailyLedger{}}, TelemetryModels()...)...))
	ctx := context.Background()
	require.NoError(t, db.Create(&models.Client{UUID: "client-daily", Token: "tok-daily", Name: "client-daily"}).Error)

	day1 := time.Date(2026, 9, 1, 0, 0, 0, 0, BeijingLocation)
	day2 := day1.AddDate(0, 0, 10)
	require.NoError(t, db.Create(&models.TrafficDailyLedger{
		Client:    "client-daily",
		Day:       day1.Format(time.DateOnly),
		UpBytes:   4096,
		DownBytes: 8192,
	}).Error)
	require.NoError(t, db.Create(&models.TrafficDailyLedger{
		Client:    "client-daily",
		Day:       day2.Format(time.DateOnly),
		UpBytes:   1024,
		DownBytes: 2048,
	}).Error)

	// Query spanning 90 days (> 35-day hourly retention) falls back to TrafficDailyLedger.
	start := day1.UTC()
	end := day1.AddDate(0, 0, 90).UTC()
	dailySeries, dailyInterval, err := telemetryPublicSeries(ctx, db, []string{"client-daily"}, start, end, 24*time.Hour)
	require.NoError(t, err)
	require.Equal(t, 24*time.Hour, dailyInterval)
	require.Len(t, dailySeries["client-daily"], 2)
	require.Equal(t, day1.UTC(), dailySeries["client-daily"][0].Hour)
	require.Equal(t, Usage{Up: 4096, Down: 8192}, dailySeries["client-daily"][0].Usage)
	require.Equal(t, day2.UTC(), dailySeries["client-daily"][1].Hour)
	require.Equal(t, Usage{Up: 1024, Down: 2048}, dailySeries["client-daily"][1].Usage)
}
