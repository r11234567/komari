package trafficledger

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/komari-monitor/komari/database/metricstore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/pkg/config"
	"github.com/komari-monitor/komari/pkg/metric"
	v1 "github.com/komari-monitor/komari/protocol/v1"
	"github.com/stretchr/testify/require"
)

func TestTelemetryOfflineLedgerAndFirstOnlineDelta(t *testing.T) {
	db := openLedgerTestDB(t, "telemetry-offline-ledger")
	require.NoError(t, db.AutoMigrate(TelemetryModels()...))
	config.SetDb(db)
	dir := t.TempDir()
	ctx := context.Background()
	archive := filepath.Join(dir, "archive")
	require.NoError(t, config.Set("metric_archive_directory", archive))
	s, err := metric.Open(ctx, metric.SQLite(filepath.Join(dir, "metrics.db"), metric.WithRetiredLegacyStorage(), metric.WithSQLiteProfile(metric.SQLiteProfileDurable)))
	require.NoError(t, err)
	defer s.Close()
	require.NoError(t, metricstore.EnsureBuiltinMetricDefinitions(ctx, s))
	restore := metricstore.SwapStoreForTest(s)
	defer restore()
	now := time.Now().UTC()
	today := BeijingDay(now)
	at := maxTimeLedger(today, now.Add(-20*time.Minute))
	var points []metric.Point
	for i, counters := range [][2]float64{{100, 200}, {130, 250}} {
		when := at.Add(time.Duration(i) * time.Second)
		for name, value := range map[string]float64{metricstore.MetricNetTotalUp: counters[0], metricstore.MetricNetTotalDown: counters[1], metricstore.MetricTrafficUp: float64(i * 30), metricstore.MetricTrafficDown: float64(i * 50)} {
			points = append(points, metric.Point{MetricName: name, EntityID: "client-a", Timestamp: when, Value: value})
		}
	}
	require.NoError(t, s.WriteBatch(ctx, points))
	want, err := MetricUsage(ctx, "client-a", today, now)
	require.NoError(t, err)
	require.NoError(t, MigrateTelemetryLedger(ctx, db, now))
	// A second invocation replaces, rather than increments, offline rows.
	require.NoError(t, MigrateTelemetryLedger(ctx, db, now))
	require.NoError(t, s.MigrateLegacy(ctx, metric.TelemetryConfig{ArchiveDirectory: archive}, nil))
	require.NoError(t, s.EnableTelemetry(ctx, metric.TelemetryConfig{ArchiveDirectory: archive}))
	prior := telemetryMetadata.Load()
	ConfigureTelemetry(db)
	defer telemetryMetadata.Store(prior)
	got, err := MetricUsage(ctx, "client-a", today, now)
	require.NoError(t, err)
	require.Equal(t, want, got)
	report := v1.Report{UUID: "client-a", UpdatedAt: now.Add(time.Second)}
	report.Network.TotalUp = 137
	report.Network.TotalDown = 261
	_, err = metricstore.WriteReport(metricstore.WithReportIdentity(ctx, "online/1"), report)
	require.NoError(t, err)
	// Delivery is background-owned. Reads must not secretly consume the outbox.
	n, err := metricstore.DeliverTelemetryTraffic(ctx, 128, ConsumeTelemetry)
	require.NoError(t, err)
	require.Equal(t, 1, n)
	got, err = MetricUsage(ctx, "client-a", today, report.UpdatedAt)
	require.NoError(t, err)
	require.Equal(t, Usage{Up: want.Up + 7, Down: want.Down + 11}, got)
	rollbackPath := filepath.Join(dir, "rollback.db")
	require.NoError(t, s.Telemetry().RollbackLegacy(ctx, rollbackPath, nil))
	legacy, err := metric.Open(ctx, metric.SQLite(rollbackPath, metric.WithRetiredLegacyStorage()))
	require.NoError(t, err)
	useTelemetry := metricstore.SwapStoreForTest(legacy)
	rolledBack, rollbackErr := MetricUsage(ctx, "client-a", today, report.UpdatedAt)
	useTelemetry()
	legacy.Close()
	require.NoError(t, rollbackErr)
	require.Equal(t, got, rolledBack, "rollback changed traffic accounting")
	// Raw ownership can disappear without changing the business result.
	_, err = s.Telemetry().EraseSeries(ctx, metric.Query{EntityID: "client-a"})
	require.NoError(t, err)
	again, err := MetricUsage(ctx, "client-a", today, report.UpdatedAt)
	require.NoError(t, err)
	require.Equal(t, got, again)
}

type upstreamTrafficFixture struct {
	buckets  map[string][]metric.UpstreamByteRollup
	baseline time.Time
}

func TestOfflineLegacyDeltasRemainQueryableWithoutCounters(t *testing.T) {
	ctx := context.Background()
	db := openLedgerTestDB(t, "legacy-deltas-no-counters")
	require.NoError(t, db.AutoMigrate(TelemetryModels()...))
	config.SetDb(db)
	s, err := metric.Open(ctx, metric.SQLite(filepath.Join(t.TempDir(), "metrics.db"), metric.WithRetiredLegacyStorage()))
	require.NoError(t, err)
	defer s.Close()
	restore := metricstore.SwapStoreForTest(s)
	defer restore()
	require.NoError(t, metricstore.EnsureBuiltinMetricDefinitions(ctx, s))
	now := time.Now().UTC().Truncate(time.Minute)
	at := now.Add(-time.Minute + time.Second)
	require.NoError(t, s.WriteBatch(ctx, []metric.Point{
		{MetricName: metricstore.MetricTrafficUp, EntityID: "client-a", Timestamp: at, Value: 73},
		{MetricName: metricstore.MetricTrafficDown, EntityID: "client-a", Timestamp: at, Value: 91},
	}))
	require.NoError(t, MigrateTelemetryLedger(ctx, db, now))
	var state models.TelemetryTrafficState
	require.NoError(t, db.Where("client = ?", "client-a").Take(&state).Error)
	require.True(t, state.BaselinePending)
	start := at.Truncate(time.Hour)
	totals, _, err := TelemetryUsageBatch(ctx, db, []string{"client-a"}, start, now, time.Hour)
	require.NoError(t, err)
	require.Equal(t, Usage{Up: 73, Down: 91}, totals["client-a"])
}

func (f upstreamTrafficFixture) ByteRollups(_ context.Context, name, _ string, day time.Time) ([]metric.UpstreamByteRollup, error) {
	var buckets []metric.UpstreamByteRollup
	for _, bucket := range f.buckets[name] {
		if bucket.First.Truncate(24 * time.Hour).Equal(day) {
			buckets = append(buckets, bucket)
		}
	}
	return buckets, nil
}

func (f upstreamTrafficFixture) LastCounter(_ context.Context, name, _ string, _ time.Time) (int64, time.Time, bool, error) {
	if f.baseline.IsZero() {
		return 0, time.Time{}, false, nil
	}
	if name == metricstore.MetricNetTotalUp {
		return 10000, f.baseline, true, nil
	}
	return 20000, f.baseline, true, nil
}

func TestOfflineUpstreamRollupsKeepDailyTotalAndExposeHourlyGaps(t *testing.T) {
	for _, withBaseline := range []bool{false, true} {
		t.Run(fmt.Sprint(withBaseline), func(t *testing.T) {
			ctx := context.Background()
			db := openLedgerTestDB(t, fmt.Sprintf("upstream-rollups-%v", withBaseline))
			require.NoError(t, db.AutoMigrate(TelemetryModels()...))
			day := time.Date(2026, 11, 29, 0, 0, 0, 0, time.UTC)
			now := day.Add(14*time.Hour + 5*time.Minute)
			observed := day.Add(13*time.Hour + 2*time.Minute + 19*time.Second)
			beijingMidnight := BeijingDay(now)
			crossing := metric.UpstreamByteRollup{First: beijingMidnight.Add(-15 * time.Minute), Last: beijingMidnight.Add(15 * time.Minute), Bytes: 1234}
			wide := metric.UpstreamByteRollup{First: day.Add(time.Hour), Last: day.Add(4 * time.Hour), Bytes: 900}
			narrow := metric.UpstreamByteRollup{First: observed.Add(-10 * time.Second), Last: observed, Bytes: 70}
			f := upstreamTrafficFixture{buckets: map[string][]metric.UpstreamByteRollup{
				metricstore.MetricTrafficUp: {crossing, wide, narrow}, metricstore.MetricTrafficDown: {crossing, wide, narrow},
			}}
			if withBaseline {
				f.baseline = observed
			}
			source := upstreamTrafficSource(f)
			var seeded int
			source.seed = func(_ context.Context, client string, at time.Time, up, down int64) error {
				require.Equal(t, "client-a", client)
				require.Equal(t, observed, at)
				require.Equal(t, int64(10000), up)
				require.Equal(t, int64(20000), down)
				seeded++
				return nil
			}
			require.NoError(t, db.Create(&models.TrafficDailyLedger{Client: "client-a", Day: dayKey(now), UpBytes: 1500}).Error)
			for i := 0; i < 2; i++ {
				require.NoError(t, migrateTelemetryLedger(ctx, db, now, source))
			}
			if withBaseline {
				require.Equal(t, 2, seeded)
			} else {
				require.Zero(t, seeded)
			}
			var stored models.TrafficDailyLedger
			require.NoError(t, db.Where("client = ? AND day = ?", "client-a", dayKey(now)).Take(&stored).Error)
			require.Equal(t, Usage{Up: 1500, Down: 970}, Usage{Up: stored.UpBytes, Down: stored.DownBytes})
			var gaps []models.TelemetryTrafficGap
			require.NoError(t, db.Where("client = ?", "client-a").Order("end").Find(&gaps).Error)
			require.Len(t, gaps, 2)
			require.Equal(t, int64(1234), gaps[0].UpBytes)
			require.Equal(t, int64(900), gaps[1].UpBytes)
			_, _, err := TelemetryUsageBatch(ctx, db, []string{"client-a"}, day, now, time.Hour)
			require.ErrorIs(t, err, metric.ErrTelemetryCoverage)
			start := observed.Truncate(time.Hour)
			totals, _, err := TelemetryUsageBatch(ctx, db, []string{"client-a"}, start, now, time.Hour)
			require.NoError(t, err)
			require.Equal(t, Usage{Up: 70, Down: 70}, totals["client-a"])
			at := now.Add(time.Second)
			event := metric.TelemetryTrafficEvent{StoreID: "test", IngestID: 1, Source: "client-a", Observed: at, Received: at,
				Traffic: metric.TelemetryTraffic{TotalUp: 10007, TotalDown: 20011}}
			require.NoError(t, ApplyTelemetry(ctx, db, event))
			var state models.TelemetryTrafficState
			require.NoError(t, db.Where("client = ?", "client-a").Take(&state).Error)
			require.False(t, state.BaselinePending)
			want := Usage{Up: 70, Down: 70}
			if withBaseline {
				want = Usage{Up: 77, Down: 81}
			}
			totals, _, err = TelemetryUsageBatch(ctx, db, []string{"client-a"}, start, at, time.Hour)
			require.NoError(t, err)
			require.Equal(t, want, totals["client-a"])
		})
	}
}

func TestOfflineMinuteRefinementReconcilesAndKeepsPartialHistoryCoarse(t *testing.T) {
	for _, partial := range []bool{false, true} {
		t.Run(fmt.Sprint(partial), func(t *testing.T) {
			db := openLedgerTestDB(t, fmt.Sprintf("offline-minute-refinement-%v", partial))
			require.NoError(t, db.AutoMigrate(TelemetryModels()...))
			config.SetDb(db)
			ctx := context.Background()
			dir := t.TempDir()
			require.NoError(t, config.Set("metric_archive_directory", filepath.Join(dir, "archive")))
			s, err := metric.Open(ctx, metric.SQLite(filepath.Join(dir, "metrics.db"), metric.WithRetiredLegacyStorage(), metric.WithSQLiteProfile(metric.SQLiteProfileDurable)))
			require.NoError(t, err)
			defer s.Close()
			require.NoError(t, metricstore.EnsureBuiltinMetricDefinitions(ctx, s))
			restore := metricstore.SwapStoreForTest(s)
			defer restore()
			at := time.Now().UTC().Add(-time.Hour).Truncate(time.Hour)
			now := at.Add(55 * time.Minute)
			var points []metric.Point
			for i := 0; i < 3; i++ {
				when := at.Add(time.Duration(i)*20*time.Minute + time.Second)
				for name, value := range map[string]float64{metricstore.MetricNetTotalUp: float64(1000 + i*100), metricstore.MetricNetTotalDown: float64(2000 + i*200), metricstore.MetricTrafficUp: float64(min(i, 1) * 100), metricstore.MetricTrafficDown: float64(min(i, 1) * 200)} {
					if partial && i == 1 && name == metricstore.MetricTrafficUp {
						continue
					}
					points = append(points, metric.Point{MetricName: name, EntityID: "client-a", Timestamp: when, Value: value})
				}
			}
			require.NoError(t, s.WriteBatch(ctx, points))
			want, err := MetricUsage(ctx, "client-a", at, now)
			require.NoError(t, err)
			for i := 0; i < 2; i++ {
				require.NoError(t, MigrateTelemetryLedger(ctx, db, now))
			}
			var state models.TelemetryTrafficState
			require.NoError(t, db.Where("client=?", "client-a").Take(&state).Error)
			if partial {
				require.Zero(t, state.MinuteSince)
				return
			}
			require.Equal(t, at.UnixNano(), state.MinuteSince)
			totals, groups, err := TelemetryUsageBatch(ctx, db, []string{"client-a"}, at, now, 20*time.Minute)
			require.NoError(t, err)
			require.Equal(t, want, totals["client-a"])
			require.Len(t, groups["client-a"], 3)
			require.Equal(t, int64(100), groups["client-a"][1].Usage.Up)
			var day models.TrafficDailyLedger
			require.NoError(t, db.Where("client=? AND day=?", "client-a", dayKey(now)).Take(&day).Error)
			require.Equal(t, want.Up, day.UpBytes)
			require.Equal(t, want.Down, day.DownBytes)
		})
	}
}

func maxTimeLedger(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

func TestOfflineMinuteRefinementRejectsUnprovableWindowsWithoutChangingBilling(t *testing.T) {
	for _, scenario := range []string{"reset", "missing-counter", "tagged", "unsafe-integer", "mismatch", "subminute-boundary", "expired", "cancelled"} {
		t.Run(scenario, func(t *testing.T) {
			ctx := context.Background()
			db := openLedgerTestDB(t, "minute-edge-"+scenario)
			require.NoError(t, db.AutoMigrate(TelemetryModels()...))
			s, err := metric.Open(ctx, metric.SQLite(filepath.Join(t.TempDir(), "metrics.db"), metric.WithRetiredLegacyStorage(), metric.WithSQLiteProfile(metric.SQLiteProfileDurable)))
			require.NoError(t, err)
			defer s.Close()
			require.NoError(t, metricstore.EnsureBuiltinMetricDefinitions(ctx, s))
			restore := metricstore.SwapStoreForTest(s)
			defer restore()
			at := time.Now().UTC().Add(-time.Hour).Truncate(time.Hour)
			var points []metric.Point
			for i := 0; i < 2; i++ {
				// The second counter resets, but the explicitly recorded delta is
				// authoritative and is reconciled with the original hourly result.
				for name, value := range map[string]float64{metricstore.MetricNetTotalUp: float64(1000 - i*990), metricstore.MetricNetTotalDown: float64(2000 - i*1980), metricstore.MetricTrafficUp: float64(i * 10), metricstore.MetricTrafficDown: float64(i * 20)} {
					if scenario == "missing-counter" && i == 1 && name == metricstore.MetricNetTotalDown {
						continue
					}
					p := metric.Point{MetricName: name, EntityID: "node", Timestamp: at.Add(time.Duration(i)*20*time.Minute + time.Second), Value: value}
					if scenario == "tagged" {
						p.Tags = map[string]string{"iface": "unproven"}
					}
					if scenario == "unsafe-integer" && name == metricstore.MetricNetTotalUp {
						p.Value = 1 << 53
					}
					points = append(points, p)
				}
			}
			require.NoError(t, s.WriteBatch(ctx, points))
			want := Usage{Up: 10, Down: 20}
			start, end, cutoff := at, at.Add(time.Hour), at.Add(time.Hour)
			if scenario == "mismatch" {
				want.Up++
			}
			if scenario == "subminute-boundary" {
				start = start.Add(time.Second)
			}
			if scenario == "expired" {
				cutoff = cutoff.Add(72 * time.Hour)
			}
			if scenario == "cancelled" {
				cancelled, cancel := context.WithCancel(ctx)
				cancel()
				ctx = cancelled
			}
			fine, err := refineLegacyTrafficWindow(ctx, db, "node", start, end, cutoff, want)
			if scenario == "cancelled" {
				require.ErrorIs(t, err, context.Canceled)
			} else {
				require.NoError(t, err)
			}
			require.Equal(t, scenario == "reset", fine)
			var rows int64
			require.NoError(t, db.Model(&models.TelemetryTrafficMinute{}).Count(&rows).Error)
			if fine {
				require.EqualValues(t, 2, rows)
			} else {
				require.Zero(t, rows)
			}
			require.NoError(t, db.Model(&models.TrafficDailyLedger{}).Where("client=?", "node").Count(&rows).Error)
			require.Zero(t, rows, "precision refinement posted new billable usage")
		})
	}
}
