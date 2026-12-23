package jsonrpc

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/database/trafficledger"
	"github.com/komari-monitor/komari/pkg/metric"
	dashboardapp "github.com/komari-monitor/komari/web/dashboard"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func TestDashboardTrafficFailuresAreIndependent(t *testing.T) {
	for _, fail := range []string{"trend", "today", "none"} {
		t.Run(fail, func(t *testing.T) {
			db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "meta.db")+"?_journal_mode=WAL&_txlock=immediate"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
			require.NoError(t, err)
			pool, err := db.DB()
			require.NoError(t, err)
			defer pool.Close()
			require.NoError(t, db.AutoMigrate(&models.Client{}, &models.TrafficDailyLedger{}, &models.TrafficCalibrationAdjustment{}, &models.TrafficCycleFirstDay{}))
			require.NoError(t, db.AutoMigrate(trafficledger.TelemetryModels()...))
			now := time.Date(2026, 11, 11, 5, 25, 0, 0, time.UTC)
			today := trafficledger.BeijingDay(now)
			client := models.Client{UUID: "node", Token: "fixture", TrafficLimit: 1000, TrafficLimitType: "sum"}
			require.NoError(t, db.Create(&client).Error)
			for i, at := range []time.Time{today.Add(-time.Minute), today.Add(time.Minute)} {
				require.NoError(t, trafficledger.ApplyTelemetry(t.Context(), db, metric.TelemetryTrafficEvent{StoreID: "isolation", Source: client.UUID, IngestID: int64(i + 1), Observed: at, Received: at, Traffic: metric.TelemetryTraffic{HasDelta: true, DeltaUp: int64(i+1) * 10, DeltaDown: int64(i+1) * 20}}))
			}
			require.NoError(t, db.Create(&models.TrafficCalibrationAdjustment{Client: "node", Cycle: "2026-11-01T00:00:00Z", Day: today.AddDate(0, 0, -1).Format(time.DateOnly), UpDelta: -1, DownDelta: -2, CalibrationID: "fixture-adjustment", CreatedAt: now}).Error)
			if fail == "today" {
				require.NoError(t, db.Callback().Query().After("gorm:query").Register("fail-today", func(tx *gorm.DB) {
					if tx.Statement.Table == "traffic_daily_ledgers" && strings.Contains(tx.Statement.SQL.String(), "day = ") {
						tx.AddError(errors.New("injected today's query failure"))
					}
				}))
			}
			load := func(context.Context, []string, time.Time, time.Duration, time.Duration) (*dashboardapp.TrafficTrendResult, error) {
				if fail == "trend" {
					return nil, errors.New("injected trend failure")
				}
				return &dashboardapp.TrafficTrendResult{Coverage: "complete", Buckets: []dashboardapp.TrafficTrendBucket{{Start: today, Up: 20, Down: 40}}}, nil
			}
			result, err := loadDashboardTrafficFrom(t.Context(), db, []models.Client{client}, now, 5, true, load)
			require.NoError(t, err)
			require.Empty(t, result.Error)
			require.Len(t, result.Daily, 30)
			yesterday := result.Daily[len(result.Daily)-2]
			require.Equal(t, int64(9), yesterday.Up)
			require.Equal(t, int64(18), yesterday.Down)
			require.Equal(t, int64(27), yesterday.Billable)
			daily, dailyErr := loadDashboardTrafficTodayFrom(t.Context(), db, []models.Client{client}, now, true)
			if fail == "today" {
				require.Error(t, dailyErr)
			} else {
				require.NoError(t, dailyErr)
				require.Equal(t, result.TodayBillable, daily.FleetBillable)
				require.Equal(t, today.Format(time.DateOnly), daily.Day)
				node, ok := daily.Node(client.UUID)
				require.True(t, ok)
				require.Equal(t, trafficledger.Usage{Up: 20, Down: 40}, node.Raw)
				require.True(t, node.AccountingThrough.Equal(today.Add(time.Minute)))
			}
			if fail == "trend" {
				require.NotEmpty(t, result.TrendError)
				require.Empty(t, result.TodayError)
				require.Equal(t, int64(60), result.TodayBillable)
				require.Len(t, result.Ranking, 1)
			}
			if fail == "today" {
				require.NotEmpty(t, result.TodayError)
				require.NotEmpty(t, result.RankingError)
				require.Nil(t, result.Ranking)
				require.NotNil(t, result.Daily[29].Available)
				require.False(t, *result.Daily[29].Available)
				require.Empty(t, result.TrendError)
				require.Len(t, result.Hourly, 1)
			}
			if fail == "none" {
				require.Empty(t, result.TodayError)
				require.Empty(t, result.TrendError)
				require.NotNil(t, result.AccountingThrough)
				require.Equal(t, int64(60), result.TodayBillable)
			}
		})
	}
}

func TestDashboardBillingTodayUsesPerNodeRulesAndCalibration(t *testing.T) {
	now := time.Date(2026, 11, 27, 16, 1, 0, 0, time.UTC)
	nodes := []models.Client{
		{UUID: "max", TrafficLimit: 1000, TrafficLimitType: "max"},
		{UUID: "min", TrafficLimit: 1000, TrafficLimitType: "min"},
		{UUID: "up", TrafficLimit: 1000, TrafficLimitType: "up"},
		{UUID: "unlimited", Price: 1, TrafficLimitType: "max"},
		{UUID: "no-rule", Price: 1, TrafficLimit: 1000},
		{UUID: "invalid-rule", Price: 1, TrafficLimit: 1000, TrafficLimitType: "legacy"},
	}
	usage := map[string]trafficledger.Usage{
		"max": {Up: 100, Down: 90}, "min": {Up: 5, Down: 200},
		"up": {Up: 30, Down: 300}, "unlimited": {Up: 9_000, Down: 9_000},
		"no-rule": {Up: 100, Down: 200}, "invalid-rule": {Up: 100, Down: 200},
	}
	adjustments := map[string]trafficledger.SignedUsage{"max\x002026-11-28": {Down: 50}, "up\x002026-11-27": {Up: 60}}
	daily := summarizeDashboardTrafficToday(nodes, usage, adjustments, "2026-11-28")
	summary := summarizeDashboardTraffic(nodes, nil, usage, nil, adjustments, now, 5)
	require.Equal(t, int64(175), daily.FleetBillable)
	require.Equal(t, int64(9335), summary.TodayUp)
	require.Equal(t, int64(10040), summary.TodayDown)
	require.Equal(t, daily.FleetBillable, summary.TodayBillable)
	require.Equal(t, daily.FleetBillable, summary.Daily[len(summary.Daily)-1].Billable)
	maxNode, _ := daily.Node("max")
	require.Equal(t, int64(140), maxNode.Billable)
	require.Equal(t, trafficledger.Usage{Up: 100, Down: 90}, maxNode.Raw)
	for _, id := range []string{"unlimited", "no-rule", "invalid-rule"} {
		node, found := daily.Node(id)
		require.True(t, found)
		require.False(t, node.Included)
		require.Zero(t, node.Billable)
		require.Equal(t, usage[id], node.Raw)
	}
	require.Len(t, summary.Ranking, 3)
	_, found := daily.Node("absent")
	require.False(t, found)
}

func TestDashboardTrafficTodayAllowsUnreportedNodes(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "empty.db")+"?_journal_mode=WAL&_txlock=immediate"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	require.NoError(t, err)
	pool, err := db.DB()
	require.NoError(t, err)
	defer pool.Close()
	require.NoError(t, db.AutoMigrate(&models.Client{}, &models.TrafficDailyLedger{}, &models.TrafficCalibrationAdjustment{}, &models.TrafficCycleFirstDay{}))
	require.NoError(t, db.AutoMigrate(trafficledger.TelemetryModels()...))

	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	today := trafficledger.BeijingDay(now)
	unreported := models.Client{UUID: "fresh-node", Token: "fixture-fresh", TrafficLimit: 1000, TrafficLimitType: "sum"}
	require.NoError(t, db.Create(&unreported).Error)

	// Fresh DB with an enrolled node that has no TelemetryTrafficState yet must
	// return a normal empty state instead of failing with an error (HTTP 503).
	daily, err := loadDashboardTrafficTodayFrom(t.Context(), db, []models.Client{unreported}, now, true)
	require.NoError(t, err)
	require.Equal(t, int64(0), daily.FleetBillable)
	require.Nil(t, daily.AccountingThrough)
	freshNode, ok := daily.Node(unreported.UUID)
	require.True(t, ok)
	require.True(t, freshNode.AccountingThrough.IsZero())
	require.Equal(t, trafficledger.Usage{}, freshNode.Raw)

	loadTrend := func(context.Context, []string, time.Time, time.Duration, time.Duration) (*dashboardapp.TrafficTrendResult, error) {
		return &dashboardapp.TrafficTrendResult{Coverage: "complete"}, nil
	}
	summary, err := loadDashboardTrafficFrom(t.Context(), db, []models.Client{unreported}, now, 5, true, loadTrend)
	require.NoError(t, err)
	require.Empty(t, summary.TodayError)

	// Mixed fleet: one reported node + one unreported node.
	reported := models.Client{UUID: "reported-node", Token: "fixture-reported", TrafficLimit: 1000, TrafficLimitType: "sum"}
	require.NoError(t, db.Create(&reported).Error)
	observedAt := today.Add(5 * time.Minute)
	require.NoError(t, trafficledger.ApplyTelemetry(t.Context(), db, metric.TelemetryTrafficEvent{
		StoreID: "mixed", Source: reported.UUID, IngestID: 1, Observed: observedAt, Received: observedAt,
		Traffic: metric.TelemetryTraffic{HasDelta: true, DeltaUp: 100, DeltaDown: 200},
	}))

	mixed, err := loadDashboardTrafficTodayFrom(t.Context(), db, []models.Client{unreported, reported}, now, true)
	require.NoError(t, err)
	require.Equal(t, int64(300), mixed.FleetBillable)
	require.NotNil(t, mixed.AccountingThrough)
	require.True(t, mixed.AccountingThrough.Equal(observedAt))

	repState, ok := mixed.Node(reported.UUID)
	require.True(t, ok)
	require.Equal(t, int64(300), repState.Billable)
	require.Equal(t, trafficledger.Usage{Up: 100, Down: 200}, repState.Raw)
	require.True(t, repState.AccountingThrough.Equal(observedAt))

	unrepState, ok := mixed.Node(unreported.UUID)
	require.True(t, ok)
	require.Equal(t, int64(0), unrepState.Billable)
	require.Equal(t, trafficledger.Usage{}, unrepState.Raw)
	require.True(t, unrepState.AccountingThrough.IsZero())
}
