package notifier

import (
	"errors"
	"testing"
	"time"

	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/pkg/metric"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestPingLatencyFixedThresholdsCoverageAndCooldown(t *testing.T) {
	now := time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC)
	rule := models.PingLatencyNotification{
		Task: models.PingTask{Interval: 30},
		PingLatencyConfig: models.PingLatencyConfig{
			Enable: true, Mode: models.PingLatencyFixed, WindowSeconds: 300, MinimumSamples: 3,
			CooldownSeconds: 1800, FixedBaselineMS: 50, LowerMS: 40, UpperMS: 60,
		},
		PingLatencyState: models.NewPingLatencyState(),
	}
	evaluate := func(at time.Time, average float64, samples int64, first, last time.Duration) pingLatencyEvent {
		stats := metric.PingAlertWindow{Successful: samples, Average: average, First: at.Add(-first), Last: at.Add(-last)}
		next, event := evaluatePingLatency(rule, stats, at.Add(-5*time.Minute), at)
		rule.PingLatencyState = next
		if event != "" {
			rule.LastNotified = &at
		}
		return event
	}
	require.Empty(t, evaluate(now, 0, 10, 280*time.Second, time.Second))
	require.Empty(t, evaluate(now, 100, 2, 280*time.Second, time.Second))
	require.Equal(t, latencyHigh, evaluate(now, 59.996, 3, 280*time.Second, time.Second))
	require.Empty(t, evaluate(now.Add(time.Minute), 70, 10, 280*time.Second, time.Second))
	require.Equal(t, latencyStillHigh, evaluate(now.Add(30*time.Minute), 70, 10, 280*time.Second, time.Second))
	require.Equal(t, latencyFlipLow, evaluate(now.Add(31*time.Minute), 40, 10, 280*time.Second, time.Second))
	require.Empty(t, evaluate(now.Add(32*time.Minute), 50, 7, 280*time.Second, time.Second))
	require.Empty(t, evaluate(now.Add(33*time.Minute), 50, 8, 200*time.Second, time.Second))
	require.Empty(t, evaluate(now.Add(34*time.Minute), 50, 8, 280*time.Second, 61*time.Second))
	require.Equal(t, latencyRecovered, evaluate(now.Add(35*time.Minute), 50, 8, 280*time.Second, time.Second))
	require.Equal(t, models.PingLatencyNormal, rule.AlertState)
}

func TestPingLatencyAdaptiveFreezeHoldAndResume(t *testing.T) {
	now := time.Date(2026, 7, 1, 0, 0, 0, 0, time.UTC)
	baseline := 50.0
	rule := models.PingLatencyNotification{
		Task: models.PingTask{Interval: 30},
		PingLatencyConfig: models.PingLatencyConfig{
			Enable: true, Mode: models.PingLatencyAdaptive, WindowSeconds: 300, MinimumSamples: 3,
			CooldownSeconds: 1800, LowerDeviationPercent: 20, UpperDeviationPercent: 20,
		},
		PingLatencyState: models.NewPingLatencyState(),
	}
	evaluate := func(at time.Time, average, min, max float64) pingLatencyEvent {
		start := at.Add(-5 * time.Minute)
		stats := metric.PingAlertWindow{Successful: 8, Average: average, Min: min, Max: max, First: start, Last: at}
		next, event := evaluatePingLatency(rule, stats, start, at)
		rule.PingLatencyState = next
		if event != "" {
			rule.LastNotified = &at
		}
		return event
	}
	require.Empty(t, evaluate(now, 100, 100, 100))
	rule.BaselineMS, rule.BaselineStatus = &baseline, models.PingBaselineReady
	require.Equal(t, latencyHigh, evaluate(now, 60, 50, 80))
	require.Equal(t, models.PingBaselineFrozen, rule.BaselineStatus)
	require.Equal(t, latencyRecovered, evaluate(now.Add(time.Minute), 52, 42, 70))
	require.Equal(t, models.PingBaselineHold, rule.BaselineStatus)
	require.Empty(t, evaluate(now.Add(5*time.Minute), 52, 45, 54))
	require.Equal(t, 50.0, *rule.BaselineMS)
	require.Empty(t, evaluate(now.Add(6*time.Minute), 52, 45, 60))
	require.Equal(t, models.PingBaselineHold, rule.BaselineStatus)
	require.Empty(t, evaluate(now.Add(7*time.Minute), 52, 45, 54))
	require.Equal(t, models.PingBaselineReady, rule.BaselineStatus)
	require.Equal(t, 50.2, *rule.BaselineMS)
	require.Empty(t, evaluate(now.Add(8*time.Minute), 55, 50, 55))
	require.Equal(t, 50.2, *rule.BaselineMS)
}

func TestPingLatencyDeliveryRetryAndRevision(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	sqlDB.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = sqlDB.Close() })
	require.NoError(t, db.AutoMigrate(&models.PingLatencyNotification{}))
	rule := models.PingLatencyNotification{
		Client: "node", TaskID: 1, Revision: 1,
		PingLatencyConfig: models.PingLatencyConfig{Enable: true, Mode: models.PingLatencyFixed},
		PingLatencyState:  models.NewPingLatencyState(),
	}
	require.NoError(t, db.Create(&rule).Error)
	now := time.Now().UTC()
	sends := 0
	var sendErr error
	send := func(_ models.PingLatencyNotification, _ models.PingLatencyState, _ pingLatencyEvent, _ time.Time) error {
		sends++
		return sendErr
	}
	read := func() models.PingLatencyState {
		var row models.PingLatencyNotification
		require.NoError(t, db.Take(&row, rule.ID).Error)
		return row.PingLatencyState
	}

	active := rule.PingLatencyState
	active.AlertState = models.PingLatencyHigh
	sendErr = errors.New("sender unavailable")
	require.ErrorIs(t, applyPingLatencyDecision(db, rule, rule.PingLatencyState, active, latencyHigh, now, send), sendErr)
	require.Equal(t, models.PingLatencyHigh, read().AlertState)
	require.Nil(t, read().LastNotified)

	sendErr = nil
	require.NoError(t, applyPingLatencyDecision(db, rule, read(), active, latencyHigh, now, send))
	require.True(t, read().LastNotified.Equal(now))
	recovered := active
	recovered.AlertState, recovered.LastRecovered = models.PingLatencyNormal, &now
	sendErr = errors.New("sender unavailable during recovery")
	require.ErrorIs(t, applyPingLatencyDecision(db, rule, read(), recovered, latencyRecovered, now, send), sendErr)
	require.Equal(t, models.PingLatencyHigh, read().AlertState)
	require.Nil(t, read().LastRecovered)

	require.NoError(t, db.Model(&rule).UpdateColumn("revision", 2).Error)
	rule.Revision = 1
	require.NoError(t, applyPingLatencyDecision(db, rule, read(), recovered, latencyRecovered, now, send))
	require.Equal(t, 3, sends)
	require.Equal(t, models.PingLatencyHigh, read().AlertState)
}
