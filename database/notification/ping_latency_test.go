package notification

import (
	"testing"
	"time"

	"github.com/komari-monitor/komari/database/models"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func TestPingLatencyRuleBatchPreservesLearningAndPacketLoss(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	sqlDB.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = sqlDB.Close() })
	require.NoError(t, db.AutoMigrate(&models.Client{}, &models.PingTask{}, &models.PingLossNotification{}))
	task := models.PingTask{Clients: models.StringArray{"node-a"}, Type: "icmp", Target: "probe", Interval: 60}
	require.NoError(t, db.Create(&models.Client{UUID: "node-a", Token: "token-a", Name: "demo"}).Error)
	require.NoError(t, db.Create(&task).Error)
	loss := models.PingLossNotification{Client: "node-a", TaskId: task.Id, Enable: true, AlertActive: true}
	require.NoError(t, db.Create(&loss).Error)
	require.NoError(t, db.AutoMigrate(&models.PingLatencyNotification{}))
	rule := PingLatencyRule{Client: "node-a", TaskID: task.Id, PingLatencyConfig: models.PingLatencyConfig{
		Enable: true, Mode: models.PingLatencyAdaptive, WindowSeconds: 300, MinimumSamples: 3, CooldownSeconds: 1800,
		LowerDeviationPercent: 20, UpperDeviationPercent: 25, BaselineWindowSeconds: 86400, BaselineMinimumSamples: 30,
	}}
	now := time.Now().UTC().Truncate(time.Second)
	invalid := rule
	invalid.Client = "invalid"
	require.Error(t, upsertPingLatencyNotifications(db, []PingLatencyRule{rule, invalid}, now))
	var count int64
	require.NoError(t, db.Model(&models.PingLatencyNotification{}).Count(&count).Error)
	require.Zero(t, count)

	require.NoError(t, upsertPingLatencyNotifications(db, []PingLatencyRule{rule}, now))
	var got models.PingLatencyNotification
	require.NoError(t, db.Preload("ClientInfo").Preload("Task").Take(&got).Error)
	require.Equal(t, rule.PingLatencyConfig, got.PingLatencyConfig)
	require.Equal(t, task.Id, got.Task.Id)
	require.Equal(t, rule.Client, got.ClientInfo.UUID)
	require.True(t, now.Equal(got.LearnSince))
	require.Equal(t, models.PingBaselineWarming, got.BaselineStatus)
	require.NoError(t, db.Model(&got).Updates(map[string]any{
		"baseline_ms": 50, "baseline_status": models.PingBaselineFrozen, "alert_state": models.PingLatencyHigh,
	}).Error)

	require.NoError(t, upsertPingLatencyNotifications(db, []PingLatencyRule{rule}, now.Add(time.Second)))
	require.NoError(t, db.Take(&got).Error)
	require.Equal(t, uint64(1), got.Revision)
	require.Equal(t, models.PingLatencyHigh, got.AlertState)
	rule.UpperDeviationPercent = 35
	require.NoError(t, upsertPingLatencyNotifications(db, []PingLatencyRule{rule}, now.Add(time.Minute)))
	require.NoError(t, db.Take(&got).Error)
	require.Equal(t, uint64(2), got.Revision)
	require.Equal(t, models.PingLatencyNormal, got.AlertState)
	require.Equal(t, models.PingBaselineHold, got.BaselineStatus)
	require.NotNil(t, got.BaselineResumeAt)
	require.Equal(t, 50.0, *got.BaselineMS)

	rule.BaselineMinimumSamples = 60
	require.NoError(t, upsertPingLatencyNotifications(db, []PingLatencyRule{rule}, now.Add(2*time.Minute)))
	require.NoError(t, db.Take(&got).Error)
	require.Nil(t, got.BaselineMS)
	require.Equal(t, models.PingBaselineWarming, got.BaselineStatus)
	require.True(t, got.LearnSince.Equal(now.Add(2*time.Minute)))
	require.NoError(t, db.Take(&loss).Error)
	require.True(t, loss.AlertActive)
}
