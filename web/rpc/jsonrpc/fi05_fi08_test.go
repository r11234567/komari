package jsonrpc

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/metricstore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/pkg/config"
	"github.com/komari-monitor/komari/pkg/corn"
	"github.com/komari-monitor/komari/pkg/rpc"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func setupFI0508TestDB(t *testing.T) *gorm.DB {
	t.Helper()
	dsn := fmt.Sprintf("file:fi0508-%d?mode=memory&cache=shared", time.Now().UnixNano())
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(
		&config.ConfigItem{},
		&models.Client{},
		&models.LoadNotification{},
		&models.PingLossNotification{},
		&models.PingLatencyNotification{},
		&models.Log{},
	))
	sqlDB, err := db.DB()
	require.NoError(t, err)
	restore := dbcore.SetDBInstanceForTest(db)
	config.SetDb(db)
	t.Cleanup(func() {
		corn.StopAll()
		restore()
		if prev := dbcore.GetDBInstance(); prev != nil {
			config.SetDb(prev)
		} else {
			config.InvalidateCache()
		}
		_ = sqlDB.Close()
	})
	return db
}

func TestAdminEditSettingsAllowlistAndBounds(t *testing.T) {
	db := setupFI0508TestDB(t)

	for name, payload := range map[string]map[string]any{
		"unknown key":                     {"__bogus_injected_key__": "evil_val"},
		"rollup minute":                   {metricstore.MetricRollupMinuteRetentionMinutesKey: -999},
		"rollup five minute":              {metricstore.MetricRollupFiveMinuteRetentionMinutesKey: -5},
		"rollup hour":                     {metricstore.MetricRollupHourRetentionHoursKey: -1},
		"dashboard settings":              {config.DashboardSettingsKey: "NOT_AN_OBJECT"},
		"cloudflare tunnel token":         {config.CloudflareTunnelTokenKey: "INJECTED_CF_TOKEN"},
		"theme market sources":            {config.ThemeMarketSourcesKey: []string{"https://evil.example"}},
		"plugin market sources":           {config.PluginMarketSourcesKey: []string{"https://evil.example"}},
		"negative lead days":              {config.ExpireNotificationLeadDaysKey: -10},
		"fractional lead days":            {config.ExpireNotificationLeadDaysKey: 1.5},
		"string lead days":                {config.ExpireNotificationLeadDaysKey: "7"},
		"null lead days":                  {config.ExpireNotificationLeadDaysKey: nil},
		"negative traffic percentage":     {config.TrafficLimitPercentageKey: -50},
		"over 100 traffic percentage":     {config.TrafficLimitPercentageKey: 100.1},
		"string traffic percentage":       {config.TrafficLimitPercentageKey: "80"},
		"null traffic percentage":         {config.TrafficLimitPercentageKey: nil},
		"mixed valid and disallowed keys": {config.SitenameKey: "ShouldNotPersist", "__bogus__": 1},
	} {
		t.Run(name, func(t *testing.T) {
			_, rpcErr := adminEditSettings(context.Background(), rpc.NewRequest(1, "admin:editSettings", payload))
			require.NotNil(t, rpcErr)
			assert.Equal(t, rpc.InvalidParams, rpcErr.Code)
		})
	}

	var count int64
	require.NoError(t, db.Model(&config.ConfigItem{}).Count(&count).Error)
	assert.Zero(t, count, "rejected payloads must not persist any config rows")

	// Valid settings and boundary values succeed.
	_, rpcErr := adminEditSettings(context.Background(), rpc.NewRequest(2, "admin:editSettings", map[string]any{
		config.SitenameKey:                   "Komari Test",
		config.GeoIpEnabledKey:               true,
		config.ExpireNotificationLeadDaysKey: float64(0),
		config.TrafficLimitPercentageKey:     float64(80.5),
	}))
	require.Nil(t, rpcErr)

	days, err := config.GetAs[int](config.ExpireNotificationLeadDaysKey)
	require.NoError(t, err)
	assert.Equal(t, 0, days)

	pct, err := config.GetAs[float64](config.TrafficLimitPercentageKey)
	require.NoError(t, err)
	assert.Equal(t, 80.5, pct)
}

func TestLoadNotificationAddZeroThresholdAndClientExistence(t *testing.T) {
	db := setupFI0508TestDB(t)
	require.NoError(t, db.Create(&models.Client{UUID: "real-load-1", Token: "t1", Name: "Real 1"}).Error)

	// Missing threshold rejected.
	_, rpcErr := adminAddLoadNotification(context.Background(), rpc.NewRequest(1, "admin:addLoadNotification", map[string]any{
		"clients":  []string{"real-load-1"},
		"name":     "MissingThreshold",
		"metric":   "cpu",
		"ratio":    0.5,
		"interval": 10,
	}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.InvalidParams, rpcErr.Code)

	// Empty UUID rejected with InvalidParams (add).
	_, rpcErr = adminAddLoadNotification(context.Background(), rpc.NewRequest(2, "admin:addLoadNotification", map[string]any{
		"clients":   []string{""},
		"name":      "EmptyUUID",
		"metric":    "cpu",
		"threshold": 0,
		"ratio":     0.5,
		"interval":  10,
	}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.InvalidParams, rpcErr.Code)

	// Ghost UUID rejected with NotFound (add).
	_, rpcErr = adminAddLoadNotification(context.Background(), rpc.NewRequest(3, "admin:addLoadNotification", map[string]any{
		"clients":   []string{"ghost-load-uuid"},
		"name":      "GhostLoad",
		"metric":    "cpu",
		"threshold": 0,
		"ratio":     0.5,
		"interval":  10,
	}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.NotFound, rpcErr.Code)

	// Valid threshold=0 add succeeds.
	res, rpcErr := adminAddLoadNotification(context.Background(), rpc.NewRequest(4, "admin:addLoadNotification", map[string]any{
		"clients":   []string{"real-load-1", "real-load-1"},
		"name":      "ZeroLoad",
		"metric":    "cpu",
		"threshold": 0,
		"ratio":     0.5,
		"interval":  10,
	}))
	require.Nil(t, rpcErr)
	taskID := res.(map[string]any)["task_id"].(uint)

	var created models.LoadNotification
	require.NoError(t, db.First(&created, taskID).Error)
	assert.Equal(t, float32(0), created.Threshold)
	assert.Equal(t, models.StringArray{"real-load-1"}, created.Clients)

	// Edit with blank UUID -> InvalidParams.
	_, rpcErr = adminEditLoadNotification(context.Background(), rpc.NewRequest(5, "admin:editLoadNotification", map[string]any{
		"notifications": []map[string]any{
			{"id": taskID, "name": "ZeroLoad", "clients": []string{""}, "metric": "cpu", "threshold": 0, "ratio": 0.5, "interval": 10},
		},
	}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.InvalidParams, rpcErr.Code)

	// Edit with ghost UUID -> NotFound and preserves original row.
	_, rpcErr = adminEditLoadNotification(context.Background(), rpc.NewRequest(6, "admin:editLoadNotification", map[string]any{
		"notifications": []map[string]any{
			{"id": taskID, "name": "GhostEdited", "clients": []string{"ghost-edit-2"}, "metric": "cpu", "threshold": 0, "ratio": 0.5, "interval": 10},
		},
	}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.NotFound, rpcErr.Code)

	var unchanged models.LoadNotification
	require.NoError(t, db.First(&unchanged, taskID).Error)
	assert.Equal(t, "ZeroLoad", unchanged.Name)
	assert.Equal(t, models.StringArray{"real-load-1"}, unchanged.Clients)
}

func TestDeletePingNotificationsEmptyIDsReturnInvalidParams(t *testing.T) {
	setupFI0508TestDB(t)

	_, rpcErr := adminDeletePingLossNotifications(context.Background(), rpc.NewRequest(1, "admin:deletePingLossNotifications", map[string]any{
		"id": []uint{},
	}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.InvalidParams, rpcErr.Code)

	_, rpcErr = adminDeletePingLatencyNotifications(context.Background(), rpc.NewRequest(2, "admin:deletePingLatencyNotifications", map[string]any{
		"id": []uint{},
	}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.InvalidParams, rpcErr.Code)
}

func TestAdminOrderClientsTransactionalAndRejectsGhostUUIDs(t *testing.T) {
	db := setupFI0508TestDB(t)
	require.NoError(t, db.Create(&[]models.Client{
		{UUID: "c1", Token: "t1", Name: "C1", Weight: 1},
		{UUID: "c2", Token: "t2", Name: "C2", Weight: 2},
	}).Error)

	// Empty map -> InvalidParams.
	_, rpcErr := adminOrderClients(context.Background(), rpc.NewRequest(1, "admin:orderClients", map[string]int{}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.InvalidParams, rpcErr.Code)

	// Blank UUID -> InvalidParams.
	_, rpcErr = adminOrderClients(context.Background(), rpc.NewRequest(2, "admin:orderClients", map[string]int{"   ": 5}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.InvalidParams, rpcErr.Code)

	// Ghost UUID -> NotFound, no partial update, no audit log.
	_, rpcErr = adminOrderClients(context.Background(), rpc.NewRequest(3, "admin:orderClients", map[string]int{
		"c1":             99,
		"ghost-uuid-404": 1,
	}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.NotFound, rpcErr.Code)

	var c1 models.Client
	require.NoError(t, db.First(&c1, "uuid = ?", "c1").Error)
	assert.Equal(t, 1, c1.Weight, "valid sibling client must not be mutated when batch fails")

	var logCount int64
	require.NoError(t, db.Model(&models.Log{}).Where("message = ?", "order clients").Count(&logCount).Error)
	assert.Zero(t, logCount)

	// Valid batch updates atomically.
	_, rpcErr = adminOrderClients(context.Background(), rpc.NewRequest(4, "admin:orderClients", map[string]int{
		"c1": 20,
		"c2": 10,
	}))
	require.Nil(t, rpcErr)

	var updated []models.Client
	require.NoError(t, db.Order("uuid ASC").Find(&updated).Error)
	assert.Equal(t, 20, updated[0].Weight)
	assert.Equal(t, 10, updated[1].Weight)
}
