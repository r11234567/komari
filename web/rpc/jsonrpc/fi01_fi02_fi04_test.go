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

func setupFIJSONRPCTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	dsn := fmt.Sprintf("file:fi-rpc-%d?mode=memory&cache=shared", time.Now().UnixNano())
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(
		&config.ConfigItem{},
		&models.Client{},
		&models.BillingPriceVersion{},
		&models.OfflineNotification{},
		&models.TrafficReportNotification{},
		&models.PingTask{},
		&models.PingLatencyNotification{},
		&models.PingLossNotification{},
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

func TestAdminEditClientAllowlistAndBounds(t *testing.T) {
	db := setupFIJSONRPCTestDB(t)
	require.NoError(t, db.Create(&models.Client{
		UUID:                   "fi01-node",
		Token:                  "SECRET_TOK",
		Name:                   "Node",
		Price:                  10,
		BillingCycle:           30,
		TrafficPolicyManaged:   true,
		ConfigBaselineEligible: true,
	}).Error)

	// Invalid price & billing_cycle rejected with InvalidParams (400).
	_, rpcErr := adminEditClient(context.Background(), rpc.NewRequest(1, "admin:editClient", map[string]any{
		"uuid":          "fi01-node",
		"price":         -99.5,
		"billing_cycle": -5,
	}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.InvalidParams, rpcErr.Code)

	// Only protected fields rejected with InvalidParams.
	_, rpcErr = adminEditClient(context.Background(), rpc.NewRequest(2, "admin:editClient", map[string]any{
		"uuid":                     "fi01-node",
		"token":                    "HIJACKED",
		"traffic_policy_managed":   false,
		"config_baseline_eligible": false,
	}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.InvalidParams, rpcErr.Code)

	// Missing UUID returns NotFound.
	_, rpcErr = adminEditClient(context.Background(), rpc.NewRequest(3, "admin:editClient", map[string]any{
		"uuid": "does-not-exist",
		"name": "x",
	}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.NotFound, rpcErr.Code)

	var got models.Client
	require.NoError(t, db.First(&got, "uuid = ?", "fi01-node").Error)
	assert.Equal(t, "SECRET_TOK", got.Token)
	assert.Equal(t, float64(10), got.Price)
	assert.Equal(t, 30, got.BillingCycle)
	assert.True(t, got.TrafficPolicyManaged)
	assert.True(t, got.ConfigBaselineEligible)

	var pvCount int64
	require.NoError(t, db.Model(&models.BillingPriceVersion{}).Count(&pvCount).Error)
	assert.Zero(t, pvCount)
}

func TestOfflineAndTrafficReportNotificationsRejectEmptyAndGhostUUIDs(t *testing.T) {
	db := setupFIJSONRPCTestDB(t)
	require.NoError(t, db.Create(&models.Client{UUID: "real-node", Token: "tok-r", Name: "Real"}).Error)

	// Offline enable: empty array -> InvalidParams (not 500)
	_, rpcErr := adminEnableOfflineNotification(context.Background(), rpc.NewRequest(1, "admin:enableOfflineNotification", []string{}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.InvalidParams, rpcErr.Code)

	// Offline enable: empty UUID -> InvalidParams
	_, rpcErr = adminEnableOfflineNotification(context.Background(), rpc.NewRequest(2, "admin:enableOfflineNotification", []string{""}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.InvalidParams, rpcErr.Code)

	// Offline enable: ghost UUID -> NotFound
	_, rpcErr = adminEnableOfflineNotification(context.Background(), rpc.NewRequest(3, "admin:enableOfflineNotification", []string{"ghost-uuid"}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.NotFound, rpcErr.Code)

	// Offline edit: ghost UUID -> NotFound
	_, rpcErr = adminEditOfflineNotification(context.Background(), rpc.NewRequest(4, "admin:editOfflineNotification", []models.OfflineNotification{
		{Client: "ghost-edit", Enable: true, GracePeriod: 300},
	}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.NotFound, rpcErr.Code)

	// Traffic report enable/disable: empty array -> InvalidParams (not 500)
	_, rpcErr = adminEnableTrafficReport(context.Background(), rpc.NewRequest(5, "admin:enableTrafficReport", []string{}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.InvalidParams, rpcErr.Code)
	_, rpcErr = adminDisableTrafficReport(context.Background(), rpc.NewRequest(6, "admin:disableTrafficReport", []string{}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.InvalidParams, rpcErr.Code)

	// Traffic report disable: ghost UUID -> NotFound
	_, rpcErr = adminDisableTrafficReport(context.Background(), rpc.NewRequest(7, "admin:disableTrafficReport", []string{"ghost-tr"}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.NotFound, rpcErr.Code)

	// Traffic report edit: ghost UUID -> NotFound
	_, rpcErr = adminEditTrafficReport(context.Background(), rpc.NewRequest(8, "admin:editTrafficReport", []models.TrafficReportNotification{
		{Client: "ghost-tr", Enable: true, Daily: true, IncludeTraffic: true},
	}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.NotFound, rpcErr.Code)

	var offlineCount, trafficCount int64
	require.NoError(t, db.Model(&models.OfflineNotification{}).Count(&offlineCount).Error)
	require.NoError(t, db.Model(&models.TrafficReportNotification{}).Count(&trafficCount).Error)
	assert.Zero(t, offlineCount)
	assert.Zero(t, trafficCount)

	// Valid existing client works cleanly.
	_, rpcErr = adminEnableOfflineNotification(context.Background(), rpc.NewRequest(9, "admin:enableOfflineNotification", []string{"real-node"}))
	require.Nil(t, rpcErr)
	_, rpcErr = adminDisableTrafficReport(context.Background(), rpc.NewRequest(10, "admin:disableTrafficReport", []string{"real-node"}))
	require.Nil(t, rpcErr)
}

func TestAdminPingOrderAndDeleteReturnNotFoundAndClearAllChecksErrors(t *testing.T) {
	db := setupFIJSONRPCTestDB(t)

	_, rpcErr := adminOrderPingTask(context.Background(), rpc.NewRequest(1, "admin:orderPingTask", map[string]int{"999999": 1}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.NotFound, rpcErr.Code)

	_, rpcErr = adminDeletePingTask(context.Background(), rpc.NewRequest(2, "admin:deletePingTask", map[string]any{"id": []uint{999999}}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.NotFound, rpcErr.Code)

	// Ensure metricstore is uninitialized so DeleteAll returns an error.
	_ = metricstore.CloseStoreContext(context.Background())
	_, rpcErr = adminClearAllRecords(context.Background(), rpc.NewRequest(3, "admin:clearAllRecords", nil))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.InternalError, rpcErr.Code)

	var logCount int64
	require.NoError(t, db.Model(&models.Log{}).Where("message = ?", "clear all records").Count(&logCount).Error)
	assert.Zero(t, logCount, "must not write success audit log when record deletion fails")
}
