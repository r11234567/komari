package jsonrpc

import (
	"context"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/pkg/config"
	"github.com/komari-monitor/komari/pkg/corn"
	"github.com/komari-monitor/komari/pkg/metric"
	"github.com/komari-monitor/komari/pkg/rpc"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func setupFI161718DB(t *testing.T) *gorm.DB {
	t.Helper()
	dsn := fmt.Sprintf("file:fi161718-%d?mode=memory&cache=shared", time.Now().UnixNano())
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&config.ConfigItem{}, &models.Client{}))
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

func TestFI16AdminUpdateMetricDefinitionBounds(t *testing.T) {
	for _, bad := range []int{-1, metric.MaxRetentionDays + 1, 106752} {
		_, rpcErr := adminUpdateMetricDefinition(context.Background(), rpc.NewRequest(1, "admin:updateMetricDefinition", map[string]any{
			"name":           "cpu.usage_percent",
			"retention_days": bad,
		}))
		require.NotNil(t, rpcErr, "retention_days=%d must fail", bad)
		assert.Equal(t, rpc.InvalidParams, rpcErr.Code, "retention_days=%d", bad)
	}
}

func TestFI17AdminTestGeoipRejectsInvalidIP(t *testing.T) {
	setupFI161718DB(t)
	require.NoError(t, config.Set(config.GeoIpEnabledKey, true))

	for _, tc := range []struct {
		name string
		ip   string
	}{
		{name: "malformed", ip: "not-a-valid-ip"},
		{name: "empty_without_remote", ip: ""},
		{name: "whitespace", ip: "   "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, rpcErr := adminTestGeoip(context.Background(), rpc.NewRequest(1, "admin:testGeoip", map[string]any{"ip": tc.ip}))
			require.NotNil(t, rpcErr)
			assert.Equal(t, rpc.InvalidParams, rpcErr.Code)
			assert.Equal(t, "Invalid IP address", rpcErr.Message)
		})
	}
}

func TestFI18AdminGetClientDailyTrafficErrorClassification(t *testing.T) {
	setupFI161718DB(t)

	// Empty / whitespace UUID -> InvalidParams (400).
	for _, empty := range []string{"", "   "} {
		_, rpcErr := adminGetClientDailyTraffic(context.Background(), rpc.NewRequest(1, "admin:getClientDailyTraffic", map[string]any{"uuid": empty}))
		require.NotNil(t, rpcErr)
		assert.Equal(t, rpc.InvalidParams, rpcErr.Code)
		assert.Equal(t, http.StatusBadRequest, rpcErrorHTTPStatus(rpcErr.Code))
	}

	// Nonexistent / ghost UUID -> NotFound (404).
	const ghostUUID = "00000000-0000-4000-8000-deadbeef0018"
	_, rpcErr := adminGetClientDailyTraffic(context.Background(), rpc.NewRequest(2, "admin:getClientDailyTraffic", map[string]any{"uuid": ghostUUID}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.NotFound, rpcErr.Code)
	assert.Equal(t, http.StatusNotFound, rpcErrorHTTPStatus(rpcErr.Code))

	// Non-NotFound DB failure (canceled context) -> InternalError (500).
	canceledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	_, rpcErr = adminGetClientDailyTraffic(canceledCtx, rpc.NewRequest(3, "admin:getClientDailyTraffic", map[string]any{"uuid": ghostUUID}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.InternalError, rpcErr.Code)
	assert.Equal(t, http.StatusInternalServerError, rpcErrorHTTPStatus(rpcErr.Code))
}
