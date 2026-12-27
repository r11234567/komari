package jsonrpc

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/komari-monitor/komari/database/billing"
	"github.com/komari-monitor/komari/database/dbcore"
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

func setupFI1923DB(t *testing.T) *gorm.DB {
	t.Helper()
	dsn := fmt.Sprintf("file:fi1923-%d?mode=memory&cache=shared", time.Now().UnixNano())
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(
		&config.ConfigItem{},
		&models.Client{},
		&models.OfflineNotification{},
		&models.BillingEntry{},
		&models.BillingPriceVersion{},
		&models.BillingFXSnapshot{},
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

func TestFI19AdminEditClientRejectsOversizedBillingCycle(t *testing.T) {
	db := setupFI1923DB(t)
	require.NoError(t, db.Create(&models.Client{UUID: "fi19-rpc", Token: "t1", Name: "N", Price: 10, BillingCycle: 30, Currency: "USD"}).Error)

	_, rpcErr := adminEditClient(context.Background(), rpc.NewRequest(1, "admin:editClient", map[string]any{
		"uuid":          "fi19-rpc",
		"billing_cycle": 200000,
		"price":         10,
		"currency":      "USD",
	}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.InvalidParams, rpcErr.Code)
	assert.Equal(t, http.StatusBadRequest, rpcErrorHTTPStatus(rpcErr.Code))
}

func TestFI20AdminEditSettingsExpireLeadDaysBounds(t *testing.T) {
	setupFI1923DB(t)

	for _, bad := range []any{
		-1,
		maxExpireNotificationLeadDays + 1,
		200000,
		float64(9223372036854775808),
		json.Number("9223372036854775808"),
	} {
		_, rpcErr := adminEditSettings(context.Background(), rpc.NewRequest(1, "admin:editSettings", map[string]any{
			config.ExpireNotificationLeadDaysKey: bad,
		}))
		require.NotNil(t, rpcErr, "value=%v must be rejected", bad)
		assert.Equal(t, rpc.InvalidParams, rpcErr.Code, "value=%v", bad)
	}

	for _, okVal := range []any{0, maxExpireNotificationLeadDays} {
		_, rpcErr := adminEditSettings(context.Background(), rpc.NewRequest(2, "admin:editSettings", map[string]any{
			config.ExpireNotificationLeadDaysKey: okVal,
		}))
		require.Nil(t, rpcErr, "value=%v must be accepted", okVal)
	}
}

func TestFI21AdminEditOfflineNotificationGracePeriodBounds(t *testing.T) {
	db := setupFI1923DB(t)
	require.NoError(t, db.Create(&models.Client{UUID: "fi21-node", Token: "t1", Name: "N"}).Error)

	for _, bad := range []int{0, -5, maxOfflineGracePeriodSeconds + 1, 9223372037} {
		_, rpcErr := adminEditOfflineNotification(context.Background(), rpc.NewRequest(1, "admin:editOfflineNotification", []map[string]any{
			{"client": "fi21-node", "enable": true, "grace_period": bad},
		}))
		require.NotNil(t, rpcErr, "grace_period=%d must be rejected", bad)
		assert.Equal(t, rpc.InvalidParams, rpcErr.Code)
	}

	for _, okVal := range []int{1, maxOfflineGracePeriodSeconds} {
		_, rpcErr := adminEditOfflineNotification(context.Background(), rpc.NewRequest(2, "admin:editOfflineNotification", []map[string]any{
			{"client": "fi21-node", "enable": true, "grace_period": okVal},
		}))
		require.Nil(t, rpcErr, "grace_period=%d must be accepted", okVal)
	}
}

func TestFI22AdminEditSettingsMistypedTelemetryReturnsInvalidParams(t *testing.T) {
	db := setupFI1923DB(t)

	for name, payload := range map[string]map[string]any{
		"string retention days": {"metric_archive_retention_days": "not-an-int"},
		"string hot budget":     {"metric_hot_budget_mib": "bad"},
		"non-string driver":     {"metric_db_driver": 123},
	} {
		t.Run(name, func(t *testing.T) {
			_, rpcErr := adminEditSettings(context.Background(), rpc.NewRequest(1, "admin:editSettings", payload))
			require.NotNil(t, rpcErr)
			assert.Equal(t, rpc.InvalidParams, rpcErr.Code)
			assert.Equal(t, http.StatusBadRequest, rpcErrorHTTPStatus(rpcErr.Code))
		})
	}

	for _, bad := range []struct {
		key string
		val string
	}{
		{"metric_archive_retention_days", `"not-an-int"`},
		{"metric_hot_budget_mib", `"bad"`},
		{"metric_db_driver", `123`},
	} {
		var count int64
		require.NoError(t, db.Model(&config.ConfigItem{}).Where("key = ? AND value = ?", bad.key, bad.val).Count(&count).Error)
		assert.Zero(t, count, "rejected key %s=%s must not be persisted", bad.key, bad.val)
	}
}

func TestFI23BillingRPCErrorNotFoundMapping(t *testing.T) {
	setupFI1923DB(t)

	// Direct classifier checks.
	nf := billingRPCError(fmt.Errorf("find client: %w", gorm.ErrRecordNotFound))
	require.NotNil(t, nf)
	assert.Equal(t, rpc.NotFound, nf.Code)
	assert.Equal(t, http.StatusNotFound, rpcErrorHTTPStatus(nf.Code))

	bad := billingRPCError(billing.ErrInvalidInput)
	require.NotNil(t, bad)
	assert.Equal(t, rpc.InvalidParams, bad.Code)
	assert.Equal(t, http.StatusBadRequest, rpcErrorHTTPStatus(bad.Code))

	// Real RPC handlers against nonexistent records -> NotFound (404).
	_, rpcErr := adminVoidBillingEntry(context.Background(), rpc.NewRequest(1, "admin:voidBillingEntry", map[string]any{
		"id":     "999999",
		"reason": "test",
	}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.NotFound, rpcErr.Code)
	assert.Equal(t, http.StatusNotFound, rpcErrorHTTPStatus(rpcErr.Code))

	_, rpcErr = adminCreateBillingTrafficReset(context.Background(), rpc.NewRequest(2, "admin:createBillingTrafficReset", map[string]any{
		"uuid":            "00000000-0000-4000-8000-deadbeef0000",
		"amount":          "10",
		"currency":        "USD",
		"idempotency_key": "idem-ghost-fi23",
	}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.NotFound, rpcErr.Code)
	assert.Equal(t, http.StatusNotFound, rpcErrorHTTPStatus(rpcErr.Code))
}
