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

func setupFI1315RPCDB(t *testing.T) *gorm.DB {
	t.Helper()
	dsn := fmt.Sprintf("file:fi1315-rpc-%d?mode=memory&cache=shared", time.Now().UnixNano())
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(
		&config.ConfigItem{},
		&models.Client{},
		&models.PingTask{},
		&models.LoadNotification{},
		&models.PingLossNotification{},
		&models.PingLatencyNotification{},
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

func TestFI13FI15AdminPingTaskRPC(t *testing.T) {
	db := setupFI1315RPCDB(t)
	require.NoError(t, db.Create(&models.Client{UUID: "rpc-c1", Token: "tok-1", Name: "C1"}).Error)

	// Invalid protocol -> InvalidParams.
	_, rpcErr := adminAddPingTask(context.Background(), rpc.NewRequest(1, "admin:addPingTask", map[string]any{
		"name": "bad", "target": "1.1.1.1", "type": "totally_invalid_proto", "interval": 60, "clients": []string{"rpc-c1"},
	}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.InvalidParams, rpcErr.Code)

	// Blank UUID -> InvalidParams.
	_, rpcErr = adminAddPingTask(context.Background(), rpc.NewRequest(2, "admin:addPingTask", map[string]any{
		"name": "bad", "target": "1.1.1.1", "type": "icmp", "interval": 60, "clients": []string{""},
	}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.InvalidParams, rpcErr.Code)

	// Ghost UUID -> NotFound.
	_, rpcErr = adminAddPingTask(context.Background(), rpc.NewRequest(3, "admin:addPingTask", map[string]any{
		"name": "ghost", "target": "1.1.1.1", "type": "icmp", "interval": 60, "clients": []string{"ghost-node"},
	}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.NotFound, rpcErr.Code)

	// Valid create with uppercase HTTP.
	res, rpcErr := adminAddPingTask(context.Background(), rpc.NewRequest(4, "admin:addPingTask", map[string]any{
		"name": "ok-http", "target": "https://1.1.1.1", "type": "HTTP", "interval": 60, "clients": []string{"rpc-c1"},
	}))
	require.Nil(t, rpcErr)
	taskID := res.(map[string]any)["task_id"].(uint)

	var stored models.PingTask
	require.NoError(t, db.First(&stored, taskID).Error)
	assert.Equal(t, "http", stored.Type)

	// Delete id=0 -> InvalidParams; mixed [valid, ghost] -> NotFound without deleting or blocking.
	_, rpcErr = adminDeletePingTask(context.Background(), rpc.NewRequest(5, "admin:deletePingTask", map[string]any{"id": []uint{0}}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.InvalidParams, rpcErr.Code)

	_, rpcErr = adminDeletePingTask(context.Background(), rpc.NewRequest(6, "admin:deletePingTask", map[string]any{"id": []uint{taskID, 999999}}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.NotFound, rpcErr.Code)
	assert.False(t, metricstore.PingTaskWritesBlocked(taskID))

	var count int64
	require.NoError(t, db.Model(&models.PingTask{}).Where("id = ?", taskID).Count(&count).Error)
	assert.Equal(t, int64(1), count)
}

func TestFI14AtomicNotificationBatchDeletes(t *testing.T) {
	db := setupFI1315RPCDB(t)
	require.NoError(t, db.Create(&models.Client{UUID: "n-c1", Token: "tok-n1", Name: "N1"}).Error)
	pingTask := models.PingTask{Name: "p", Clients: models.StringArray{"n-c1"}, Type: "icmp", Target: "1.1.1.1", Interval: 60}
	require.NoError(t, db.Create(&pingTask).Error)

	loadRule := models.LoadNotification{Name: "L1", Clients: models.StringArray{"n-c1"}, Metric: "cpu", Threshold: 80, Ratio: 0.5, Interval: 10}
	require.NoError(t, db.Create(&loadRule).Error)
	lossRule := models.PingLossNotification{Client: "n-c1", TaskId: pingTask.Id}
	require.NoError(t, db.Create(&lossRule).Error)
	latRule := models.PingLatencyNotification{Client: "n-c1", TaskID: pingTask.Id}
	require.NoError(t, db.Create(&latRule).Error)

	cases := []struct {
		name    string
		handler func(context.Context, *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError)
		validID uint
		model   any
	}{
		{"load", adminDeleteLoadNotification, loadRule.Id, &models.LoadNotification{}},
		{"ping-loss", adminDeletePingLossNotifications, lossRule.Id, &models.PingLossNotification{}},
		{"ping-latency", adminDeletePingLatencyNotifications, latRule.ID, &models.PingLatencyNotification{}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// id=0 -> InvalidParams.
			_, rpcErr := tc.handler(context.Background(), rpc.NewRequest(1, "delete", map[string]any{"id": []uint{0}}))
			require.NotNil(t, rpcErr)
			assert.Equal(t, rpc.InvalidParams, rpcErr.Code)

			// Pure ghost -> NotFound.
			_, rpcErr = tc.handler(context.Background(), rpc.NewRequest(2, "delete", map[string]any{"id": []uint{999999}}))
			require.NotNil(t, rpcErr)
			assert.Equal(t, rpc.NotFound, rpcErr.Code)

			// Mixed [valid, ghost] -> NotFound and preserves valid row.
			_, rpcErr = tc.handler(context.Background(), rpc.NewRequest(3, "delete", map[string]any{"id": []uint{tc.validID, 999999}}))
			require.NotNil(t, rpcErr)
			assert.Equal(t, rpc.NotFound, rpcErr.Code)

			var count int64
			require.NoError(t, db.Model(tc.model).Where("id = ?", tc.validID).Count(&count).Error)
			assert.Equal(t, int64(1), count)

			// Duplicate valid IDs delete cleanly.
			_, rpcErr = tc.handler(context.Background(), rpc.NewRequest(4, "delete", map[string]any{"id": []uint{tc.validID, tc.validID}}))
			require.Nil(t, rpcErr)
			require.NoError(t, db.Model(tc.model).Where("id = ?", tc.validID).Count(&count).Error)
			assert.Zero(t, count)
		})
	}
}
