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

func setupFI0910TestDB(t *testing.T) *gorm.DB {
	t.Helper()
	dsn := fmt.Sprintf("file:fi0910-%d?mode=memory&cache=shared", time.Now().UnixNano())
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(
		&config.ConfigItem{},
		&models.Client{},
		&models.ReturnRouteTask{},
		&models.ReturnRouteStatus{},
		&models.ReturnRouteEvent{},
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

func TestFI09GhostClientReturnsNotFoundWithoutBlockingWrites(t *testing.T) {
	setupFI0910TestDB(t)
	const ghostUUID = "00000000-0000-4000-8000-deadbeef0000"

	_, rpcErr := adminGetClient(context.Background(), rpc.NewRequest(1, "admin:getClient", map[string]any{"uuid": ghostUUID}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.NotFound, rpcErr.Code)

	_, rpcErr = adminGetClientToken(context.Background(), rpc.NewRequest(2, "admin:getClientToken", map[string]any{"uuid": ghostUUID}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.NotFound, rpcErr.Code)

	_, rpcErr = adminRotateClientToken(context.Background(), rpc.NewRequest(3, "admin:rotateClientToken", map[string]any{"uuid": ghostUUID}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.NotFound, rpcErr.Code)

	_, rpcErr = adminRemoveClient(context.Background(), rpc.NewRequest(4, "admin:removeClient", map[string]any{"uuid": ghostUUID}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.NotFound, rpcErr.Code)
	assert.False(t, metricstore.EntityWritesBlocked(ghostUUID), "ghost UUID must not be added to metricstore write blocklist")
}

func TestFI10ReturnRouteNotFoundAndAtomicDelete(t *testing.T) {
	db := setupFI0910TestDB(t)
	require.NoError(t, db.Create(&models.Client{UUID: "rr-client", Token: "rr-tok", Name: "RR"}).Error)
	task := models.ReturnRouteTask{
		Name: "route-ok", Client: "rr-client", Carrier: "ct", Region: "sh",
		Target: "1.1.1.1", IPVersion: 4, Protocol: "icmp", Interval: 60, Enabled: true,
	}
	require.NoError(t, db.Create(&task).Error)

	// Zero ID in delete -> InvalidParams.
	_, rpcErr := adminDeleteReturnRouteTask(context.Background(), rpc.NewRequest(1, "admin:deleteReturnRouteTask", map[string]any{"ids": []uint{0}}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.InvalidParams, rpcErr.Code)

	// Ghost-only delete -> NotFound.
	_, rpcErr = adminDeleteReturnRouteTask(context.Background(), rpc.NewRequest(2, "admin:deleteReturnRouteTask", map[string]any{"ids": []uint{999999}}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.NotFound, rpcErr.Code)

	// Mixed [valid, ghost] delete -> NotFound and keeps valid task.
	_, rpcErr = adminDeleteReturnRouteTask(context.Background(), rpc.NewRequest(3, "admin:deleteReturnRouteTask", map[string]any{"ids": []uint{task.Id, 999999}}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.NotFound, rpcErr.Code)
	var count int64
	require.NoError(t, db.Model(&models.ReturnRouteTask{}).Where("id = ?", task.Id).Count(&count).Error)
	assert.Equal(t, int64(1), count)

	// Edit / batch edit / probe on ghost ID -> NotFound.
	_, rpcErr = adminEditReturnRouteTask(context.Background(), rpc.NewRequest(4, "admin:editReturnRouteTask", map[string]any{
		"id": 999999, "name": "ghost", "client": "rr-client", "carrier": "telecom", "region": "sh",
		"target": "1.1.1.1", "ip_version": 4, "expected_line": "163", "protocol": "icmp", "interval": 60,
		"switch_confirm": 2, "recovery_confirm": 3, "cooldown": 60,
	}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.NotFound, rpcErr.Code)

	_, rpcErr = adminBatchEditReturnRouteTasks(context.Background(), rpc.NewRequest(5, "admin:batchEditReturnRouteTasks", map[string]any{
		"ids": []uint{999999}, "carrier": "telecom", "region": "sh",
		"target": "1.1.1.1", "ip_version": 4, "expected_line": "163", "protocol": "icmp", "interval": 60,
		"switch_confirm": 2, "recovery_confirm": 3, "cooldown": 60,
	}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.NotFound, rpcErr.Code)

	_, rpcErr = adminProbeReturnRouteNow(context.Background(), rpc.NewRequest(6, "admin:probeReturnRouteNow", map[string]any{"id": 999999}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.NotFound, rpcErr.Code)
}
