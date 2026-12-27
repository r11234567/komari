package connectapi

import (
	"context"
	"fmt"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	adminv1 "github.com/r11234567/komari-proto/gen/go/komari/admin/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func TestPingTaskServiceReorderAndDeleteMissingReturnNotFound(t *testing.T) {
	dsn := fmt.Sprintf("file:fi04-ping-%d?mode=memory&cache=shared", time.Now().UnixNano())
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&models.PingTask{}, &models.PingLatencyNotification{}, &models.PingLossNotification{}))
	sqlDB, err := db.DB()
	require.NoError(t, err)
	restore := dbcore.SetDBInstanceForTest(db)
	t.Cleanup(func() {
		restore()
		_ = sqlDB.Close()
	})

	svc := &pingTaskService{}
	_, err = svc.ReorderPingTasks(context.Background(), connect.NewRequest(&adminv1.ReorderPingTasksRequest{
		Weights: map[uint64]int32{999999: 1},
	}))
	require.Error(t, err)
	assert.Equal(t, connect.CodeNotFound, connect.CodeOf(err))

	_, err = svc.DeletePingTasks(context.Background(), connect.NewRequest(&adminv1.DeletePingTasksRequest{
		Ids: []uint64{999999},
	}))
	require.Error(t, err)
	assert.Equal(t, connect.CodeNotFound, connect.CodeOf(err))
}
