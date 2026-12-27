package connectapi

import (
	"context"
	"fmt"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/metricstore"
	"github.com/komari-monitor/komari/database/models"
	adminv1 "github.com/r11234567/komari-proto/gen/go/komari/admin/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func TestFI13FI15PingTaskService(t *testing.T) {
	dsn := fmt.Sprintf("file:fi1315-connect-%d?mode=memory&cache=shared", time.Now().UnixNano())
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&models.Client{}, &models.PingTask{}, &models.PingLatencyNotification{}, &models.PingLossNotification{}))
	require.NoError(t, db.Create(&models.Client{UUID: "real-connect-1", Token: "tok-c1", Name: "C1"}).Error)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	restore := dbcore.SetDBInstanceForTest(db)
	t.Cleanup(func() {
		restore()
		_ = sqlDB.Close()
	})

	svc := &pingTaskService{}

	// Invalid protocol -> CodeInvalidArgument.
	_, err = svc.CreatePingTask(context.Background(), connect.NewRequest(&adminv1.CreatePingTaskRequest{
		Name: "bad-proto", Target: "1.1.1.1", Type: "totally_invalid_proto", IntervalSeconds: 60, Clients: []string{"real-connect-1"},
	}))
	require.Error(t, err)
	assert.Equal(t, connect.CodeInvalidArgument, connect.CodeOf(err))

	// Blank client UUID -> CodeInvalidArgument.
	_, err = svc.CreatePingTask(context.Background(), connect.NewRequest(&adminv1.CreatePingTaskRequest{
		Name: "blank-client", Target: "1.1.1.1", Type: "icmp", IntervalSeconds: 60, Clients: []string{""},
	}))
	require.Error(t, err)
	assert.Equal(t, connect.CodeInvalidArgument, connect.CodeOf(err))

	// Ghost client UUID -> CodeNotFound.
	_, err = svc.CreatePingTask(context.Background(), connect.NewRequest(&adminv1.CreatePingTaskRequest{
		Name: "ghost-client", Target: "1.1.1.1", Type: "icmp", IntervalSeconds: 60, Clients: []string{"00000000-0000-4000-8000-deadbeef0000"},
	}))
	require.Error(t, err)
	assert.Equal(t, connect.CodeNotFound, connect.CodeOf(err))

	// Valid create normalizes uppercase type to lowercase.
	created, err := svc.CreatePingTask(context.Background(), connect.NewRequest(&adminv1.CreatePingTaskRequest{
		Name: "ok-tcp", Target: "1.1.1.1:443", Type: "TCP", IntervalSeconds: 60, Clients: []string{"real-connect-1"},
	}))
	require.NoError(t, err)
	taskID := created.Msg.TaskId

	// Update with ghost client -> CodeNotFound.
	_, err = svc.UpdatePingTasks(context.Background(), connect.NewRequest(&adminv1.UpdatePingTasksRequest{
		Tasks: []*adminv1.PingTask{{
			Id: taskID, Name: "ok-tcp", Target: "1.1.1.1:443", Type: "tcp", IntervalSeconds: 60, Clients: []string{"ghost-node"},
		}},
	}))
	require.Error(t, err)
	assert.Equal(t, connect.CodeNotFound, connect.CodeOf(err))

	// Delete with id=0 -> CodeInvalidArgument.
	_, err = svc.DeletePingTasks(context.Background(), connect.NewRequest(&adminv1.DeletePingTasksRequest{
		Ids: []uint64{0},
	}))
	require.Error(t, err)
	assert.Equal(t, connect.CodeInvalidArgument, connect.CodeOf(err))

	// Mixed [valid, ghost] -> CodeNotFound, preserves valid row and never blocks writes.
	_, err = svc.DeletePingTasks(context.Background(), connect.NewRequest(&adminv1.DeletePingTasksRequest{
		Ids: []uint64{taskID, 999999},
	}))
	require.Error(t, err)
	assert.Equal(t, connect.CodeNotFound, connect.CodeOf(err))
	assert.False(t, metricstore.PingTaskWritesBlocked(uint(taskID)))

	var count int64
	require.NoError(t, db.Model(&models.PingTask{}).Where("id = ?", taskID).Count(&count).Error)
	assert.Equal(t, int64(1), count)
}
