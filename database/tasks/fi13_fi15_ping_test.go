package tasks

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/metricstore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func setupFI1315TaskDB(t *testing.T) *gorm.DB {
	t.Helper()
	dsn := fmt.Sprintf("file:fi1315-%d?mode=memory&cache=shared", time.Now().UnixNano())
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(
		&models.Client{},
		&models.PingTask{},
		&models.PingLossNotification{},
		&models.PingLatencyNotification{},
	))
	sqlDB, err := db.DB()
	require.NoError(t, err)
	restore := dbcore.SetDBInstanceForTest(db)
	t.Cleanup(func() {
		restore()
		_ = sqlDB.Close()
	})
	return db
}

func TestFI13DeletePingTaskChecksExistenceBeforeBlockingOrDeleting(t *testing.T) {
	db := setupFI1315TaskDB(t)
	require.NoError(t, db.Create(&models.Client{UUID: "c1", Token: "t1", Name: "C1"}).Error)
	task := models.PingTask{Name: "p1", Clients: models.StringArray{"c1"}, Type: "icmp", Target: "1.1.1.1", Interval: 60}
	require.NoError(t, db.Create(&task).Error)
	require.NoError(t, db.Create(&models.PingLossNotification{Client: "c1", TaskId: task.Id}).Error)
	require.NoError(t, db.Create(&models.PingLatencyNotification{Client: "c1", TaskID: task.Id}).Error)

	// Zero ID rejected before touching DB or write blocklist.
	err := DeletePingTask([]uint{task.Id, 0})
	require.True(t, errors.Is(err, ErrInvalidPingTaskParams), "got %v", err)
	assert.False(t, metricstore.PingTaskWritesBlocked(task.Id))

	// Mixed [valid, ghost] returns ErrRecordNotFound without blocking writes or deleting valid task.
	err = DeletePingTask([]uint{task.Id, 999999})
	require.True(t, errors.Is(err, gorm.ErrRecordNotFound), "got %v", err)
	assert.False(t, metricstore.PingTaskWritesBlocked(task.Id))
	assert.False(t, metricstore.PingTaskWritesBlocked(999999))

	var taskCount, lossCount, latCount int64
	require.NoError(t, db.Model(&models.PingTask{}).Where("id = ?", task.Id).Count(&taskCount).Error)
	require.NoError(t, db.Model(&models.PingLossNotification{}).Where("task_id = ?", task.Id).Count(&lossCount).Error)
	require.NoError(t, db.Model(&models.PingLatencyNotification{}).Where("task_id = ?", task.Id).Count(&latCount).Error)
	assert.Equal(t, int64(1), taskCount)
	assert.Equal(t, int64(1), lossCount)
	assert.Equal(t, int64(1), latCount)

	// Pure ghost in deletePingTaskRows returns ErrRecordNotFound.
	err = deletePingTaskRows(db, []uint{999999})
	require.True(t, errors.Is(err, gorm.ErrRecordNotFound), "got %v", err)

	// Duplicate valid IDs delete atomically.
	require.NoError(t, deletePingTaskRows(db, []uint{task.Id, task.Id}))
	require.NoError(t, db.Model(&models.PingTask{}).Where("id = ?", task.Id).Count(&taskCount).Error)
	require.NoError(t, db.Model(&models.PingLossNotification{}).Where("task_id = ?", task.Id).Count(&lossCount).Error)
	require.NoError(t, db.Model(&models.PingLatencyNotification{}).Where("task_id = ?", task.Id).Count(&latCount).Error)
	assert.Zero(t, taskCount)
	assert.Zero(t, lossCount)
	assert.Zero(t, latCount)
}

func TestFI15NormalizePingTaskTypeAndValidateClients(t *testing.T) {
	db := setupFI1315TaskDB(t)
	require.NoError(t, db.Create(&models.Client{UUID: "real-c1", Token: "t1", Name: "Real C1"}).Error)

	for _, raw := range []string{"ICMP", " tcp ", "Http"} {
		got, err := NormalizePingTaskType(raw)
		require.NoError(t, err)
		assert.Contains(t, []string{"icmp", "tcp", "http"}, got)
	}
	_, err := NormalizePingTaskType("totally_invalid_proto")
	require.True(t, errors.Is(err, ErrInvalidPingTaskParams))

	// Invalid protocol rejected on AddPingTask.
	_, err = AddPingTask([]string{"real-c1"}, false, "bad", "1.1.1.1", "totally_invalid_proto", 60)
	require.True(t, errors.Is(err, ErrInvalidPingTaskParams))

	// Blank UUID rejected on AddPingTask.
	_, err = AddPingTask([]string{"  "}, false, "bad", "1.1.1.1", "icmp", 60)
	require.True(t, errors.Is(err, ErrInvalidPingTaskParams))

	// Ghost UUID rejected on AddPingTask.
	_, err = AddPingTask([]string{"00000000-0000-4000-8000-deadbeef0000"}, false, "bad", "1.1.1.1", "icmp", 60)
	require.True(t, errors.Is(err, gorm.ErrRecordNotFound))

	// Valid task with uppercase protocol and duplicate client IDs normalizes cleanly.
	id, err := AddPingTask([]string{"real-c1", " real-c1 "}, false, "ok", "1.1.1.1:443", "TCP", 60)
	require.NoError(t, err)
	var stored models.PingTask
	require.NoError(t, db.First(&stored, id).Error)
	assert.Equal(t, "tcp", stored.Type)
	assert.Equal(t, models.StringArray{"real-c1"}, stored.Clients)

	// editPingTasks rejects invalid protocol, blank UUID, and ghost UUID.
	err = editPingTasks(db, []*models.PingTask{{Id: id, Name: "x", Target: "1.1.1.1", Type: "udp", Interval: 60, Clients: models.StringArray{"real-c1"}}}, time.Now().UTC())
	require.True(t, errors.Is(err, ErrInvalidPingTaskParams))
	err = editPingTasks(db, []*models.PingTask{{Id: id, Name: "x", Target: "1.1.1.1", Type: "icmp", Interval: 60, Clients: models.StringArray{""}}}, time.Now().UTC())
	require.True(t, errors.Is(err, ErrInvalidPingTaskParams))
	err = editPingTasks(db, []*models.PingTask{{Id: id, Name: "x", Target: "1.1.1.1", Type: "icmp", Interval: 60, Clients: models.StringArray{"ghost-uuid"}}}, time.Now().UTC())
	require.True(t, errors.Is(err, gorm.ErrRecordNotFound))
}
