package tasks

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/komari-monitor/komari/database/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func TestDeleteReturnRouteTasksIsAtomicAndDeduplicates(t *testing.T) {
	dsn := fmt.Sprintf("file:fi10-rr-%d?mode=memory&cache=shared", time.Now().UnixNano())
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&models.ReturnRouteTask{}, &models.ReturnRouteStatus{}, &models.ReturnRouteEvent{}))

	task := models.ReturnRouteTask{
		Name: "route-1", Client: "c1", Carrier: "ct", Region: "sh",
		Target: "1.1.1.1", IPVersion: 4, Protocol: "icmp", Interval: 60, Enabled: true,
	}
	require.NoError(t, db.Create(&task).Error)
	require.NoError(t, db.Create(&models.ReturnRouteStatus{TaskId: task.Id, State: "healthy"}).Error)
	require.NoError(t, db.Create(&models.ReturnRouteEvent{TaskId: task.Id, Client: "c1", Kind: "switch", ToLine: "163", OccurredAt: time.Now().UTC()}).Error)

	// Ghost-only delete -> ErrRecordNotFound.
	err = deleteReturnRouteTasks(db, []uint{999999})
	require.True(t, errors.Is(err, gorm.ErrRecordNotFound), "got %v", err)

	// Mixed [valid, ghost] -> ErrRecordNotFound and leaves task + status + event intact.
	err = deleteReturnRouteTasks(db, []uint{task.Id, 999999})
	require.True(t, errors.Is(err, gorm.ErrRecordNotFound), "got %v", err)

	var taskCount, statusCount, eventCount int64
	require.NoError(t, db.Model(&models.ReturnRouteTask{}).Where("id = ?", task.Id).Count(&taskCount).Error)
	require.NoError(t, db.Model(&models.ReturnRouteStatus{}).Where("task_id = ?", task.Id).Count(&statusCount).Error)
	require.NoError(t, db.Model(&models.ReturnRouteEvent{}).Where("task_id = ?", task.Id).Count(&eventCount).Error)
	assert.Equal(t, int64(1), taskCount)
	assert.Equal(t, int64(1), statusCount)
	assert.Equal(t, int64(1), eventCount)

	// Zero ID rejected.
	err = deleteReturnRouteTasks(db, []uint{task.Id, 0})
	require.Error(t, err)
	assert.False(t, errors.Is(err, gorm.ErrRecordNotFound))

	// Duplicate valid IDs delete cleanly.
	require.NoError(t, deleteReturnRouteTasks(db, []uint{task.Id, task.Id}))
	require.NoError(t, db.Model(&models.ReturnRouteTask{}).Where("id = ?", task.Id).Count(&taskCount).Error)
	require.NoError(t, db.Model(&models.ReturnRouteStatus{}).Where("task_id = ?", task.Id).Count(&statusCount).Error)
	require.NoError(t, db.Model(&models.ReturnRouteEvent{}).Where("task_id = ?", task.Id).Count(&eventCount).Error)
	assert.Zero(t, taskCount)
	assert.Zero(t, statusCount)
	assert.Zero(t, eventCount)
}
