package tasks

import (
	"testing"
	"time"

	"github.com/komari-monitor/komari/database/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEditPingTasksDeletesOrphanLatencyAndLossNotifications(t *testing.T) {
	db := newPingTaskTestDB(t)
	require.NoError(t, db.AutoMigrate(&models.Client{}, &models.PingLatencyNotification{}, &models.PingLossNotification{}))
	require.NoError(t, db.Create(&[]models.Client{
		{UUID: "node-a", Token: "tok-a", Name: "Node A"},
		{UUID: "node-b", Token: "tok-b", Name: "Node B"},
	}).Error)

	task := models.PingTask{
		Name:     "probe",
		Clients:  models.StringArray{"node-a", "node-b"},
		Type:     "icmp",
		Target:   "1.1.1.1",
		Interval: 30,
	}
	require.NoError(t, db.Create(&task).Error)
	require.NoError(t, db.Create(&[]models.PingLatencyNotification{
		{Client: "node-a", TaskID: task.Id},
		{Client: "node-b", TaskID: task.Id},
	}).Error)
	require.NoError(t, db.Create(&[]models.PingLossNotification{
		{Client: "node-a", TaskId: task.Id},
		{Client: "node-b", TaskId: task.Id},
	}).Error)

	// Remove node-b while keeping node-a.
	require.NoError(t, editPingTasks(db, []*models.PingTask{
		{Id: task.Id, Name: "probe", Clients: models.StringArray{"node-a"}, Type: "icmp", Target: "1.1.1.1", Interval: 30},
	}, time.Now().UTC()))

	var lat []models.PingLatencyNotification
	require.NoError(t, db.Where("task_id = ?", task.Id).Find(&lat).Error)
	require.Len(t, lat, 1)
	assert.Equal(t, "node-a", lat[0].Client)

	var loss []models.PingLossNotification
	require.NoError(t, db.Where("task_id = ?", task.Id).Find(&loss).Error)
	require.Len(t, loss, 1)
	assert.Equal(t, "node-a", loss[0].Client)

	// Remove all clients (default_on=true).
	require.NoError(t, editPingTasks(db, []*models.PingTask{
		{Id: task.Id, Name: "probe", Clients: models.StringArray{}, DefaultOn: true, Type: "icmp", Target: "1.1.1.1", Interval: 30},
	}, time.Now().UTC()))

	var latCount, lossCount int64
	require.NoError(t, db.Model(&models.PingLatencyNotification{}).Where("task_id = ?", task.Id).Count(&latCount).Error)
	require.NoError(t, db.Model(&models.PingLossNotification{}).Where("task_id = ?", task.Id).Count(&lossCount).Error)
	assert.Zero(t, latCount)
	assert.Zero(t, lossCount)
}
