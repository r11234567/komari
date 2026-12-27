package notification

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

func newLoadNotificationTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	dsn := fmt.Sprintf("file:load-notif-%d?mode=memory&cache=shared", time.Now().UnixNano())
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&models.Client{}, &models.LoadNotification{}))
	require.NoError(t, db.Create(&[]models.Client{
		{UUID: "node-1", Token: "tok-1", Name: "Node 1"},
		{UUID: "node-2", Token: "tok-2", Name: "Node 2"},
	}).Error)
	return db
}

func TestEditLoadNotificationsRollsBackOnMissingID(t *testing.T) {
	db := newLoadNotificationTestDB(t)
	orig := models.LoadNotification{
		Name:      "alert-original",
		Clients:   models.StringArray{"node-1"},
		Metric:    "cpu",
		Threshold: 80,
		Ratio:     0.8,
		Interval:  5,
	}
	require.NoError(t, db.Create(&orig).Error)

	err := editLoadNotifications(db, []*models.LoadNotification{
		{Id: orig.Id, Name: "should-rollback", Clients: models.StringArray{"node-1"}, Metric: "cpu", Threshold: 90, Ratio: 0.9, Interval: 10},
		{Id: 999999, Name: "missing", Clients: models.StringArray{"node-1"}, Metric: "cpu", Threshold: 50, Ratio: 0.5, Interval: 5},
	})
	require.True(t, errors.Is(err, gorm.ErrRecordNotFound), "error = %v", err)

	var got models.LoadNotification
	require.NoError(t, db.Take(&got, orig.Id).Error)
	assert.Equal(t, "alert-original", got.Name)
	assert.Equal(t, float32(80), got.Threshold)
	assert.Equal(t, 5, got.Interval)
}

func TestEditLoadNotificationsPersistsZeroValues(t *testing.T) {
	db := newLoadNotificationTestDB(t)
	orig := models.LoadNotification{
		Name:      "alert-original",
		Clients:   models.StringArray{"node-1"},
		Metric:    "cpu",
		Threshold: 80,
		Ratio:     0.8,
		Interval:  5,
	}
	require.NoError(t, db.Create(&orig).Error)

	require.NoError(t, editLoadNotifications(db, []*models.LoadNotification{
		{Id: orig.Id, Name: "", Clients: models.StringArray{"node-2"}, Metric: " ram ", Threshold: 0, Ratio: 0.5, Interval: 15},
	}))

	var got models.LoadNotification
	require.NoError(t, db.Take(&got, orig.Id).Error)
	assert.Equal(t, "", got.Name)
	assert.Equal(t, float32(0), got.Threshold)
	assert.Equal(t, "ram", got.Metric)
	assert.Equal(t, models.StringArray{"node-2"}, got.Clients)
	assert.Equal(t, float32(0.5), got.Ratio)
	assert.Equal(t, 15, got.Interval)
}
