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

func TestEnsureClientsExist(t *testing.T) {
	dsn := fmt.Sprintf("file:fi02-clients-%d?mode=memory&cache=shared", time.Now().UnixNano())
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&models.Client{}))
	require.NoError(t, db.Create(&models.Client{UUID: "real-1", Token: "t1", Name: "Real 1"}).Error)

	assert.True(t, errors.Is(EnsureClientsExist(db, nil), ErrInvalidNotificationParams))
	assert.True(t, errors.Is(EnsureClientsExist(db, []string{"   "}), ErrInvalidNotificationParams))
	assert.True(t, errors.Is(EnsureClientsExist(db, []string{"real-1", "ghost-1"}), gorm.ErrRecordNotFound))
	require.NoError(t, EnsureClientsExist(db, []string{"real-1", " real-1 "}))
}
