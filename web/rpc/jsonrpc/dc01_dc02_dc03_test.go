package jsonrpc

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/komari-monitor/komari/database"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/pkg/config"
	"github.com/komari-monitor/komari/pkg/corn"
	"github.com/komari-monitor/komari/pkg/rpc"
	"github.com/komari-monitor/komari/utils/messageSender"
	msfactory "github.com/komari-monitor/komari/utils/messageSender/factory"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func setupDCJSONRPCTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	dsn := fmt.Sprintf("file:dc-rpc-%d?mode=memory&cache=shared", time.Now().UnixNano())
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(
		&config.ConfigItem{},
		&models.LoadNotification{},
		&models.PingTask{},
		&models.PingLatencyNotification{},
		&models.PingLossNotification{},
		&models.MessageSenderProvider{},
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

type dc03TestConfig struct {
	Endpoint string `json:"endpoint"`
}

type dc03TestSender struct {
	Config  dc03TestConfig
	initErr error
}

func (s *dc03TestSender) GetName() string                           { return "dc03-rpc-provider" }
func (s *dc03TestSender) GetConfiguration() msfactory.Configuration { return &s.Config }
func (s *dc03TestSender) Init() error                               { return s.initErr }
func (s *dc03TestSender) Destroy() error                            { return nil }
func (s *dc03TestSender) SendTextMessage(string, string) error      { return nil }

func TestAdminLoadNotificationValidationAndNotFound(t *testing.T) {
	setupDCJSONRPCTestDB(t)

	// Negative threshold rejected on add.
	_, rpcErr := adminAddLoadNotification(context.Background(), rpc.NewRequest(1, "admin:addLoadNotification", map[string]any{
		"clients":   []string{"n1"},
		"name":      "neg",
		"metric":    "cpu",
		"threshold": -1,
		"ratio":     0.5,
		"interval":  5,
	}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.InvalidParams, rpcErr.Code)

	// Empty edit batch rejected.
	_, rpcErr = adminEditLoadNotification(context.Background(), rpc.NewRequest(2, "admin:editLoadNotification", map[string]any{
		"notifications": []any{},
	}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.InvalidParams, rpcErr.Code)

	// Negative interval rejected on edit.
	_, rpcErr = adminEditLoadNotification(context.Background(), rpc.NewRequest(3, "admin:editLoadNotification", map[string]any{
		"notifications": []map[string]any{
			{"id": 1, "name": "bad", "clients": []string{"n1"}, "metric": "cpu", "threshold": 50, "ratio": 0.5, "interval": -5},
		},
	}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.InvalidParams, rpcErr.Code)

	// Missing id returns NotFound.
	_, rpcErr = adminEditLoadNotification(context.Background(), rpc.NewRequest(4, "admin:editLoadNotification", map[string]any{
		"notifications": []map[string]any{
			{"id": 999999, "name": "", "clients": []string{"n1"}, "metric": "cpu", "threshold": 0, "ratio": 0.5, "interval": 5},
		},
	}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.NotFound, rpcErr.Code)
}

func TestAdminPingTaskValidationAndNotFound(t *testing.T) {
	setupDCJSONRPCTestDB(t)

	// Negative interval rejected on add.
	_, rpcErr := adminAddPingTask(context.Background(), rpc.NewRequest(1, "admin:addPingTask", map[string]any{
		"name":     "bad",
		"target":   "1.1.1.1",
		"type":     "icmp",
		"interval": -10,
		"clients":  []string{"n1"},
	}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.InvalidParams, rpcErr.Code)

	// Blank fields / negative interval / empty manual clients rejected on edit.
	for _, tc := range []map[string]any{
		{"id": 1, "name": "   ", "target": "1.1.1.1", "type": "icmp", "interval": 10, "clients": []string{"n1"}},
		{"id": 1, "name": "a", "target": "1.1.1.1", "type": "icmp", "interval": -1, "clients": []string{"n1"}},
		{"id": 1, "name": "a", "target": "1.1.1.1", "type": "icmp", "interval": 10, "default_on": false, "clients": []string{}},
	} {
		_, rpcErr = adminEditPingTask(context.Background(), rpc.NewRequest(2, "admin:editPingTask", map[string]any{
			"tasks": []map[string]any{tc},
		}))
		require.NotNil(t, rpcErr)
		assert.Equal(t, rpc.InvalidParams, rpcErr.Code)
	}

	// Missing id returns NotFound.
	_, rpcErr = adminEditPingTask(context.Background(), rpc.NewRequest(3, "admin:editPingTask", map[string]any{
		"tasks": []map[string]any{
			{"id": 999999, "name": "a", "target": "1.1.1.1", "type": "icmp", "interval": 10, "clients": []string{"n1"}},
		},
	}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.NotFound, rpcErr.Code)
}

func TestAdminSetMessageSenderValidatesBeforeSaveAndRollsBack(t *testing.T) {
	setupDCJSONRPCTestDB(t)
	messageSender.All()

	// 1. Invalid JSON rejected before persisting.
	require.NoError(t, database.SaveMessageSenderConfig(&models.MessageSenderProvider{
		Name:     "email",
		Addition: `{"host":"smtp.good.example","port":587}`,
	}))
	_, rpcErr := adminSetMessageSender(context.Background(), rpc.NewRequest(1, "admin:setMessageSenderProvider", map[string]any{
		"name":     "email",
		"addition": `{corrupt`,
	}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.InvalidParams, rpcErr.Code)
	stored, err := database.GetMessageSenderConfigByName("email")
	require.NoError(t, err)
	assert.Equal(t, `{"host":"smtp.good.example","port":587}`, stored.Addition)

	// 2. Rollback newly inserted row when LoadProvider fails.
	calls := 0
	msfactory.RegisterMessageSender(func() msfactory.IMessageSender {
		calls++
		// Call #1 is RegisterMessageSender schema inspection; #2 is ValidateProviderConfig;
		// #3 is LoadProvider (fails to exercise rollback).
		if calls >= 3 {
			return &dc03TestSender{initErr: errors.New("boom during load")}
		}
		return &dc03TestSender{}
	})
	require.NoError(t, config.Set(config.NotificationRoutesKey, map[string][]string{
		"offline": {"dc03-rpc-provider"},
	}))
	_, rpcErr = adminSetMessageSender(context.Background(), rpc.NewRequest(2, "admin:setMessageSenderProvider", map[string]any{
		"name":     "dc03-rpc-provider",
		"addition": `{"endpoint":"https://example.invalid"}`,
	}))
	require.NotNil(t, rpcErr)
	assert.Equal(t, rpc.InternalError, rpcErr.Code)
	_, err = database.GetMessageSenderConfigByName("dc03-rpc-provider")
	assert.True(t, errors.Is(err, gorm.ErrRecordNotFound), "inserted row should be rolled back on LoadProvider failure, got %v", err)
}
