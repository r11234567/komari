package qgaalerts

import (
	"context"
	"errors"
	"github.com/google/uuid"
	"github.com/komari-monitor/komari/database/models"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"path/filepath"
	"testing"
	"time"
)

func TestAuditNotificationRetryAndCoalescing(t *testing.T) {
	db, e := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "qga.db")))
	require.NoError(t, e)
	sqlDB, e := db.DB()
	require.NoError(t, e)
	t.Cleanup(func() { require.NoError(t, sqlDB.Close()) })
	require.NoError(t, db.AutoMigrate(&models.QGAOperation{}, &models.Client{}))
	ctx := context.Background()
	node, id := uuid.NewString(), uuid.NewString()
	require.NoError(t, db.Create(&models.Client{UUID: node, Name: "test-node"}).Error)
	now := time.Now().UTC().Truncate(time.Minute)
	enqueue := func(id, op string, ts time.Time) error { return Enqueue(ctx, db, node, id, op, ts, now) }
	require.Error(t, enqueue(id, "guest-ping", now))
	require.Error(t, enqueue(id, "exec_requested", now.Add(-time.Hour)))
	require.NoError(t, enqueue(id, "exec_requested", now))
	require.NoError(t, enqueue(id, "exec_requested", now))
	require.NoError(t, enqueue(uuid.NewString(), "exec_requested", now))
	require.NoError(t, enqueue(uuid.NewString(), "exec_status_requested", now.Add(time.Second)))
	calls := 0
	send := func(m models.EventMessage) error {
		calls++
		require.Equal(t, "qga", m.Kind)
		require.Contains(t, m.Message, "test-node")
		if calls == 1 {
			return errors.New("offline")
		}
		return nil
	}
	require.NoError(t, Dispatch(ctx, db, now, send))
	require.NoError(t, Dispatch(ctx, db, now.Add(time.Second), send))
	require.Equal(t, 1, calls)
	require.NoError(t, Dispatch(ctx, db, now.Add(2*time.Minute), send))
	require.NoError(t, Dispatch(ctx, db, now.Add(time.Hour), send))
	require.Equal(t, 2, calls)

	recent, e := Recent(ctx, db)
	require.NoError(t, e)
	require.Len(t, recent, 2)
	require.Equal(t, "exec_status_requested", recent[0].Operation)
	require.Equal(t, "exec_requested", recent[1].Operation)
	require.Equal(t, "test-node", recent[0].NodeName)
	require.Equal(t, node, recent[0].Node)
	require.NoError(t, db.Model(&models.QGAOperation{}).Where("node = ?", node).Update("received_at", now.Add(-retention-time.Hour)).Error)
	recent, e = Recent(ctx, db)
	require.NoError(t, e)
	require.Empty(t, recent)
}
