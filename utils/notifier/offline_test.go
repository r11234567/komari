package notifier

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/pkg/config"
	"github.com/komari-monitor/komari/utils/messageSender"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestOnlineStateRecordedBeforeNotificationIsEnabled(t *testing.T) {
	state := &notificationState{isFirstConnection: true}
	if notify, duplicate := recordOnlineConnection(state, 42); notify || duplicate {
		t.Fatalf("first connection result = notify %v, duplicate %v", notify, duplicate)
	}

	now := time.Date(2026, 7, 23, 10, 0, 0, 0, time.UTC)
	if !beginOfflineGrace(state, 42, now) {
		t.Fatal("first disconnect after enabling notifications did not enter the grace period")
	}
	if !state.pendingOfflineSince.Equal(now) {
		t.Fatalf("pending offline time = %v, want %v", state.pendingOfflineSince, now)
	}
}

func TestOfflineStateRejectsStaleConnection(t *testing.T) {
	state := &notificationState{isFirstConnection: true}
	recordOnlineConnection(state, 100)
	recordOnlineConnection(state, 101)

	if beginOfflineGrace(state, 100, time.Now().UTC()) {
		t.Fatal("stale connection entered the offline grace period")
	}
	if !state.pendingOfflineSince.IsZero() {
		t.Fatalf("stale connection changed pending offline time: %v", state.pendingOfflineSince)
	}
}

func TestReconnectDuringGraceCancelsPreviousOfflineEvent(t *testing.T) {
	state := &notificationState{isFirstConnection: true}
	recordOnlineConnection(state, 200)
	if !beginOfflineGrace(state, 200, time.Now().UTC()) {
		t.Fatal("current connection did not enter the offline grace period")
	}

	if notify, duplicate := recordOnlineConnection(state, 201); notify || duplicate {
		t.Fatalf("grace-period reconnect result = notify %v, duplicate %v", notify, duplicate)
	}
	if !state.pendingOfflineSince.IsZero() {
		t.Fatalf("reconnect did not cancel pending offline event: %v", state.pendingOfflineSince)
	}
	if beginOfflineGrace(state, 200, time.Now().UTC()) {
		t.Fatal("old connection event was accepted after reconnect")
	}
	if !beginOfflineGrace(state, 201, time.Now().UTC()) {
		t.Fatal("current connection event was rejected after reconnect")
	}
}

func TestShutdownOfflineNotifierCancelsPendingGrace(t *testing.T) {
	InitOfflineNotifier()
	t.Cleanup(InitOfflineNotifier)

	ctx, ok := acquireOfflineWork()
	if !ok {
		t.Fatal("expected acquireOfflineWork to succeed after InitOfflineNotifier")
	}
	exited := make(chan struct{})
	go func() {
		defer offlineWg.Done()
		defer close(exited)
		timer := time.NewTimer(10 * time.Second)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
		}
	}()

	shutdownCtx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	start := time.Now()
	if err := ShutdownOfflineNotifier(shutdownCtx); err != nil {
		t.Fatalf("ShutdownOfflineNotifier: %v", err)
	}
	if time.Since(start) > time.Second {
		t.Fatal("ShutdownOfflineNotifier waited for full grace timer")
	}
	<-exited
	if _, ok := acquireOfflineWork(); ok {
		t.Fatal("acquireOfflineWork must reject new work after shutdown")
	}
}

type blockingOfflineChannel struct {
	entered  chan struct{}
	canceled chan struct{}
}

func (c *blockingOfflineChannel) Send(ctx context.Context, _ messageSender.Notification, _ map[string]any) error {
	select {
	case <-c.entered:
	default:
		close(c.entered)
	}
	<-ctx.Done()
	select {
	case <-c.canceled:
	default:
		close(c.canceled)
	}
	return ctx.Err()
}

func (c *blockingOfflineChannel) Unload() error { return nil }

func TestShutdownOfflineNotifierCancelsInFlightMessageSend(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "offline.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	if err := db.AutoMigrate(&models.Client{}, &models.OfflineNotification{}, &models.MessageSenderProvider{}, &models.Log{}); err != nil {
		t.Fatal(err)
	}
	restoreDB := dbcore.SetDBInstanceForTest(db)
	t.Cleanup(restoreDB)
	config.SetDb(db)

	const clientID = "offline-cancel-client"
	if err := db.Create(&models.Client{UUID: clientID, Name: "node-1"}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&models.OfflineNotification{Client: clientID, Enable: true}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&models.MessageSenderProvider{Name: "test-offline-cancel", Addition: "{}"}).Error; err != nil {
		t.Fatal(err)
	}
	if err := config.Set(config.NotificationEnabledKey, true); err != nil {
		t.Fatal(err)
	}
	if err := config.Set(config.NotificationDigestEnabledKey, false); err != nil {
		t.Fatal(err)
	}
	if err := config.Set(config.NotificationRoutesKey, map[string][]string{
		messageSender.KindOnline: {"test-offline-cancel"},
	}); err != nil {
		t.Fatal(err)
	}

	ch := &blockingOfflineChannel{
		entered:  make(chan struct{}),
		canceled: make(chan struct{}),
	}
	if err := messageSender.RegisterNotificationChannel("test-offline-cancel", models.Configuration{}, ch); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = messageSender.UnregisterNotificationChannel("test-offline-cancel")
	})

	InitOfflineNotifier()
	t.Cleanup(InitOfflineNotifier)
	t.Cleanup(func() { ForgetClient(clientID) })

	// First connection establishes baseline state; second connection triggers OnlineNotification send.
	state := getOrInitState(clientID)
	recordOnlineConnection(state, 1)
	state.mu.Lock()
	state.isConnExist = false
	state.pendingOfflineSince = time.Time{}
	state.mu.Unlock()

	OnlineNotification(clientID, 2)

	select {
	case <-ch.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("OnlineNotification did not reach messageSender channel")
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := ShutdownOfflineNotifier(shutdownCtx); err != nil {
		t.Fatalf("ShutdownOfflineNotifier failed to cancel in-flight send: %v", err)
	}
	select {
	case <-ch.canceled:
	case <-time.After(time.Second):
		t.Fatal("channel send context was not canceled by ShutdownOfflineNotifier")
	}
}
