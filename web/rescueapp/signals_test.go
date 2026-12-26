package rescueapp

import (
	"context"
	"testing"
	"time"

	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	commonv1 "github.com/r11234567/komari-proto/gen/go/komari/common/v1"
	rescuev1 "github.com/r11234567/komari-proto/gen/go/komari/rescue/v1"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestRescueSignalOnlyLivesWhileWatched(t *testing.T) {
	const key = "session:signal-test"
	signalKey(key)
	if signals.byKey[key] != nil {
		t.Fatal("notification retained an unwatched session")
	}
	first, releaseFirst := SubscribeSignal(key)
	second, releaseSecond := SubscribeSignal(key)
	defer releaseFirst()
	defer releaseSecond()
	old := first()
	if second() != old {
		t.Fatal("subscribers did not share the same notification")
	}
	signalKey(key)
	select {
	case <-old:
	default:
		t.Fatal("the current notification was not delivered")
	}
	if first() == old {
		t.Fatal("notification was not renewed")
	}
	releaseFirst()
	releaseFirst()
	if signals.byKey[key] == nil {
		t.Fatal("first release removed a second subscriber")
	}
	releaseSecond()
	if signals.byKey[key] != nil {
		t.Fatal("last release did not remove the key")
	}
}

func TestRescueReaperAndTerminalOutputOverflow(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:rescueapp_wave2_test?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&models.RescueSession{}, &models.RescueEvent{}); err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	restore := dbcore.SetDBInstanceForTest(db)
	t.Cleanup(func() {
		restore()
		_ = sqlDB.Close()
	})

	// 1. Overdue RUNNING session from a previous helper instance and orphan QUEUED session
	// are both reaped by StartReaper / ReapOverdueSessions.
	oldStart := time.Now().UTC().Add(-20 * time.Minute)
	oldCreate := time.Now().UTC().Add(-30 * time.Minute)
	if err := db.Create(&models.RescueSession{
		ID: "stale-running", Client: "agent-a", Action: int32(rescuev1.RescueAction_RESCUE_ACTION_DIAGNOSTICS),
		Arguments: "[]", State: int32(commonv1.OperationState_OPERATION_STATE_RUNNING),
		HelperInstanceID: "old-helper", TimeoutSeconds: 60, MaxOutputBytes: 1024,
		CreatedAt: oldCreate, StartedAt: &oldStart,
	}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&models.RescueSession{
		ID: "stale-queued", Client: "agent-b", Action: int32(rescuev1.RescueAction_RESCUE_ACTION_DIAGNOSTICS),
		Arguments: "[]", State: int32(commonv1.OperationState_OPERATION_STATE_QUEUED),
		TimeoutSeconds: 60, MaxOutputBytes: 1024, CreatedAt: oldCreate,
	}).Error; err != nil {
		t.Fatal(err)
	}

	prevInterval := rescueReapInterval
	rescueReapInterval = 20 * time.Millisecond
	t.Cleanup(func() { rescueReapInterval = prevInterval })
	stop := StartReaper(context.Background())
	stop()

	for _, id := range []string{"stale-running", "stale-queued"} {
		sess, err := GetSession(id)
		if err != nil {
			t.Fatal(err)
		}
		if sess.State != commonv1.OperationState_OPERATION_STATE_DEADLINE_EXCEEDED {
			t.Fatalf("session %s state = %v, want DEADLINE_EXCEEDED", id, sess.State)
		}
	}

	// 2. Terminal rescue event exceeding MaxOutputBytes truncates and converges to FAILED.
	now := time.Now().UTC()
	if err := db.Create(&models.RescueSession{
		ID: "overflow-1", Client: "agent-c", Action: int32(rescuev1.RescueAction_RESCUE_ACTION_DIAGNOSTICS),
		Arguments: "[]", State: int32(commonv1.OperationState_OPERATION_STATE_RUNNING),
		HelperInstanceID: "helper-c", TimeoutSeconds: 120, MaxOutputBytes: 8, OutputBytes: 5,
		CreatedAt: now, StartedAt: &now,
	}).Error; err != nil {
		t.Fatal(err)
	}
	if _, err := ReportEvent("agent-c", "helper-c", &rescuev1.RescueEvent{
		SessionId: "overflow-1", Sequence: 1, State: commonv1.OperationState_OPERATION_STATE_RUNNING,
		Output: []byte("1234"),
	}); err == nil {
		t.Fatal("expected non-terminal overflow to be rejected")
	}
	if _, err := ReportEvent("agent-c", "helper-c", &rescuev1.RescueEvent{
		SessionId: "overflow-1", Sequence: 1, State: commonv1.OperationState_OPERATION_STATE_SUCCEEDED,
		Output: []byte("ABCDEF"),
	}); err != nil {
		t.Fatalf("expected terminal overflow to converge, got %v", err)
	}
	sess, err := GetSession("overflow-1")
	if err != nil {
		t.Fatal(err)
	}
	if sess.State != commonv1.OperationState_OPERATION_STATE_FAILED {
		t.Fatalf("overflow state = %v, want FAILED", sess.State)
	}
	if sess.OutputBytes != 8 {
		t.Fatalf("overflow OutputBytes = %d, want 8", sess.OutputBytes)
	}
}
