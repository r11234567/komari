package metricstore

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/pkg/metric"
	"github.com/stretchr/testify/require"
)

func openPingQueueTestStore(t *testing.T) (*metric.Store, string) {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	path := filepath.Join(dir, "metrics.db")
	s, err := metric.Open(ctx, metric.SQLite(path, metric.WithRetiredLegacyStorage(), metric.WithSQLiteProfile(metric.SQLiteProfileDurable)))
	require.NoError(t, err)
	t.Cleanup(func() { s.Close() })
	require.NoError(t, s.CreateMetric(ctx, metric.Definition{Name: MetricPingLatency, RetentionDays: 30}))
	require.NoError(t, s.EnableTelemetry(ctx, metric.TelemetryConfig{ArchiveDirectory: filepath.Join(dir, "archive")}))
	t.Cleanup(SwapStoreForTest(s))
	return s, path
}

func TestTelemetryPingQueueCancellationAndFlushValidation(t *testing.T) {
	ctx, stop := context.WithTimeout(context.Background(), 10*time.Second)
	defer stop()
	s, _ := openPingQueueTestStore(t)
	require.NoError(t, storeOperations.Acquire(ctx))
	held := true
	defer func() {
		if held {
			storeOperations.Release()
		}
	}()
	const blockedTask = 32123456
	defer UnblockPingTaskWrites([]uint{blockedTask})
	cancelled, cancel := context.WithCancel(ctx)
	defer cancel()
	unassigned := errors.New("task assignment removed")
	now := time.Now().UTC()
	start := func(ctx context.Context, source string, task uint, validate func(models.PingRecord) error) <-chan error {
		done := make(chan error, 1)
		go func() {
			done <- WriteAssignedPingRecord(ctx, models.PingRecord{Client: source, TaskId: task, Time: now, Value: 12}, source, validate)
		}()
		return done
	}
	first := start(cancelled, "cancelled-client", 1, nil)
	second := start(ctx, "valid-client", 1, nil)
	deleted := start(ctx, "deleted-task", blockedTask, nil)
	removed := start(ctx, "removed-assignment", 1, func(models.PingRecord) error { return unassigned })
	require.Eventually(t, func() bool {
		pingWrites.Lock()
		defer pingWrites.Unlock()
		return len(pingWrites.pending) == 4
	}, pingWriteWindow, time.Millisecond)
	BlockPingTaskWrites([]uint{blockedTask})
	cancel()
	require.ErrorIs(t, <-first, context.Canceled)
	select {
	case <-second:
		t.Fatal("client acknowledged before the Store could commit")
	default:
	}
	storeOperations.Release()
	held = false
	require.NoError(t, <-second)
	require.ErrorIs(t, <-deleted, ErrMetricWriteBlocked)
	require.ErrorIs(t, <-removed, unassigned)
	resume, err := pauseAndDrainPingWrites(ctx)
	require.NoError(t, err)
	defer resume()
	d, err := s.Telemetry().Diagnostics(ctx)
	require.NoError(t, err)
	require.EqualValues(t, 2, d.Accepted)
}

func TestTelemetryPingQueueDrainsBeforeClose(t *testing.T) {
	ctx, stop := context.WithTimeout(context.Background(), 10*time.Second)
	defer stop()
	defer clearStoreClosing()
	_, path := openPingQueueTestStore(t)
	now := time.Now().UTC()
	done := make(chan error, 1)
	go func() {
		done <- WritePingRecord(ctx, models.PingRecord{Client: "node", TaskId: 1, Time: now, Value: 12})
	}()
	require.Eventually(t, func() bool {
		pingWrites.Lock()
		defer pingWrites.Unlock()
		return len(pingWrites.pending) == 1
	}, pingWriteWindow, time.Millisecond)
	require.NoError(t, CloseStoreContext(ctx))
	require.NoError(t, <-done)
	reopened, err := metric.Open(ctx, metric.SQLite(path, metric.WithRetiredLegacyStorage(), metric.WithSQLiteProfile(metric.SQLiteProfileDurable)))
	require.NoError(t, err)
	defer reopened.Close()
	require.NoError(t, reopened.EnableTelemetry(ctx, metric.TelemetryConfig{ArchiveDirectory: filepath.Join(filepath.Dir(path), "archive")}))
	d, err := reopened.Telemetry().Diagnostics(ctx)
	require.NoError(t, err)
	require.EqualValues(t, 1, d.Accepted)
}
