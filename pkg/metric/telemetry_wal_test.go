package metric

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func resetTelemetryWAL(t *testing.T, s *Store) {
	t.Helper()
	_, err := s.db.Exec("PRAGMA wal_autocheckpoint=0")
	require.NoError(t, err)
	require.NoError(t, s.CheckpointWAL(context.Background()))
}

func telemetryWALFrames(t *testing.T, dir string) (frames, commits int) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "metrics.db-wal"))
	if errors.Is(err, os.ErrNotExist) || (err == nil && len(data) == 0) {
		return 0, 0
	}
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(data), 32)
	frameSize := 24 + int(binary.BigEndian.Uint32(data[8:12]))
	require.Zero(t, (len(data)-32)%frameSize)
	for offset := 32; offset < len(data); offset += frameSize {
		frames++
		if binary.BigEndian.Uint32(data[offset+4:offset+8]) != 0 {
			commits++
		}
	}
	return frames, commits
}

func TestTelemetryIdleWorkWritesNoWALFrames(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	s, e := telemetryFixture(t, dir)
	now := time.Now()
	require.NoError(t, e.EnsureSchedule(ctx, []ScheduleTask{{Name: "seal", Due: now.Add(time.Hour)}}))
	resetTelemetryWAL(t, s)

	_, _, ran, err := e.DispatchSchedule(ctx, now, func(context.Context, ScheduleTask) (ScheduleOutcome, error) {
		t.Fatal("unexpected maintenance task")
		return ScheduleOutcome{}, nil
	})
	require.NoError(t, err)
	require.False(t, ran)
	n, err := e.DeliverTraffic(ctx, 128, func(context.Context, TelemetryTrafficEvent) error {
		t.Fatal("unexpected traffic delivery")
		return nil
	})
	require.NoError(t, err)
	require.Zero(t, n)
	n, err = e.SummarizeNext(ctx)
	require.NoError(t, err)
	require.Zero(t, n)
	frames, commits := telemetryWALFrames(t, dir)
	require.Zero(t, frames)
	require.Zero(t, commits)
}

func TestTelemetryPingGroupWAL(t *testing.T) {
	ctx := context.Background()
	var counts [2]int
	for mode, groupSize := range []int{1, 5} {
		dir := t.TempDir()
		s, e := telemetryFixture(t, dir)
		require.NoError(t, s.CreateMetric(ctx, Definition{Name: sqliteMergedPingLatencyMetric, RetentionDays: 30}))
		now := time.Now().UTC()
		var input []TelemetryPing
		for task := 1; task <= 21; task++ {
			for node := 1; node <= 5; node++ {
				p := Point{MetricName: sqliteMergedPingLatencyMetric, EntityID: fmt.Sprint(node), Timestamp: now, Tags: map[string]string{"task_id": fmt.Sprint(task)}, Value: 12}
				input = append(input, TelemetryPing{Point: p, AssignmentID: fmt.Sprintf("next/%d", task)})
				p.Timestamp = now.Add(-time.Minute)
				_, err := e.Accept(ctx, TelemetryBatch{Source: p.EntityID, Identity: fmt.Sprintf("initial/%d", task), Points: []Point{p}}, now)
				require.NoError(t, err)
			}
		}
		summarizeAll(t, e)
		resetTelemetryWAL(t, s)
		for start := 0; start < len(input); start += groupSize {
			if groupSize == 1 {
				p := input[start]
				_, err := e.Accept(ctx, TelemetryBatch{Source: p.Point.EntityID, Identity: "ping-assignment/" + p.AssignmentID, Points: []Point{p.Point}}, now)
				require.NoError(t, err)
				continue
			}
			results, err := e.AcceptPingGroup(ctx, input[start:start+groupSize], now)
			require.NoError(t, err)
			for _, result := range results {
				require.NoError(t, result.Err)
				require.False(t, result.Receipt.Duplicate)
			}
		}
		frames, commits := telemetryWALFrames(t, dir)
		counts[mode] = frames
		t.Logf("%d results per transaction: %d WAL frames, %d commits", groupSize, frames, commits)
		require.Equal(t, len(input)/groupSize, commits)
		require.EqualValues(t, 210, telemetryCount(t, e, "receipts"))
	}
	require.Less(t, counts[1], counts[0])
}

func TestTelemetryPingGroupIsolationAndDurability(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	s, e := telemetryFixture(t, dir)
	require.NoError(t, s.CreateMetric(ctx, Definition{Name: sqliteMergedPingLatencyMetric, RetentionDays: 30}))
	now := time.Now().UTC()
	point := func(node string, at time.Time) Point {
		return Point{MetricName: sqliteMergedPingLatencyMetric, EntityID: node, Timestamp: at, Value: 12, Tags: map[string]string{"task_id": "1"}}
	}
	legacy := point("legacy", now)
	require.NoError(t, e.WritePoints(ctx, []Point{legacy}))
	a := TelemetryPing{Point: point("a", now), AssignmentID: "assignment-a"}
	b := TelemetryPing{Point: point("b", now), AssignmentID: "assignment-b"}
	invalid := TelemetryPing{Point: point("invalid", now.Add(time.Hour)), AssignmentID: "bad"}
	retry := a
	retry.Point.Value++
	resetTelemetryWAL(t, s)
	failure := errors.New("ingest interrupted")
	e.cfg.Fault = func(stage string) error {
		if stage == "ingest-before-commit" {
			return failure
		}
		return nil
	}
	_, err := e.AcceptPingGroup(ctx, []TelemetryPing{a, b}, now)
	require.ErrorIs(t, err, failure)
	_, commits := telemetryWALFrames(t, dir)
	require.Zero(t, commits)
	require.EqualValues(t, 1, telemetryCount(t, e, "receipts"))
	e.cfg.Fault = nil
	got, err := e.AcceptPingGroup(ctx, []TelemetryPing{a, invalid, b, retry, {Point: legacy}}, now)
	require.NoError(t, err)
	require.NoError(t, got[0].Err)
	require.ErrorIs(t, got[1].Err, ErrInvalidArgument)
	require.NoError(t, got[2].Err)
	require.True(t, got[3].Receipt.Duplicate)
	require.Equal(t, got[0].Receipt.IngestID, got[3].Receipt.IngestID)
	require.True(t, got[4].Receipt.Duplicate)
	_, commits = telemetryWALFrames(t, dir)
	require.Equal(t, 1, commits)
	require.Empty(t, e.TrafficChanges())
	require.NoError(t, e.Close())
	require.NoError(t, s.Close())
	_, reopened := telemetryFixture(t, dir)
	require.EqualValues(t, 3, telemetryCount(t, reopened, "receipts"))
	got, err = reopened.AcceptPingGroup(ctx, []TelemetryPing{a, b}, now)
	require.NoError(t, err)
	require.True(t, got[0].Receipt.Duplicate)
	require.True(t, got[1].Receipt.Duplicate)
}

func TestTelemetryPingGroupRollsBackOnlyRejectedReceipt(t *testing.T) {
	ctx := context.Background()
	s, e := telemetryFixture(t, "")
	require.NoError(t, s.CreateMetric(ctx, Definition{Name: sqliteMergedPingLatencyMetric, RetentionDays: 30}))
	// Fill one source's catalog. A new series fails after receipt and segment
	// insertion, which exercises rollback to the item's savepoint.
	_, err := s.db.Exec("WITH RECURSIVE ids(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM ids WHERE n<1024) " +
		"INSERT INTO metric_telemetry_series (id,metric,entity,tags) SELECT 'filled-'||n,'ping.latency_ms','full','{}' FROM ids")
	require.NoError(t, err)
	now := time.Now()
	ping := func(source string) TelemetryPing {
		return TelemetryPing{Point: Point{MetricName: sqliteMergedPingLatencyMetric, EntityID: source,
			Timestamp: now, Tags: map[string]string{"task_id": "1"}, Value: 12}, AssignmentID: "one"}
	}
	got, err := e.AcceptPingGroup(ctx, []TelemetryPing{ping("first"), ping("full"), ping("last")}, now)
	require.NoError(t, err)
	require.NoError(t, got[0].Err)
	require.ErrorIs(t, got[1].Err, ErrTelemetryBackpressure)
	require.NoError(t, got[2].Err)
	require.EqualValues(t, 2, got[2].Receipt.IngestID)
	for _, table := range []string{"segments", "receipts", "hot", "members"} {
		require.EqualValues(t, 2, telemetryCount(t, e, table), table)
	}
}

func TestSQLiteReplacementConnectionKeepsPragmas(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "metrics.db")
	s, err := Open(ctx, SQLite(path, WithRetiredLegacyStorage(), WithSQLitePageSize(8192),
		WithSQLiteProfile(SQLiteProfileDurable), WithSQLiteWALAutoCheckpoint(1000),
		WithSQLiteJournalSizeLimit(16<<20), WithSQLiteReadPool(2), WithSQLiteCacheSizeKB(4096),
		WithSQLiteReadCacheSizeKB(2048), WithSQLiteTempStoreMemory(true), WithMaxOpenConns(1)))
	require.NoError(t, err)
	defer s.Close()
	for _, role := range []struct {
		name  string
		db    *sql.DB
		cache int
	}{{"writer", s.db, -4096}, {"reader", s.readDB, -2048}} {
		t.Run(role.name, func(t *testing.T) {
			conn, err := role.db.Conn(ctx)
			require.NoError(t, err)
			require.ErrorIs(t, conn.Raw(func(any) error { return driver.ErrBadConn }), driver.ErrBadConn)
			conn.Close()
			for name, want := range map[string]int{
				"synchronous": 2, "wal_autocheckpoint": 1000, "journal_size_limit": 16 << 20,
				"cache_size": role.cache, "page_size": 8192, "temp_store": 2, "auto_vacuum": 2,
				"foreign_keys": 1,
			} {
				var got int
				require.NoError(t, role.db.QueryRowContext(ctx, "PRAGMA "+name).Scan(&got))
				require.Equal(t, want, got, name)
			}
			var journal string
			require.NoError(t, role.db.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&journal))
			require.Equal(t, "wal", journal)
		})
	}
	settings, err := s.SQLiteWALSettings(ctx)
	require.NoError(t, err)
	require.Equal(t, SQLiteWALSettings{JournalMode: "wal", AutoCheckpointPages: 1000, JournalSizeLimitBytes: 16 << 20}, settings)

	_, err = s.db.ExecContext(ctx, "PRAGMA wal_autocheckpoint=4096; PRAGMA journal_size_limit=33554432")
	require.NoError(t, err)
	settings, err = s.SQLiteWALSettings(ctx)
	require.NoError(t, err)
	require.Equal(t, SQLiteWALSettings{JournalMode: "wal", AutoCheckpointPages: 4096, JournalSizeLimitBytes: 32 << 20}, settings)
}

func TestSQLiteReadPoolLeavesJournalModeAlone(t *testing.T) {
	ctx := t.Context()
	dsn := sqliteFileDSN(filepath.Join(t.TempDir(), "metrics.db"))
	s, err := Open(ctx, SQLite(dsn, WithRetiredLegacyStorage()))
	require.NoError(t, err)
	defer s.Close()
	require.NoError(t, s.CheckpointWAL(ctx))
	var journal string
	require.NoError(t, s.db.QueryRowContext(ctx, "PRAGMA journal_mode = DELETE").Scan(&journal))
	require.Equal(t, "delete", journal)

	readDB := s.openSQLitePool(dsn+"&_journal_mode=WAL&_journal=WAL", 2048, false)
	defer readDB.Close()
	require.NoError(t, readDB.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&journal))
	require.Equal(t, "delete", journal)
}
