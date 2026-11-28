package trafficevidence

import (
	"database/sql"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	metrics "github.com/r11234567/komari-proto/gen/go/komari/metrics/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestTrafficEvidenceMigratesLegacyRowsWithoutInventingReceiptTime(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "old.db")
	old, err := sql.Open("sqlite3", path)
	require.NoError(t, err)
	_, err = old.Exec(`CREATE TABLE evidence (
		agent_id TEXT NOT NULL, kind TEXT NOT NULL, record_id TEXT NOT NULL,
		revision INTEGER NOT NULL, expires_at INTEGER NOT NULL,
		summary BLOB NOT NULL, detail BLOB, finalized INTEGER NOT NULL,
		PRIMARY KEY (agent_id, kind, record_id)
	)`)
	require.NoError(t, err)
	now := time.Now().UTC()
	hour := now.Truncate(time.Hour).Add(-time.Hour)
	triggered := now.Add(-72*time.Hour - time.Second)
	end := triggered.Add(time.Minute)
	event, err := proto.Marshal(&metrics.TrafficEvidenceIncident{TriggeredAt: timestamppb.New(triggered)})
	require.NoError(t, err)
	_, err = old.Exec(`INSERT INTO evidence VALUES
		('a','hour','h',?,?,?,NULL,0), ('a','incident','i',?,?,?,NULL,1)`,
		hour.Add(time.Hour).UnixNano(), hour.Add(HourRetention).UnixNano(), []byte("legacy"),
		end.UnixNano(), end.Add(IncidentRetention).UnixNano(), event)
	require.NoError(t, err)
	require.NoError(t, old.Close())
	store, err := Open(path)
	require.NoError(t, err)
	defer store.Close()
	nodes, err := store.Overview(ctx, "alice", now)
	require.NoError(t, err)
	require.Equal(t, []byte("legacy"), nodes["a"].Hour.Summary)
	require.True(t, nodes["a"].Hour.Received.IsZero())
	require.Zero(t, nodes["a"].Counts.Recent, "count incident trigger, not its last revision")
	status, err := store.Storage(ctx, now)
	require.NoError(t, err)
	require.Equal(t, hour, status.OldestHour)
}

func TestRetentionPreservesDefaultsAndDoesNotResurrectDeletedRows(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "evidence", "store.db")
	now := time.Now().UTC().Truncate(time.Hour).Add(10 * time.Minute)
	store, err := Open(path)
	require.NoError(t, err)
	defaults := Retention{7, 72}
	policy, err := store.Retention(ctx)
	require.NoError(t, err)
	require.Equal(t, defaults, policy)

	long := Retention{10, 144}
	began := now.Add(-4 * 24 * time.Hour)
	require.NoError(t, store.SetRetention(ctx, long, defaults, began))
	for i := range 200 {
		hour := now.Truncate(time.Hour).Add(-time.Duration(i) * time.Hour)
		require.NoError(t, store.Put(ctx, "a", Hour, hour.Format(time.RFC3339), hour.Add(30*time.Second), hour, time.Time{}, now, []byte("hour"), nil, false))
	}
	// Old policy's cutoff applies at the time it was replaced, not at every read.
	window, err := store.HourWindow(ctx, "a", now, 240)
	require.NoError(t, err)
	require.Len(t, window, 200)
	window, err = store.HourWindow(ctx, "a", now, 24)
	require.NoError(t, err)
	require.Len(t, window, 24)
	small := Retention{1, 1}
	hours, _, err := store.RetentionImpact(ctx, small, now)
	require.NoError(t, err)
	require.EqualValues(t, 176, hours)
	require.NoError(t, store.SetRetention(ctx, small, long, now))
	require.ErrorIs(t, store.SetRetention(ctx, defaults, long, now), ErrRetentionChanged)
	require.NoError(t, store.SetRetention(ctx, long, small, now))
	old := now.Add(-2 * 24 * time.Hour).Truncate(time.Hour)
	require.NoError(t, store.Put(ctx, "a", Hour, old.Format(time.RFC3339), old.Add(time.Hour), old, time.Time{}, now, []byte("replayed"), nil, true))
	window, err = store.HourWindow(ctx, "a", now, 240)
	require.NoError(t, err)
	require.Len(t, window, 24)
	require.NoError(t, store.Close())
	store, err = Open(path)
	require.NoError(t, err)
	defer store.Close()
	policy, err = store.Retention(ctx)
	require.NoError(t, err)
	require.Equal(t, long, policy)
}

func TestOverviewCountsTriggerTimeAndKeepsReadStatePerAccount(t *testing.T) {
	ctx := t.Context()
	store, err := Open(filepath.Join(t.TempDir(), "store.db"))
	require.NoError(t, err)
	defer store.Close()
	now := time.Now().UTC().Truncate(time.Second)
	cut := now.Add(-72 * time.Hour)
	for _, event := range []struct {
		agent, id string
		triggered time.Time
	}{
		{"a", "boundary", cut}, {"a", "recent", cut.Add(time.Second)}, {"b", "recent", now.Add(-time.Minute)},
	} {
		end := event.triggered.Add(15 * time.Second)
		require.NoError(t, store.Put(ctx, event.agent, Incident, event.id, end, end, event.triggered, now, []byte(event.id), []byte("detail"), true))
	}
	require.NoError(t, store.MarkRead(ctx, "a", "recent", "alice", now))
	require.NoError(t, store.MarkRead(ctx, "a", "recent", "alice", now))
	require.ErrorIs(t, store.MarkRead(ctx, "a", "unknown", "bob", now), sql.ErrNoRows)
	mine, err := store.Overview(ctx, "alice", now)
	require.NoError(t, err)
	require.Equal(t, Counts{1, 0}, mine["a"].Counts)
	require.Equal(t, Counts{1, 1}, mine["b"].Counts)
	other, err := store.Overview(ctx, "bob", now)
	require.NoError(t, err)
	require.Equal(t, Counts{1, 1}, other["a"].Counts)
	rows, count, err := store.Incidents(ctx, "a", "alice", now)
	require.NoError(t, err)
	require.Len(t, rows, 2)
	require.True(t, rows[0].Read)
	require.Equal(t, mine["a"].Counts, count)
	require.NoError(t, store.Prune(ctx, now.Add(72*time.Hour)))
	var left int
	require.NoError(t, store.db.QueryRow("SELECT count(*) FROM evidence_read").Scan(&left))
	require.Zero(t, left)
}

func BenchmarkOverview500Nodes(b *testing.B) {
	ctx := b.Context()
	store, err := Open(filepath.Join(b.TempDir(), "store.db"))
	require.NoError(b, err)
	defer store.Close()
	now := time.Now().UTC().Truncate(time.Hour).Add(10 * time.Minute)
	tx, err := store.db.BeginTx(ctx, nil)
	require.NoError(b, err)
	insert, err := tx.PrepareContext(ctx, `
		INSERT INTO evidence (agent_id,kind,record_id,revision,expires_at,summary,finalized,captured_at,received_at,triggered_at)
		VALUES (?,?,?,?,?,?,0,?,?,?)
	`)
	require.NoError(b, err)
	for i := range 500 {
		id := strconv.Itoa(i)
		for j := range 168 {
			hour := now.Truncate(time.Hour).Add(-time.Duration(j) * time.Hour)
			end := minTime(hour.Add(time.Hour), now)
			_, err := insert.ExecContext(ctx, id, Hour, hour.Format(time.RFC3339), end.UnixNano(),
				hour.Add(HourRetention).UnixNano(), []byte("hour"), hour.UnixNano(), end.UnixNano(), 0)
			require.NoError(b, err)
		}
		for j := range 5 {
			ended := now.Add(-time.Duration(j+1) * time.Hour)
			_, err := insert.ExecContext(ctx, id, Incident, strconv.Itoa(j), ended.UnixNano(),
				ended.Add(IncidentRetention).UnixNano(), []byte("event"), ended.UnixNano(), ended.UnixNano(), ended.UnixNano())
			require.NoError(b, err)
		}
	}
	require.NoError(b, insert.Close())
	require.NoError(b, tx.Commit())
	b.ReportAllocs()
	for b.Loop() {
		nodes, err := store.Overview(ctx, "alice", now)
		if err != nil || len(nodes) != 500 || nodes["0"].Counts.Recent != 5 {
			b.Fatalf("unexpected result: %d nodes, %v", len(nodes), err)
		}
	}
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
