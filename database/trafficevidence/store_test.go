package trafficevidence

import (
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSQLiteMaintenanceCollectsExpiredEvidenceSpace(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "store.db")
	s, err := Open(path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })
	now := time.Now().UTC()
	require.NoError(t, s.Put(ctx, "node-a", Incident, "kept", now, now, now, now, []byte("summary"), []byte("detail"), true))
	// Populate the actual evidence table with an expired record and let the
	// retention path clear it, without relying on the upload size limit.
	_, err = s.db.ExecContext(ctx, `INSERT INTO evidence
		(agent_id,kind,record_id,revision,expires_at,summary,detail,finalized,captured_at)
		VALUES('node-a','incident','expired',0,0,x'00',zeroblob(36*1024*1024),1,0)`)
	require.NoError(t, err)
	require.NoError(t, s.Prune(ctx, now))
	var mode string
	require.NoError(t, s.db.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode))
	require.Equal(t, "wal", mode)
	_, err = s.db.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)")
	require.NoError(t, err)
	before, err := os.Stat(path)
	require.NoError(t, err)
	status, err := s.SQLiteMaintenanceStatus(ctx)
	require.NoError(t, err)
	require.EqualValues(t, 2, status.AutoVacuum)
	require.Nil(t, status.LastBatch)
	bytes, err := s.IncrementalReclaim(ctx)
	require.NoError(t, err)
	require.Positive(t, bytes)
	_, err = s.db.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)")
	require.NoError(t, err)
	after, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, bytes, before.Size()-after.Size())
	got, err := s.Detail(ctx, "node-a", "kept", now)
	require.NoError(t, err)
	require.Equal(t, "detail", string(got))
}

func TestStorageIncludesWALAndReclaimSpaceDefersFast(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "store.db")
	s, err := Open(path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	now := time.Now().UTC()
	require.NoError(t, s.Put(ctx, "node-a", Incident, "a", now, now, now, now, []byte("s"), make([]byte, 16384), true))

	reader, err := sql.Open("sqlite3", "file:"+filepath.ToSlash(path)+"?mode=ro&_busy_timeout=2000")
	require.NoError(t, err)
	t.Cleanup(func() { _ = reader.Close() })
	tx, err := reader.Begin()
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	var cnt int
	require.NoError(t, tx.QueryRow("SELECT COUNT(*) FROM evidence").Scan(&cnt))

	require.NoError(t, s.Put(ctx, "node-a", Incident, "b", now, now, now, now, []byte("s"), make([]byte, 32768), true))
	filesBefore, err := s.StorageFiles()
	require.NoError(t, err)
	storage, err := s.Storage(ctx, now)
	require.NoError(t, err)
	require.EqualValues(t, filesBefore.Total(), storage.Bytes)

	start := time.Now()
	reclaimErr := s.ReclaimSpace(ctx)
	elapsed := time.Since(start)
	filesAfter, err := s.StorageFiles()
	require.NoError(t, err)

	require.ErrorIs(t, reclaimErr, ErrSQLiteReclaimDeferred)
	require.Less(t, elapsed, 3*time.Second)
	require.LessOrEqual(t, filesAfter.WAL, filesBefore.WAL)
	var busyTimeout int
	require.NoError(t, s.db.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&busyTimeout))
	require.Equal(t, 2000, busyTimeout)
}

func TestSQLiteMaintenancePreservesExistingEvidenceMode(t *testing.T) {
	for _, mode := range []struct {
		name  string
		value int
	}{{"NONE", 0}, {"FULL", 1}} {
		t.Run(mode.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "store.db")
			legacy, err := sql.Open("sqlite3", path)
			require.NoError(t, err)
			defer legacy.Close()
			_, err = legacy.Exec("PRAGMA auto_vacuum=" + mode.name + "; CREATE TABLE retained (v TEXT); INSERT INTO retained VALUES ('kept')")
			require.NoError(t, err)
			require.NoError(t, legacy.Close())
			s, err := Open(path)
			require.NoError(t, err)
			defer s.Close()
			status, err := s.SQLiteMaintenanceStatus(t.Context())
			require.NoError(t, err)
			require.EqualValues(t, mode.value, status.AutoVacuum)
			var v string
			require.NoError(t, s.db.QueryRow("SELECT v FROM retained").Scan(&v))
			require.Equal(t, "kept", v)
		})
	}
}

func TestTrafficEvidenceSurvivesRestartAndExpiresFromCaptureTime(t *testing.T) {
	ctx := t.Context()
	path := filepath.Join(t.TempDir(), "evidence", "store.db")
	now := time.Now().UTC()
	store, err := Open(path)
	require.NoError(t, err)
	early := now.Add(-time.Minute)
	require.NoError(t, store.Put(ctx, "node-a", Incident, "a", early, early, early, now, []byte("collecting"), []byte("initial detail"), false))
	require.NoError(t, store.Put(ctx, "node-a", Incident, "a", now, now, early, now, []byte("summary"), []byte("192.0.2.2"), true))
	require.NoError(t, store.Put(ctx, "node-a", Incident, "a", now.Add(time.Minute), now.Add(time.Minute), early, now, []byte("changed"), []byte("changed"), true))
	require.NoError(t, store.Put(ctx, "node-a", Hour, "h", now, now, time.Time{}, now, []byte("old hour"), nil, false))
	require.NoError(t, store.Put(ctx, "node-a", Hour, "h", now.Add(time.Minute), now, time.Time{}, now, []byte("new hour"), nil, false))
	require.NoError(t, store.Put(ctx, "node-a", Hour, "h", now, now, time.Time{}, now, []byte("obsolete hour"), nil, false))
	require.NoError(t, store.Close())

	store, err = Open(path)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, store.Close()) })
	rows, err := store.List(ctx, "node-a", Incident, now)
	require.NoError(t, err)
	require.Equal(t, [][]byte{[]byte("summary")}, rows)
	rows, err = store.List(ctx, "node-a", Hour, now)
	require.NoError(t, err)
	require.Equal(t, [][]byte{[]byte("new hour")}, rows)
	raw, err := store.Detail(ctx, "node-a", "a", now)
	require.NoError(t, err)
	require.Equal(t, "192.0.2.2", string(raw))
	_, err = store.Detail(ctx, "node-b", "a", now)
	require.ErrorIs(t, err, sql.ErrNoRows)
	_, err = store.Detail(ctx, "node-a", "a", now.Add(IncidentRetention))
	require.ErrorIs(t, err, sql.ErrNoRows)
	require.NoError(t, store.Prune(ctx, now.Add(IncidentRetention)))
	_, err = store.Detail(ctx, "node-a", "a", now)
	require.ErrorIs(t, err, sql.ErrNoRows)
}
