package dbcore

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/komari-monitor/komari/cmd/flags"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestSQLiteFileSetSizeIncludesWALAndSHM(t *testing.T) {
	databasePath := filepath.Join(t.TempDir(), "komari.db")
	files := map[string]int{
		databasePath:          11,
		databasePath + "-wal": 7,
		databasePath + "-shm": 5,
	}
	for path, size := range files {
		if err := os.WriteFile(path, make([]byte, size), 0o600); err != nil {
			t.Fatalf("write fixture %s: %v", path, err)
		}
	}

	got, err := sqliteFileSetSize("file:" + filepath.ToSlash(databasePath) + "?mode=rwc")
	if err != nil {
		t.Fatalf("sqliteFileSetSize: %v", err)
	}
	if got != 23 {
		t.Fatalf("size = %d, want 23", got)
	}

	breakdown, err := sqliteFileSetSizes("file:" + filepath.ToSlash(databasePath) + "?mode=rwc")
	if err != nil {
		t.Fatalf("sqliteFileSetSizes: %v", err)
	}
	if breakdown.Database != 11 || breakdown.WAL != 7 || breakdown.SHM != 5 || breakdown.Total() != 23 {
		t.Fatalf("unexpected file breakdown: %#v", breakdown)
	}
}

func TestSQLiteFileSetSizeRejectsNonFileDatabase(t *testing.T) {
	for _, dsn := range []string{":memory:", "file:metrics?MODE=MEMORY&cache=shared"} {
		if _, err := sqliteFileSetSize(dsn); err == nil {
			t.Fatalf("sqliteFileSetSize(%q) should fail", dsn)
		}
	}
}

func TestReclaimSpaceDefersFastWithoutGrowingWALWhenReaderHoldsSnapshot(t *testing.T) {
	origType := flags.DatabaseType
	flags.DatabaseType = "sqlite"
	t.Cleanup(func() { flags.DatabaseType = origType })

	dbPath := filepath.Join(t.TempDir(), "maint.db")
	dsn := "file:" + filepath.ToSlash(dbPath) + "?_busy_timeout=5000"
	writer, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatalf("open writer db: %v", err)
	}
	wSQL, err := writer.DB()
	if err != nil {
		t.Fatalf("writer sql.DB: %v", err)
	}
	wSQL.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = wSQL.Close() })

	if _, err := wSQL.Exec("PRAGMA auto_vacuum = INCREMENTAL; PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000; CREATE TABLE t(id INTEGER PRIMARY KEY, v BLOB); INSERT INTO t(v) VALUES (zeroblob(16384));"); err != nil {
		t.Fatalf("init wal db: %v", err)
	}

	// Open a separate reader holding a read snapshot so TRUNCATE sees busy != 0.
	reader, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatalf("open reader db: %v", err)
	}
	rSQL, err := reader.DB()
	if err != nil {
		t.Fatalf("reader sql.DB: %v", err)
	}
	t.Cleanup(func() { _ = rSQL.Close() })

	tx, err := rSQL.Begin()
	if err != nil {
		t.Fatalf("begin reader tx: %v", err)
	}
	defer func() { _ = tx.Rollback() }()
	var count int
	if err := tx.QueryRow("SELECT COUNT(*) FROM t").Scan(&count); err != nil {
		t.Fatalf("reader query: %v", err)
	}

	// Write one more row so the WAL contains frames past the reader snapshot.
	if _, err := wSQL.Exec("INSERT INTO t(v) VALUES (zeroblob(32768))"); err != nil {
		t.Fatalf("writer insert: %v", err)
	}

	restore := SetDBInstanceForTest(writer)
	t.Cleanup(restore)

	before, err := sqliteFileSetSizes(dsn)
	if err != nil {
		t.Fatalf("sqliteFileSetSizes before: %v", err)
	}
	start := time.Now()
	reclaimErr := ReclaimSpace(context.Background())
	elapsed := time.Since(start)
	after, err := sqliteFileSetSizes(dsn)
	if err != nil {
		t.Fatalf("sqliteFileSetSizes after: %v", err)
	}

	if !errors.Is(reclaimErr, ErrSQLiteReclaimDeferred) {
		t.Fatalf("ReclaimSpace err = %v, want ErrSQLiteReclaimDeferred", reclaimErr)
	}
	if elapsed >= 3*time.Second {
		t.Fatalf("ReclaimSpace blocked %v (>= 3s); short busy_timeout override did not apply", elapsed)
	}
	if after.WAL > before.WAL {
		t.Fatalf("deferred reclaim appended WAL frames: before=%+v after=%+v", before, after)
	}
	var busyTimeout int
	if err := wSQL.QueryRow("PRAGMA busy_timeout").Scan(&busyTimeout); err != nil {
		t.Fatalf("query busy_timeout: %v", err)
	}
	if busyTimeout != 5000 {
		t.Fatalf("busy_timeout was not restored: got %d, want 5000", busyTimeout)
	}
}
