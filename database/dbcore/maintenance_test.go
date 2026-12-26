package dbcore

import (
	"context"
	"os"
	"path/filepath"
	"testing"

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

func TestReclaimSpaceFallsBackWhenReaderHoldsWAL(t *testing.T) {
	origType := flags.DatabaseType
	flags.DatabaseType = "sqlite"
	t.Cleanup(func() { flags.DatabaseType = origType })

	dbPath := filepath.Join(t.TempDir(), "maint.db")
	writer, err := gorm.Open(sqlite.Open(dbPath), &gorm.Config{})
	if err != nil {
		t.Fatalf("open writer db: %v", err)
	}
	wSQL, err := writer.DB()
	if err != nil {
		t.Fatalf("writer sql.DB: %v", err)
	}
	wSQL.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = wSQL.Close() })

	if _, err := wSQL.Exec("PRAGMA auto_vacuum = INCREMENTAL; PRAGMA journal_mode = WAL; CREATE TABLE t(id INTEGER PRIMARY KEY, v TEXT); INSERT INTO t(v) VALUES ('a');"); err != nil {
		t.Fatalf("init wal db: %v", err)
	}

	// Open a separate reader holding a read snapshot so TRUNCATE sees busy != 0.
	reader, err := gorm.Open(sqlite.Open(dbPath), &gorm.Config{})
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
	if _, err := wSQL.Exec("INSERT INTO t(v) VALUES ('b')"); err != nil {
		t.Fatalf("writer insert: %v", err)
	}

	restore := SetDBInstanceForTest(writer)
	t.Cleanup(restore)

	if err := ReclaimSpace(context.Background()); err != nil {
		t.Fatalf("ReclaimSpace failed while reader held WAL: %v", err)
	}
}
