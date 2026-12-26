package sqliteupkeep

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
)

func TestIncrementalReclaimOnlyEligibleFiles(t *testing.T) {
	for _, mode := range []string{"incremental", "none"} {
		t.Run(mode, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "db.sqlite")
			db, err := sql.Open("sqlite3", "file:"+filepath.ToSlash(path)+"?_journal_mode=WAL&_auto_vacuum="+mode)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = db.Close() })
			db.SetMaxOpenConns(1)
			for _, query := range []string{
				"CREATE TABLE keep(v TEXT)",
				"INSERT INTO keep VALUES ('record to retain')",
				"CREATE TABLE disposable(v BLOB)",
				"INSERT INTO disposable VALUES (zeroblob(36*1024*1024))",
				"DELETE FROM disposable",
			} {
				if _, err := db.Exec(query); err != nil {
					t.Fatal(err)
				}
			}
			ctx := context.Background()
			if _, err := db.Exec("PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
				t.Fatal(err)
			}
			before, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			// A foreground connection is already holding the only writer slot.
			conn, err := db.Conn(ctx)
			if err != nil {
				t.Fatal(err)
			}
			var maintenance Maintenance
			n, err := maintenance.Reclaim(ctx, db)
			_ = conn.Close()
			if n != 0 || err != nil {
				t.Fatalf("busy reclaim: %d, %v", n, err)
			}
			initial, err := maintenance.Status(ctx, db)
			if err != nil || initial.LastBatch != nil || initial.FreeBytes <= minFreeBytes {
				t.Fatalf("initial status: %+v, %v", initial, err)
			}
			n, err = maintenance.Reclaim(ctx, db)
			var size int64
			if e := db.QueryRow("PRAGMA page_size").Scan(&size); e != nil {
				t.Fatal(e)
			}
			// The pointer map pages also disappear as the file shrinks.
			if err != nil || mode == "incremental" && (n < size*MaxPages || n > size*(MaxPages+2)) || mode == "none" && n != 0 {
				t.Fatalf("%s: reclaimed %d bytes at page size %d, err %v", mode, n, size, err)
			}
			status, err := maintenance.Status(ctx, db)
			if err != nil {
				t.Fatal(err)
			}
			if mode == "incremental" {
				if status.AutoVacuum != 2 || status.FreeBytes >= initial.FreeBytes || status.LastBatch == nil || status.LastBatch.ReclaimedBytes != n || status.LastBatch.Failed {
					t.Fatalf("status after reclaim: %+v", status)
				}
			} else if status.AutoVacuum != 0 || status.FreeBytes != initial.FreeBytes || status.LastBatch != nil {
				t.Fatalf("legacy store falsely reported progress: %+v", status)
			}
			after, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if got := before.Size() - after.Size(); got != n {
				t.Fatalf("file shrank by %d bytes, reported %d", got, n)
			}
			var value string
			if err := db.QueryRow("SELECT v FROM keep").Scan(&value); err != nil || value != "record to retain" {
				t.Fatalf("retained row: %q %v", value, err)
			}
		})
	}
}

func TestIncrementalReclaimTriggersOnMediumDatabaseBelow32MiB(t *testing.T) {
	path := filepath.Join(t.TempDir(), "medium.sqlite")
	db, err := sql.Open("sqlite3", "file:"+filepath.ToSlash(path)+"?_journal_mode=WAL&_auto_vacuum=incremental")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	db.SetMaxOpenConns(1)
	for _, query := range []string{
		"CREATE TABLE keep(v TEXT)",
		"INSERT INTO keep VALUES ('kept')",
		"CREATE TABLE disposable(v BLOB)",
		"INSERT INTO disposable VALUES (zeroblob(8*1024*1024))",
		"DELETE FROM disposable",
		"PRAGMA wal_checkpoint(TRUNCATE)",
	} {
		if _, err := db.Exec(query); err != nil {
			t.Fatal(err)
		}
	}
	var maintenance Maintenance
	n, err := maintenance.Reclaim(context.Background(), db)
	if err != nil {
		t.Fatalf("Reclaim failed on medium DB: %v", err)
	}
	if n <= 0 {
		t.Fatalf("expected medium DB (8 MiB free > 2 MiB and > 15%%) to reclaim space, got %d", n)
	}
	status, err := maintenance.Status(context.Background(), db)
	if err != nil || status.LastBatch == nil || status.LastBatch.ReclaimedBytes != n || status.LastBatch.Failed {
		t.Fatalf("unexpected status after medium DB reclaim: %+v, err=%v", status, err)
	}
}
