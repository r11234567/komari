//go:build cgo

package historyexport

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/mattn/go-sqlite3"
)

func TestIsTransientDatabaseBusyAndBackoff(t *testing.T) {
	if !IsTransientDatabaseBusy(sqlite3.Error{Code: sqlite3.ErrBusy}) {
		t.Fatal("expected SQLITE_BUSY to be transient")
	}
	if !IsTransientDatabaseBusy(sqlite3.Error{Code: sqlite3.ErrLocked}) {
		t.Fatal("expected SQLITE_LOCKED to be transient")
	}
	if IsTransientDatabaseBusy(errors.New("permanent error")) {
		t.Fatal("unexpected transient classification for generic error")
	}
	if got := nextBusyBackoff(0); got != 250*time.Millisecond {
		t.Fatalf("initial backoff = %v, want 250ms", got)
	}
	if got := nextBusyBackoff(8 * time.Second); got != 10*time.Second {
		t.Fatalf("capped backoff = %v, want 10s", got)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := sleepWithContext(ctx, 10*time.Second); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

func TestQueueRejectsAndIsolatesMismatchedJobID(t *testing.T) {
	ctx := context.Background()
	q, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()

	rowID := "0123456789abcdef01234567"
	wrongID := "fedcba9876543210fedcba98"
	body, err := json.Marshal(&diskJob{
		Job: Job{
			ID:        wrongID,
			Request:   Request{Owner: "admin-1"},
			Status:    "queued",
			CreatedAt: time.Now().UTC(),
			ExpiresAt: time.Now().UTC().Add(time.Hour),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := q.db.ExecContext(ctx,
		"INSERT INTO jobs(id,owner,dedupe,created,status,control,body) VALUES(?,?,?,?,?,?,?)",
		rowID, "admin-1", "dedupe-mismatch", time.Now().UnixNano(), "queued", "", body,
	); err != nil {
		t.Fatal(err)
	}

	if _, err := q.Get(ctx, "admin-1", rowID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get mismatched job err = %v, want ErrNotFound", err)
	}
	list, err := q.List(ctx, "admin-1")
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 0 {
		t.Fatalf("List returned %d items, want 0 (mismatched row skipped)", len(list))
	}
	if err := q.Control(ctx, "admin-1", rowID, "pause"); err == nil {
		t.Fatal("expected Control to reject and isolate mismatched job ID")
	}
	var status string
	if err := q.db.QueryRowContext(ctx, "SELECT status FROM jobs WHERE id=?", rowID).Scan(&status); err != nil {
		t.Fatal(err)
	}
	if status != "failed" {
		t.Fatalf("expected isolated row status=failed, got %q", status)
	}
}
