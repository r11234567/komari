// Package sqliteupkeep implements bounded, opportunistic SQLite space recovery.
package sqliteupkeep

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/mattn/go-sqlite3"
)

const (
	MaxPages      = 256
	IdleInterval  = 30 * time.Minute
	RetryInterval = 5 * time.Minute
	minFreeBytes  = 32 << 20
)

const statsQuery = `SELECT a.auto_vacuum,p.page_count,f.freelist_count,s.page_size
 FROM pragma_auto_vacuum a, pragma_page_count p, pragma_freelist_count f, pragma_page_size s`

type Status struct {
	AutoVacuum int64         `json:"auto_vacuum"`
	FreeBytes  int64         `json:"free_bytes"`
	LastBatch  *BatchOutcome `json:"last_batch,omitempty"`
}

type BatchOutcome struct {
	At             time.Time `json:"at"`
	ReclaimedBytes int64     `json:"reclaimed_bytes"`
	Failed         bool      `json:"failed"`
}

// Maintenance records the last batch outcome for a store in this process.
// Quiet skips (such as small freelists and busy writers) leave it intact.
type Maintenance struct {
	last atomic.Pointer[BatchOutcome]
}

func (m *Maintenance) Status(ctx context.Context, db *sql.DB) (*Status, error) {
	ctx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	var mode, pages, free, size int64
	if err := db.QueryRowContext(ctx, statsQuery).Scan(&mode, &pages, &free, &size); err != nil {
		return nil, err
	}
	return &Status{AutoVacuum: mode, FreeBytes: free * size, LastBatch: m.last.Load()}, nil
}

func (m *Maintenance) Reclaim(ctx context.Context, db *sql.DB) (int64, error) {
	bytes, err := Reclaim(ctx, db)
	if ctx.Err() == nil && (bytes > 0 || err != nil) {
		m.last.Store(&BatchOutcome{At: time.Now().UTC(), ReclaimedBytes: bytes, Failed: err != nil})
	}
	return bytes, err
}

// Reclaim runs one small batch when more than a quarter of the file and
// more than 32 MiB are free. It never converts existing database formats.
func Reclaim(ctx context.Context, db *sql.DB) (bytes int64, err error) {
	ctx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	// Do not join a queue where a foreground writer is already waiting.
	if s := db.Stats(); s.MaxOpenConnections > 0 && s.InUse >= s.MaxOpenConnections {
		return 0, nil
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return 0, nil
		}
		return 0, err
	}
	defer conn.Close()
	var timeout int
	if err = conn.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&timeout); err != nil {
		return 0, err
	}
	if _, err = conn.ExecContext(ctx, "PRAGMA busy_timeout=0"); err != nil {
		return 0, err
	}
	defer func() {
		resetCtx, stop := context.WithTimeout(context.Background(), time.Second)
		defer stop()
		if _, resetErr := conn.ExecContext(resetCtx, fmt.Sprintf("PRAGMA busy_timeout=%d", timeout)); resetErr != nil {
			err = errors.Join(err, resetErr)
		}
	}()
	defer func() {
		var sqliteErr sqlite3.Error
		if errors.As(err, &sqliteErr) && (sqliteErr.Code == sqlite3.ErrBusy || sqliteErr.Code == sqlite3.ErrLocked) {
			err = nil
		}
	}()
	var mode, pages, free, size int64
	err = conn.QueryRowContext(ctx, statsQuery).Scan(&mode, &pages, &free, &size)
	if err != nil || mode != 2 || free <= pages/4 || free*size <= minFreeBytes {
		return 0, err
	}
	rows, err := conn.QueryContext(ctx, fmt.Sprintf("PRAGMA incremental_vacuum(%d)", MaxPages))
	if err != nil {
		return 0, err
	}
	// SQLite emits one row per step. Exec or reading the first row alone
	// would stop the statement before it reclaims the requested batch.
	for rows.Next() {
	}
	if err = errors.Join(rows.Err(), rows.Close()); err != nil {
		return 0, err
	}
	var after int64
	if err = conn.QueryRowContext(ctx, "PRAGMA page_count").Scan(&after); err != nil {
		return 0, err
	}
	// Apply the committed size without waiting on readers. The normal WAL
	// checkpointer catches up if a snapshot pins the WAL.
	if _, err = conn.ExecContext(ctx, "PRAGMA wal_checkpoint(PASSIVE)"); err != nil {
		return 0, err
	}
	_, _ = conn.ExecContext(ctx, "PRAGMA shrink_memory")
	return max(0, pages-after) * size, nil
}
