// Package sqliteupkeep implements bounded, opportunistic SQLite space recovery.
package sqliteupkeep

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/mattn/go-sqlite3"
)

const (
	MaxPages     = 256
	minFreeBytes = 32 << 20
)

func Mode(ctx context.Context, db *sql.DB) (int, error) {
	var mode int
	err := db.QueryRowContext(ctx, "PRAGMA auto_vacuum").Scan(&mode)
	return mode, err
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
	err = conn.QueryRowContext(ctx, `SELECT a.auto_vacuum,p.page_count,f.freelist_count,s.page_size
 FROM pragma_auto_vacuum a, pragma_page_count p, pragma_freelist_count f, pragma_page_size s`).Scan(&mode, &pages, &free, &size)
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
	return max(0, pages-after) * size, nil
}
