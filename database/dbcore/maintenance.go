package dbcore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/komari-monitor/komari/cmd/flags"
	"github.com/komari-monitor/komari/internal/sqliteupkeep"
)

var maintenanceMu sync.Mutex
var sqliteMaintenance sqliteupkeep.Maintenance

func IncrementalReclaim(ctx context.Context) (int64, error) {
	if !flags.IsSQLite() || !maintenanceMu.TryLock() {
		return 0, nil
	}
	defer maintenanceMu.Unlock()
	instance := TryGetDBInstance()
	if instance == nil {
		return 0, nil
	}
	db, err := instance.DB()
	if err != nil {
		return 0, err
	}
	return sqliteMaintenance.Reclaim(ctx, db)
}

func SQLiteMaintenanceStatus(ctx context.Context) (*sqliteupkeep.Status, error) {
	instance := TryGetDBInstance()
	if instance == nil || !flags.IsSQLite() {
		return nil, nil
	}
	db, err := instance.DB()
	if err != nil {
		return nil, err
	}
	return sqliteMaintenance.Status(ctx, db)
}

// SQLiteFileSizes separates the persistent database file from runtime
// sidecars. WAL and SHM are real disk usage, but they fluctuate independently
// from the retained database contents.
type SQLiteFileSizes struct {
	Database int64
	WAL      int64
	SHM      int64
}

func (sizes SQLiteFileSizes) Total() int64 {
	return sizes.Database + sizes.WAL + sizes.SHM
}

// StorageSize returns the bytes occupied by the main SQLite database and its
// WAL/SHM sidecar files.
func StorageSize() (int64, error) {
	files, err := StorageFiles()
	if err != nil {
		return 0, err
	}
	return files.Total(), nil
}

// StorageFiles returns the physical files used by the main SQLite database.
func StorageFiles() (SQLiteFileSizes, error) {
	if !flags.IsSQLite() {
		return SQLiteFileSizes{}, errors.New("main database size is only available for SQLite")
	}
	return sqliteFileSetSizes(resolveDatabaseFile())
}

const (
	walCheckpointMaxAttempts   = 3
	walCheckpointBusyTimeoutMS = 250
	walCheckpointRetryDelay    = 100 * time.Millisecond
	sqliteVacuumBusyTimeoutMS  = 1000
)

// ErrSQLiteReclaimDeferred reports that TRUNCATE checkpoint or VACUUM could not
// proceed because active readers held a WAL snapshot within the bounded busy
// budget. A passive checkpoint and shrink_memory ran instead (without writing
// incremental_vacuum frames into the pinned WAL), so the caller must NOT report
// full reclamation success.
var ErrSQLiteReclaimDeferred = errors.New("sqlite vacuum deferred: active readers hold WAL snapshot; passive checkpoint completed, retry when quieter")

func isSQLiteBusyError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "database is locked") ||
		strings.Contains(msg, "database is busy") ||
		strings.Contains(msg, "database table is locked") ||
		strings.Contains(msg, "sqlite_busy") ||
		strings.Contains(msg, "sqlite_locked")
}

func setSQLiteBusyTimeout(ctx context.Context, conn *sql.Conn, timeoutMS int) func() {
	original := 5000
	if err := conn.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&original); err != nil {
		original = 5000
	}
	if _, err := conn.ExecContext(ctx, fmt.Sprintf("PRAGMA busy_timeout = %d", timeoutMS)); err != nil {
		return func() {}
	}
	return func() {
		restoreCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, _ = conn.ExecContext(restoreCtx, fmt.Sprintf("PRAGMA busy_timeout = %d", original))
	}
}

func passiveCheckpointAndShrink(ctx context.Context, conn *sql.Conn) {
	// Never run PRAGMA incremental_vacuum while a reader pins the WAL: it
	// appends new frames into the WAL and makes disk usage grow instead.
	_, _ = conn.ExecContext(ctx, "PRAGMA wal_checkpoint(PASSIVE)")
	_, _ = conn.ExecContext(ctx, "PRAGMA shrink_memory")
}

// ReclaimSpace checkpoints the main database WAL and rewrites the SQLite file.
// It uses short per-connection busy_timeout overrides so active readers fail
// fast into a passive checkpoint + shrink_memory instead of blocking 25s+.
func ReclaimSpace(ctx context.Context) error {
	if !flags.IsSQLite() {
		return errors.New("main database maintenance is only supported for SQLite")
	}

	maintenanceMu.Lock()
	defer maintenanceMu.Unlock()

	db, err := GetDBInstance().DB()
	if err != nil {
		return fmt.Errorf("get main database connection: %w", err)
	}
	conn, err := db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("acquire main database connection: %w", err)
	}
	defer conn.Close()

	if err := checkpointSQLiteWALConn(ctx, conn); err != nil {
		return err
	}
	if err := vacuumSQLiteConn(ctx, conn); err != nil {
		return err
	}
	if err := checkpointSQLiteWALConn(ctx, conn); err != nil {
		// VACUUM already compacted the main DB file; if a new reader arrived
		// during the post-VACUUM truncate checkpoint, passive checkpoint +
		// shrink_memory already ran.
		if errors.Is(err, ErrSQLiteReclaimDeferred) {
			return nil
		}
		return err
	}
	return nil
}

func vacuumSQLiteConn(ctx context.Context, conn *sql.Conn) error {
	restore := setSQLiteBusyTimeout(ctx, conn, sqliteVacuumBusyTimeoutMS)
	defer restore()
	if _, err := conn.ExecContext(ctx, "VACUUM"); err != nil {
		if isSQLiteBusyError(err) {
			passiveCheckpointAndShrink(ctx, conn)
			return fmt.Errorf("%w: %v", ErrSQLiteReclaimDeferred, err)
		}
		return fmt.Errorf("vacuum main database: %w", err)
	}
	return nil
}

func checkpointSQLiteWAL(ctx context.Context, db *sql.DB) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("acquire main database connection for checkpoint: %w", err)
	}
	defer conn.Close()
	return checkpointSQLiteWALConn(ctx, conn)
}

func checkpointSQLiteWALConn(ctx context.Context, conn *sql.Conn) error {
	restore := setSQLiteBusyTimeout(ctx, conn, walCheckpointBusyTimeoutMS)
	defer restore()
	var busy, logFrames, checkpointedFrames int
	for attempt := 1; attempt <= walCheckpointMaxAttempts; attempt++ {
		if err := conn.QueryRowContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &logFrames, &checkpointedFrames); err != nil {
			if isSQLiteBusyError(err) {
				busy = 1
			} else {
				return fmt.Errorf("checkpoint main database WAL: %w", err)
			}
		} else if busy == 0 {
			return nil
		}
		if attempt < walCheckpointMaxAttempts {
			timer := time.NewTimer(walCheckpointRetryDelay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
	}
	passiveCheckpointAndShrink(ctx, conn)
	return fmt.Errorf("%w (%d log frames, %d checkpointed)", ErrSQLiteReclaimDeferred, logFrames, checkpointedFrames)
}

func sqliteFileSetSize(dsn string) (int64, error) {
	files, err := sqliteFileSetSizes(dsn)
	if err != nil {
		return 0, err
	}
	return files.Total(), nil
}

func sqliteFileSetSizes(dsn string) (SQLiteFileSizes, error) {
	path := strings.TrimPrefix(strings.TrimSpace(dsn), "file:")
	if index := strings.IndexByte(path, '?'); index >= 0 {
		path = path[:index]
	}
	if path == "" || path == ":memory:" || strings.Contains(strings.ToLower(dsn), "mode=memory") {
		return SQLiteFileSizes{}, errors.New("database is not backed by a local file")
	}

	var sizes SQLiteFileSizes
	foundDatabase := false
	for _, suffix := range []string{"", "-wal", "-shm"} {
		info, err := os.Stat(path + suffix)
		switch {
		case err == nil:
			switch suffix {
			case "":
				sizes.Database = info.Size()
				foundDatabase = true
			case "-wal":
				sizes.WAL = info.Size()
			case "-shm":
				sizes.SHM = info.Size()
			}
		case errors.Is(err, os.ErrNotExist):
			continue
		default:
			return SQLiteFileSizes{}, fmt.Errorf("stat database file %q: %w", path+suffix, err)
		}
	}
	if !foundDatabase {
		return SQLiteFileSizes{}, fmt.Errorf("database file %q does not exist", path)
	}
	return sizes, nil
}
