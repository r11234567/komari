package metric

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"os"
	"strings"
	"time"
)

// MaintenanceAction identifies the backend-specific operation used to reclaim
// physical database space.
//
// MaintenanceAction 表示回收数据库物理空间时使用的后端专用操作。
type MaintenanceAction string

const (
	// MaintenanceVacuum is SQLite's VACUUM operation.
	MaintenanceVacuum MaintenanceAction = "vacuum"
	// MaintenanceOptimize is MySQL's OPTIMIZE TABLE operation.
	MaintenanceOptimize MaintenanceAction = "optimize"
	// MaintenanceVacuumFull is PostgreSQL's blocking VACUUM FULL operation.
	MaintenanceVacuumFull MaintenanceAction = "vacuum_full"
)

const (
	sqliteCheckpointSQL = "PRAGMA wal_checkpoint(TRUNCATE)"
	sqliteVacuumSQL     = "VACUUM"
	sqliteOptimizeSQL   = "PRAGMA optimize"
)

// SQLiteFileSizes separates retained database pages from WAL/SHM runtime
// sidecars so callers can present stable data size and transient disk usage.
type SQLiteFileSizes struct {
	Database int64
	WAL      int64
	SHM      int64
}

func (sizes SQLiteFileSizes) Total() int64 {
	return sizes.Database + sizes.WAL + sizes.SHM
}

// Driver returns the Store's configured database backend.
//
// Driver 返回 Store 配置的数据库后端。
func (s *Store) Driver() Driver {
	return s.cfg.Driver
}

// MaintenanceAction returns the physical-space reclamation operation used by
// the Store's backend.
//
// MaintenanceAction 返回当前后端用于回收物理空间的操作。
func (s *Store) MaintenanceAction() MaintenanceAction {
	return maintenanceActionFor(s.cfg.Driver)
}

// StorageSize returns the physical bytes occupied by this Store. SQLite
// includes the main database, WAL, and shared-memory files. Server backends
// include only the definitions, points, and rollups tables managed by Store.
//
// StorageSize 返回当前 Store 占用的物理字节数。SQLite 会统计主数据库、WAL
// 和共享内存文件；服务端数据库只统计 Store 管理的 definitions、points 和
// rollups 三张表。
func (s *Store) StorageSize(ctx context.Context) (int64, error) {
	s.maintenanceMu.RLock()
	defer s.maintenanceMu.RUnlock()

	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed || s.db == nil {
		return 0, ErrClosed
	}

	if s.cfg.Driver == DriverSQLite {
		files, err := s.sqliteFileSizes(ctx)
		return files.Total(), err
	}

	query, args, err := managedStorageSizeQuery(s.cfg.Driver, s.tables)
	if err != nil {
		return 0, err
	}
	var size int64
	if err := s.db.QueryRowContext(ctx, query, args...).Scan(&size); err != nil {
		return 0, fmt.Errorf("metric: query %s storage size: %w", s.cfg.Driver, err)
	}
	return size, nil
}

// SQLiteFiles returns the local SQLite database and sidecar sizes. It is only
// available for SQLite stores; in-memory databases return zero-valued files.
func (s *Store) SQLiteFiles(ctx context.Context) (SQLiteFileSizes, error) {
	s.maintenanceMu.RLock()
	defer s.maintenanceMu.RUnlock()

	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed || s.db == nil {
		return SQLiteFileSizes{}, ErrClosed
	}
	if s.cfg.Driver != DriverSQLite {
		return SQLiteFileSizes{}, fmt.Errorf("%w: storage files are only available for SQLite", ErrInvalidArgument)
	}
	return s.sqliteFileSizes(ctx)
}

// SQLiteWALSettings records the current WAL policy read from the writer connection.
type SQLiteWALSettings struct {
	JournalMode           string
	AutoCheckpointPages   int
	JournalSizeLimitBytes int64
}

// SQLiteWALSettings reads the effective PRAGMAs on a single writer connection.
func (s *Store) SQLiteWALSettings(ctx context.Context) (SQLiteWALSettings, error) {
	var settings SQLiteWALSettings
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed || s.db == nil {
		return settings, ErrClosed
	}
	if s.cfg.Driver != DriverSQLite {
		return settings, fmt.Errorf("%w: WAL settings are only available for SQLite", ErrInvalidArgument)
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return settings, err
	}
	defer conn.Close()
	for _, setting := range []struct {
		name string
		dest any
	}{
		{"journal_mode", &settings.JournalMode},
		{"wal_autocheckpoint", &settings.AutoCheckpointPages},
		{"journal_size_limit", &settings.JournalSizeLimitBytes},
	} {
		if err := conn.QueryRowContext(ctx, "PRAGMA "+setting.name).Scan(setting.dest); err != nil {
			return settings, fmt.Errorf("metric: read SQLite %s: %w", setting.name, err)
		}
	}
	return settings, nil
}

// CheckpointWAL copies committed SQLite WAL pages into the main database and
// truncates the sidecar without rewriting the database. Other backends have no
// local WAL sidecar, so this is a no-op for them.
func (s *Store) CheckpointWAL(ctx context.Context) error {
	s.maintenanceMu.Lock()
	defer s.maintenanceMu.Unlock()

	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed || s.db == nil {
		return ErrClosed
	}
	if s.cfg.Driver != DriverSQLite {
		return nil
	}
	return sqliteCheckpoint(ctx, s.db)
}

// ReclaimSpace performs the backend-specific blocking operation that returns
// unused database pages to the filesystem. It serializes against other
// maintenance calls and keeps Close from closing the pool mid-operation.
//
// ReclaimSpace 执行后端专用的阻塞式空间回收操作。该方法会与其他维护调用
// 串行执行，并阻止 Close 在操作过程中关闭连接池。
func (s *Store) ReclaimSpace(ctx context.Context) error {
	s.maintenanceMu.Lock()
	defer s.maintenanceMu.Unlock()

	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed || s.db == nil {
		return ErrClosed
	}
	if _, err := s.cleanupOrphanedMetricData(ctx); err != nil {
		return err
	}
	if s.sqliteStorageV4 && !s.cfg.RetireLegacyStorage {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return fmt.Errorf("metric: begin SQLite V4 reclaim seal: %w", err)
		}
		defer func() { _ = tx.Rollback() }()
		if _, err := s.sealSQLiteV4PointsTx(ctx, tx, "", math.MaxInt64, 0, 0); err != nil {
			return fmt.Errorf("metric: seal SQLite V4 points before reclaim: %w", err)
		}
		if _, err := s.sealAllSQLiteV4RollupsTx(ctx, tx, 0, 0); err != nil {
			return fmt.Errorf("metric: seal SQLite V4 rollups before reclaim: %w", err)
		}
		if err := tx.Commit(); err != nil {
			return fmt.Errorf("metric: commit SQLite V4 reclaim seal: %w", err)
		}
	}

	switch s.cfg.Driver {
	case DriverSQLite:
		conn, err := s.db.Conn(ctx)
		if err != nil {
			return fmt.Errorf("metric: acquire sqlite connection: %w", err)
		}
		defer conn.Close()

		if err := sqliteCheckpointConn(ctx, conn); err != nil {
			if errors.Is(err, ErrSQLiteReclaimDeferred) && s.readDB != nil {
				_, _ = s.readDB.ExecContext(ctx, "PRAGMA shrink_memory")
			}
			return err
		}
		if err := vacuumSQLiteConn(ctx, conn); err != nil {
			if errors.Is(err, ErrSQLiteReclaimDeferred) && s.readDB != nil {
				_, _ = s.readDB.ExecContext(ctx, "PRAGMA shrink_memory")
			}
			return err
		}
		// VACUUM and optimize can populate the WAL. Checkpoint around optimize so
		// the reported physical size reflects the completed reclamation.
		if err := sqliteCheckpointConn(ctx, conn); err != nil && !errors.Is(err, ErrSQLiteReclaimDeferred) {
			return err
		}
		if err := optimizeSQLiteConn(ctx, conn); err != nil {
			return err
		}
		err = sqliteCheckpointConn(ctx, conn)
		if errors.Is(err, ErrSQLiteReclaimDeferred) {
			err = nil
		}
		_, _ = conn.ExecContext(ctx, "PRAGMA shrink_memory")
		if s.readDB != nil {
			_, _ = s.readDB.ExecContext(ctx, "PRAGMA shrink_memory")
		}
		if t := s.Telemetry(); t != nil {
			_, _, _ = t.PruneOrphanArchives(ctx, time.Now().UTC(), time.Hour)
		}
		return err
	case DriverMySQL:
		query, err := managedReclaimQuery(s.cfg.Driver, s.tables)
		if err != nil {
			return err
		}
		return s.optimizeMySQLTables(ctx, query)
	case DriverPostgreSQL:
		query, err := managedReclaimQuery(s.cfg.Driver, s.tables)
		if err != nil {
			return err
		}
		if _, err := s.db.ExecContext(ctx, query); err != nil {
			return fmt.Errorf("metric: vacuum PostgreSQL metric tables: %w", err)
		}
		return nil
	default:
		return fmt.Errorf("%w: unsupported driver %q", ErrInvalidArgument, s.cfg.Driver)
	}
}

// cleanupOrphanedMetricData removes rows whose metric definition no longer
// exists. It runs immediately before an explicit space-reclaim operation so
// the physical rewrite returns the freed pages to the filesystem in the same
// maintenance window.
func (s *Store) cleanupOrphanedMetricData(ctx context.Context) (int64, error) {
	if s.sqliteStorageV4 {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return 0, err
		}
		defer func() { _ = tx.Rollback() }()
		rows, err := tx.QueryContext(ctx, fmt.Sprintf(
			`SELECT DISTINCT s.metric_name FROM %s s
			 WHERE NOT EXISTS (SELECT 1 FROM %s d WHERE d.name = s.metric_name)`,
			s.tables.series, s.tables.definitions,
		))
		if err != nil {
			return 0, err
		}
		var orphanMetrics []string
		for rows.Next() {
			var metricName string
			if err := rows.Scan(&metricName); err != nil {
				_ = rows.Close()
				return 0, err
			}
			orphanMetrics = append(orphanMetrics, metricName)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return 0, err
		}
		if err := rows.Close(); err != nil {
			return 0, err
		}
		var deleted int64
		for _, metricName := range orphanMetrics {
			count, err := s.deleteSQLiteV4PointsTx(ctx, tx, Query{MetricName: metricName}, nil)
			if err != nil {
				return deleted, err
			}
			deleted += count
			count, err = s.deleteSQLiteV4RollupsTx(ctx, tx, Query{MetricName: metricName}, nil, nil)
			if err != nil {
				return deleted, err
			}
			deleted += count
		}
		for _, table := range []string{s.tables.watermarks} {
			where := fmt.Sprintf(`NOT EXISTS (SELECT 1 FROM %s WHERE %s.name = %s.metric_name)`,
				s.tables.definitions, s.tables.definitions, table)
			count, err := s.deleteRows(ctx, tx, table, where)
			if err != nil {
				return deleted, fmt.Errorf("metric: delete orphaned rows from %s: %w", table, err)
			}
			deleted += count
		}
		if err := s.pruneUnusedSQLiteSeries(ctx, tx); err != nil {
			return deleted, fmt.Errorf("metric: delete orphaned SQLite series: %w", err)
		}
		if err := tx.Commit(); err != nil {
			return deleted, err
		}
		return deleted, nil
	}
	if s.externalPointBlocks {
		tx, err := s.db.BeginTx(ctx, nil)
		if err != nil {
			return 0, err
		}
		defer func() { _ = tx.Rollback() }()

		rows, err := tx.QueryContext(ctx, fmt.Sprintf(
			`SELECT DISTINCT s.metric_name FROM %s s
			 WHERE NOT EXISTS (SELECT 1 FROM %s d WHERE d.name = s.metric_name)`,
			s.tables.series, s.tables.definitions,
		))
		if err != nil {
			return 0, err
		}
		var orphanMetrics []string
		for rows.Next() {
			var metricName string
			if err := rows.Scan(&metricName); err != nil {
				_ = rows.Close()
				return 0, err
			}
			orphanMetrics = append(orphanMetrics, metricName)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return 0, err
		}
		if err := rows.Close(); err != nil {
			return 0, err
		}

		var deleted int64
		for _, metricName := range orphanMetrics {
			count, err := s.deleteExternalSeriesTx(ctx, tx, Query{MetricName: metricName})
			if err != nil {
				return deleted, err
			}
			deleted += count
		}
		for _, table := range []string{s.tables.points, s.tables.rollups, s.tables.watermarks} {
			where := fmt.Sprintf(`NOT EXISTS (SELECT 1 FROM %s WHERE %s.name = %s.metric_name)`,
				s.tables.definitions, s.tables.definitions, table)
			count, err := s.deleteRows(ctx, tx, table, where)
			if err != nil {
				return deleted, fmt.Errorf("metric: delete orphaned rows from %s: %w", table, err)
			}
			deleted += count
		}
		if err := tx.Commit(); err != nil {
			return deleted, err
		}
		return deleted, nil
	}
	var deleted int64
	for _, table := range []string{s.tables.points, s.tables.rollups, s.tables.watermarks} {
		if table == "" {
			continue
		}
		where := fmt.Sprintf(`NOT EXISTS (SELECT 1 FROM %s WHERE %s.name = %s.metric_name)`,
			s.tables.definitions, s.tables.definitions, table)
		count, err := s.deleteRows(ctx, s.db, table, where)
		if err != nil {
			return deleted, fmt.Errorf("metric: delete orphaned rows from %s: %w", table, err)
		}
		deleted += count
	}
	if err := s.pruneUnusedSQLiteSeries(ctx, s.db); err != nil {
		return deleted, fmt.Errorf("metric: delete orphaned SQLite series: %w", err)
	}
	return deleted, nil
}

func (s *Store) sqliteStorageSize(ctx context.Context) (int64, error) {
	files, err := s.sqliteFileSizes(ctx)
	return files.Total(), err
}

func (s *Store) sqliteFileSizes(ctx context.Context) (SQLiteFileSizes, error) {
	rows, err := s.db.QueryContext(ctx, "PRAGMA database_list")
	if err != nil {
		return SQLiteFileSizes{}, fmt.Errorf("metric: list sqlite databases: %w", err)
	}

	var path string
	for rows.Next() {
		var sequence int
		var name, file string
		if err := rows.Scan(&sequence, &name, &file); err != nil {
			_ = rows.Close()
			return SQLiteFileSizes{}, fmt.Errorf("metric: scan sqlite database path: %w", err)
		}
		if name == "main" {
			path = file
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return SQLiteFileSizes{}, fmt.Errorf("metric: list sqlite databases: %w", err)
	}
	if err := rows.Close(); err != nil {
		return SQLiteFileSizes{}, fmt.Errorf("metric: close sqlite database list: %w", err)
	}
	if path == "" {
		// SQLite reports an empty path for in-memory databases.
		return SQLiteFileSizes{}, nil
	}

	var sizes SQLiteFileSizes
	for _, suffix := range []string{"", "-wal", "-shm"} {
		name := path + suffix
		info, err := os.Stat(name)
		switch {
		case err == nil:
			switch suffix {
			case "":
				sizes.Database = info.Size()
			case "-wal":
				sizes.WAL = info.Size()
			case "-shm":
				sizes.SHM = info.Size()
			}
		case errors.Is(err, os.ErrNotExist):
		default:
			return SQLiteFileSizes{}, fmt.Errorf("metric: stat sqlite storage file %q: %w", name, err)
		}
	}
	return sizes, nil
}

const (
	sqliteCheckpointMaxAttempts   = 3
	sqliteCheckpointBusyTimeoutMS = 250
	sqliteCheckpointRetryDelay    = 100 * time.Millisecond
	sqliteVacuumBusyTimeoutMS     = 1000
)

// ErrSQLiteReclaimDeferred reports that TRUNCATE checkpoint or VACUUM could not
// proceed because active readers held a WAL snapshot within the bounded busy
// budget. A passive checkpoint and shrink_memory ran instead (without writing
// incremental_vacuum frames into the pinned WAL), so the caller must NOT report
// full reclamation success.
var ErrSQLiteReclaimDeferred = errors.New("metric: sqlite vacuum deferred: active readers hold WAL snapshot; passive checkpoint completed, retry when quieter")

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

func sqliteCheckpoint(ctx context.Context, db *sql.DB) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("metric: acquire sqlite connection for checkpoint: %w", err)
	}
	defer conn.Close()
	return sqliteCheckpointConn(ctx, conn)
}

func sqliteCheckpointConn(ctx context.Context, conn *sql.Conn) error {
	restore := setSQLiteBusyTimeout(ctx, conn, sqliteCheckpointBusyTimeoutMS)
	defer restore()
	var busy, logFrames, checkpointedFrames int
	for attempt := 1; attempt <= sqliteCheckpointMaxAttempts; attempt++ {
		if err := conn.QueryRowContext(ctx, sqliteCheckpointSQL).Scan(&busy, &logFrames, &checkpointedFrames); err != nil {
			if isSQLiteBusyError(err) {
				busy = 1
			} else {
				return fmt.Errorf("metric: checkpoint sqlite WAL: %w", err)
			}
		} else if busy == 0 {
			return nil
		}
		if attempt < sqliteCheckpointMaxAttempts {
			timer := time.NewTimer(sqliteCheckpointRetryDelay)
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

func vacuumSQLiteConn(ctx context.Context, conn *sql.Conn) error {
	restore := setSQLiteBusyTimeout(ctx, conn, sqliteVacuumBusyTimeoutMS)
	defer restore()
	if _, err := conn.ExecContext(ctx, sqliteVacuumSQL); err != nil {
		if isSQLiteBusyError(err) {
			passiveCheckpointAndShrink(ctx, conn)
			return fmt.Errorf("%w: %v", ErrSQLiteReclaimDeferred, err)
		}
		return fmt.Errorf("metric: vacuum sqlite database: %w", err)
	}
	return nil
}

func optimizeSQLite(ctx context.Context, db *sql.DB) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("metric: acquire sqlite connection for optimize: %w", err)
	}
	defer conn.Close()
	return optimizeSQLiteConn(ctx, conn)
}

func optimizeSQLiteConn(ctx context.Context, conn *sql.Conn) error {
	if _, err := conn.ExecContext(ctx, sqliteOptimizeSQL); err != nil {
		return fmt.Errorf("metric: optimize sqlite query planner: %w", err)
	}
	return nil
}

func (s *Store) optimizeMySQLTables(ctx context.Context, query string) error {
	rows, err := s.db.QueryContext(ctx, query)
	if err != nil {
		return fmt.Errorf("metric: optimize MySQL metric tables: %w", err)
	}

	var resultErrors []error
	for rows.Next() {
		var table, operation, messageType, message string
		if err := rows.Scan(&table, &operation, &messageType, &message); err != nil {
			_ = rows.Close()
			return fmt.Errorf("metric: scan MySQL optimize result: %w", err)
		}
		if err := mysqlOptimizeResultError(table, messageType, message); err != nil {
			resultErrors = append(resultErrors, err)
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("metric: read MySQL optimize results: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("metric: close MySQL optimize results: %w", err)
	}
	return errors.Join(resultErrors...)
}

func mysqlOptimizeResultError(table, messageType, message string) error {
	if !strings.EqualFold(strings.TrimSpace(messageType), "error") {
		return nil
	}
	table = strings.TrimSpace(table)
	if table == "" {
		table = "unknown table"
	}
	message = strings.TrimSpace(message)
	if message == "" {
		message = "unknown error"
	}
	return fmt.Errorf("metric: optimize MySQL table %s: %s", table, message)
}

func maintenanceActionFor(driver Driver) MaintenanceAction {
	switch driver {
	case DriverSQLite:
		return MaintenanceVacuum
	case DriverMySQL:
		return MaintenanceOptimize
	case DriverPostgreSQL:
		return MaintenanceVacuumFull
	default:
		return ""
	}
}

func managedStorageSizeQuery(driver Driver, t tables) (string, []any, error) {
	names := managedTableNames(t)
	d := newDialect(driver)
	placeholders := make([]string, len(names))
	for i := range names {
		placeholders[i] = d.placeholder(i + 1)
	}
	inClause := strings.Join(placeholders, ", ")
	switch driver {
	case DriverMySQL:
		return fmt.Sprintf(`SELECT COALESCE(SUM(DATA_LENGTH + INDEX_LENGTH), 0)
FROM information_schema.TABLES
WHERE TABLE_SCHEMA = DATABASE()
	  AND TABLE_NAME IN (%s)`, inClause), stringsToAny(names), nil
	case DriverPostgreSQL:
		for i := range names {
			names[i] = strings.ToLower(names[i])
		}
		return fmt.Sprintf(`SELECT COALESCE(SUM(pg_total_relation_size(c.oid)), 0)
FROM pg_catalog.pg_class AS c
JOIN pg_catalog.pg_namespace AS n ON n.oid = c.relnamespace
WHERE n.nspname = current_schema()
	  AND c.relname IN (%s)`, inClause), stringsToAny(names), nil
	default:
		return "", nil, fmt.Errorf("%w: storage-size query is unavailable for driver %q", ErrInvalidArgument, driver)
	}
}

func managedReclaimQuery(driver Driver, t tables) (string, error) {
	names := managedTableNames(t)
	switch driver {
	case DriverSQLite:
		return sqliteVacuumSQL, nil
	case DriverMySQL:
		for i := range names {
			names[i] = quoteMaintenanceIdentifier(driver, names[i])
		}
		return "OPTIMIZE TABLE " + strings.Join(names, ", "), nil
	case DriverPostgreSQL:
		for i := range names {
			names[i] = quoteMaintenanceIdentifier(driver, strings.ToLower(names[i]))
		}
		return "VACUUM (FULL, ANALYZE) " + strings.Join(names, ", "), nil
	default:
		return "", fmt.Errorf("%w: reclaim query is unavailable for driver %q", ErrInvalidArgument, driver)
	}
}

func managedTableNames(t tables) []string {
	names := []string{t.definitions, t.points, t.rollups}
	if t.watermarks != "" {
		names = append(names, t.watermarks)
	}
	if t.series != "" {
		names = append(names, t.series)
	}
	if t.pointBlocks != "" {
		names = append(names, t.pointBlocks)
	}
	return names
}

func quoteMaintenanceIdentifier(driver Driver, identifier string) string {
	if driver == DriverMySQL {
		return "`" + strings.ReplaceAll(identifier, "`", "``") + "`"
	}
	return `"` + strings.ReplaceAll(identifier, `"`, `""`) + `"`
}

func stringsToAny(values []string) []any {
	args := make([]any, len(values))
	for i := range values {
		args[i] = values[i]
	}
	return args
}
