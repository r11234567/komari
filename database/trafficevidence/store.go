// Package trafficevidence stores analyzer output independently of billing and backups.
package trafficevidence

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/komari-monitor/komari/internal/datadir"
	"github.com/komari-monitor/komari/internal/sqliteupkeep"
	_ "github.com/mattn/go-sqlite3"
	metrics "github.com/r11234567/komari-proto/gen/go/komari/metrics/v1"
	"google.golang.org/protobuf/proto"
)

const (
	HourRetention     = 7 * 24 * time.Hour
	IncidentRetention = 72 * time.Hour
	Hour              = "hour"
	Incident          = "incident"
	MaxHourDays       = 30
	MaxIncidentHours  = 720
	IncidentLimit     = 2880
)

type Retention struct{ HourDays, IncidentHours uint32 }

func (r Retention) Valid() bool {
	return r.HourDays >= 1 && r.HourDays <= MaxHourDays && r.IncidentHours >= 1 && r.IncidentHours <= MaxIncidentHours
}

var active atomic.Pointer[Store]

type Store struct {
	db            *sql.DB
	path          string
	lastCleanup   atomic.Int64
	cleanupFailed atomic.Bool
	maintenance   sqliteupkeep.Maintenance
	reclaimMu     sync.Mutex
}

func Current() *Store { return active.Load() }

func Start(path string) (func(context.Context) error, error) {
	store, err := Open(path)
	if err != nil {
		return nil, err
	}
	if !active.CompareAndSwap(nil, store) {
		store.Close()
		return nil, errors.New("traffic evidence store already open")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				_ = store.Prune(ctx, now)
			}
		}
	}()
	return func(ctx context.Context) error {
		active.CompareAndSwap(store, nil)
		cancel()
		select {
		case <-done:
			return store.Close()
		case <-ctx.Done():
			return ctx.Err()
		}
	}, nil
}

func Open(path string) (*Store, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDONLY, 0o600)
	if err != nil {
		return nil, err
	}
	info, statErr := file.Stat()
	if err := errors.Join(statErr, file.Close()); err != nil {
		return nil, err
	}
	dsn := "file:" + (&url.URL{Path: filepath.ToSlash(path)}).EscapedPath() +
		"?mode=rw&_journal_mode=WAL&_synchronous=NORMAL&_busy_timeout=2000&_secure_delete=off"
	if info.Size() == 0 {
		dsn += "&_auto_vacuum=incremental"
	}
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec("PRAGMA wal_autocheckpoint=1000; PRAGMA journal_size_limit=16777216;"); err != nil {
		db.Close()
		return nil, err
	}
	store := &Store{db: db, path: path}
	if _, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS evidence (
			agent_id TEXT NOT NULL, kind TEXT NOT NULL, record_id TEXT NOT NULL,
			revision INTEGER NOT NULL, expires_at INTEGER NOT NULL,
			summary BLOB NOT NULL, detail BLOB, finalized INTEGER NOT NULL,
			PRIMARY KEY (agent_id, kind, record_id)
		);
		CREATE INDEX IF NOT EXISTS evidence_by_agent ON evidence (agent_id, kind, revision DESC, record_id);
		CREATE INDEX IF NOT EXISTS evidence_expiry ON evidence (expires_at);
		CREATE INDEX IF NOT EXISTS evidence_kind_agent ON evidence (kind, agent_id);
		CREATE TABLE IF NOT EXISTS retention (
			id INTEGER PRIMARY KEY CHECK (id=1), hour_days INTEGER NOT NULL, incident_hours INTEGER NOT NULL
		);
		INSERT OR IGNORE INTO retention VALUES (1, 7, 72);
		CREATE TABLE IF NOT EXISTS retention_cutoff (
			kind TEXT PRIMARY KEY, captured_through INTEGER NOT NULL
		);
		CREATE TABLE IF NOT EXISTS evidence_read (
			reader TEXT NOT NULL, agent_id TEXT NOT NULL, record_id TEXT NOT NULL,
			PRIMARY KEY (reader, agent_id, record_id)
		);
		CREATE TABLE IF NOT EXISTS traffic_delivery(
		agent TEXT NOT NULL, event TEXT NOT NULL, channel TEXT NOT NULL, due INTEGER NOT NULL, attempt INTEGER NOT NULL DEFAULT 0,
		PRIMARY KEY(agent,event,channel));
		CREATE INDEX IF NOT EXISTS delivery_due ON traffic_delivery(due);
		CREATE TRIGGER IF NOT EXISTS evidence_delivery_cleanup AFTER DELETE ON evidence WHEN OLD.kind='incident'
		BEGIN DELETE FROM traffic_delivery WHERE agent=OLD.agent_id AND event=OLD.record_id; END;
		CREATE TABLE IF NOT EXISTS evidence_deleted_agents (agent_id TEXT PRIMARY KEY);
	`); err != nil {
		db.Close()
		return nil, err
	}
	if err := store.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	if _, err := db.Exec("CREATE INDEX IF NOT EXISTS evidence_hour_segments ON evidence(agent_id, kind, captured_at)"); err != nil {
		db.Close()
		return nil, err
	}
	datadir.TightenSQLitePermissions(path)
	if err := store.Prune(context.Background(), time.Now()); err != nil {
		db.Close()
		return nil, err
	}
	return store, nil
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
// incremental_vacuum frames into the pinned WAL).
var ErrSQLiteReclaimDeferred = errors.New("traffic evidence vacuum deferred: active readers hold WAL snapshot; passive checkpoint completed, retry when quieter")

// SQLiteFileSizes separates the main database file from WAL and SHM sidecars.
type SQLiteFileSizes struct {
	Database int64
	WAL      int64
	SHM      int64
}

func (sizes SQLiteFileSizes) Total() int64 {
	return sizes.Database + sizes.WAL + sizes.SHM
}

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
	original := 2000
	if err := conn.QueryRowContext(ctx, "PRAGMA busy_timeout").Scan(&original); err != nil {
		original = 2000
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
	_, _ = conn.ExecContext(ctx, "PRAGMA wal_checkpoint(PASSIVE)")
	_, _ = conn.ExecContext(ctx, "PRAGMA shrink_memory")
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
				return fmt.Errorf("checkpoint traffic evidence WAL: %w", err)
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

func vacuumSQLiteConn(ctx context.Context, conn *sql.Conn) error {
	restore := setSQLiteBusyTimeout(ctx, conn, sqliteVacuumBusyTimeoutMS)
	defer restore()
	if _, err := conn.ExecContext(ctx, "VACUUM"); err != nil {
		if isSQLiteBusyError(err) {
			passiveCheckpointAndShrink(ctx, conn)
			return fmt.Errorf("%w: %v", ErrSQLiteReclaimDeferred, err)
		}
		return fmt.Errorf("vacuum traffic evidence database: %w", err)
	}
	return nil
}

// StorageFiles returns physical sizes for the traffic evidence DB and its WAL/SHM sidecars.
func (s *Store) StorageFiles() (SQLiteFileSizes, error) {
	var sizes SQLiteFileSizes
	found := false
	for _, suffix := range []string{"", "-wal", "-shm"} {
		info, err := os.Stat(s.path + suffix)
		switch {
		case err == nil:
			switch suffix {
			case "":
				sizes.Database = info.Size()
				found = true
			case "-wal":
				sizes.WAL = info.Size()
			case "-shm":
				sizes.SHM = info.Size()
			}
		case errors.Is(err, os.ErrNotExist):
		default:
			return SQLiteFileSizes{}, err
		}
	}
	if !found {
		return SQLiteFileSizes{}, os.ErrNotExist
	}
	return sizes, nil
}

// ReclaimSpace runs a bounded WAL checkpoint and VACUUM on the traffic evidence DB.
func (s *Store) ReclaimSpace(ctx context.Context) error {
	s.reclaimMu.Lock()
	defer s.reclaimMu.Unlock()
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("acquire traffic evidence connection: %w", err)
	}
	defer conn.Close()
	if err := checkpointSQLiteWALConn(ctx, conn); err != nil {
		return err
	}
	if err := vacuumSQLiteConn(ctx, conn); err != nil {
		return err
	}
	if err := checkpointSQLiteWALConn(ctx, conn); err != nil && !errors.Is(err, ErrSQLiteReclaimDeferred) {
		return err
	}
	return nil
}

func (s *Store) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var checkpointErr error
	if conn, err := s.db.Conn(ctx); err == nil {
		checkpointErr = checkpointSQLiteWALConn(ctx, conn)
		_ = conn.Close()
	}
	if errors.Is(checkpointErr, ErrSQLiteReclaimDeferred) {
		checkpointErr = nil
	}
	return errors.Join(checkpointErr, s.db.Close())
}

func (s *Store) IncrementalReclaim(ctx context.Context) (int64, error) {
	return s.maintenance.Reclaim(ctx, s.db)
}

func (s *Store) SQLiteMaintenanceStatus(ctx context.Context) (*sqliteupkeep.Status, error) {
	return s.maintenance.Status(ctx, s.db)
}

func (s *Store) migrate() error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var current int
	if err := tx.QueryRow("SELECT count(*) FROM pragma_table_info('evidence') WHERE name='captured_at'").Scan(&current); err != nil {
		return err
	}
	if current == 0 {
		if _, err := tx.Exec(`
			ALTER TABLE evidence ADD COLUMN captured_at INTEGER NOT NULL DEFAULT 0;
			ALTER TABLE evidence ADD COLUMN received_at INTEGER NOT NULL DEFAULT 0;
			ALTER TABLE evidence ADD COLUMN triggered_at INTEGER NOT NULL DEFAULT 0;
			UPDATE evidence SET captured_at=CASE WHEN kind='hour' THEN expires_at-? ELSE revision END;
		`, HourRetention.Nanoseconds()); err != nil {
			return err
		}
		rows, err := tx.Query("SELECT agent_id, record_id, summary FROM evidence WHERE kind='incident'")
		if err != nil {
			return err
		}
		type trigger struct {
			agent, id string
			stamp     int64
		}
		var triggers []trigger
		for rows.Next() {
			var row trigger
			var raw []byte
			if err := rows.Scan(&row.agent, &row.id, &raw); err != nil {
				rows.Close()
				return err
			}
			var incident metrics.TrafficEvidenceIncident
			if proto.Unmarshal(raw, &incident) == nil && incident.TriggeredAt != nil {
				row.stamp = incident.TriggeredAt.AsTime().UnixNano()
				triggers = append(triggers, row)
			}
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if err := rows.Err(); err != nil {
			return err
		}
		for _, row := range triggers {
			if _, err := tx.Exec("UPDATE evidence SET triggered_at=? WHERE agent_id=? AND kind='incident' AND record_id=?", row.stamp, row.agent, row.id); err != nil {
				return err
			}
		}
	}
	if err := tx.QueryRow("SELECT count(*) FROM pragma_table_info('evidence') WHERE name='usage_class'").Scan(&current); err != nil {
		return err
	}
	if current == 0 {
		if _, err := tx.Exec("ALTER TABLE evidence ADD COLUMN usage_class INTEGER NOT NULL DEFAULT 0"); err != nil {
			return err
		}
		// Existing records stay in the protected legacy class until expiry.
	}
	if _, err := tx.Exec("CREATE INDEX IF NOT EXISTS evidence_class ON evidence(agent_id,kind,usage_class,revision DESC,record_id)"); err != nil {
		return err
	}
	if _, err := tx.Exec("CREATE INDEX IF NOT EXISTS evidence_triggers ON evidence (kind, triggered_at, agent_id)"); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) Retention(ctx context.Context) (Retention, error) {
	var r Retention
	err := s.db.QueryRowContext(ctx, "SELECT hour_days, incident_hours FROM retention WHERE id=1").Scan(&r.HourDays, &r.IncidentHours)
	return r, err
}

var ErrRetentionChanged = errors.New("traffic retention changed")

func (s *Store) SetRetention(ctx context.Context, r, expected Retention, now time.Time) error {
	if !r.Valid() {
		return errors.New("invalid traffic retention")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Expired evidence cannot be revived by increasing retention between cleanups.
	if err := prune(ctx, tx, now); err != nil {
		return err
	}
	var oldDays, oldHours time.Duration
	if err := tx.QueryRowContext(ctx, "SELECT hour_days, incident_hours FROM retention WHERE id=1").Scan(&oldDays, &oldHours); err != nil {
		return err
	}
	if (Retention{uint32(oldDays), uint32(oldHours)}) != expected {
		return ErrRetentionChanged
	}
	if r == expected {
		return nil
	}
	for _, item := range []struct {
		kind string
		ttl  time.Duration
	}{
		{Hour, min(oldDays, time.Duration(r.HourDays)) * 24 * time.Hour},
		{Incident, min(oldHours, time.Duration(r.IncidentHours)) * time.Hour},
	} {
		if _, err := tx.ExecContext(ctx, `INSERT INTO retention_cutoff VALUES(?, ?)
			ON CONFLICT(kind) DO UPDATE SET captured_through=max(captured_through,excluded.captured_through)`,
			item.kind, now.Add(-item.ttl).UnixNano()); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, "UPDATE retention SET hour_days=?, incident_hours=? WHERE id=1", r.HourDays, r.IncidentHours); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE evidence SET expires_at=captured_at+CASE WHEN kind='hour' THEN ? ELSE ? END",
		(time.Duration(r.HourDays) * 24 * time.Hour).Nanoseconds(), (time.Duration(r.IncidentHours) * time.Hour).Nanoseconds()); err != nil {
		return err
	}
	if err := prune(ctx, tx, now); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.lastCleanup.Store(now.UnixNano())
	s.cleanupFailed.Store(false)
	return nil
}

func (s *Store) Put(ctx context.Context, agent, kind, id string, revision, captured, triggered, received time.Time, summary, detail []byte, finalized bool) error {
	return s.put(ctx, agent, kind, id, revision, captured, triggered, received, summary, detail, finalized, nil, received)
}

func (s *Store) PutWithInsertResult(ctx context.Context, agent, kind, id string, revision, captured, triggered, received time.Time, summary, detail []byte, finalized bool) (bool, error) {
	return s.PutWithDelivery(ctx, agent, kind, id, revision, captured, triggered, received, summary, detail, finalized, received)
}

func (s *Store) PutWithDelivery(ctx context.Context, agent, kind, id string, revision, captured, triggered, received time.Time, summary, detail []byte, finalized bool, due time.Time, channels ...string) (bool, error) {
	var inserted bool
	err := s.put(ctx, agent, kind, id, revision, captured, triggered, received, summary, detail, finalized, &inserted, due, channels...)
	return inserted && err == nil, err
}

func (s *Store) put(ctx context.Context, agent, kind, id string, revision, captured, triggered, received time.Time, summary, detail []byte, finalized bool, inserted *bool, due time.Time, channels ...string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var deleted bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM evidence_deleted_agents WHERE agent_id=?)", agent).Scan(&deleted); err != nil {
		return err
	}
	if deleted {
		return nil
	}
	var days, hours time.Duration
	if err := tx.QueryRowContext(ctx, "SELECT hour_days, incident_hours FROM retention WHERE id=1").Scan(&days, &hours); err != nil {
		return err
	}
	ttl := days * 24 * time.Hour
	if kind == Incident {
		ttl = hours * time.Hour
	}
	expires := captured.Add(ttl)
	if !expires.After(received) {
		return nil
	}
	var tooOld bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM retention_cutoff WHERE kind=? AND captured_through>=?)", kind, captured.UnixNano()).Scan(&tooOld); err != nil {
		return err
	}
	if tooOld {
		return nil
	}
	if kind == Hour {
		proceed, err := checkHourRevision(ctx, tx, agent, id, captured, revision, summary)
		if err != nil || !proceed {
			return err
		}
	}
	if inserted != nil {
		var exists bool
		if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM evidence WHERE agent_id=? AND kind=? AND record_id=?)", agent, kind, id).Scan(&exists); err != nil {
			return err
		}
		*inserted = !exists
	}
	var triggeredAt int64
	if !triggered.IsZero() {
		triggeredAt = triggered.UnixNano()
	}
	usageClass := false
	if kind == Incident {
		var msg metrics.TrafficEvidenceIncident
		if proto.Unmarshal(summary, &msg) == nil {
			usageClass = msg.Reason == "usage_total_15m" || msg.Reason == "usage_high"
		}
	}
	result, err := tx.ExecContext(ctx, `
		INSERT INTO evidence (agent_id, kind, record_id, revision, expires_at, summary, detail, finalized, captured_at, received_at, triggered_at,usage_class)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,?)
		ON CONFLICT(agent_id, kind, record_id) DO UPDATE SET
			revision=excluded.revision, expires_at=excluded.expires_at, summary=excluded.summary,
			detail=excluded.detail, finalized=excluded.finalized, captured_at=excluded.captured_at, received_at=excluded.received_at
		WHERE evidence.finalized=0 AND evidence.revision < excluded.revision
	`, agent, kind, id, revision.UnixNano(), expires.UnixNano(), summary, detail, finalized, captured.UnixNano(), received.UnixNano(), triggeredAt, usageClass)
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil {
		return err
	} else if kind == Incident && n != 0 {
		limit := IncidentLimit * 3 / 4
		if usageClass {
			limit = IncidentLimit / 4
		}
		if inserted != nil && *inserted {
			for _, channel := range channels {

				if _, err = tx.ExecContext(ctx, "INSERT OR IGNORE INTO traffic_delivery(agent,event,channel,due) VALUES (?,?,?,?)", agent, id, channel, due.UnixNano()); err != nil {
					return err
				}
			}
		}
		if _, err = tx.ExecContext(ctx, `
		DELETE FROM evidence WHERE agent_id=? AND kind=? AND record_id IN (
			SELECT record_id FROM evidence WHERE agent_id=? AND kind=? AND usage_class=?
			ORDER BY revision DESC, record_id LIMIT -1 OFFSET ?
		)
	`, agent, kind, agent, kind, usageClass, limit); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func cumulativeHour(previous, next []byte) bool {
	var a, b metrics.TrafficEvidenceHour
	if proto.Unmarshal(previous, &a) != nil || proto.Unmarshal(next, &b) != nil {
		return true // Store is also used by tests and legacy opaque records.
	}
	if b.Observed.GetRxBytes() < a.Observed.GetRxBytes() || b.Observed.GetTxBytes() < a.Observed.GetTxBytes() {
		return false
	}
	if a.Coverage == nil {
		return true
	}
	return b.Coverage != nil && proto.Equal(a.Coverage.ObservedSince, b.Coverage.ObservedSince) &&
		b.Coverage.CoveredSeconds >= a.Coverage.CoveredSeconds
}

func (s *Store) List(ctx context.Context, agent, kind string, now time.Time) ([][]byte, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT summary FROM evidence WHERE agent_id=? AND kind=? AND expires_at>?
		ORDER BY revision DESC, record_id
	`, agent, kind, now.UnixNano())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var records [][]byte
	for rows.Next() {
		var raw []byte
		if err := rows.Scan(&raw); err != nil {
			return nil, err
		}
		records = append(records, raw)
	}
	return records, rows.Err()
}

func (s *Store) Detail(ctx context.Context, agent, id string, now time.Time) ([]byte, error) {
	var raw []byte
	err := s.db.QueryRowContext(ctx, `
		SELECT detail FROM evidence WHERE agent_id=? AND kind='incident' AND record_id=? AND expires_at>?
	`, agent, id, now.UnixNano()).Scan(&raw)
	return raw, err
}

func (s *Store) Prune(ctx context.Context, now time.Time) error {
	err := s.prune(ctx, now)
	s.cleanupFailed.Store(err != nil)
	if err == nil {
		s.lastCleanup.Store(now.UnixNano())
	}
	return err
}

func (s *Store) prune(ctx context.Context, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := prune(ctx, tx, now); err != nil {
		return err
	}
	return tx.Commit()
}

func prune(ctx context.Context, tx *sql.Tx, now time.Time) error {
	if _, err := tx.ExecContext(ctx, "DELETE FROM evidence WHERE expires_at <= ?", now.UnixNano()); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM evidence_read WHERE NOT EXISTS
		(SELECT 1 FROM evidence e WHERE e.agent_id=evidence_read.agent_id AND e.record_id=evidence_read.record_id AND e.kind='incident')`)
	return err
}
