package trafficevidence

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

type Storage struct {
	Bytes                   uint64
	OldestHour, LastCleanup time.Time
	CleanupFailed           bool
}

func (s *Store) Storage(ctx context.Context, now time.Time) (Storage, error) {
	var result Storage
	files, err := s.StorageFiles()
	if err != nil {
		return result, err
	}
	result.Bytes = uint64(files.Total())
	result.CleanupFailed = s.cleanupFailed.Load()
	if n := s.lastCleanup.Load(); n != 0 {
		result.LastCleanup = time.Unix(0, n).UTC()
	}
	var oldest sql.NullInt64
	err = s.db.QueryRowContext(ctx, "SELECT min(captured_at) FROM evidence WHERE kind='hour' AND expires_at>?", now.UnixNano()).Scan(&oldest)
	if oldest.Valid {
		result.OldestHour = time.Unix(0, oldest.Int64).UTC()
	}
	return result, err
}

func (s *Store) RetentionImpact(ctx context.Context, r Retention, now time.Time) (hours, incidents uint64, err error) {
	err = s.db.QueryRowContext(ctx, `
		SELECT coalesce(sum(kind='hour'),0), coalesce(sum(kind='incident'),0)
		FROM evidence WHERE expires_at>? AND captured_at<=CASE WHEN kind='hour' THEN ? ELSE ? END
	`, now.UnixNano(), now.Add(-time.Duration(r.HourDays)*24*time.Hour).UnixNano(),
		now.Add(-time.Duration(r.IncidentHours)*time.Hour).UnixNano()).Scan(&hours, &incidents)
	return
}

type CurrentHour struct {
	Summary  []byte
	Received time.Time
}

type IncidentRow struct {
	Summary []byte
	Read    bool
}

type Counts struct{ Recent, Unread uint32 }

type NodeSnapshot struct {
	Hour   CurrentHour
	Counts Counts
}

func (s *Store) HourWindow(ctx context.Context, agent string, now time.Time, buckets int) ([]CurrentHour, error) {
	if buckets < 1 {
		return nil, errors.New("trafficevidence: buckets must be >= 1")
	}
	from := now.Truncate(time.Hour).Add(-time.Duration(buckets-1) * time.Hour)
	rows, err := s.db.QueryContext(ctx, `
		SELECT summary,received_at FROM evidence WHERE agent_id=? AND kind='hour' AND expires_at>? AND revision>? ORDER BY captured_at DESC, revision DESC, record_id
	`, agent, now.UnixNano(), from.UnixNano())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []CurrentHour
	for rows.Next() {
		var row CurrentHour
		var ns int64
		if err := rows.Scan(&row.Summary, &ns); err != nil {
			return nil, err
		}
		if ns != 0 {
			row.Received = time.Unix(0, ns).UTC()
		}
		result = append(result, row)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return combineHourRows(result)
}

func (s *Store) Incidents(ctx context.Context, agent, reader string, now time.Time) ([]IncidentRow, Counts, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT e.summary, r.reader IS NOT NULL, e.triggered_at>? AND e.triggered_at<=?
		FROM evidence e LEFT JOIN evidence_read r ON r.reader=? AND r.agent_id=e.agent_id AND r.record_id=e.record_id
		WHERE e.agent_id=? AND e.kind='incident' AND e.expires_at>?
		ORDER BY e.triggered_at DESC, e.record_id
	`, now.Add(-72*time.Hour).UnixNano(), now.UnixNano(), reader, agent, now.UnixNano())
	if err != nil {
		return nil, Counts{}, err
	}
	defer rows.Close()
	var result []IncidentRow
	var counts Counts
	for rows.Next() {
		var item IncidentRow
		var recent bool
		if err := rows.Scan(&item.Summary, &item.Read, &recent); err != nil {
			return nil, Counts{}, err
		}
		if recent {
			counts.Recent++
			if !item.Read {
				counts.Unread++
			}
		}
		result = append(result, item)
	}
	return result, counts, rows.Err()
}

func (s *Store) Overview(ctx context.Context, reader string, now time.Time) (map[string]NodeSnapshot, error) {
	rows, err := s.db.QueryContext(ctx, `
		WITH latest AS (
			SELECT ids.agent_id, e.summary, e.received_at
			FROM (SELECT DISTINCT agent_id FROM evidence WHERE kind='hour') ids
			JOIN evidence e ON e.rowid=(
				SELECT other.rowid FROM evidence other WHERE other.agent_id=ids.agent_id AND other.kind='hour' AND other.expires_at>?
				ORDER BY other.revision DESC, other.record_id LIMIT 1
			)
		), events AS (
			SELECT e.agent_id, count(*) AS recent, sum(r.reader IS NULL) AS unread
			FROM evidence e LEFT JOIN evidence_read r ON r.reader=? AND r.agent_id=e.agent_id AND r.record_id=e.record_id
			WHERE e.kind='incident' AND e.expires_at>? AND e.triggered_at>? AND e.triggered_at<=?
			GROUP BY e.agent_id
		), ids AS (SELECT agent_id FROM latest UNION SELECT agent_id FROM events)
		SELECT ids.agent_id, latest.summary, coalesce(latest.received_at,0), coalesce(events.recent,0), coalesce(events.unread,0)
		FROM ids LEFT JOIN latest USING(agent_id) LEFT JOIN events USING(agent_id)
	`, now.UnixNano(), reader, now.UnixNano(), now.Add(-72*time.Hour).UnixNano(), now.UnixNano())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := make(map[string]NodeSnapshot)
	for rows.Next() {
		var agent string
		var item NodeSnapshot
		var received int64
		if err := rows.Scan(&agent, &item.Hour.Summary, &received, &item.Counts.Recent, &item.Counts.Unread); err != nil {
			return nil, err
		}
		if received != 0 {
			item.Hour.Received = time.Unix(0, received).UTC()
		}
		result[agent] = item
	}
	return result, rows.Err()
}

func (s *Store) MarkRead(ctx context.Context, agent, id, reader string, now time.Time) error {
	if reader == "" {
		return errors.New("missing evidence reader")
	}
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO evidence_read (reader,agent_id,record_id)
		SELECT ?,agent_id,record_id FROM evidence WHERE agent_id=? AND kind='incident' AND record_id=? AND expires_at>?
		ON CONFLICT DO NOTHING
	`, reader, agent, id, now.UnixNano())
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil || n != 0 {
		return err
	}
	var found bool
	err = s.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM evidence WHERE agent_id=? AND kind='incident' AND record_id=? AND expires_at>?)", agent, id, now.UnixNano()).Scan(&found)
	if err == nil && !found {
		return sql.ErrNoRows
	}
	return err
}
