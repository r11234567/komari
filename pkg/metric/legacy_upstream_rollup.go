package metric

import (
	"context"
	"fmt"
	"math"
	"time"
)

func (s *Store) hasUpstreamRollupSource(ctx context.Context) (bool, error) {
	if s.cfg.Driver != DriverSQLite {
		return false, nil
	}
	kind, err := sqliteObjectTypeDB(ctx, s.reader(), s.upstreamRollupMarker())
	return kind == "table", err
}

// UpstreamRollupReader is used only by the offline ledger migration. It
// reads the imported resolution ladder independently of the target's policy.
type UpstreamRollupReader struct {
	store *Store
	tiers []time.Duration
}

func (s *Store) UpstreamRollupReader(ctx context.Context) (*UpstreamRollupReader, error) {
	if s.Telemetry() != nil {
		return nil, fmt.Errorf("upstream rollup reader requires offline migration")
	}
	found, err := s.hasUpstreamRollupSource(ctx)
	if err != nil || !found {
		return nil, err
	}
	rows, err := s.reader().QueryContext(ctx, "SELECT DISTINCT resolution_nano FROM "+s.tables.rollupValues+" ORDER BY resolution_nano DESC LIMIT 33")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := &UpstreamRollupReader{store: s}
	for rows.Next() {
		var tier time.Duration
		if err := rows.Scan(&tier); err != nil {
			return nil, err
		}
		if tier <= 0 || 24*time.Hour%tier != 0 || len(out.tiers) == 32 {
			return nil, fmt.Errorf("%w: unsupported upstream rollup resolution %s", ErrTelemetryCoverage, tier)
		}
		out.tiers = append(out.tiers, tier)
	}
	return out, rows.Err()
}

type UpstreamByteRollup struct {
	First, Last time.Time
	Bytes       int64
}

// ByteRollups returns each population once, using the same resolution
// selection as history migration. A UTC day contains all supported tiers.
func (r *UpstreamRollupReader) ByteRollups(ctx context.Context, name, entity string, day time.Time) ([]UpstreamByteRollup, error) {
	day = day.UTC().Truncate(24 * time.Hour)
	cells, err := r.store.legacyMigrationCells(ctx, name, entity, day, day.Add(24*time.Hour-time.Nanosecond), r.tiers)
	if err != nil {
		return nil, err
	}
	out := make([]UpstreamByteRollup, 0, len(cells))
	for _, c := range cells {
		bytes, err := upstreamByteCount(c.stats.Sum)
		if err != nil {
			return nil, fmt.Errorf("%w for %s/%s", err, name, entity)
		}
		if bytes != 0 {
			out = append(out, UpstreamByteRollup{time.Unix(0, c.stats.FirstNano).UTC(), time.Unix(0, c.stats.LastNano).UTC(), bytes})
		}
	}
	return out, nil
}

// LastCounter returns a real observation from the last value in the retained
// summaries. Its timestamp is the observation time, never the bucket start.
func (r *UpstreamRollupReader) LastCounter(ctx context.Context, name, entity string, before time.Time) (int64, time.Time, bool, error) {
	var last Point
	for _, tier := range r.tiers {
		point, ok, err := r.store.latestSQLiteV4RollupBefore(ctx, r.store.reader(), name, entity, int64(tier), before.UnixNano())
		if err != nil {
			return 0, time.Time{}, false, err
		}
		if ok && point.Timestamp.After(last.Timestamp) {
			last = point
		}
	}
	if last.Timestamp.IsZero() {
		return 0, time.Time{}, false, nil
	}
	value, err := upstreamByteCount(last.Value)
	return value, last.Timestamp, err == nil, err
}

func upstreamByteCount(value float64) (int64, error) {
	if math.IsNaN(value) || value < 0 || value >= float64(math.MaxInt64) || math.Trunc(value) != value {
		return 0, fmt.Errorf("%w: invalid upstream byte count", ErrTelemetryCoverage)
	}
	return int64(value), nil
}
