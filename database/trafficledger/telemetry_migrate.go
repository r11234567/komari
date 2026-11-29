package trafficledger

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/komari-monitor/komari/database/metricstore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/pkg/metric"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// MigrateTelemetryLedger is an explicit offline bridge, not a runtime repair.
// Every hour is bounded; reruns replace the same compact ownership rows. Old
// settled daily rows and calibration adjustments remain authoritative.
func MigrateTelemetryLedger(ctx context.Context, db *gorm.DB, now time.Time) error {
	if metricstore.TelemetryEnabled() {
		return fmt.Errorf("traffic migration requires the offline legacy reader")
	}
	source := offlineTrafficSource{
		usage: MetricUsage, deltas: metricstore.LegacyTrafficDeltas,
		baseline: metricstore.LegacyTrafficBaseline, seed: metricstore.SeedTelemetryTrafficBaseline,
	}
	if s := metricstore.GetStore(); s != nil {
		reader, err := s.UpstreamRollupReader(ctx)
		if err != nil {
			return err
		}
		if reader != nil {
			source = upstreamTrafficSource(reader)
		}
	}
	return migrateTelemetryLedger(ctx, db, now, source)
}

type upstreamRollupTrafficReader interface {
	ByteRollups(ctx context.Context, name, entity string, day time.Time) ([]metric.UpstreamByteRollup, error)
	LastCounter(ctx context.Context, name, entity string, before time.Time) (int64, time.Time, bool, error)
}

func upstreamTrafficSource(r upstreamRollupTrafficReader) offlineTrafficSource {
	type rollups struct{ up, down []metric.UpstreamByteRollup }
	var cachedClient string
	days := make(map[time.Time]rollups, 2)
	load := func(ctx context.Context, client string, day time.Time) (rollups, error) {
		if client != cachedClient {
			clear(days)
			cachedClient = client
		}
		if value, ok := days[day]; ok {
			return value, nil
		}
		up, err := r.ByteRollups(ctx, metricstore.MetricTrafficUp, client, day)
		if err != nil {
			return rollups{}, err
		}
		down, err := r.ByteRollups(ctx, metricstore.MetricTrafficDown, client, day)
		if err != nil {
			return rollups{}, err
		}
		if len(days) >= 2 {
			oldest := day
			for key := range days {
				if key.Before(oldest) {
					oldest = key
				}
			}
			if oldest.Equal(day) {
				return rollups{up, down}, nil
			}
			delete(days, oldest)
		}
		value := rollups{up, down}
		days[day] = value
		return value, nil
	}
	visit := func(ctx context.Context, client string, start, end time.Time, fn func(metric.UpstreamByteRollup, bool) error) error {
		for day := start.UTC().Truncate(24 * time.Hour); !day.After(end); day = day.Add(24 * time.Hour) {
			values, err := load(ctx, client, day)
			if err != nil {
				return err
			}
			for _, values := range []struct {
				points []metric.UpstreamByteRollup
				up     bool
			}{{values.up, true}, {values.down, false}} {
				for _, bucket := range values.points {
					if bucket.First.After(end) || bucket.Last.Before(start) {
						continue
					}
					if err := fn(bucket, values.up); err != nil {
						return err
					}
				}
			}
		}
		return nil
	}
	return offlineTrafficSource{
		usage: func(ctx context.Context, client string, start, end time.Time) (Usage, error) {
			var usage Usage
			err := visit(ctx, client, start, end, func(b metric.UpstreamByteRollup, up bool) error {
				if !b.First.Before(start) && !b.Last.After(end) {
					if up {
						usage.Up = saturatingAdd(usage.Up, b.Bytes)
					} else {
						usage.Down = saturatingAdd(usage.Down, b.Bytes)
					}
				}
				return nil
			})
			return usage, err
		},
		audit: func(ctx context.Context, db *gorm.DB, client models.Client, start, end time.Time) (time.Time, error) {
			var last time.Time
			gaps := make(map[int64]models.TelemetryTrafficGap)
			schedule := clientSchedule(client)
			err := visit(ctx, client.UUID, start, end, func(b metric.UpstreamByteRollup, up bool) error {
				if !b.Last.After(end) && b.Last.After(last) {
					last = b.Last
				}
				if !b.First.Before(start) && !b.Last.After(end) && b.First.Truncate(time.Hour).Equal(b.Last.Truncate(time.Hour)) &&
					(!schedule.Active() || schedule.Last(b.First).Equal(schedule.Last(b.Last))) {
					return nil
				}
				gap, found := gaps[b.Last.UnixNano()]
				if !found {
					gap = models.TelemetryTrafficGap{Client: client.UUID, Start: b.First.UnixNano(), End: b.Last.UnixNano(), Kind: legacyRollupGap}
				}
				gap.Start = min(gap.Start, b.First.UnixNano())
				if up {
					gap.UpBytes = saturatingAdd(gap.UpBytes, b.Bytes)
				} else {
					gap.DownBytes = saturatingAdd(gap.DownBytes, b.Bytes)
				}
				gaps[gap.End] = gap
				return nil
			})
			if err != nil || len(gaps) == 0 {
				return last, err
			}
			rows := make([]models.TelemetryTrafficGap, 0, len(gaps))
			for _, gap := range gaps {
				rows = append(rows, gap)
			}
			if err := db.WithContext(ctx).Clauses(clause.OnConflict{UpdateAll: true}).CreateInBatches(&rows, 100).Error; err != nil {
				return time.Time{}, err
			}
			log.Printf("traffic migration: client %s has %d upstream rollup intervals that cannot be split into ledger slices", client.UUID, len(gaps))
			return last, nil
		},
		// The surviving rollups cannot prove raw observations for either edge.
		deltas: func(context.Context, string, time.Time, time.Time) ([]metricstore.LegacyTrafficDelta, bool, error) {
			return nil, false, nil
		},
		baseline: func(ctx context.Context, client string, before time.Time) (time.Time, int64, int64, bool, error) {
			up, at, found, err := r.LastCounter(ctx, metricstore.MetricNetTotalUp, client, before)
			if err != nil || !found {
				return time.Time{}, 0, 0, false, err
			}
			down, bt, found, err := r.LastCounter(ctx, metricstore.MetricNetTotalDown, client, before)
			if err != nil || !found || !at.Equal(bt) {
				return time.Time{}, 0, 0, false, err
			}
			return at, up, down, true, nil
		},
		seed: metricstore.SeedTelemetryTrafficBaseline,
	}
}

type offlineTrafficSource struct {
	usage    usageCalculator
	deltas   func(context.Context, string, time.Time, time.Time) ([]metricstore.LegacyTrafficDelta, bool, error)
	baseline func(context.Context, string, time.Time) (time.Time, int64, int64, bool, error)
	seed     func(context.Context, string, time.Time, int64, int64) error
	audit    func(context.Context, *gorm.DB, models.Client, time.Time, time.Time) (time.Time, error)
}

const legacyRollupGap = "legacy_rollup"

func migrateTelemetryLedger(ctx context.Context, db *gorm.DB, now time.Time, source offlineTrafficSource) error {
	var clients []models.Client
	if err := db.WithContext(ctx).Find(&clients).Error; err != nil {
		return err
	}
	today := BeijingDay(now)
	for _, client := range clients {
		start := today.AddDate(0, 0, -35)
		if err := ensureRangeWithCalculator(ctx, db, []string{client.UUID}, start, today, source.usage); err != nil {
			return err
		}
		var lastHistory time.Time
		if source.audit != nil {
			var err error
			lastHistory, err = source.audit(ctx, db, client, start, now)
			if err != nil {
				return err
			}
		}
		var total Usage
		var first time.Time
		var minuteSince time.Time
		for from := start; !from.After(now); {
			until := from.Truncate(time.Hour).Add(time.Hour)
			schedule := clientSchedule(client)
			if schedule.Active() {
				if reset := schedule.Next(from); reset.After(from) && reset.Before(until) {
					until = reset
				}
			}
			until = minTimeTraffic(until, now.Add(time.Nanosecond))
			usage, err := source.usage(ctx, client.UUID, from, until.Add(-time.Nanosecond))
			if err != nil {
				return err
			}
			if source.audit == nil && (usage.Up > 0 || usage.Down > 0) {
				// This source can have delta history without retained counters.
				// Use only its settled coverage edge until a new baseline arrives.
				lastHistory = until.Add(-time.Nanosecond)
			}
			// Keep even zero rows: they establish the old hourly query contract.
			row := models.TelemetryTrafficSlice{Client: client.UUID, Start: from.UnixNano(), End: until.UnixNano(), FirstObserved: from.UnixNano(), LastObserved: until.Add(-time.Nanosecond).UnixNano(), UpBytes: usage.Up, DownBytes: usage.Down}
			if err = db.WithContext(ctx).Clauses(clause.OnConflict{UpdateAll: true}).Create(&row).Error; err != nil {
				return err
			}
			if !from.Before(now.Add(-telemetryMinuteRetention)) {
				fine, err := refineLegacyTrafficWindowFrom(ctx, db, client.UUID, from, until, now, usage, source.deltas)
				if err != nil {
					return err
				}
				if fine && minuteSince.IsZero() {
					minuteSince = from
				}
				if !fine {
					minuteSince = until.Truncate(time.Minute)
					if minuteSince.Before(until) {
						minuteSince = minuteSince.Add(time.Minute)
					}
				}
			}
			if !from.Before(today) {
				total = addUsage(total, usage)
			}
			if first.IsZero() {
				first = from
			}
			from = until
		}
		if source.audit != nil {
			// A coarse rollup can fit inside the day even if it cannot be
			// apportioned across hours. An existing on-disk ledger may also
			// have recorded data finer than the rollups that survived.
			var err error
			total, err = source.usage(ctx, client.UUID, today, now)
			if err != nil {
				return err
			}
			var old models.TrafficDailyLedger
			err = db.WithContext(ctx).Where("client = ? AND day = ?", client.UUID, dayKey(today)).Take(&old).Error
			if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
				return err
			}
			total.Up, total.Down = max(total.Up, old.UpBytes), max(total.Down, old.DownBytes)
		}
		day := models.TrafficDailyLedger{Client: client.UUID, Day: dayKey(today), UpBytes: total.Up, DownBytes: total.Down}
		if err := db.WithContext(ctx).Clauses(clause.OnConflict{UpdateAll: true}).Create(&day).Error; err != nil {
			return err
		}
		if _, _, err := syncCycleFirstDayWithCalculator(ctx, db, client, now, source.usage); err != nil {
			return err
		}
		// An hourly migration reader preserves the previous API's calculation
		// and baseline recovery. Exact counter baseline comes from the source.
		at, up, down, found, err := source.baseline(ctx, client.UUID, now)
		if err != nil {
			return err
		}
		if found || !lastHistory.IsZero() {
			latest := at
			if !found {
				latest = lastHistory
			}
			state := models.TelemetryTrafficState{Client: client.UUID, FirstObserved: first.UnixNano(), LastObserved: latest.UnixNano(), TotalUp: up, TotalDown: down, BaselinePending: !found}
			if !minuteSince.IsZero() && !minuteSince.After(latest) {
				state.MinuteSince = minuteSince.UnixNano()
				state.TailPrunedThrough = now.Add(-telemetryTailRetention).UnixNano()
			}
			if err = db.WithContext(ctx).Clauses(clause.OnConflict{UpdateAll: true}).Create(&state).Error; err != nil {
				return err
			}
			if found {
				if err = source.seed(ctx, client.UUID, at, up, down); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func minTimeTraffic(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
