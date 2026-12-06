package trafficledger

import (
	"context"
	"errors"
	"math"
	"sort"
	"time"

	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/pkg/metric"
	"gorm.io/gorm"
)

// ErrTelemetryMetadataUnavailable indicates the metadata ledger database has not been configured.
var ErrTelemetryMetadataUnavailable = errors.New("telemetry metadata unavailable")

// TelemetryPublicSeries returns sum-aggregated traffic deltas across the minute,
// hourly, and daily ledger tiers within [start, end] for public:queryMetrics.
func TelemetryPublicSeries(ctx context.Context, clientIDs []string, start, end time.Time, interval time.Duration) (map[string][]HourlyUsage, time.Duration, error) {
	db := telemetryMetadata.Load()
	if db == nil {
		return nil, interval, ErrTelemetryMetadataUnavailable
	}
	return telemetryPublicSeries(ctx, db, clientIDs, start, end, interval)
}

func telemetryPublicSeries(ctx context.Context, db *gorm.DB, clientIDs []string, start, end time.Time, interval time.Duration) (map[string][]HourlyUsage, time.Duration, error) {
	if db == nil || len(clientIDs) > telemetryMaxClients || interval < time.Minute || !end.After(start) || end.UnixNano() == math.MaxInt64 {
		return nil, interval, metric.ErrInvalidArgument
	}

	unique := make([]string, 0, len(clientIDs))
	seen := make(map[string]struct{}, len(clientIDs))
	for _, id := range clientIDs {
		if id == "" {
			continue
		}
		if _, ok := seen[id]; !ok {
			seen[id] = struct{}{}
			unique = append(unique, id)
		}
	}
	result := make(map[string][]HourlyUsage, len(unique))
	if len(unique) == 0 {
		return result, interval, nil
	}

	startUTC := start.UTC()
	endUTC := end.UTC()
	effectiveInterval := interval

	groups := make(map[string]map[int64]Usage, len(unique))
	groupCount := 0
	emit := func(client string, bucket int64, value Usage) error {
		if groups[client] == nil {
			groups[client] = make(map[int64]Usage)
		}
		old, exists := groups[client][bucket]
		if !exists {
			groupCount++
			if groupCount > telemetryMaxResultGroups {
				return metric.ErrTelemetryBackpressure
			}
		}
		groups[client][bucket] = addUsageSaturated(old, value)
		return nil
	}

	err := WithTelemetryReadSnapshot(ctx, db, func(tx *gorm.DB) error {
		states := make(map[string]models.TelemetryTrafficState, len(unique))
		span := endUTC.Sub(startUTC)
		useMinutes := interval < time.Hour && span <= telemetryMinuteRetention
		hourlyCovered := span <= TelemetryHourlyRetentionDays*24*time.Hour
		for offset := 0; offset < len(unique); offset += telemetryClientBatch {
			ids := unique[offset:min(offset+telemetryClientBatch, len(unique))]
			var batch []models.TelemetryTrafficState
			if err := tx.Where("client IN ?", ids).Find(&batch).Error; err != nil {
				return err
			}
			for _, state := range batch {
				states[state.Client] = state
				if useMinutes {
					coversMinutes := state.MinuteSince > 0 &&
						(startUTC.UnixNano() >= max(state.MinuteSince, state.MinutePrunedThrough) ||
							(state.MinuteSince == state.FirstObserved && state.MinutePrunedThrough <= state.FirstObserved))
					if !coversMinutes {
						useMinutes = false
					}
				}
				if hourlyCovered && state.HourlyPrunedThrough > startUTC.UnixNano() {
					hourlyCovered = false
				}
			}
		}

		if len(states) > 0 && useMinutes {
			effectiveInterval = ((interval + time.Minute - 1) / time.Minute) * time.Minute
			firstBucket := startUTC.Truncate(time.Minute)
			firstNs := firstBucket.UnixNano()
			endNs := endUTC.UnixNano()
			intervalNs := int64(effectiveInterval)

			for offset := 0; offset < len(unique); offset += telemetryClientBatch {
				ids := unique[offset:min(offset+telemetryClientBatch, len(unique))]
				var rows []models.TelemetryTrafficMinute
				if err := tx.Where("client IN ? AND start >= ? AND start < ?", ids, firstNs, endNs).
					Order("client, start").Limit(telemetryMaxResultGroups + 1).Find(&rows).Error; err != nil {
					return err
				}
				if len(rows) > telemetryMaxResultGroups {
					return metric.ErrTelemetryBackpressure
				}
				for _, row := range rows {
					bucket := ((row.Start-firstNs)/intervalNs)*intervalNs + firstNs
					if bucket < firstNs || bucket >= endNs {
						continue
					}
					if err := emit(row.Client, bucket, Usage{Up: row.UpBytes, Down: row.DownBytes}); err != nil {
						return err
					}
				}
			}
			return nil
		}

		if len(states) > 0 && hourlyCovered {
			if interval < time.Hour {
				effectiveInterval = time.Hour
			} else {
				effectiveInterval = ((interval + time.Hour - 1) / time.Hour) * time.Hour
			}
			firstBucket := startUTC.Truncate(time.Hour)
			firstNs := firstBucket.UnixNano()
			endNs := endUTC.UnixNano()
			intervalNs := int64(effectiveInterval)

			for offset := 0; offset < len(unique); offset += telemetryClientBatch {
				ids := unique[offset:min(offset+telemetryClientBatch, len(unique))]
				var rows []models.TelemetryTrafficSlice
				if err := tx.Where("client IN ? AND start < ? AND end > ?", ids, endNs, firstNs).
					Order("client, start").Limit(telemetryMaxResultGroups + 1).Find(&rows).Error; err != nil {
					return err
				}
				if len(rows) > telemetryMaxResultGroups {
					return metric.ErrTelemetryBackpressure
				}
				for _, row := range rows {
					state, hasState := states[row.Client]
					if !hasState {
						continue
					}
					effectiveStart := max(row.Start, firstNs)
					bucket := ((effectiveStart-firstNs)/intervalNs)*intervalNs + firstNs
					if bucket < firstNs || bucket >= endNs {
						continue
					}
					if state.HourlyPrunedThrough > bucket {
						continue
					}
					if err := emit(row.Client, bucket, Usage{Up: row.UpBytes, Down: row.DownBytes}); err != nil {
						return err
					}
				}
			}
			return nil
		}

		const dailyUnit = 24 * time.Hour
		if interval <= dailyUnit {
			effectiveInterval = dailyUnit
		} else {
			effectiveInterval = ((interval + dailyUnit - 1) / dailyUnit) * dailyUnit
		}
		if !tx.Migrator().HasTable(&models.TrafficDailyLedger{}) {
			return nil
		}
		startDay := BeijingDay(startUTC)
		endDay := BeijingDay(endUTC)
		startKey := startDay.Format(time.DateOnly)
		endKey := endDay.Format(time.DateOnly)
		intervalNs := int64(effectiveInterval)

		for offset := 0; offset < len(unique); offset += telemetryClientBatch {
			ids := unique[offset:min(offset+telemetryClientBatch, len(unique))]
			var rows []models.TrafficDailyLedger
			if err := tx.Where("client IN ? AND day >= ? AND day <= ?", ids, startKey, endKey).
				Order("client, day").Limit(telemetryMaxResultGroups + 1).Find(&rows).Error; err != nil {
				return err
			}
			if len(rows) > telemetryMaxResultGroups {
				return metric.ErrTelemetryBackpressure
			}
			for _, row := range rows {
				dayTime, parseErr := time.ParseInLocation(time.DateOnly, row.Day, BeijingLocation)
				if parseErr != nil {
					continue
				}
				dayOffset := int64(dayTime.Sub(startDay))
				if dayOffset < 0 {
					continue
				}
				bucket := startDay.Add(time.Duration((dayOffset / intervalNs) * intervalNs)).UTC().UnixNano()
				if err := emit(row.Client, bucket, Usage{Up: row.UpBytes, Down: row.DownBytes}); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, effectiveInterval, err
	}

	for client, buckets := range groups {
		keys := make([]int64, 0, len(buckets))
		for ns := range buckets {
			keys = append(keys, ns)
		}
		sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
		series := make([]HourlyUsage, 0, len(keys))
		for _, ns := range keys {
			series = append(series, HourlyUsage{
				Hour:  time.Unix(0, ns).UTC(),
				Usage: buckets[ns],
			})
		}
		result[client] = series
	}
	return result, effectiveInterval, nil
}
