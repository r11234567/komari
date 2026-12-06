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

// TelemetryPublicSeries returns sum-aggregated traffic deltas aligned to UTC
// buckets contained within [start, end] for public:queryMetrics compatibility.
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
		useMinutes := interval < time.Hour && endUTC.Sub(startUTC) <= telemetryMinuteRetention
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
			}
		}
		if len(states) == 0 {
			return nil
		}

		if useMinutes {
			effectiveInterval = ((interval + time.Minute - 1) / time.Minute) * time.Minute
			firstBucket := startUTC.Truncate(time.Minute)
			if firstBucket.Before(startUTC) {
				firstBucket = firstBucket.Add(time.Minute)
			}
			firstNs := firstBucket.UnixNano()
			intervalNs := int64(effectiveInterval)
			fullBuckets := endUTC.Sub(firstBucket) / effectiveInterval
			if fullBuckets <= 0 {
				return nil
			}
			lastEndNs := firstBucket.Add(fullBuckets * effectiveInterval).UnixNano()

			for offset := 0; offset < len(unique); offset += telemetryClientBatch {
				ids := unique[offset:min(offset+telemetryClientBatch, len(unique))]
				var rows []models.TelemetryTrafficMinute
				if err := tx.Where("client IN ? AND start >= ? AND start < ?", ids, firstNs, lastEndNs).
					Order("client, start").Limit(telemetryMaxResultGroups + 1).Find(&rows).Error; err != nil {
					return err
				}
				if len(rows) > telemetryMaxResultGroups {
					return metric.ErrTelemetryBackpressure
				}
				for _, row := range rows {
					bucket := ((row.Start-firstNs)/intervalNs)*intervalNs + firstNs
					if bucket < firstNs || bucket+intervalNs > lastEndNs {
						continue
					}
					if err := emit(row.Client, bucket, Usage{Up: row.UpBytes, Down: row.DownBytes}); err != nil {
						return err
					}
				}
			}
			return nil
		}

		if interval < time.Hour {
			effectiveInterval = time.Hour
		} else {
			effectiveInterval = ((interval + time.Hour - 1) / time.Hour) * time.Hour
		}
		firstBucket := startUTC.Truncate(time.Hour)
		if firstBucket.Before(startUTC) {
			firstBucket = firstBucket.Add(time.Hour)
		}
		firstNs := firstBucket.UnixNano()
		intervalNs := int64(effectiveInterval)
		fullBuckets := endUTC.Sub(firstBucket) / effectiveInterval
		if fullBuckets <= 0 {
			return nil
		}
		lastEndNs := firstBucket.Add(fullBuckets * effectiveInterval).UnixNano()

		for offset := 0; offset < len(unique); offset += telemetryClientBatch {
			ids := unique[offset:min(offset+telemetryClientBatch, len(unique))]
			var rows []models.TelemetryTrafficSlice
			if err := tx.Where("client IN ? AND start >= ? AND end <= ?", ids, firstNs, lastEndNs).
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
				bucket := ((row.Start-firstNs)/intervalNs)*intervalNs + firstNs
				if bucket < firstNs || bucket+intervalNs > lastEndNs {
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
