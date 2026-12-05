package metric

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"
)

// WritePoints is the adapter for Ping/custom measurements. Agent reports use
// Accept directly with their authenticated wire identity and integer counters.
func (t *Telemetry) WritePoints(ctx context.Context, points []Point) error {
	if len(points) > 256 {
		return ErrTelemetryBackpressure
	}
	points, err := t.s.filterDisabledMetricPoints(ctx, points)
	if err != nil || len(points) == 0 {
		return err
	}
	byEntity := make(map[string][]Point)
	for _, p := range points {
		if p.MetricName == sqliteVirtualPingLossMetric {
			continue
		}
		byEntity[p.EntityID] = append(byEntity[p.EntityID], p.normalized())
	}
	entities := make([]string, 0, len(byEntity))
	for entity := range byEntity {
		entities = append(entities, entity)
	}
	sort.Strings(entities)
	for _, entity := range entities {
		identity, err := telemetryPointsIdentity(byEntity[entity])
		if err != nil {
			return err
		}
		_, err = t.Accept(ctx, TelemetryBatch{Source: entity, Identity: identity, Points: byEntity[entity]}, time.Now().UTC())
		if err != nil {
			return err
		}
	}
	return nil
}

func telemetryPointsIdentity(points []Point) (string, error) {
	payload, err := json.Marshal(points)
	if err != nil {
		return "", err
	}
	hash := sha256.Sum256(payload)
	return "points/" + hex.EncodeToString(hash[:]), nil
}

const TelemetryPingGroupLimit = 32

type TelemetryPing struct {
	Point        Point
	AssignmentID string // Empty for legacy Agent transports.
}

type TelemetryPingResult struct {
	Receipt TelemetryReceipt
	Err     error
}

// AcceptPingGroup durably commits independent SQLite Ping receipts together.
// Callers may use per-item results only when the shared transaction succeeds.
func (t *Telemetry) AcceptPingGroup(ctx context.Context, pings []TelemetryPing, now time.Time) ([]TelemetryPingResult, error) {
	if t.s.cfg.Driver != DriverSQLite || len(pings) == 0 || len(pings) > TelemetryPingGroupLimit {
		return nil, ErrInvalidArgument
	}
	def, err := t.s.GetMetric(ctx, sqliteMergedPingLatencyMetric)
	if err != nil {
		return nil, err
	}
	results := make([]TelemetryPingResult, len(pings))
	if def.RetentionDays <= 0 {
		return results, nil
	}
	type item struct {
		index int
		batch preparedTelemetryBatch
	}
	items := make([]item, 0, len(pings))
	for i, ping := range pings {
		if ping.Point.MetricName != sqliteMergedPingLatencyMetric {
			results[i].Err = ErrInvalidArgument
			continue
		}
		points := []Point{ping.Point.normalized()}
		tags, _ := json.Marshal(points[0].Tags)
		labels, _ := json.Marshal(points[0].Labels)
		if len(tags)+len(labels) > 16<<10 {
			results[i].Err = fmt.Errorf("%w: telemetry tags budget", ErrInvalidArgument)
			continue
		}
		identity := "ping-assignment/" + ping.AssignmentID
		if ping.AssignmentID == "" {
			identity, err = telemetryPointsIdentity(points)
			if err != nil {
				results[i].Err = err
				continue
			}
		}
		b, err := t.prepareBatch(TelemetryBatch{Source: ping.Point.EntityID, Identity: identity, Points: points}, now, false)
		if err != nil {
			results[i].Err = err
			continue
		}
		items = append(items, item{i, b})
	}
	if len(items) == 0 {
		return results, nil
	}
	release, err := t.acquire(ctx)
	if err != nil {
		return results, err
	}
	defer release()
	tx, err := t.begin(ctx)
	if err != nil {
		return results, err
	}
	defer tx.Rollback()
	written := false
	for _, item := range items {
		if _, err = tx.ExecContext(ctx, "SAVEPOINT ping_receipt"); err != nil {
			return results, err
		}
		r, itemErr := t.acceptTx(ctx, tx, &item.batch, now, false)
		if itemErr != nil {
			if !errors.Is(itemErr, ErrInvalidArgument) && !errors.Is(itemErr, ErrTelemetryBackpressure) {
				return results, itemErr
			}
			if _, err = tx.ExecContext(ctx, "ROLLBACK TO ping_receipt"); err != nil {
				return results, fmt.Errorf("rollback ping receipt: %w", err)
			}
		} else {
			written = written || (r.IngestID != 0 && !r.Duplicate)
		}
		if _, err = tx.ExecContext(ctx, "RELEASE ping_receipt"); err != nil {
			return results, err
		}
		results[item.index] = TelemetryPingResult{Receipt: r, Err: itemErr}
	}
	if written {
		if err = t.fault("ingest-before-commit"); err != nil {
			return results, err
		}
	}
	if err = tx.Commit(); err != nil {
		return results, err
	}
	if written {
		telemetryNotify(t.changed)
		err = t.fault("ingest-after-commit")
	}
	return results, err
}
