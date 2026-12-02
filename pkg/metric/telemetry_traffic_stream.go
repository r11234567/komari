package metric

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"time"
)

type TrafficCounters struct {
	Sent     int64 `json:"sent"`
	Received int64 `json:"received"`
}

type TrafficSample struct {
	Stream     string                     `json:"stream"`
	Sequence   int64                      `json:"sequence"`
	Observed   int64                      `json:"observed"`
	BootID     string                     `json:"boot_id"`
	Booted     int64                      `json:"booted"`
	Interfaces map[string]TrafficCounters `json:"interfaces"`
	GapStart   int64                      `json:"gap_start,omitempty"`
	Cutover    int64                      `json:"cutover,omitempty"`
	// Derived by the panel and persisted with the stream, never set by RPC.
	ZeroBaselines map[string]uint8 `json:"zero_baselines,omitempty"`
}

const (
	zeroSent uint8 = 1 << iota
	zeroReceived
)

func (t *Telemetry) TrafficSampleWindow() time.Duration { return t.cfg.MaxLateness }

func (t *Telemetry) LatestTrafficSample(ctx context.Context, source string) (time.Time, error) {
	var observed int64
	err := t.s.reader().QueryRowContext(ctx, t.bind("SELECT observed FROM "+t.table("traffic_stream")+" WHERE source=?"), source).Scan(&observed)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	return time.Unix(0, observed).UTC(), nil
}

func (t *Telemetry) prepareTraffic(ctx context.Context, tx *sql.Tx, b *TelemetryBatch, observed int64) (bool, error) {
	var prior TrafficSample
	var payload string
	err := tx.QueryRowContext(ctx, t.bind("SELECT payload FROM "+t.table("traffic_stream")+" WHERE source=?"), b.Source).Scan(&payload)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}
	if err == nil {
		if err := json.Unmarshal([]byte(payload), &prior); err != nil {
			return false, err
		}
	}
	if b.TrafficSample == nil {
		if prior.Stream == "" {
			return false, t.deriveTraffic(ctx, tx, b, observed)
		}
		// Once a dedicated stream has committed, monitor reports cannot move
		// the billing baseline or emit competing traffic history points.
		b.Traffic = nil
		points := b.Points[:0]
		for _, point := range b.Points {
			if point.MetricName != "traffic.up" && point.MetricName != "traffic.down" {
				points = append(points, point)
			}
		}
		b.Points = points
		return false, nil
	}
	sample := *b.TrafficSample
	if sample.Stream == "" || len(sample.Stream) > 64 || sample.Sequence < 1 || sample.Observed < 1 || len(sample.Interfaces) > 64 || sample.GapStart > sample.Observed {
		return false, fmt.Errorf("%w: traffic sample", ErrInvalidArgument)
	}
	sameStream := sample.Stream == prior.Stream
	if sameStream && sample.Sequence <= prior.Sequence {
		return true, nil
	}
	if prior.Observed != 0 && sample.Observed <= prior.Observed {
		return false, fmt.Errorf("%w: traffic observation did not advance", ErrTelemetryConflict)
	}
	// An initial dedicated sample never bridges into the Agent's old monthly
	// totals. Those totals need not have the same counter origin.
	sample.Cutover = prior.Cutover
	if prior.Observed == 0 {
		err = tx.QueryRowContext(ctx, t.bind("SELECT observed FROM "+t.table("traffic_ingress")+" WHERE source=?"), b.Source).Scan(&sample.Cutover)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return false, err
		}
	}
	traffic, err := measuredTraffic(prior, &sample, sameStream)
	if err != nil {
		return false, err
	}
	if prior.Observed < sample.Cutover {
		traffic.DeltaUp, traffic.DeltaDown = 0, 0
		if sample.Observed > sample.Cutover && traffic.GapStart == 0 {
			traffic.GapStart = sample.Cutover
		}
	}
	if sample.Sequence > 1 && (!sameStream || sample.Sequence != prior.Sequence+1) && traffic.GapStart == 0 {
		traffic.GapStart = max(prior.Observed, sample.Cutover)
		if traffic.GapStart == 0 {
			traffic.GapStart = sample.Observed
		}
	}
	b.Traffic = &traffic
	for i := range b.Points {
		switch b.Points[i].MetricName {
		case "traffic.up":
			b.Points[i].Value = float64(traffic.DeltaUp)
		case "traffic.down":
			b.Points[i].Value = float64(traffic.DeltaDown)
		}
	}
	encoded, err := json.Marshal(sample)
	if err != nil {
		return false, err
	}
	query := "INSERT INTO " + t.table("traffic_stream") + " (source,observed,stream,sequence,payload) VALUES (?,?,?,?,?)"
	if t.s.cfg.Driver == DriverMySQL {
		query += " ON DUPLICATE KEY UPDATE observed=VALUES(observed),stream=VALUES(stream),sequence=VALUES(sequence),payload=VALUES(payload)"
	} else {
		query += " ON CONFLICT(source) DO UPDATE SET observed=excluded.observed,stream=excluded.stream,sequence=excluded.sequence,payload=excluded.payload"
	}
	_, err = tx.ExecContext(ctx, t.bind(query), b.Source, sample.Observed, sample.Stream, sample.Sequence, string(encoded))
	return false, err
}

func measuredTraffic(prior TrafficSample, sample *TrafficSample, sameStream bool) (TelemetryTraffic, error) {
	traffic := TelemetryTraffic{Dedicated: true, HasDelta: true, ObservedAt: sample.Observed, GapStart: sample.GapStart}
	sample.ZeroBaselines = nil
	markGap := func() {
		if prior.Observed != 0 && (traffic.GapStart == 0 || prior.Observed < traffic.GapStart) {
			traffic.GapStart = prior.Observed
		}
	}
	if sameStream && prior.Observed != 0 {
		traffic.Start = prior.Observed
	}
	reboot := sameStream && prior.BootID != "" && sample.BootID != "" && prior.BootID != sample.BootID && sample.Booted > prior.Observed && sample.Booted <= sample.Observed
	continuous := sameStream && prior.BootID == sample.BootID && (sample.BootID != "" || prior.Booted == sample.Booted)
	if reboot {
		traffic.Start = sample.Booted
		markGap()
	} else if prior.Observed != 0 && !continuous {
		markGap()
	}
	if continuous {
		for id := range prior.Interfaces {
			if _, found := sample.Interfaces[id]; !found {
				markGap()
				break
			}
		}
	}
	for id, now := range sample.Interfaces {
		if id == "" || len(id) > 128 || now.Sent < 0 || now.Received < 0 {
			return traffic, fmt.Errorf("%w: invalid interface counter", ErrInvalidArgument)
		}
		if !addTrafficCounters(&traffic.TotalUp, &traffic.TotalDown, now) {
			return traffic, fmt.Errorf("%w: interface counter overflow", ErrInvalidArgument)
		}
		var delta TrafficCounters
		if reboot {
			if _, monitored := prior.Interfaces[id]; monitored {
				delta = now
			}
		} else if previous, found := prior.Interfaces[id]; continuous && found {
			pending := prior.ZeroBaselines[id]
			sent, sentPending := trafficDirectionDelta(previous.Sent, now.Sent, pending&zeroSent != 0)
			received, receivedPending := trafficDirectionDelta(previous.Received, now.Received, pending&zeroReceived != 0)
			delta = TrafficCounters{Sent: sent, Received: received}
			var next uint8
			if sentPending {
				next |= zeroSent
			}
			if receivedPending {
				next |= zeroReceived
			}
			if next != 0 {
				if sample.ZeroBaselines == nil {
					sample.ZeroBaselines = make(map[string]uint8)
				}
				sample.ZeroBaselines[id] = next
			}
			if next != 0 || pending != 0 {
				markGap()
			}
		}
		if traffic.Start > 0 {
			// Even a 1 Tb/s link can only transfer this many bytes in the
			// measured interval. Rebase a counter independently per direction.
			elapsed := time.Duration(sample.Observed - traffic.Start)
			limit := int64(min(elapsed, 48*time.Hour).Seconds()*125_000_000_000) + 125_000_000_000
			if delta.Sent < 0 || delta.Sent > limit {
				delta.Sent = 0
				markGap()
			}
			if delta.Received < 0 || delta.Received > limit {
				delta.Received = 0
				markGap()
			}
		}
		if !addTrafficCounters(&traffic.DeltaUp, &traffic.DeltaDown, delta) {
			return traffic, fmt.Errorf("%w: interface delta overflow", ErrInvalidArgument)
		}
	}
	return traffic, nil
}

// A zero after a nonzero reading is ambiguous: it can be a real reset or an
// adapter returning a placeholder during wake. Do not book the first positive
// counter as traffic when it could be the entire previous counter lifetime.
// A fresh interface that starts at zero, with no regression, is unaffected.
func trafficDirectionDelta(previous, current int64, pending bool) (int64, bool) {
	if pending || (current == 0 && previous != 0) {
		return 0, current == 0
	}
	return current - previous, false
}

func addTrafficCounters(up, down *int64, counters TrafficCounters) bool {
	if counters.Sent > math.MaxInt64-*up || counters.Received > math.MaxInt64-*down {
		return false
	}
	*up += counters.Sent
	*down += counters.Received
	return true
}
