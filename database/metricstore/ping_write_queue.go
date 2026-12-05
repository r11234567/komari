package metricstore

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/pkg/metric"
)

const (
	pingWriteWindow   = 200 * time.Millisecond
	pingWriteCapacity = 256
	pingWriteTimeout  = 8 * time.Second
)

type pingWrite struct {
	record       models.PingRecord
	assignmentID string
	validate     func(models.PingRecord) error
	queued       time.Time
	done         chan error
}

var pingWrites struct {
	sync.Mutex
	pending []pingWrite
	drained chan struct{}
	wake    chan struct{}
	pauses  int
}

// WriteAssignedPingRecord preserves the transport's identity through queueing.
// Validation is repeated under the Store lease because assignments can change
// while the result is waiting.
func WriteAssignedPingRecord(ctx context.Context, rec models.PingRecord, assignmentID string, validate func(models.PingRecord) error) error {
	if EntityWritesBlocked(rec.Client) || PingTaskWritesBlocked(rec.TaskId) {
		return ErrMetricWriteBlocked
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	pingWrites.Lock()
	if pingWrites.pauses > 0 {
		pingWrites.Unlock()
		return ErrStoreBusy
	}
	s := GetStore()
	if s == nil || s.Driver() != metric.DriverSQLite || s.Telemetry() == nil {
		pingWrites.Unlock()
		return writePingRecord(ctx, rec, assignmentID, validate)
	}
	if len(pingWrites.pending) >= pingWriteCapacity {
		pingWrites.Unlock()
		return metric.ErrTelemetryBackpressure
	}
	done := make(chan error, 1)
	pingWrites.pending = append(pingWrites.pending, pingWrite{rec, assignmentID, validate, time.Now(), done})
	if pingWrites.drained == nil {
		pingWrites.drained = make(chan struct{})
		pingWrites.wake = make(chan struct{}, 1)
		go runPingWrites(pingWrites.wake)
	}
	if len(pingWrites.pending) == metric.TelemetryPingGroupLimit {
		wakePingWrites()
	}
	pingWrites.Unlock()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

func wakePingWrites() {
	select {
	case pingWrites.wake <- struct{}{}:
	default:
	}
}

// Call before taking an exclusive Store lease because flushing needs a shared
// lease. Keeping admission paused closes the gap between drain and replacement.
func pauseAndDrainPingWrites(ctx context.Context) (func(), error) {
	pingWrites.Lock()
	pingWrites.pauses++
	drained := pingWrites.drained
	wakePingWrites()
	pingWrites.Unlock()
	resume := func() {
		pingWrites.Lock()
		pingWrites.pauses--
		pingWrites.Unlock()
	}
	if drained != nil {
		select {
		case <-drained:
		case <-ctx.Done():
			resume()
			return nil, ctx.Err()
		}
	}
	return resume, nil
}

func runPingWrites(wake <-chan struct{}) {
	for {
		pingWrites.Lock()
		n := len(pingWrites.pending)
		if n == 0 {
			close(pingWrites.drained)
			pingWrites.drained, pingWrites.wake = nil, nil
			pingWrites.Unlock()
			return
		}
		wait := time.Until(pingWrites.pending[0].queued.Add(pingWriteWindow))
		if n < metric.TelemetryPingGroupLimit && pingWrites.pauses == 0 && wait > 0 {
			pingWrites.Unlock()
			timer := time.NewTimer(wait)
			select {
			case <-timer.C:
			case <-wake:
			}
			timer.Stop()
			continue
		}
		n = min(n, metric.TelemetryPingGroupLimit)
		batch := append([]pingWrite(nil), pingWrites.pending[:n]...)
		clear(pingWrites.pending[:n])
		pingWrites.pending = pingWrites.pending[n:]
		pingWrites.Unlock()
		flushPingWrites(batch)
	}
}

func flushPingWrites(batch []pingWrite) {
	// The Store lease and drain own this operation. HTTP callers can cancel
	// their own wait without cancelling a commit shared with other callers.
	ctx, cancel := context.WithTimeout(context.Background(), pingWriteTimeout)
	defer cancel()
	s, release, err := AcquireStore(ctx)
	if err != nil {
		for _, item := range batch {
			item.done <- err
		}
		return
	}
	defer release()
	pings := make([]metric.TelemetryPing, 0, len(batch))
	ready := make([]pingWrite, 0, len(batch))
	for _, item := range batch {
		if err := validatePingWrite(item.record, item.validate); err != nil {
			item.done <- err
			continue
		}
		pings = append(pings, metric.TelemetryPing{Point: pingLatencyPoint(item.record), AssignmentID: item.assignmentID})
		ready = append(ready, item)
	}
	if len(ready) == 0 {
		return
	}
	var results []metric.TelemetryPingResult
	if t := s.Telemetry(); t != nil && s.Driver() == metric.DriverSQLite {
		results, err = t.AcceptPingGroup(ctx, pings, time.Now().UTC())
	} else {
		err = ErrStoreBusy
	}
	for i, item := range ready {
		if err != nil {
			item.done <- err
		} else {
			item.done <- results[i].Err
		}
	}
}

func validatePingWrite(rec models.PingRecord, validate func(models.PingRecord) error) error {
	if EntityWritesBlocked(rec.Client) || PingTaskWritesBlocked(rec.TaskId) {
		return ErrMetricWriteBlocked
	}
	if validate != nil {
		return validate(rec)
	}
	return nil
}

func pingLatencyPoint(rec models.PingRecord) metric.Point {
	return metric.Point{
		MetricName: MetricPingLatency,
		EntityID:   rec.Client,
		Timestamp:  rec.Time,
		Value:      float64(rec.Value),
		Tags:       map[string]string{"task_id": fmt.Sprintf("%d", rec.TaskId)},
	}
}
