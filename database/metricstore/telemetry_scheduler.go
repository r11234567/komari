package metricstore

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/komari-monitor/komari/pkg/metric"
	logger "github.com/komari-monitor/komari/utils/log"
)

var telemetryScheduleState struct {
	sync.Mutex
	engine *metric.Telemetry
}
var telemetryWorker struct {
	sync.Mutex
	cancel context.CancelFunc
	done   chan struct{}
}

func ensureTelemetrySchedule(ctx context.Context, t *metric.Telemetry, now time.Time) error {
	telemetryScheduleState.Lock()
	defer telemetryScheduleState.Unlock()
	if telemetryScheduleState.engine == t {
		return nil
	}
	var tasks []metric.ScheduleTask
	for _, name := range []string{"seal", "archive", "delete", "tiers", "summaries", "expire", "receipts", "erased", "checkpoint", "catalog", "ledger", "gaps"} {
		tasks = append(tasks, metric.ScheduleTask{Name: name, Due: now})
	}
	for _, name := range []string{"archive-audit", "sqlite-reclaim"} {
		tasks = append(tasks, metric.ScheduleTask{Name: name, Due: now.Add(5 * time.Minute)})
	}
	if err := t.EnsureSchedule(ctx, tasks); err != nil {
		return err
	}
	// The last result is process-local. Populate it soon after opening a
	// store even if the previous process left tomorrow's deadline in SQL.
	if err := t.ExpediteSchedule(ctx, []string{"archive-audit"}, now.Add(5*time.Minute)); err != nil {
		return err
	}
	telemetryScheduleState.engine = t
	return nil
}

// StartTelemetryScheduler runs maintenance and the two ingestion consumers
// independently. Each worker releases its Store lease before waiting.
func StartTelemetryScheduler() {
	telemetryWorker.Lock()
	defer telemetryWorker.Unlock()
	if telemetryWorker.cancel != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	telemetryWorker.cancel, telemetryWorker.done = cancel, done
	go func() {
		defer close(done)
		var workers sync.WaitGroup
		workers.Go(func() {
			telemetryInputLoop(ctx, "summary", 3*time.Second, (*metric.Telemetry).Changes, runTelemetrySummary)
		})
		workers.Go(func() { telemetryInputLoop(ctx, "traffic", 0, (*metric.Telemetry).TrafficChanges, runTelemetryTraffic) })
		telemetrySchedulerLoop(ctx)
		workers.Wait()
	}()
}

func StopTelemetryScheduler(ctx context.Context) error {
	telemetryWorker.Lock()
	cancel, done := telemetryWorker.cancel, telemetryWorker.done
	telemetryWorker.Unlock()
	if cancel == nil {
		return nil
	}
	cancel()
	select {
	case <-done:
	case <-ctx.Done():
		return ctx.Err()
	}
	telemetryWorker.Lock()
	if telemetryWorker.done == done {
		telemetryWorker.cancel = nil
		telemetryWorker.done = nil
	}
	telemetryWorker.Unlock()
	return nil
}

func telemetrySchedulerLoop(ctx context.Context) {
	for ctx.Err() == nil {
		started := time.Now()
		wait := time.Minute
		active := false
		s, release, err := AcquireStore(ctx)
		if err == nil {
			if t := s.Telemetry(); t != nil {
				active = true
				err = ensureTelemetrySchedule(ctx, t, started)
			}
			release()
		}
		if err == nil && active {
			workCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
			_, err = RunMaintenance(workCtx, started)
			cancel()
		}
		if err != nil && ctx.Err() == nil && !errors.Is(err, ErrCompactInProgress) {
			logger.Warnf("metricstore", "Telemetry maintenance deferred: %v", err)
		}
		// A short sleep after every committed work slice reserves foreground CPU.
		// Long streaming archive work yields internally; do not multiply its
		// deliberate I/O pauses into another long period of inactivity.
		yield := max(100*time.Millisecond, 3*time.Since(started))
		if yield > time.Second {
			yield = time.Second
		}
		if s, r, e := AcquireStore(ctx); e == nil {
			if t := s.Telemetry(); t != nil {
				if d, e := t.ScheduleDelay(ctx, time.Now()); e == nil {
					wait = min(wait, d)
				}
			}
			r()
		}
		if err != nil {
			wait = max(wait, time.Second)
		}
		if !telemetryWait(ctx, yield) {
			return
		}
		if !telemetryWait(ctx, max(0, wait-yield)) {
			return
		}
	}
}

func telemetryInputLoop(ctx context.Context, name string, coalesce time.Duration, changes func(*metric.Telemetry) <-chan struct{}, run func(context.Context, *metric.Telemetry) (bool, error)) {
	retry := 2 * time.Second
	for ctx.Err() == nil {
		var hint <-chan struct{}
		var more bool
		s, release, err := AcquireStore(ctx)
		if err == nil {
			if t := s.Telemetry(); t != nil {
				hint = changes(t)
				select {
				case <-hint:
				default:
				}
				more, err = run(ctx, t)
			}
			release()
		}
		if err != nil {
			if ctx.Err() == nil && hint != nil {
				logger.Warnf("metricstore", "Telemetry %s deferred: %v", name, err)
			}
			telemetryWait(ctx, retry)
			retry = min(2*retry, 16*time.Second)
			continue
		}
		retry = 2 * time.Second
		if more {
			telemetryWait(ctx, 200*time.Millisecond)
			continue
		}
		// This also discovers durable backlog on a newly reloaded Store.
		timer := time.NewTimer(5 * time.Second)
		select {
		case <-ctx.Done():
		case <-timer.C:
		case <-hint:
			timer.Stop()
			telemetryWait(ctx, coalesce)
		}
		timer.Stop()
	}
}

func runTelemetrySummary(ctx context.Context, t *metric.Telemetry) (bool, error) {
	work, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	limit := time.Now().Add(200 * time.Millisecond)
	for time.Now().Before(limit) {
		n, err := t.SummarizeNext(work)
		if err != nil || n == 0 {
			return false, err
		}
	}
	return true, nil
}

func runTelemetryTraffic(ctx context.Context, t *metric.Telemetry) (bool, error) {
	c := activeTelemetryConsumer.Load()
	if c == nil || c.apply == nil {
		return false, nil
	}
	// SQLite metadata can spend up to five seconds waiting for a writer.
	work, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	n, err := t.DeliverTraffic(work, 128, c.apply)
	return n == 128, err
}

func telemetryWait(ctx context.Context, delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}

func runTelemetryPass(ctx context.Context, s *metric.Store, now time.Time) (SchedulerResult, error) {
	var result SchedulerResult
	t := s.Telemetry()
	if err := ensureTelemetrySchedule(ctx, t, now); err != nil {
		return result, err
	}
	task, out, ran, err := t.DispatchSchedule(ctx, now, func(ctx context.Context, task metric.ScheduleTask) (metric.ScheduleOutcome, error) {
		out := metric.ScheduleOutcome{Cursor: task.Cursor, Delay: time.Hour}
		chunk := max(8, 128>>min(task.Attempts, 4))
		budget := 2 * time.Second
		switch task.Name {
		case "archive", "delete":
			budget = 40 * time.Second
		case "archive-audit", "expire":
			budget = 15 * time.Second
		}
		work, cancel := context.WithTimeout(ctx, budget)
		defer cancel()
		began := time.Now()
		yieldPause := 600 * time.Millisecond
		if task.Name == "archive-audit" {
			yieldPause = 150 * time.Millisecond
		}
		work = metric.WithTelemetryWorkYield(work, func(ctx context.Context) error {
			if time.Since(began) < 200*time.Millisecond {
				return nil
			}
			if !telemetryWait(ctx, yieldPause) {
				return ctx.Err()
			}
			began = time.Now()
			return nil
		})
		var err error
		switch task.Name {
		case "seal":
			var n int64
			n, err = t.SealDue(work, now)
			out.Progress = int(n)
			out.Delay = time.Minute
			if n > 0 {
				err = errors.Join(err, t.ExpediteSchedule(work, []string{"tiers", "archive", "delete"}, time.Now()))
			}
		case "archive":
			var ok bool
			ok, err = t.ArchiveNext(work)
			out.Delay = time.Minute
			if ok {
				out.Progress = 1
				out.Delay = time.Second
				err = errors.Join(err, t.ExpediteSchedule(work, []string{"delete"}, time.Now()))
			}
		case "delete":
			out.Progress, err = t.DeleteArchivedChunk(work, now, chunk)
			out.Delay = time.Minute
			if out.Progress > 0 {
				out.Delay = 200 * time.Millisecond
			}
		case "tiers":
			out.Progress, err = t.PromoteSummariesChunk(work, now, chunk)
			if out.Progress > 0 {
				out.Delay = time.Second
			} else if err == nil {
				out.Delay, err = t.NextSummaryPromotion(work, now)
			}
		case "gaps":
			out.Progress, out.Cursor, err = t.CompactGapsChunk(work, task.Cursor, chunk)
			out.Delay = 24 * time.Hour
			if out.Progress > 0 {
				out.Delay = time.Second
			}
		case "summaries":
			var defs []metric.Definition
			defs, err = s.ListMetrics(work)
			if err == nil {
				var chosen *metric.Definition
				for i := range defs {
					if defs[i].Name > task.Cursor && (chosen == nil || defs[i].Name < chosen.Name) {
						chosen = &defs[i]
					}
				}
				if chosen == nil {
					out.Cursor = ""
				} else {
					if chosen.RetentionDays > 0 {
						out.Progress, err = t.PruneSummaries(work, chosen.Name, time.Duration(chosen.RetentionDays)*24*time.Hour, now, chunk)
					}
					if out.Progress < chunk {
						out.Cursor = chosen.Name
					}
					out.Delay = time.Second
				}
			}
		case "expire":
			days := 30
			maxBytes := int64(0)
			if cfg := activeTelemetrySettings.Load(); cfg != nil {
				if cfg.ArchiveRetentionDays > 0 {
					days = cfg.ArchiveRetentionDays
				}
				if cfg.ArchiveMaxMiB > 0 {
					maxBytes = int64(cfg.ArchiveMaxMiB) << 20
				}
			}
			var ok bool
			ok, err = t.ExpireArchiveNext(work, now, time.Duration(days)*24*time.Hour)
			if ok {
				out.Progress = 1
				out.Delay = time.Second
			} else if err == nil && maxBytes > 0 {
				var evicted bool
				evicted, err = t.EnforceArchiveQuotaNext(work, now, maxBytes)
				if evicted {
					out.Progress = 1
					out.Delay = time.Second
				}
			}
			if out.Progress == 0 && err == nil {
				var removed int
				removed, _, err = t.PruneOrphanArchives(work, now, time.Hour)
				if removed > 0 {
					out.Progress = removed
					out.Delay = time.Second
				}
			}
		case "receipts":
			out.Progress, err = t.PruneReceipts(work, now, chunk)
			if out.Progress > 0 {
				out.Delay = time.Second
			}
		case "erased":
			out.Progress, err = t.PruneErasedChunk(work, chunk)
			if out.Progress > 0 {
				out.Delay = time.Second
			}
		case "catalog":
			out.Progress, err = t.PruneCatalogChunk(work, now, chunk)
			if out.Progress > 0 {
				out.Delay = time.Second
			}
		case "ledger":
			if c := activeTelemetryLedgerGC.Load(); c != nil && c.apply != nil {
				out.Progress, err = c.apply(work, now, chunk)
			}
			if out.Progress > 0 {
				out.Delay = time.Second
			}
		case "checkpoint":
			out.Delay = time.Minute
			// Automatic checkpoints backfill WAL frames. This task reclaims
			// disk space when the WAL file has grown past the normal budget.
			var checkpointed bool
			checkpointed, err = checkpointMetricWALAbove(work, s, metricWALCheckpointLimit)
			if checkpointed && err == nil {
				out.Progress = 1
			}
		case "archive-audit":
			if OptionalMaintenanceBusy(now) {
				out.Delay = time.Minute
				break
			}
			var done bool
			done, err = t.AuditArchiveStep(work)
			out.Delay = time.Second
			if done {
				out.Delay = 24 * time.Hour
			}
		case "sqlite-reclaim":
			out.Delay = 30 * time.Minute
			// Defer optional I/O while the writer is overloaded. Each store
			// also skips a saturated pool or a competing SQLite write lock.
			if OptionalMaintenanceBusy(now) {
				out.Delay = 5 * time.Minute
				break
			}
			var recovered int64
			recovered, err = s.IncrementalReclaim(work)
			if recovered > 0 {
				out.Delay = 5 * time.Minute
			}
		default:
			err = fmt.Errorf("unknown telemetry maintenance task %q", task.Name)
		}
		return out, err
	})
	if ran {
		switch task.Name {
		case "checkpoint":
			result.Checkpoints = out.Progress
		default:
			result.Cleanups = out.Progress
		}
	}
	return result, err
}
