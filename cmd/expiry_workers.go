package cmd

import (
	"context"
	"sync"
	"time"

	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/enrollment"
	"github.com/komari-monitor/komari/database/metricstore"
	"github.com/komari-monitor/komari/database/trafficevidence"
	"github.com/komari-monitor/komari/internal/qgaalerts"
	"github.com/komari-monitor/komari/internal/sqliteupkeep"
	logger "github.com/komari-monitor/komari/utils/log"
	connectapi "github.com/komari-monitor/komari/web/connect"
	"github.com/komari-monitor/komari/web/filemanager"
	"github.com/komari-monitor/komari/web/remotemanagement"
	"github.com/komari-monitor/komari/web/upload"
	"github.com/komari-monitor/komari/web/workspace"
)

func (a *App) startExpiryWorkers() {
	ctx := a.serverCtx
	var workers sync.WaitGroup
	workers.Go(func() {
		qgaalerts.Run(ctx, dbcore.GetDBInstance(), func(e error) { logger.Warnf("server", "QGA notification worker: %v", e) })
	})
	start := func(interval time.Duration, immediate bool, run func(context.Context, time.Time)) {
		workers.Go(func() { runExpiryWorker(ctx, interval, immediate, run) })
	}

	start(2*time.Second, true, connectapi.DispatchTrafficNotifications)
	start(time.Second, false, func(ctx context.Context, _ time.Time) {
		workspace.Default.SweepContext(ctx)
	})
	start(time.Second, false, func(_ context.Context, now time.Time) {
		remotemanagement.SweepBrowserConsumers(now)
	})
	start(time.Minute, false, func(_ context.Context, now time.Time) {
		connectapi.CleanupDPoPReplay()
		enrollment.CleanupPollGrace(now)
		filemanager.SweepStreamTransfers(now)
	})
	cursor := ""
	start(time.Minute, false, func(ctx context.Context, now time.Time) {
		cursor = filemanager.SweepExpiredUploads(ctx, now, cursor)
	})
	start(time.Minute, false, func(context.Context, time.Time) {
		upload.DefaultStore.Sweep()
	})
	start(time.Minute, true, func(ctx context.Context, _ time.Time) {
		if err := enrollment.CleanupLifecycle(ctx); err != nil && ctx.Err() == nil {
			logger.Warnf("server", "credential recovery cleanup failed: %v", err)
		}
	})
	workers.Go(func() { runSQLiteReclaimWorker(ctx, "primary", dbcore.IncrementalReclaim) })
	if store := trafficevidence.Current(); store != nil {
		workers.Go(func() { runSQLiteReclaimWorker(ctx, "traffic evidence", store.IncrementalReclaim) })
	}

	done := make(chan struct{})
	go func() {
		workers.Wait()
		close(done)
	}()
	a.addCleanup("expiry-workers", func(ctx context.Context) error {
		select {
		case <-done:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
}

func runSQLiteReclaimWorker(ctx context.Context, name string, reclaim func(context.Context) (int64, error)) {
	timer := time.NewTimer(sqliteupkeep.RetryInterval)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-timer.C:
			if ctx.Err() != nil {
				return
			}
			if metricstore.OptionalHostMaintenanceBusy(now) {
				timer.Reset(sqliteupkeep.RetryInterval)
				continue
			}
			bytes, err := reclaim(ctx)
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				logger.Warnf("server", "%s SQLite incremental reclaim failed: %v", name, err)
			}
			interval := sqliteupkeep.IdleInterval
			if bytes > 0 {
				interval = sqliteupkeep.RetryInterval
			}
			timer.Reset(interval)
		}
	}
}

func runExpiryWorker(ctx context.Context, interval time.Duration, immediate bool, run func(context.Context, time.Time)) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	if immediate && ctx.Err() == nil {
		run(ctx, time.Now())
	}
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			if ctx.Err() != nil {
				return
			}
			run(ctx, now)
		}
	}
}
