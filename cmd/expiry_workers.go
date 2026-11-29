package cmd

import (
	"context"
	"sync"
	"time"

	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/enrollment"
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
	start := func(interval time.Duration, immediate bool, run func(context.Context, time.Time)) {
		workers.Go(func() { runExpiryWorker(ctx, interval, immediate, run) })
	}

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
	start(30*time.Minute, false, func(ctx context.Context, _ time.Time) {
		if _, err := dbcore.IncrementalReclaim(ctx); err != nil && ctx.Err() == nil {
			logger.Warnf("server", "primary SQLite incremental reclaim deferred: %v", err)
		}
	})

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
