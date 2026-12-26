package cmd

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/komari-monitor/komari/cmd/flags"
	"github.com/komari-monitor/komari/internal/datadir"
	"github.com/komari-monitor/komari/pkg/historyexport"
	"github.com/spf13/cobra"
)

func resolveExportWorkerQueueDir(queueFlag string, queueChanged bool) string {
	if !queueChanged {
		if effectiveRoot := flags.EffectiveDataDir(); filepath.Clean(effectiveRoot) != filepath.Clean(datadir.Root) {
			return filepath.Join(effectiveRoot, "exports-v2")
		}
	}
	return queueFlag
}

func waitExportWorkerBackoff(ctx context.Context, current time.Duration) (time.Duration, error) {
	next := 250 * time.Millisecond
	if current > 0 {
		next = current * 2
		if next > 10*time.Second {
			next = 10 * time.Second
		}
	}
	timer := time.NewTimer(next)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return next, ctx.Err()
	case <-timer.C:
		return next, nil
	}
}

func init() {
	var dir, instance string
	var ioRate int64
	cmd := &cobra.Command{Use: "export-worker", Short: "Run durable background CSV tasks in a verified, isolated Linux CPU group", RunE: func(cmd *cobra.Command, args []string) error {
		// Verify before opening SQLite, decoding job metadata or planning input.
		self, e := historyexport.SelfCgroup()
		if e != nil {
			return e
		}
		if _, e = historyexport.VerifyResources(self, instance); e != nil {
			return e
		}
		queueDir := resolveExportWorkerQueueDir(dir, cmd.Flags().Changed("queue"))
		ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer cancel()
		var busyBackoff time.Duration
		for {
			q, err := historyexport.OpenWorkerQueue(ctx, queueDir)
			if errors.Is(err, context.Canceled) {
				return nil
			}
			if err != nil {
				if historyexport.IsTransientDatabaseBusy(err) {
					var waitErr error
					busyBackoff, waitErr = waitExportWorkerBackoff(ctx, busyBackoff)
					if waitErr != nil {
						return nil
					}
					continue
				}
				return err
			}
			w := historyexport.Worker{Queue: q, InstanceCgroup: instance, IOBytesPerSecond: ioRate}
			err = w.Run(ctx)
			closeErr := q.Close()
			if errors.Is(err, context.Canceled) {
				return closeErr
			}
			if historyexport.IsTransientDatabaseBusy(err) && closeErr == nil {
				var waitErr error
				busyBackoff, waitErr = waitExportWorkerBackoff(ctx, busyBackoff)
				if waitErr != nil {
					return nil
				}
				continue
			}
			busyBackoff = 0
			if !errors.Is(err, historyexport.ErrQueueReplaced) || closeErr != nil {
				return errors.Join(err, closeErr)
			}
		}
	}}
	cmd.Flags().StringVar(&dir, "queue", "./data/exports-v2", "Private shared export queue directory")
	cmd.Flags().StringVar(&instance, "instance-cgroup", "", "Absolute cgroup-v2 directory of the main Komari instance (not the export worker)")
	cmd.Flags().Int64Var(&ioRate, "io-bytes-per-second", 8<<20, "Shared cooperative logical I/O budget, 64 KiB/s to 64 MiB/s; includes SQLite and cache reads")
	RootCmd.AddCommand(cmd)
}
