package cmd

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

func TestShutdownSharedBudgetReservesDatabaseWindow(t *testing.T) {
	origTotal := totalShutdownCleanupBudget
	origReserved := reservedDatabaseBudget
	origCap := perCleanupBudgetCap
	totalShutdownCleanupBudget = 220 * time.Millisecond
	reservedDatabaseBudget = 120 * time.Millisecond
	perCleanupBudgetCap = 200 * time.Millisecond
	t.Cleanup(func() {
		totalShutdownCleanupBudget = origTotal
		reservedDatabaseBudget = origReserved
		perCleanupBudgetCap = origCap
	})

	app := NewApp()
	var order []string
	var dbCtxRemaining time.Duration
	var skippedErr error

	app.addCleanup("database", func(ctx context.Context) error {
		order = append(order, "database")
		dl, ok := ctx.Deadline()
		if !ok {
			t.Fatal("expected database cleanup context to have deadline")
		}
		dbCtxRemaining = time.Until(dl)
		return nil
	})
	app.addCleanup("config-subscribers", func(ctx context.Context) error {
		order = append(order, "config-subscribers")
		return nil
	})
	app.addCleanup("slow-one", func(ctx context.Context) error {
		order = append(order, "slow-one")
		<-ctx.Done()
		return ctx.Err()
	})
	app.addCleanup("second-slow", func(ctx context.Context) error {
		order = append(order, "second-slow")
		<-ctx.Done()
		return ctx.Err()
	})

	skippedErr = app.Shutdown()
	if !errors.Is(skippedErr, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded in shutdown error, got %v", skippedErr)
	}
	wantOrder := []string{"second-slow", "slow-one", "config-subscribers", "database"}
	if !slices.Equal(order, wantOrder) {
		// slow-one may be skipped if second-slow consumed the entire non-db window.
		altOrder := []string{"second-slow", "database"}
		altOrder2 := []string{"second-slow", "config-subscribers", "database"}
		if !slices.Equal(order, altOrder) && !slices.Equal(order, altOrder2) {
			t.Fatalf("unexpected cleanup order: %v", order)
		}
	}
	if order[len(order)-1] != "database" {
		t.Fatalf("database cleanup must always run last, got order %v", order)
	}
	if dbCtxRemaining < 90*time.Millisecond {
		t.Fatalf("database cleanup did not receive reserved budget: %v", dbCtxRemaining)
	}
}
