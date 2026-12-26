package config

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

func TestShutdownSubscribersDrainsInFlightAndBlocksNew(t *testing.T) {
	ResetSubscribersForTest()
	t.Cleanup(ResetSubscribersForTest)

	started := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	var completed atomic.Bool

	Subscribe(func(event ConfigEvent) {
		if calls.Add(1) == 1 {
			close(started)
			<-release
			completed.Store(true)
		}
	})

	publishEvent(map[string]any{"k": "v1"}, map[string]any{"k": "v2"})
	<-started

	done := make(chan error, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	go func() {
		done <- ShutdownSubscribers(ctx)
	}()

	select {
	case err := <-done:
		t.Fatalf("ShutdownSubscribers returned before callback drained: %v", err)
	case <-time.After(60 * time.Millisecond):
	}

	// Publishing after shutdown starts must not invoke subscribers.
	publishEvent(map[string]any{"k": "v2"}, map[string]any{"k": "v3"})

	close(release)
	if err := <-done; err != nil {
		t.Fatalf("ShutdownSubscribers error: %v", err)
	}
	if !completed.Load() {
		t.Fatal("expected in-flight subscriber to finish")
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("expected exactly 1 subscriber call, got %d", got)
	}
}
