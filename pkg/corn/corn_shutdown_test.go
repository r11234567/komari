package corn

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestStopAllContextWaitsForInFlightJob(t *testing.T) {
	m := NewManager()
	started := make(chan struct{})
	release := make(chan struct{})
	var finished atomic.Bool

	err := m.AddContextFunc("in-flight", "@every 1h", true, func(ctx context.Context) {
		close(started)
		<-release
		finished.Store(true)
	})
	if err != nil {
		t.Fatal(err)
	}
	<-started

	done := make(chan error, 1)
	stopCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	go func() {
		done <- m.StopAllContext(stopCtx)
	}()

	select {
	case err := <-done:
		t.Fatalf("StopAllContext returned before in-flight job completed: %v", err)
	case <-time.After(80 * time.Millisecond):
	}

	close(release)
	if err := <-done; err != nil {
		t.Fatalf("StopAllContext returned error: %v", err)
	}
	if !finished.Load() {
		t.Fatal("expected in-flight job to complete before StopAllContext returned")
	}
}

func TestStopAllContextHonorsTimeoutOnStuckJob(t *testing.T) {
	m := NewManager()
	started := make(chan struct{})
	unblock := make(chan struct{})
	defer close(unblock)

	err := m.AddContextFunc("stuck", "@every 1h", true, func(ctx context.Context) {
		close(started)
		<-unblock
	})
	if err != nil {
		t.Fatal(err)
	}
	<-started

	stopCtx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	if err := m.StopAllContext(stopCtx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded, got %v", err)
	}
}
