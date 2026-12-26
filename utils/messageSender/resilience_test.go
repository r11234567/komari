package messageSender

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/utils/messageSender/factory"
)

type blockingDestroySender struct {
	entered   chan struct{}
	release   chan struct{}
	destroyed atomic.Int32
}

func (b *blockingDestroySender) GetName() string                         { return "blocking" }
func (b *blockingDestroySender) GetConfiguration() factory.Configuration { return &struct{}{} }
func (b *blockingDestroySender) Init() error                             { return nil }
func (b *blockingDestroySender) Destroy() error                          { b.destroyed.Add(1); return nil }
func (b *blockingDestroySender) SendTextMessage(string, string) error {
	close(b.entered)
	<-b.release
	return nil
}

func TestManagedSenderDefersDestroyUntilInFlightDeliveryCompletes(t *testing.T) {
	sender := &blockingDestroySender{
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	mu.Lock()
	prevProviders := providers
	providers = map[string]*managedSender{"blocking": newManagedSender(sender)}
	mu.Unlock()
	t.Cleanup(func() {
		mu.Lock()
		providers = prevProviders
		mu.Unlock()
		resetShutdownContext()
	})
	resetShutdownContext()

	done := make(chan error, 1)
	go func() {
		done <- deliverTo("blocking", models.EventMessage{Event: "Alert", Message: "hi"}, "{{message}}")
	}()
	<-sender.entered

	shutdownDone := make(chan error, 1)
	go func() {
		shutdownDone <- Shutdown()
	}()
	select {
	case err := <-shutdownDone:
		if err != nil {
			t.Fatalf("Shutdown returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Shutdown blocked on in-flight delivery")
	}

	if sender.destroyed.Load() != 0 {
		t.Fatalf("Destroy called while deliverTo still in flight: destroyed=%d", sender.destroyed.Load())
	}
	close(sender.release)
	if err := <-done; err != nil {
		t.Fatalf("deliverTo returned error: %v", err)
	}
	if sender.destroyed.Load() != 1 {
		t.Fatalf("expected Destroy once after deliverTo exits, got %d", sender.destroyed.Load())
	}
}

type lockFreeBlockingChannel struct {
	entered  chan struct{}
	release  chan struct{}
	unloaded atomic.Int32
}

func (c *lockFreeBlockingChannel) Send(ctx context.Context, _ Notification, _ map[string]any) error {
	select {
	case <-c.entered:
	default:
		close(c.entered)
	}
	select {
	case <-c.release:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
func (c *lockFreeBlockingChannel) Unload() error {
	c.unloaded.Add(1)
	return nil
}

func TestCallNotificationChannelDoesNotHoldRegistryLock(t *testing.T) {
	chA := &lockFreeBlockingChannel{entered: make(chan struct{}), release: make(chan struct{})}
	chB := &lockFreeBlockingChannel{entered: make(chan struct{}), release: make(chan struct{})}
	t.Cleanup(func() {
		_ = UnregisterNotificationChannel("test-lock-a")
		_ = UnregisterNotificationChannel("test-lock-b")
	})

	if err := RegisterNotificationChannel("test-lock-a", models.Configuration{}, chA); err != nil {
		t.Fatal(err)
	}
	sendDone := make(chan error, 1)
	go func() {
		sendDone <- CallNotificationChannel(context.Background(), "test-lock-a", Notification{})
	}()
	<-chA.entered

	// Registering and unregistering another channel must proceed immediately while chA.Send is blocked.
	if err := RegisterNotificationChannel("test-lock-b", models.Configuration{}, chB); err != nil {
		t.Fatalf("RegisterNotificationChannel blocked by in-flight Send: %v", err)
	}
	if err := UnregisterNotificationChannel("test-lock-b"); err != nil {
		t.Fatalf("UnregisterNotificationChannel blocked by in-flight Send: %v", err)
	}

	close(chA.release)
	if err := <-sendDone; err != nil {
		t.Fatalf("CallNotificationChannel returned error: %v", err)
	}
}

func TestShutdownContextCancelsSlowDigestFlush(t *testing.T) {
	digestMu.Lock()
	prev := digestBatches
	digestBatches = map[string]*digestBatch{
		"pending-1": {
			event: models.EventMessage{Kind: KindLoad, Event: "Alert", Message: "m1"},
			stop:  func() {},
		},
		"pending-2": {
			event: models.EventMessage{Kind: KindLoad, Event: "Alert", Message: "m2"},
			stop:  func() {},
		},
	}
	digestMu.Unlock()
	t.Cleanup(func() {
		digestMu.Lock()
		digestBatches = prev
		digestMu.Unlock()
		resetShutdownContext()
	})

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	if err := ShutdownContext(ctx); err == nil {
		t.Fatal("expected canceled error from ShutdownContext with canceled ctx")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("ShutdownContext blocked for %v despite canceled context", elapsed)
	}
}
