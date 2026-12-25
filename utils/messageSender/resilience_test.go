package messageSender

import (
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
