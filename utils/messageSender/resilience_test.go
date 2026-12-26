package messageSender

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/pkg/config"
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

func TestSendEventContextHonorsCallerCancellation(t *testing.T) {
	ch := &lockFreeBlockingChannel{entered: make(chan struct{}), release: make(chan struct{})}
	prevLoad := loadNotificationSettings
	prevAudit := writeSendAudit
	prevRoutes := channelsForKind
	if err := RegisterNotificationChannel("test-caller-cancel", models.Configuration{}, ch); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = UnregisterNotificationChannel("test-caller-cancel")
		loadNotificationSettings = prevLoad
		writeSendAudit = prevAudit
		channelsForKind = prevRoutes
		resetShutdownContext()
	})
	resetShutdownContext()
	writeSendAudit = func(string, string, string, string, map[string]string) {}
	loadNotificationSettings = func(map[string]any) (map[string]any, error) {
		return map[string]any{
			config.NotificationEnabledKey:       true,
			config.NotificationTemplateKey:      "{{message}}",
			config.NotificationDigestEnabledKey: false,
			config.NotificationDigestSecondsKey: DefaultDigestSeconds,
		}, nil
	}
	channelsForKind = func(string) ([]string, error) { return []string{"test-caller-cancel"}, nil }

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- SendEventContext(ctx, models.EventMessage{Kind: KindLogin, Event: "Login", Message: "hi"})
	}()
	<-ch.entered

	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("SendEventContext err = %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("SendEventContext did not abort when caller ctx canceled")
	}
	if activeShutdownContext().Err() != nil {
		t.Fatal("caller cancellation must not cancel global shutdown context")
	}
}

type shutdownRaceChannel struct {
	onSend func(ctx context.Context, note Notification) error
}

func (c *shutdownRaceChannel) Send(ctx context.Context, note Notification, _ map[string]any) error {
	return c.onSend(ctx, note)
}
func (c *shutdownRaceChannel) Unload() error { return nil }

func TestShutdownContextCancelsInFlightAndRejectsNewDigestDuringFlush(t *testing.T) {
	prevLoad := loadNotificationSettings
	prevAudit := writeSendAudit
	prevRoutes := channelsForKind
	prevSchedule := scheduleDigest
	digestMu.Lock()
	prevBatches := digestBatches
	prevClosed := digestClosed
	digestBatches = map[string]*digestBatch{}
	digestClosed = false
	digestMu.Unlock()
	resetShutdownContext()

	flushEntered := make(chan struct{})
	flushRelease := make(chan struct{})
	var flushDelivered atomic.Int32
	var scheduledCount atomic.Int32
	var timerStopped atomic.Int32

	ch := &shutdownRaceChannel{
		onSend: func(ctx context.Context, note Notification) error {
			if note.Event.Kind == KindLoad {
				select {
				case <-flushEntered:
				default:
					close(flushEntered)
				}
				select {
				case <-flushRelease:
					flushDelivered.Add(1)
					return nil
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			<-ctx.Done()
			return ctx.Err()
		},
	}
	if err := RegisterNotificationChannel("test-shutdown-race", models.Configuration{}, ch); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = UnregisterNotificationChannel("test-shutdown-race")
		loadNotificationSettings = prevLoad
		writeSendAudit = prevAudit
		channelsForKind = prevRoutes
		scheduleDigest = prevSchedule
		digestMu.Lock()
		digestBatches = prevBatches
		digestClosed = prevClosed
		digestMu.Unlock()
		resetShutdownContext()
	})
	writeSendAudit = func(string, string, string, string, map[string]string) {}
	loadNotificationSettings = func(map[string]any) (map[string]any, error) {
		return map[string]any{
			config.NotificationEnabledKey:       true,
			config.NotificationTemplateKey:      "{{message}}",
			config.NotificationDigestEnabledKey: true,
			config.NotificationDigestSecondsKey: DefaultDigestSeconds,
		}, nil
	}
	channelsForKind = func(string) ([]string, error) { return []string{"test-shutdown-race"}, nil }
	scheduleDigest = func(time.Duration, func()) func() {
		scheduledCount.Add(1)
		return func() { timerStopped.Add(1) }
	}

	// Enqueue a pre-shutdown digest batch and start an unrelated non-digest delivery.
	if err := SendEvent(models.EventMessage{Kind: KindLoad, Event: "Alert", Message: "before-shutdown"}); err != nil {
		t.Fatalf("enqueue pre-shutdown digest: %v", err)
	}
	if scheduledCount.Load() != 1 {
		t.Fatalf("scheduledCount = %d, want 1", scheduledCount.Load())
	}

	inFlightDone := make(chan error, 1)
	go func() {
		inFlightDone <- deliverTo("test-shutdown-race", models.EventMessage{Kind: KindLogin, Event: "Login", Message: "inflight"}, "{{message}}")
	}()

	flushCtx, flushCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer flushCancel()
	shutdownDone := make(chan error, 1)
	go func() {
		shutdownDone <- ShutdownContext(flushCtx)
	}()

	// Wait until ShutdownContext is actively flushing the snapshotted digest batch.
	<-flushEntered

	// Existing timer must have been stopped immediately before flush completes.
	if timerStopped.Load() != 1 {
		t.Fatalf("expected pending digest timer to be stopped before flush, got %d", timerStopped.Load())
	}

	// Concurrent non-flush delivery must be canceled immediately during flush (not wait for flushRelease).
	select {
	case err := <-inFlightDone:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("in-flight non-flush err = %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("ShutdownContext did not cancel in-flight non-flush delivery before digest flush completed")
	}

	// New digest event arriving during flush must be rejected without scheduling any timer.
	if err := SendEvent(models.EventMessage{Kind: KindLoad, Event: "Alert", Message: "during-shutdown"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("SendEvent during shutdown = %v, want context.Canceled", err)
	}
	digestMu.Lock()
	remaining := len(digestBatches)
	digestMu.Unlock()
	if remaining != 0 || scheduledCount.Load() != 1 {
		t.Fatalf("late digest leaked: remaining=%d scheduled=%d", remaining, scheduledCount.Load())
	}

	// Release the snapshotted flush and confirm it finishes cleanly via flushCtx.
	close(flushRelease)
	if err := <-shutdownDone; err != nil {
		t.Fatalf("ShutdownContext returned error: %v", err)
	}
	if flushDelivered.Load() != 1 {
		t.Fatalf("expected pre-shutdown digest batch to flush once, got %d", flushDelivered.Load())
	}
}

func TestSendTestEventToContextHonorsCallerCancellation(t *testing.T) {
	ch := &lockFreeBlockingChannel{entered: make(chan struct{}), release: make(chan struct{})}
	prevLoad := loadNotificationSettings
	prevAudit := writeSendAudit
	if err := RegisterNotificationChannel("test-sendtest-cancel", models.Configuration{}, ch); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = UnregisterNotificationChannel("test-sendtest-cancel")
		loadNotificationSettings = prevLoad
		writeSendAudit = prevAudit
		resetShutdownContext()
	})
	resetShutdownContext()
	writeSendAudit = func(string, string, string, string, map[string]string) {}
	loadNotificationSettings = func(map[string]any) (map[string]any, error) {
		return map[string]any{
			config.NotificationEnabledKey:       false,
			config.NotificationTemplateKey:      "{{message}}",
			config.NotificationDigestEnabledKey: false,
			config.NotificationDigestSecondsKey: DefaultDigestSeconds,
		}, nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- SendTestEventToContext(ctx, "test-sendtest-cancel", models.EventMessage{Event: "Test", Message: "hi"})
	}()
	<-ch.entered
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("SendTestEventToContext err = %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("SendTestEventToContext did not abort when caller ctx canceled")
	}
	if activeShutdownContext().Err() != nil {
		t.Fatal("caller cancellation must not cancel global shutdown context")
	}
}

func TestSendNotificationContextHonorsCallerCancellation(t *testing.T) {
	t.Run("routed", func(t *testing.T) {
		ch := &lockFreeBlockingChannel{entered: make(chan struct{}), release: make(chan struct{})}
		prevLoad := loadNotificationSettings
		prevAudit := writeSendAudit
		prevRoutes := channelsForKind
		if err := RegisterNotificationChannel("test-sendnote-routed", models.Configuration{}, ch); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = UnregisterNotificationChannel("test-sendnote-routed")
			loadNotificationSettings = prevLoad
			writeSendAudit = prevAudit
			channelsForKind = prevRoutes
			resetShutdownContext()
		})
		resetShutdownContext()
		writeSendAudit = func(string, string, string, string, map[string]string) {}
		loadNotificationSettings = func(map[string]any) (map[string]any, error) {
			return map[string]any{
				config.NotificationEnabledKey:       true,
				config.NotificationTemplateKey:      "{{message}}",
				config.NotificationDigestEnabledKey: false,
				config.NotificationDigestSecondsKey: DefaultDigestSeconds,
			}, nil
		}
		channelsForKind = func(string) ([]string, error) { return []string{"test-sendnote-routed"}, nil }

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- SendNotificationContext(ctx, models.EventMessage{Kind: KindLogin, Event: "Login", Message: "hi"})
		}()
		<-ch.entered
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("SendNotificationContext err = %v, want context.Canceled", err)
			}
		case <-time.After(time.Second):
			t.Fatal("SendNotificationContext (routed) did not abort on caller cancel")
		}
	})

	t.Run("legacy-empty-kind", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if err := SendNotificationContext(ctx, models.EventMessage{Event: "CustomLegacy", Message: "hi"}); !errors.Is(err, context.Canceled) {
			t.Fatalf("SendNotificationContext with canceled ctx = %v, want context.Canceled", err)
		}
	})
}

func TestSendRoutedChannelContextHonorsCallerCancellation(t *testing.T) {
	ch := &lockFreeBlockingChannel{entered: make(chan struct{}), release: make(chan struct{})}
	prevLoad := loadNotificationSettings
	prevAudit := writeSendAudit
	prevRoutes := channelsForKind
	if err := RegisterNotificationChannel("test-routed-ch-cancel", models.Configuration{}, ch); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = UnregisterNotificationChannel("test-routed-ch-cancel")
		loadNotificationSettings = prevLoad
		writeSendAudit = prevAudit
		channelsForKind = prevRoutes
		resetShutdownContext()
	})
	resetShutdownContext()
	writeSendAudit = func(string, string, string, string, map[string]string) {}
	loadNotificationSettings = func(map[string]any) (map[string]any, error) {
		return map[string]any{
			config.NotificationEnabledKey:       true,
			config.NotificationTemplateKey:      "{{message}}",
			config.NotificationDigestEnabledKey: false,
			config.NotificationDigestSecondsKey: DefaultDigestSeconds,
		}, nil
	}
	channelsForKind = func(string) ([]string, error) { return []string{"test-routed-ch-cancel"}, nil }

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- SendRoutedChannelContext(ctx, models.EventMessage{Kind: KindTraffic, Event: "Traffic", Message: "hi"}, "test-routed-ch-cancel")
	}()
	<-ch.entered
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("SendRoutedChannelContext err = %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("SendRoutedChannelContext did not abort when caller ctx canceled")
	}
}
