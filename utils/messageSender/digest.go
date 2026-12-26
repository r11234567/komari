package messageSender

import (
	"context"
	"errors"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/pkg/config"
	logger "github.com/komari-monitor/komari/utils/log"
)

const (
	DefaultDigestSeconds = 5
	MinDigestSeconds     = 1
	MaxDigestSeconds     = 3600
)

var (
	scheduleDigest = func(wait time.Duration, fn func()) func() {
		timer := time.AfterFunc(wait, fn)
		return func() { timer.Stop() }
	}
	digestMu      sync.Mutex
	digestBatches = map[string]*digestBatch{}
	digestClosed  bool
)

func reopenDigestQueue() {
	digestMu.Lock()
	digestClosed = false
	digestMu.Unlock()
}

type digestBatch struct {
	event models.EventMessage
	seen  map[string]struct{}
	stop  func()
}

// digestibleKind is an alert or its recovery. Login and the scheduled
// traffic reports stay one message each.
//
// digestibleKind 是告警或对应的恢复。登录和流量日报、周报、月报仍各自单独发送。
func digestibleKind(kind string) bool {
	switch strings.TrimSpace(kind) {
	case KindOffline, KindOnline, KindLoad, KindTraffic, KindExpire, KindRenew,
		KindPingLoss, KindPingLatency, KindReturnRoute, KindMainlandReachability:
		return true
	default:
		return false
	}
}

func digestFrom(cfg map[string]any) (bool, time.Duration) {
	enabled, ok := cfg[config.NotificationDigestEnabledKey].(bool)
	if !ok || !enabled {
		return false, 0
	}
	seconds := intFromAny(cfg[config.NotificationDigestSecondsKey])
	if seconds < MinDigestSeconds || seconds > MaxDigestSeconds {
		seconds = DefaultDigestSeconds
	}
	return true, time.Duration(seconds) * time.Second
}

func intFromAny(value any) int {
	switch n := value.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) {
			return 0
		}
		return int(n)
	default:
		return 0
	}
}

// NormalizeDigestSeconds checks the settings value for the batch window.
func NormalizeDigestSeconds(raw any) (int, error) {
	value, ok := raw.(float64)
	if !ok || math.IsNaN(value) || math.IsInf(value, 0) || math.Trunc(value) != value {
		return 0, errDigestWindow
	}
	seconds := int(value)
	if seconds < MinDigestSeconds || seconds > MaxDigestSeconds {
		return 0, errDigestWindow
	}
	return seconds, nil
}

var errDigestWindow = errors.New("digest window must be a whole number of seconds from 1 to 3600")

func enqueueDigest(event models.EventMessage, window time.Duration) error {
	key := digestKey(event)
	digestMu.Lock()
	if digestClosed {
		digestMu.Unlock()
		return context.Canceled
	}
	batch := digestBatches[key]
	start := false
	if batch == nil {
		copied := event
		copied.Clients = nil
		batch = &digestBatch{event: copied, seen: map[string]struct{}{}}
		digestBatches[key] = batch
		start = true
	}
	mergeDigestClients(batch, event)
	if event.Time.After(batch.event.Time) {
		batch.event.Time = event.Time
	}
	digestMu.Unlock()
	if start {
		stop := scheduleDigest(window, func() { flushDigestKey(key) })
		digestMu.Lock()
		current := digestBatches[key]
		if digestClosed || current != batch || current.stop != nil {
			digestMu.Unlock()
			stop()
		} else {
			current.stop = stop
			digestMu.Unlock()
		}
	}
	if afterDigestEnqueue != nil {
		afterDigestEnqueue()
	}
	return nil
}

// afterDigestEnqueue lets tests observe that a caller is waiting on the batch.
var afterDigestEnqueue func()

func digestKey(event models.EventMessage) string {
	return event.Kind + "\x00" + event.Event + "\x00" + event.Message + "\x00" + event.Emoji
}

func mergeDigestClients(batch *digestBatch, event models.EventMessage) {
	for _, client := range event.Clients {
		id := strings.TrimSpace(client.UUID)
		if id == "" {
			id = strings.TrimSpace(client.Name)
		}
		if id != "" {
			if _, ok := batch.seen[id]; ok {
				continue
			}
			batch.seen[id] = struct{}{}
		}
		batch.event.Clients = append(batch.event.Clients, client)
	}
}

func flushDigestKey(key string) {
	_ = flushDigestKeyContext(activeShutdownContext(), key)
}

func flushDigestKeyContext(ctx context.Context, key string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	digestMu.Lock()
	batch := digestBatches[key]
	if batch == nil {
		digestMu.Unlock()
		return nil
	}
	delete(digestBatches, key)
	stop := batch.stop
	event := batch.event
	digestMu.Unlock()
	if stop != nil {
		stop()
	}
	err := deliverEventContext(ctx, event)
	if err != nil {
		logger.Errorf("message-sender", "Failed to send batched %s: %v", event.Event, err)
	}
	return err
}

func drainDigestBatches(closeQueue bool) []models.EventMessage {
	digestMu.Lock()
	if closeQueue {
		digestClosed = true
	}
	events := make([]models.EventMessage, 0, len(digestBatches))
	stops := make([]func(), 0, len(digestBatches))
	for _, batch := range digestBatches {
		if batch == nil {
			continue
		}
		events = append(events, batch.event)
		if batch.stop != nil {
			stops = append(stops, batch.stop)
		}
	}
	digestBatches = map[string]*digestBatch{}
	digestMu.Unlock()
	for _, stop := range stops {
		stop()
	}
	return events
}

func deliverDigestEventsContext(ctx context.Context, events []models.EventMessage) error {
	if ctx == nil {
		ctx = context.Background()
	}
	for _, event := range events {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := deliverEventContext(ctx, event); err != nil {
			logger.Errorf("message-sender", "Failed to send batched %s: %v", event.Event, err)
		}
	}
	return nil
}

func flushDigestBatches() {
	_ = flushDigestBatchesContext(context.Background())
}

func flushDigestBatchesContext(ctx context.Context) error {
	return deliverDigestEventsContext(ctx, drainDigestBatches(false))
}
