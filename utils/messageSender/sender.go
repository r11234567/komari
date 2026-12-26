package messageSender

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/komari-monitor/komari/database/dbcore"
	"strings"
	"sync"
	"time"

	logger "github.com/komari-monitor/komari/utils/log"

	"github.com/komari-monitor/komari/database"
	"github.com/komari-monitor/komari/database/auditlog"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/pkg/config"
	"github.com/komari-monitor/komari/utils/messageSender/factory"
	"gorm.io/gorm"
)

type managedSender struct {
	sender    factory.IMessageSender
	mu        sync.Mutex
	refs      int64
	retired   bool
	closeOnce sync.Once
	closeErr  error
}

func newManagedSender(sender factory.IMessageSender) *managedSender {
	if sender == nil {
		return nil
	}
	return &managedSender{sender: sender}
}

func (m *managedSender) acquire() bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.retired {
		return false
	}
	m.refs++
	return true
}

func (m *managedSender) release() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.refs--
	shouldDestroy := m.retired && m.refs == 0
	m.mu.Unlock()
	if shouldDestroy {
		_ = m.destroySender()
	}
}

func (m *managedSender) retire() error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	m.retired = true
	shouldDestroy := m.refs == 0
	m.mu.Unlock()
	if shouldDestroy {
		return m.destroySender()
	}
	return nil
}

func (m *managedSender) destroySender() error {
	m.closeOnce.Do(func() {
		if m.sender != nil {
			m.closeErr = m.sender.Destroy()
		}
	})
	return m.closeErr
}

var (
	providers                   = map[string]*managedSender{}
	mu                          = sync.Mutex{}
	lifecycleMu                 = sync.Mutex{}
	once                        = sync.Once{}
	shutdownMu                  sync.Mutex
	shutdownCtx, shutdownCancel = context.WithCancel(context.Background())
	loadNotificationSettings    = config.GetMany
	writeSendAudit              = func(ip, actor, level, event string, fields map[string]string) {
		auditlog.Log(ip, actor, fmt.Sprintf("%s %v", event, fields), level)
	}
	channelsForKind = storedChannels
)

func CurrentProvider() factory.IMessageSender {
	mu.Lock()
	defer mu.Unlock()
	if holder, ok := providers["email"]; ok && holder != nil {
		return holder.sender
	}
	for _, holder := range providers {
		if holder != nil {
			return holder.sender
		}
	}
	return nil
}

func acquireProvider(name string) *managedSender {
	mu.Lock()
	defer mu.Unlock()
	holder := providers[name]
	if holder != nil && holder.acquire() {
		return holder
	}
	return nil
}

func activeShutdownContext() context.Context {
	shutdownMu.Lock()
	defer shutdownMu.Unlock()
	if shutdownCtx == nil {
		shutdownCtx, shutdownCancel = context.WithCancel(context.Background())
	}
	return shutdownCtx
}

func withShutdownContext(ctx context.Context) (context.Context, context.CancelFunc) {
	sCtx := activeShutdownContext()
	if ctx == nil || ctx == sCtx {
		return sCtx, func() {}
	}
	if ctx.Err() != nil {
		return ctx, func() {}
	}
	if sCtx.Err() != nil {
		return sCtx, func() {}
	}
	merged, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(sCtx, cancel)
	return merged, func() {
		stop()
		cancel()
	}
}

func resetShutdownContext() {
	shutdownMu.Lock()
	if shutdownCtx == nil || shutdownCtx.Err() != nil {
		shutdownCtx, shutdownCancel = context.WithCancel(context.Background())
	}
	shutdownMu.Unlock()
	reopenDigestQueue()
}

// Shutdown 销毁已加载的消息发送 provider。供关闭流程调用。
func Shutdown() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return ShutdownContext(ctx)
}

// ShutdownContext closes digest intake, stops pending timers, cancels in-flight
// non-flush deliveries, flushes the snapshotted digest batches within ctx, and
// retires loaded message sender providers.
func ShutdownContext(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	pending := drainDigestBatches(true)
	shutdownMu.Lock()
	cancel := shutdownCancel
	shutdownMu.Unlock()
	if cancel != nil {
		cancel()
	}
	flushErr := deliverDigestEventsContext(ctx, pending)
	lifecycleMu.Lock()
	defer lifecycleMu.Unlock()
	mu.Lock()
	retired := make([]*managedSender, 0, len(providers))
	for name, holder := range providers {
		if holder != nil {
			retired = append(retired, holder)
		}
		delete(providers, name)
	}
	mu.Unlock()
	var errs []error
	if flushErr != nil {
		errs = append(errs, flushErr)
	}
	for _, holder := range retired {
		if err := holder.retire(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func Initialize() {
	resetShutdownContext()
	if err := EnsureRoutes(); err != nil {
		logger.Errorf("message-sender", "Failed to migrate routes: %v", err)
		return
	}

	go func() {
		once.Do(func() {
			all := factory.GetAllMessageSenders()
			for _, provider := range all {
				if _, err := database.GetMessageSenderConfigByName(provider.GetName()); err == nil {
					continue
				}
				// 如果数据库中没有该提供者的配置，则保存默认配置
				config := provider.GetConfiguration()
				configBytes, err := json.Marshal(config)
				if err != nil {
					logger.Errorf("message-sender", "Failed to marshal config for provider %s: %v", provider.GetName(), err)
					return
				}
				if err := database.SaveMessageSenderConfig(&models.MessageSenderProvider{
					Name:     provider.GetName(),
					Addition: string(configBytes),
				}); err != nil {
					logger.Errorf("message-sender", "Failed to save default config for provider %s: %v", provider.GetName(), err)
					return
				}
			}
		})
	}()
	if err := SyncProviders(); err != nil {
		logger.Errorf("message-sender", "Failed to load notification channels: %v", err)
	}
}

func SendNotification(event models.EventMessage) error {
	return SendNotificationContext(activeShutdownContext(), event)
}

// SendNotificationContext delivers a legacy or routed notification while
// honoring both caller cancellation and messageSender shutdown cancellation.
func SendNotificationContext(ctx context.Context, event models.EventMessage) error {
	deliveryCtx, cancel := withShutdownContext(ctx)
	defer cancel()
	if err := deliveryCtx.Err(); err != nil {
		return err
	}
	if len(event.Clients) > 0 {
		db := dbcore.GetDBInstance().WithContext(deliveryCtx)
		eventClients := make([]models.Client, 0, len(event.Clients))
		for _, c := range event.Clients {
			if err := deliveryCtx.Err(); err != nil {
				return err
			}
			if c.UUID == "" {
				continue
			}
			var full models.Client
			if err := db.Where("uuid = ?", c.UUID).First(&full).Error; err == nil {
				eventClients = append(eventClients, full)
			}
		}
		if len(eventClients) == 0 {
			return fmt.Errorf("none of the specified clients exist")
		}
		event.Clients = eventClients
	}
	if event.Kind == "" {
		event.Kind = KindForEvent(event.Event)
	}
	if event.Kind == "" {
		enabled, err := config.GetAs[bool](config.NotificationEnabledKey, false)
		if err != nil || !enabled {
			return err
		}
		name, err := config.GetAs[string](config.NotificationMethodKey, "none")
		if err != nil || name == "" || name == "none" {
			return err
		}
		_, template, err := notificationDeliverySettings()
		if err != nil {
			return err
		}
		if event.Time.IsZero() {
			event.Time = time.Now().UTC()
		}
		return deliverToContext(deliveryCtx, name, event, template)
	}
	return SendEventContext(deliveryCtx, event)
}

// SendTextMessage retains the legacy direct-send API used by integrations.
func SendTextMessage(message, title string) error {
	enabled, err := config.GetAs[bool](config.NotificationEnabledKey, false)
	if err != nil || !enabled {
		return err
	}
	method, err := config.GetAs[string](config.NotificationMethodKey, "none")
	if err != nil || method == "none" || method == "" {
		return err
	}
	return deliverTo(method, models.EventMessage{Event: title, Message: message, Time: time.Now().UTC()}, "{{message}}")
}

func SendEvent(event models.EventMessage) error {
	return SendEventContext(activeShutdownContext(), event)
}

// SendEventContext delivers event while honoring both caller cancellation and
// messageSender shutdown cancellation.
func SendEventContext(ctx context.Context, event models.EventMessage) error {
	deliveryCtx, cancel := withShutdownContext(ctx)
	defer cancel()
	if err := deliveryCtx.Err(); err != nil {
		return err
	}
	if event.Time.IsZero() {
		event.Time = time.Now().UTC()
	} else {
		event.Time = event.Time.UTC()
	}
	cfg, template, err := notificationDeliverySettings()
	if err != nil {
		return err
	}
	enabled, _ := cfg[config.NotificationEnabledKey].(bool)
	if !enabled {
		return nil
	}
	if strings.TrimSpace(event.Kind) == "" {
		return fmt.Errorf("notification kind is required")
	}
	channels, err := channelsForKind(event.Kind)
	if err != nil {
		return err
	}
	if len(channels) == 0 {
		return nil
	}
	if err := deliveryCtx.Err(); err != nil {
		return err
	}
	if digestOn, window := digestFrom(cfg); digestOn && digestibleKind(event.Kind) {
		// Return before the window closes. A caller that sends servers one
		// after another, such as the load alert loop, must join the same batch.
		return enqueueDigest(event, window)
	}
	return deliverPreparedContext(deliveryCtx, event, channels, template)
}

func deliverEvent(event models.EventMessage) error {
	return deliverEventContext(activeShutdownContext(), event)
}

func deliverEventContext(ctx context.Context, event models.EventMessage) error {
	if event.Time.IsZero() {
		event.Time = time.Now().UTC()
	} else {
		event.Time = event.Time.UTC()
	}
	cfg, template, err := notificationDeliverySettings()
	if err != nil {
		return err
	}
	enabled, _ := cfg[config.NotificationEnabledKey].(bool)
	if !enabled {
		return nil
	}
	if strings.TrimSpace(event.Kind) == "" {
		return fmt.Errorf("notification kind is required")
	}
	channels, err := channelsForKind(event.Kind)
	if err != nil {
		return err
	}
	if len(channels) == 0 {
		return nil
	}
	return deliverPreparedContext(ctx, event, channels, template)
}

func deliverPrepared(event models.EventMessage, channels []string, template string) error {
	return deliverPreparedContext(activeShutdownContext(), event, channels, template)
}

func deliverPreparedContext(ctx context.Context, event models.EventMessage, channels []string, template string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	var failures []error
	sent := 0
	for _, name := range channels {
		if err := ctx.Err(); err != nil {
			failures = append(failures, err)
			break
		}
		if err := deliverToContext(ctx, name, event, template); err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", name, err))
			writeSendAudit("", "", "error", "audit.event_fail", map[string]string{
				"event": event.Event,
				"error": name + ": " + err.Error(),
			})
			logger.Errorf("message-sender", "Failed to send %s via %s: %v", event.Event, name, err)
			continue
		}
		sent++
		writeSendAudit("", "", "info", "audit.event_ok", map[string]string{
			"event":   event.Event,
			"channel": name,
		})
	}
	if sent == 0 {
		return errors.Join(failures...)
	}
	return nil
}

// EventChannels snapshots the enabled routes when a durable event is accepted.
func eventRoute(kind string) ([]string, string, time.Duration, error) {
	cfg, tmpl, err := notificationDeliverySettings()
	if err != nil {
		return nil, "", 0, err
	}
	if enabled, _ := cfg[config.NotificationEnabledKey].(bool); !enabled {
		return nil, "", 0, nil
	}
	channels, err := channelsForKind(kind)
	var delay time.Duration
	if on, window := digestFrom(cfg); on && digestibleKind(kind) {
		delay = window
	}
	return channels, tmpl, delay, err
}

// TrafficDeliveryRoute preserves the security digest delay; usage crossings are immediate.
// Each traffic message already includes a node, timestamp and trigger window.
func TrafficDeliveryRoute(kind string) ([]string, time.Duration, error) {
	channels, _, delay, err := eventRoute(kind)
	return channels, delay, err
}

// SendRoutedChannel rechecks the current switches, so a pending retry cannot undo a mute.
func SendRoutedChannel(event models.EventMessage, channel string) error {
	return SendRoutedChannelContext(activeShutdownContext(), event, channel)
}

// SendRoutedChannelContext rechecks current switches and delivers to channel
// while honoring both caller cancellation and messageSender shutdown cancellation.
func SendRoutedChannelContext(ctx context.Context, event models.EventMessage, channel string) error {
	deliveryCtx, cancel := withShutdownContext(ctx)
	defer cancel()
	if err := deliveryCtx.Err(); err != nil {
		return err
	}
	channels, tmpl, _, err := eventRoute(event.Kind)
	if err != nil {
		return err
	}
	for _, name := range channels {
		if name == channel {
			return deliverPreparedContext(deliveryCtx, event, []string{name}, tmpl)
		}
	}
	return nil
}

// SendTestEventTo delivers a manual test to one channel.
// The master notification switch and the route table do not apply.
func SendTestEventTo(name string, event models.EventMessage) error {
	return SendTestEventToContext(activeShutdownContext(), name, event)
}

// SendTestEventToContext delivers a manual test to one channel while honoring
// both caller cancellation and messageSender shutdown cancellation.
func SendTestEventToContext(ctx context.Context, name string, event models.EventMessage) error {
	deliveryCtx, cancel := withShutdownContext(ctx)
	defer cancel()
	if err := deliveryCtx.Err(); err != nil {
		return err
	}
	name = strings.TrimSpace(name)
	if name == "" || name == "none" || name == "empty" {
		return fmt.Errorf("provider is required")
	}
	if _, ok := factory.GetConstructor(name); !ok && !NotificationChannelRegistered(name) {
		return fmt.Errorf("message sender provider not found: %s", name)
	}
	if event.Time.IsZero() {
		event.Time = time.Now().UTC()
	} else {
		event.Time = event.Time.UTC()
	}
	_, template, err := notificationDeliverySettings()
	if err != nil {
		template = "{{emoji}}{{emoji}}{{emoji}}\nEvent: {{event}}\nClients: {{client}}\nMessage: {{message}}\nTime: {{time}}"
	}
	if err := deliverToContext(deliveryCtx, name, event, template); err != nil {
		writeSendAudit("", "", "error", "audit.event_fail", map[string]string{
			"event": event.Event,
			"error": name + ": " + err.Error(),
		})
		return err
	}
	writeSendAudit("", "", "info", "audit.event_ok", map[string]string{
		"event":   event.Event,
		"channel": name,
	})
	return nil
}

func notificationDeliverySettings() (map[string]any, string, error) {
	cfg, err := loadNotificationSettings(map[string]any{
		config.NotificationEnabledKey:       false,
		config.NotificationTemplateKey:      "{{emoji}}{{emoji}}{{emoji}}\nEvent: {{event}}\nClients: {{client}}\nMessage: {{message}}\nTime: {{time}}",
		config.NotificationDigestEnabledKey: false,
		config.NotificationDigestSecondsKey: DefaultDigestSeconds,
	})
	if err != nil {
		return nil, "", err
	}
	template, _ := cfg[config.NotificationTemplateKey].(string)
	return cfg, template, nil
}

// SyncProviders loads every channel selected by the route table and drops the rest.
func SyncProviders() error {
	resetShutdownContext()
	lifecycleMu.Lock()
	defer lifecycleMu.Unlock()
	routes, err := config.GetAs[map[string][]string](config.NotificationRoutesKey)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil
		}
		return err
	}
	needed := map[string]struct{}{}
	for _, channels := range routes {
		for _, name := range channels {
			if name == "" || NotificationChannelRegistered(name) {
				continue
			}
			needed[name] = struct{}{}
		}
	}

	mu.Lock()
	var retired []*managedSender
	for name, holder := range providers {
		if _, ok := needed[name]; ok {
			continue
		}
		if holder != nil {
			retired = append(retired, holder)
		}
		delete(providers, name)
	}
	var errs []error
	for name := range needed {
		cfg, lookupErr := database.GetMessageSenderConfigByName(name)
		if lookupErr != nil {
			errs = append(errs, fmt.Errorf("%s: %w", name, lookupErr))
			continue
		}
		prev, err := loadProviderFromAdditionLocked(name, cfg.Addition)
		if prev != nil {
			retired = append(retired, prev)
		}
		if err != nil {
			errs = append(errs, err)
		}
	}
	mu.Unlock()
	for _, holder := range retired {
		_ = holder.retire()
	}
	return errors.Join(errs...)
}

func deliverTo(name string, event models.EventMessage, template string) error {
	return deliverToContext(activeShutdownContext(), name, event, template)
}

func deliverToContext(ctx context.Context, name string, event models.EventMessage, template string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if NotificationChannelRegistered(name) {
		return CallNotificationChannel(ctx, name, Notification{Event: event, Title: event.Event, Message: parseTemplate(template, event)})
	}

	holder := acquireProvider(name)
	if holder == nil {
		cfg, err := database.GetMessageSenderConfigByName(name)
		if err != nil {
			return err
		}
		if err := LoadProvider(name, cfg.Addition); err != nil {
			return err
		}
		holder = acquireProvider(name)
	}
	if holder == nil {
		return fmt.Errorf("message sender %s is not loaded", name)
	}
	defer holder.release()
	provider := holder.sender
	retryBackoffs := [...]time.Duration{200 * time.Millisecond, 400 * time.Millisecond}
	var err error
	if eventCtxSender, ok := provider.(factory.IContextEventMessageSender); ok {
		for attempt := range 3 {
			if err = ctx.Err(); err != nil {
				return err
			}
			err = eventCtxSender.SendEventContext(ctx, event)
			if deliverySucceeded(err) {
				return nil
			}
			if attempt < len(retryBackoffs) {
				timer := time.NewTimer(retryBackoffs[attempt])
				select {
				case <-ctx.Done():
					timer.Stop()
					return ctx.Err()
				case <-timer.C:
				}
			}
		}
		return err
	}
	if eventSender, ok := provider.(factory.IEventMessageSender); ok {
		for attempt := range 3 {
			if err = ctx.Err(); err != nil {
				return err
			}
			err = eventSender.SendEvent(event)
			if deliverySucceeded(err) {
				return nil
			}
			if attempt < len(retryBackoffs) {
				timer := time.NewTimer(retryBackoffs[attempt])
				select {
				case <-ctx.Done():
					timer.Stop()
					return ctx.Err()
				case <-timer.C:
				}
			}
		}
		return err
	}
	message := parseTemplate(template, event)
	if textCtxSender, ok := provider.(factory.IContextMessageSender); ok {
		for attempt := range 3 {
			if err = ctx.Err(); err != nil {
				return err
			}
			err = textCtxSender.SendTextMessageContext(ctx, message, event.Event)
			if deliverySucceeded(err) {
				return nil
			}
			if attempt < len(retryBackoffs) {
				timer := time.NewTimer(retryBackoffs[attempt])
				select {
				case <-ctx.Done():
					timer.Stop()
					return ctx.Err()
				case <-timer.C:
				}
			}
		}
		return err
	}
	for attempt := range 3 {
		if err = ctx.Err(); err != nil {
			return err
		}
		err = provider.SendTextMessage(message, event.Event)
		if deliverySucceeded(err) {
			return nil
		}
		if attempt < len(retryBackoffs) {
			timer := time.NewTimer(retryBackoffs[attempt])
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
		}
	}
	return err
}

func deliverySucceeded(err error) bool {
	return err == nil || err.Error() == "short response: \x00\x00\x00\x1a\x00\x00\x00"
}

func parseTemplate(messageTemplate string, event models.EventMessage) string {
	// Aggregate client names. If Name is empty, fall back to UUID.
	clientNames := make([]string, 0, len(event.Clients))
	for _, c := range event.Clients {
		name := c.Name
		if strings.TrimSpace(name) == "" {
			// fallback to UUID when name is not set
			name = c.UUID
		}
		clientNames = append(clientNames, name)
	}
	joinedClients := strings.Join(clientNames, ", ")

	replaceMap := map[string]string{
		"{{event}}":   event.Event,
		"{{client}}":  joinedClients,
		"{{time}}":    event.Time.UTC().Format(time.RFC3339Nano),
		"{{message}}": event.Message,
		"{{emoji}}":   event.Emoji,
	}
	result := messageTemplate
	for placeholder, value := range replaceMap {
		result = strings.ReplaceAll(result, placeholder, value)
	}
	return result
}
