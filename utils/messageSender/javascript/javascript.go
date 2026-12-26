package javascript

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/komari-monitor/komari/internal/datadir"
	"github.com/komari-monitor/komari/internal/outboundpolicy"
	"github.com/komari-monitor/komari/pkg/jsruntime"
	"github.com/komari-monitor/komari/utils/messageSender"
)

// DataDir confines notification scripts' filesystem and local module access.
var DataDir = "./data/notification/javascript"

// ChannelID is also the key of existing JavaScript configurations in the database.
const ChannelID = "Javascript"

const executionTimeout = 30 * time.Second

type JavaScriptSender struct {
	mu         sync.Mutex
	script     string
	runtime    *jsruntime.Runtime
	baseCtx    context.Context
	baseCancel context.CancelFunc
}

func (j *JavaScriptSender) Send(ctx context.Context, notification messageSender.Notification, config map[string]any) error {
	if ctx == nil {
		ctx = context.Background()
	}
	var addition Addition
	if err := messageSender.DecodeConfiguration(config, &addition); err != nil {
		return err
	}
	j.mu.Lock()
	if err := ctx.Err(); err != nil {
		j.mu.Unlock()
		return err
	}
	if err := j.ensureRuntime(addition.Script); err != nil {
		j.mu.Unlock()
		return err
	}
	rt := j.runtime
	baseCtx := j.baseCtx
	hasSendEvent := rt.HasFunction("sendEvent")
	j.mu.Unlock()

	callCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	if baseCtx != nil {
		stop := context.AfterFunc(baseCtx, cancel)
		defer stop()
	}
	if !hasSendEvent {
		return rt.CallContext(callCtx, "sendMessage", notification.Message, notification.Title)
	}

	// Preserve the event's JSON field names and nested payloads for legacy scripts.
	raw, err := json.Marshal(notification.Event)
	if err != nil {
		return fmt.Errorf("marshal notification event: %w", err)
	}
	var event map[string]any
	if err := json.Unmarshal(raw, &event); err != nil {
		return fmt.Errorf("decode notification event: %w", err)
	}
	return rt.CallContext(callCtx, "sendEvent", event)
}

func (j *JavaScriptSender) ensureRuntime(script string) error {
	if j.runtime != nil && j.script == script {
		return nil
	}
	j.closeRuntime()
	if strings.TrimSpace(script) == "" {
		return errors.New("JavaScript notification script is not configured")
	}
	if err := os.MkdirAll(datadir.Resolve(DataDir), 0755); err != nil {
		return fmt.Errorf("create JavaScript notification directory: %w", err)
	}
	runtime, err := jsruntime.New(script, jsruntime.Options{
		BaseDir:      datadir.Resolve(DataDir),
		NodeJS:       true,
		Timeout:      executionTimeout,
		OutboundDial: outboundpolicy.DialIntegration,
	})
	if err != nil {
		return err
	}
	if !runtime.HasFunction("sendMessage") {
		runtime.Close()
		return errors.New("sendMessage function not defined or not callable in script")
	}
	j.baseCtx, j.baseCancel = context.WithCancel(context.Background())
	j.script = script
	j.runtime = runtime
	return nil
}

func (j *JavaScriptSender) closeRuntime() {
	if j.baseCancel != nil {
		j.baseCancel()
		j.baseCancel = nil
		j.baseCtx = nil
	}
	if j.runtime != nil {
		j.runtime.Close()
		j.runtime = nil
	}
	j.script = ""
}

func (j *JavaScriptSender) Unload() error {
	j.mu.Lock()
	cancel := j.baseCancel
	j.baseCancel = nil
	j.baseCtx = nil
	rt := j.runtime
	j.runtime = nil
	j.script = ""
	j.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if rt != nil {
		rt.Close()
	}
	return nil
}

func Register() error {
	return messageSender.RegisterNotificationChannel(ChannelID, messageSender.ManagedConfiguration("JavaScript", Addition{}), &JavaScriptSender{})
}

var _ messageSender.NotificationChannel = (*JavaScriptSender)(nil)
