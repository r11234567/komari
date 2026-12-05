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
	"github.com/komari-monitor/komari/pkg/config"
	"github.com/komari-monitor/komari/pkg/jsruntime"
	netmodule "github.com/komari-monitor/komari/pkg/jsruntime/net"
	"github.com/komari-monitor/komari/utils/messageSender"
	"github.com/komari-monitor/komari/utils/messageSender/outboundhttp"
	"gorm.io/gorm"
)

// DataDir confines notification scripts' filesystem and local module access.
var DataDir = "./data/notification/javascript"

// ChannelID is also the key of existing JavaScript configurations in the database.
const ChannelID = "Javascript"

const executionTimeout = 30 * time.Second

type JavaScriptSender struct {
	mu                sync.Mutex
	script            string
	targets           string
	targetsConfigured bool
	runtime           *jsruntime.Runtime
}

func (j *JavaScriptSender) Send(ctx context.Context, notification messageSender.Notification, config map[string]any) error {
	var addition Addition
	if err := messageSender.DecodeConfiguration(config, &addition); err != nil {
		return err
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := j.ensureRuntime(addition.Script); err != nil {
		return err
	}
	if !j.runtime.HasFunction("sendEvent") {
		return j.runtime.Call("sendMessage", notification.Message, notification.Title)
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
	return j.runtime.Call("sendEvent", event)
}

func (j *JavaScriptSender) ensureRuntime(script string) error {
	entries, err := config.GetAs[map[string]string](config.JSSenderPrivateTargetsKey)
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		return err
	}
	raw, configured := entries["javascript"]
	if j.runtime != nil && j.script == script && j.targets == raw && j.targetsConfigured == configured {
		return nil
	}
	j.closeRuntime()
	if strings.TrimSpace(script) == "" {
		return errors.New("JavaScript notification script is not configured")
	}
	if err := os.MkdirAll(datadir.Resolve(DataDir), 0755); err != nil {
		return fmt.Errorf("create JavaScript notification directory: %w", err)
	}
	var targets netmodule.PrivateTargets
	if configured {
		targets, err = netmodule.ParsePrivateTargets(raw)
		if err != nil {
			return err
		}
	}
	runtime, err := jsruntime.New(script, jsruntime.Options{
		BaseDir:         datadir.Resolve(DataDir),
		NodeJS:          true,
		Timeout:         executionTimeout,
		HTTPClient:      outboundhttp.NewClient(executionTimeout),
		AllowPrivateNet: strings.EqualFold(strings.TrimSpace(os.Getenv("KOMARI_JS_SENDER_ALLOW_PRIVATE_NET")), "true"),
		PrivateTargets:  targets,
	})
	if err != nil {
		return err
	}
	if !runtime.HasFunction("sendMessage") {
		runtime.Close()
		return errors.New("sendMessage function not defined or not callable in script")
	}
	j.script = script
	j.targets, j.targetsConfigured = raw, configured
	j.runtime = runtime
	return nil
}

func (j *JavaScriptSender) closeRuntime() {
	if j.runtime != nil {
		j.runtime.Close()
		j.runtime = nil
	}
	j.script = ""
}

func (j *JavaScriptSender) Unload() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.closeRuntime()
	return nil
}

func Register() error {
	return messageSender.RegisterNotificationChannel(ChannelID, messageSender.ManagedConfiguration("JavaScript", Addition{}), &JavaScriptSender{})
}

var _ messageSender.NotificationChannel = (*JavaScriptSender)(nil)
