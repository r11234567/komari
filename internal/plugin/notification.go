package plugin

import (
	"context"
	"fmt"
	"strings"

	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/utils/messageSender"
)

// registerNotificationChannel registers one channel owned by a plugin. The
// channel is tied to the current runtime, so unloading the plugin removes it.
func (m *Manager) registerNotificationChannel(
	inst *Instance,
	id string,
	configuration models.Configuration,
	handler pluginCallback,
) error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.instances[inst.info.Short] != inst {
		return fmt.Errorf("plugin %q is not loaded", inst.info.Short)
	}
	notificationChannel := &pluginNotificationChannel{
		instance: inst,
		handler:  handler,
	}
	inst.mu.Lock()
	defer inst.mu.Unlock()
	if err := messageSender.RegisterNotificationChannel(id, configuration, notificationChannel); err != nil {
		return err
	}
	if inst.notificationChannels == nil {
		inst.notificationChannels = make(map[string]struct{})
	}
	inst.notificationChannels[id] = struct{}{}
	return nil
}

type pluginNotificationChannel struct {
	instance *Instance
	handler  pluginCallback
}

func (c *pluginNotificationChannel) Send(ctx context.Context, notification messageSender.Notification, config map[string]any) error {
	c.instance.mu.RLock()
	ready := c.instance.runtime != nil
	c.instance.mu.RUnlock()
	if !ready || c.instance.ctx.Err() != nil {
		return fmt.Errorf("plugin %q notification channel is closed", c.instance.info.Short)
	}
	event := notification.Event
	if strings.EqualFold(strings.TrimSpace(event.Event), "login") || event.Kind == messageSender.KindLogin {
		return fmt.Errorf("plugin channels cannot deliver login notifications")
	}
	nodes := make([]models.Client, 0, len(event.Clients))
	for _, node := range event.Clients {
		if !node.Hidden {
			nodes = append(nodes, models.Client{UUID: node.UUID, Name: node.Name, Region: node.Region, Group: node.Group, Tags: node.Tags})
		}
	}
	notification.Event.Clients = nodes
	data, err := normalizeRPCValue(notification)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(c.instance.ctx, cancel)
	defer stop()
	_, err = c.handler.Invoke(ctx, []any{data, config}, false)
	return err
}

func (c *pluginNotificationChannel) Unload() error {
	return nil
}

func (m *Manager) unregisterNotificationChannels(inst *Instance) error {
	if inst == nil {
		return nil
	}
	inst.mu.Lock()
	ids := make([]string, 0, len(inst.notificationChannels))
	for id := range inst.notificationChannels {
		ids = append(ids, id)
	}
	inst.notificationChannels = nil
	inst.mu.Unlock()
	var firstErr error
	for _, id := range ids {
		if err := messageSender.UnregisterNotificationChannel(id); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
