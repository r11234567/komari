package plugin

import (
	"context"

	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	agentstate "github.com/komari-monitor/komari/web/agent"
)

// Old connection hooks on the retired Agent path observe visible node
// presence. The observer receives no transport frames or credentials.
func bindLegacyPresence(inst *Instance, kind hookKind, handler pluginEventCallback) bool {
	switch kind {
	case hookWSMessage:
		return true
	case hookWSConnect, hookWSClose:
	default:
		return false
	}
	events := make(chan agentstate.PresenceEvent, maxLegacyInventory)
	stop := agentstate.ObservePresence(func(event agentstate.PresenceEvent) {
		if event.Online != (kind == hookWSConnect) {
			return
		}
		// Presence runs under the Agent state lock, so it only enqueues.
		select {
		case events <- event:
		default:
		}
	})
	context.AfterFunc(inst.ctx, stop)
	go func() {
		for {
			select {
			case <-inst.ctx.Done():
				return
			case event := <-events:
				if inst.ctx.Err() != nil || !inst.legacyMonitoringAllowed() {
					continue
				}
				var visible int64
				db := dbcore.GetDBInstance().WithContext(inst.ctx)
				if err := db.Model(&models.Client{}).Where("uuid = ? AND hidden = ?", event.UUID, false).Count(&visible).Error; err == nil && visible == 1 {
					handler.Post(inst.ctx, []any{map[string]any{"clientUuid": event.UUID, "connId": 1}})
				}
			}
		}
	}()
	return true
}
