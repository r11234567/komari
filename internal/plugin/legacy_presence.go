package plugin

import (
	"github.com/Calcium-Ion/moejs"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/pkg/jsruntime"
	"github.com/komari-monitor/komari/pkg/jsruntime/native"
	agentstate "github.com/komari-monitor/komari/web/agent"
)

// Old connection hooks on the retired Agent path observe visible node
// presence. The observer receives no transport frames or credentials.
func bindLegacyPresence(host *jsruntime.Host, inst *Instance, kind hookKind, callback moejs.Value) bool {
	switch kind {
	case hookWSMessage:
		return true
	case hookWSConnect, hookWSClose:
	default:
		return false
	}
	stop := agentstate.ObservePresence(func(event agentstate.PresenceEvent) {
		if event.Online != (kind == hookWSConnect) {
			return
		}
		host.RunOnLoop(func(vm *moejs.Runtime) {
			if !inst.legacyMonitoringAllowed() {
				return
			}
			var visible int64
			if err := dbcore.GetDBInstance().Model(&models.Client{}).Where("uuid = ? AND hidden = ?", event.UUID, false).Count(&visible).Error; err != nil || visible != 1 {
				return
			}
			_ = host.RunJob(vm, "legacy node presence", func() error {
				ctx := native.From(vm, map[string]any{"clientUuid": event.UUID, "connId": 1})
				_, err := vm.CallFunction(callback, moejs.Undefined(), ctx)
				return err
			})
		})
	})
	host.AddResource(stop)
	return true
}
