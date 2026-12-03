package plugin

import (
	"slices"

	"github.com/komari-monitor/komari/pkg/rpc"
	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
)

type legacyAgentAdapter struct {
	tasks   []pluginjobv1.PluginTask
	methods []string
	call    func(*Instance, string, any) (any, error)
}

func (m *Manager) legacyAgentTaskCall(inst *Instance, method string, params any) (bool, any, *rpc.JsonRpcError) {
	if inst.legacy == nil {
		return false, nil, nil
	}
	adapter := inst.legacy.agent
	if adapter == nil || !slices.Contains(adapter.methods, method) {
		return false, nil, nil
	}
	if !inst.info.Permissions.AllowSystemRPC || m.instanceFor(inst.info.Short) != inst || inst.ctx.Err() != nil {
		return true, nil, rpc.MakeError(rpc.PermissionDenied, "plugin capability denied", nil)
	}
	value, err := adapter.call(inst, method, params)
	if err != nil {
		return true, nil, rpc.MakeError(rpc.InvalidParams, err.Error(), nil)
	}
	return true, value, nil
}
