package plugin

import (
	"slices"

	"github.com/komari-monitor/komari/pkg/rpc"
	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
)

type legacyAgentAdapter struct {
	packageID   string
	digest      string
	entryDigest string
	tasks       []pluginjobv1.PluginTask
	methods     []string
	call        func(*Instance, string, any) (any, error)
	entrySource func(string) (string, error)
}

var legacyAgentAdapters []legacyAgentAdapter

func init() {
	legacyAgentAdapters = []legacyAgentAdapter{{
		packageID: cpuStealPluginID, digest: cpuStealPackageSHA256, entryDigest: legacyCPUScriptSHA256,
		tasks:   []pluginjobv1.PluginTask{pluginjobv1.PluginTask_PLUGIN_TASK_CPU_STEAL_SAMPLE},
		methods: []string{"common:getNodes", "public:getPublicSettings", "admin:exec", "admin:getTaskResultsByTaskId"},
		call:    cpuCompatibilityCall,
	}, {
		packageID: "ipqa-alert-report", digest: legacyIPQAZIP, entryDigest: legacyIPQAEntry,
		tasks:       []pluginjobv1.PluginTask{pluginjobv1.PluginTask_PLUGIN_TASK_IPQA_READ_SNAPSHOT},
		methods:     []string{"common:getNodes", "public:getPublicSettings", "compat:ipqaReadSnapshot", "compat:ipqaReadResult"},
		call:        ipqaCompatibilityCall,
		entrySource: legacyIPQASource,
	}, {
		packageID: legacyUnlockShort, digest: legacyUnlockZIP, entryDigest: legacyUnlockEntry,
		tasks:       []pluginjobv1.PluginTask{legacyUnlockTask},
		methods:     []string{"compat:unlockNodes", "compat:unlockReadyNodes", "compat:unlockStart", "compat:unlockResult", "compat:unlockCancel"},
		call:        legacyUnlockCall,
		entrySource: legacyUnlockEntrySource,
	}}
}

func legacyAdapterFor(short, digest string) *legacyAgentAdapter {
	for i := range legacyAgentAdapters {
		adapter := &legacyAgentAdapters[i]
		if adapter.packageID == short && adapter.digest == digest {
			return adapter
		}
	}
	return nil
}

func matchLegacyAgentAdapter(short string, script []byte) *legacyAgentAdapter {
	adapter := legacyAdapterFor(short, receiptDigest(short))
	if adapter == nil || scriptSHA256(script) != adapter.entryDigest {
		return nil
	}
	return adapter
}

func (m *Manager) legacyAgentTaskCall(inst *Instance, method string, params any) (bool, any, *rpc.JsonRpcError) {
	adapter := inst.agentAdapter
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
