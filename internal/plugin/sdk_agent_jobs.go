package plugin

import (
	"errors"
	"strconv"
	"time"

	"github.com/Calcium-Ion/moejs"
	"github.com/Calcium-Ion/moejs/engine"
	"github.com/komari-monitor/komari/pkg/jsruntime/native"
	"github.com/komari-monitor/komari/pkg/jsruntime/require"
	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
)

func (m *Manager) registerPluginV2Module(registry *require.Registry, inst *Instance) {
	registry.RegisterNativeModule("@komari/plugin-sdk", func(vm *moejs.Runtime, module *engine.Object) {
		exports := vm.Realm().NewObject()
		jobs := vm.Realm().NewObject()
		bind := func(name string, apply func([]moejs.Value) (any, error)) {
			_ = native.Function(vm, jobs, name, func(_ *moejs.Realm, _ moejs.Value, args []moejs.Value) (moejs.Value, error) {
				if inst.ctx.Err() != nil || m.instanceFor(inst.info.Short) != inst {
					return moejs.Undefined(), native.TypeError(vm, "plugin instance is inactive")
				}
				value, err := apply(args)
				if err != nil {
					return moejs.Undefined(), native.TypeError(vm, "%s", err)
				}
				return native.From(vm, value), nil
			})
		}
		bind("create", func(args []moejs.Value) (any, error) {
			var input map[string]any
			if err := native.ExportTo(vm, moejs.Arg(args, 0), &input); err != nil || len(args) != 1 || len(input) != 2 {
				return nil, errors.New("create requires a task type and an Agent ID")
			}
			target, ok := input["nodeId"].(string)
			if !ok || input["type"] != cpuStealTask {
				return nil, errors.New("unsupported plugin task")
			}
			digest, selected, _, err := PluginJobTargets(inst.info.Short)
			if err != nil {
				return nil, err
			}
			for _, node := range selected {
				if node == target {
					id, err := PluginJobs.submit(inst.ctx, inst.info.Short, digest, inst.generation, []string{target}, nil)
					return map[string]any{"id": id}, err
				}
			}
			return nil, errors.New("Agent is outside the plugin target selection")
		})
		bind("get", func(args []moejs.Value) (any, error) {
			return PluginJobs.v2Result(inst, native.String(vm, moejs.Arg(args, 0)), false)
		})
		bind("cancel", func(args []moejs.Value) (any, error) {
			return PluginJobs.v2Result(inst, native.String(vm, moejs.Arg(args, 0)), true)
		})
		_ = native.Set(vm, exports, "agentJobs", engine.ObjectValue(jobs))
		_ = native.Set(vm, module, "exports", engine.ObjectValue(exports))
	})
}

func (q *PluginJobQueue) v2Result(inst *Instance, id string, cancel bool) (any, error) {
	digest, _, _, err := PluginJobTargets(inst.info.Short)
	if err != nil {
		return nil, err
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	batch := q.batches[id]
	if batch == nil || batch.pluginID != inst.info.Short || batch.digest != digest || batch.generation != inst.generation ||
		time.Since(batch.created) >= pluginJobRetention {
		return nil, errors.New("plugin task not found")
	}
	for node, status := range batch.rejected {
		return map[string]any{"id": id, "nodeId": node, "status": pluginOutcome(status)}, nil
	}
	for node, job := range batch.jobs {
		result := map[string]any{"id": id, "nodeId": node, "status": "pending"}
		if job.done == nil && cancel {
			job.cancel()
			result["status"] = "cancelling"
		}
		if job.done != nil {
			result["status"] = pluginOutcome(job.done.Outcome)
			if sample := job.done.GetCpuStealSample(); sample != nil {
				result["sample"] = map[string]any{
					"totalTicks": strconv.FormatUint(sample.TotalTicks, 10), "stealTicks": strconv.FormatUint(sample.StealTicks, 10),
					"observedAt": sample.ObservedAt.AsTime().UTC().Format(time.RFC3339Nano),
				}
			}
		}
		return result, nil
	}
	return nil, errors.New("plugin task not found")
}

func pluginOutcome(state pluginjobv1.JobOutcome) string {
	switch state {
	case pluginjobv1.JobOutcome_JOB_OUTCOME_SUCCEEDED:
		return "succeeded"
	case pluginjobv1.JobOutcome_JOB_OUTCOME_DENIED:
		return "denied"
	case pluginjobv1.JobOutcome_JOB_OUTCOME_CANCELLED:
		return "cancelled"
	case pluginjobv1.JobOutcome_JOB_OUTCOME_EXPIRED:
		return "expired"
	default:
		return "failed"
	}
}
