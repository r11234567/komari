package plugin

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/Calcium-Ion/moejs"
	"github.com/Calcium-Ion/moejs/engine"
	"github.com/komari-monitor/komari/pkg/jsruntime/native"
	"github.com/komari-monitor/komari/pkg/jsruntime/require"
	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"github.com/r11234567/komari-proto/pluginjob"
	"google.golang.org/protobuf/encoding/protojson"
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
			if err := native.ExportTo(vm, moejs.Arg(args, 0), &input); err != nil || len(args) != 1 {
				return nil, errors.New("create requires a task type and an Agent ID")
			}
			for key := range input {
				if key != "nodeId" && key != "type" && key != "version" && key != "params" {
					return nil, errors.New("unknown plugin task request field")
				}
			}
			target, targetOK := input["nodeId"].(string)
			name, _ := input["type"].(string)
			version := uint32(1)
			if raw, present := input["version"]; present {
				bytes, marshalErr := json.Marshal(raw)
				if marshalErr != nil || raw == nil || json.Unmarshal(bytes, &version) != nil || version == 0 {
					return nil, errors.New("invalid plugin task version")
				}
			}
			key := pluginjob.TaskKey{Name: name, Version: version}
			task, taskOK := pluginjob.ByKey(key)
			declared, _ := manifestPluginTasks(inst.info.AgentTasks)
			if !targetOK || !taskOK || !slices.ContainsFunc(declared, func(item pluginjob.Task) bool { return item.Key() == key }) {
				return nil, errors.New("unsupported plugin task")
			}
			params := []byte("{}")
			if raw, exists := input["params"]; exists {
				var err error
				params, err = json.Marshal(raw)
				if err != nil {
					return nil, errors.New("invalid plugin task parameters")
				}
			}
			digest, selected, _, err := PluginJobTargets(inst.info.Short)
			if err != nil || !slices.ContainsFunc(PluginJobTasks(inst.info.Short, digest), func(item pluginjob.Task) bool { return item.Key() == key }) {
				return nil, ErrPluginJobPackage
			}
			for _, node := range selected {
				if node == target {
					id, err := PluginJobs.submit(inst.ctx, inst.info.Short, digest, inst.generation, task, params, []string{target}, nil)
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
	digest, targets, _, err := PluginJobTargets(inst.info.Short)
	if err != nil {
		return nil, err
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	q.prunePendingLocked(time.Now())
	batch := q.batches[id]
	if batch == nil || batch.pluginID != inst.info.Short || batch.digest != digest || batch.generation != inst.generation ||
		time.Since(batch.created) >= pluginJobRetention {
		return nil, errors.New("plugin task not found")
	}
	for node, status := range batch.rejected {
		return map[string]any{"id": id, "nodeId": node, "type": batch.task.Name, "version": batch.task.Version, "status": pluginOutcome(status)}, nil
	}
	for node, job := range batch.jobs {
		result := map[string]any{"id": id, "nodeId": node, "type": batch.task.Name, "version": batch.task.Version, "status": "pending"}
		if !slices.Contains(targets, node) {
			result["status"] = "denied"
			return result, nil
		}
		if cancel && q.cancelLocked(job) {
			result["status"] = "cancelling"
		}
		if job.done != nil {
			result["status"] = pluginOutcome(job.done.Outcome)
			if job.done.Error != pluginjobv1.JobError_JOB_ERROR_UNSPECIFIED {
				result["errorCode"] = strings.TrimPrefix(job.done.Error.String(), "JOB_ERROR_")
			}
			if value, ok := batch.task.Result(job.done); ok {
				encoded, err := (protojson.MarshalOptions{EmitDefaultValues: true}).Marshal(value)
				if err != nil {
					return nil, err
				}
				var decoded map[string]any
				if err := json.Unmarshal(encoded, &decoded); err != nil {
					return nil, err
				}
				result[batch.task.ResultKey] = decoded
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
