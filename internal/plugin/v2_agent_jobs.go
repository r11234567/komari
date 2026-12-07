package plugin

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"github.com/r11234567/komari-proto/pluginjob"
	"google.golang.org/protobuf/encoding/protojson"
)

func (m *Manager) callPluginAgentJobs(inst *Instance, operation string, params any) (any, error) {
	if inst.ctx.Err() != nil || m.instanceFor(inst.info.Short) != inst || inst.info.APIVersion != 2 ||
		len(inst.info.AgentTasks) == 0 {
		return nil, errors.New("plugin instance is inactive or has no Agent task capability")
	}
	switch operation {
	case "create":
		input, ok := params.(map[string]any)
		if !ok {
			return nil, errors.New("create requires a task type and an Agent ID")
		}
		return PluginJobs.createV2Job(inst, input)
	case "get", "cancel":
		id, ok := params.(string)
		if !ok || len(id) != 36 {
			return nil, errors.New("invalid plugin task identifier")
		}
		return PluginJobs.v2Result(inst, id, operation == "cancel")
	default:
		return nil, errors.New("unsupported plugin task operation")
	}
}

func (q *PluginJobQueue) createV2Job(inst *Instance, input map[string]any) (any, error) {
	for key := range input {
		if key != "nodeId" && key != "type" && key != "version" && key != "params" {
			return nil, errors.New("unknown plugin task request field")
		}
	}
	target, targetOK := input["nodeId"].(string)
	name, _ := input["type"].(string)
	version := uint32(1)
	if raw, present := input["version"]; present {
		encoded, err := json.Marshal(raw)
		if err != nil || raw == nil || json.Unmarshal(encoded, &version) != nil || version == 0 {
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
	tasks := PluginJobTasks(inst.info.Short, digest)
	if err != nil || !slices.ContainsFunc(tasks, func(item pluginjob.Task) bool { return item.Key() == key }) {
		return nil, ErrPluginJobPackage
	}
	targetMode := PluginJobTargetMode(inst.info.Short, digest)
	if targetMode == pluginjobv1.TargetMode_TARGET_MODE_ALL_READY {
		if !PluginJobs.CanDispatch(target, inst.info.Short, digest, tasks, PluginJobExports(digest)) {
			return nil, errors.New("Agent is outside the plugin target selection")
		}
	} else if !slices.Contains(selected, target) {
		return nil, errors.New("Agent is outside the plugin target selection")
	}
	switch task.Name {
	case "export.read":
		var read pluginjobv1.ExportReadRequest
		if err := protojson.Unmarshal(params, &read); err != nil || !slices.Contains(inst.info.AgentExports, read.ExportName) {
			return nil, errors.New("export is outside the plugin's declared access")
		}
	case "sandbox.exec", "sandbox.execNet":
		var execReq pluginjobv1.SandboxExecRequest
		if err := protojson.Unmarshal(params, &execReq); err != nil {
			return nil, errors.New("invalid sandbox exec parameters")
		}
		for _, exportName := range execReq.ExportNames {
			if !slices.Contains(inst.info.AgentExports, exportName) {
				return nil, errors.New("export is outside the plugin's declared access")
			}
		}
		execReq.ScratchScope = pluginjob.NormalizeScratchScope(inst.info.Short)
		params, err = protojson.Marshal(&execReq)
		if err != nil {
			return nil, errors.New("invalid sandbox exec parameters")
		}
	}
	id, err := q.submit(inst.ctx, inst.info.Short, digest, inst.generation, task, params, []string{target}, nil)
	return map[string]any{"id": id}, err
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
	allReady := PluginJobTargetMode(inst.info.Short, digest) == pluginjobv1.TargetMode_TARGET_MODE_ALL_READY
	for node, job := range batch.jobs {
		result := map[string]any{"id": id, "nodeId": node, "type": batch.task.Name, "version": batch.task.Version, "status": "pending"}
		if !allReady && !slices.Contains(targets, node) {
			result["status"] = "denied"
			return result, nil
		}
		if cancel && q.cancelLocked(job) {
			result["status"] = "cancelling"
		}
		if job.done != nil {
			result["status"] = pluginOutcome(job.done.Outcome)
			if code := pluginJobErrorCode(job.done.Error); code != "" {
				result["errorCode"] = code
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

func pluginJobErrorCode(failure pluginjobv1.JobError) string {
	if failure == pluginjobv1.JobError_JOB_ERROR_UNSPECIFIED {
		return ""
	}
	if code, known := strings.CutPrefix(failure.String(), "JOB_ERROR_"); known {
		return code
	}
	return ""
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
