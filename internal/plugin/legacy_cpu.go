package plugin

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/komari-monitor/komari/database/clients"
	"github.com/komari-monitor/komari/pkg/config"
	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"github.com/r11234567/komari-proto/pluginjob"
)

const legacyCPUScriptSHA256 = "c49c665c21963e41c4afd242c530f308d14975ccc47089968190dc60088ba8bb"
const cpuStealPluginID = "cpu-steal-monitor"
const cpuStealPackageSHA256 = "efc52ba54e6c94564f05d529511dc19bd8d8c7af0ff11783a15285db85773e1e"
const legacyCPUCommand = `LC_ALL=C awk 'NR==1 && $1=="cpu" {total=0;for(i=2;i<=9;i++)total+=$i;printf("STEALV1 %.0f %.0f\n",total,$9);exit}' /proc/stat`
const maxLegacyCPUInventory = 2048

func scriptSHA256(script []byte) string {
	digest := sha256.Sum256(script)
	return hex.EncodeToString(digest[:])
}

// The checked legacy command selects a fixed task and never leaves this adapter.
func cpuCompatibilityCall(inst *Instance, method string, raw any) (any, error) {
	digest, selected, _, err := PluginJobTargets(inst.info.Short)
	if err != nil {
		return nil, err
	}
	params, _ := raw.(map[string]any)
	switch method {
	case "common:getNodes":
		if raw != nil {
			return nil, errors.New("node inventory expects no parameters")
		}
		nodes, err := clients.GetAllClientBasicInfo()
		if err != nil || len(nodes) > maxLegacyCPUInventory {
			return nil, errors.New("node inventory unavailable")
		}
		rows := make(map[string]any, len(nodes))
		for _, node := range nodes {
			rows[node.UUID] = map[string]any{"uuid": node.UUID, "hidden": node.Hidden}
		}
		return rows, nil
	case "public:getPublicSettings":
		if raw != nil {
			return nil, errors.New("public settings expects no parameters")
		}
		private, err := config.GetAs[bool](config.PrivateSiteKey, false)
		if err != nil {
			return nil, errors.New("public settings unavailable")
		}
		return map[string]any{"private_site": private}, nil
	case "admin:exec":
		if len(params) != 2 || params["command"] != legacyCPUCommand {
			return nil, errors.New("unsupported CPU steal task")
		}
		requested, ok := legacyCPURequestedTargets(params["clients"])
		if !ok {
			return nil, errors.New("invalid CPU steal target selection")
		}
		var allowed, denied []string
		for _, node := range requested {
			if slices.Contains(selected, node) {
				allowed = append(allowed, node)
			} else {
				denied = append(denied, node)
			}
		}
		task, _ := pluginjob.ByID(pluginjobv1.PluginTask_PLUGIN_TASK_CPU_STEAL_SAMPLE)
		id, err := PluginJobs.submit(inst.ctx, inst.info.Short, digest, inst.generation, task, []byte("{}"), allowed, denied)
		if err != nil {
			return nil, err
		}
		return map[string]any{"task_id": id}, nil
	default:
		id, ok := params["task_id"].(string)
		if !ok || len(id) != 36 || len(params) != 1 {
			return nil, errors.New("invalid task identifier")
		}
		return PluginJobs.legacyResults(inst, digest, id)
	}
}

func legacyCPURequestedTargets(raw any) ([]string, bool) {
	var targets []string
	switch values := raw.(type) {
	case []string:
		targets = slices.Clone(values)
	case []any:
		for _, value := range values {
			node, ok := value.(string)
			if !ok {
				return nil, false
			}
			targets = append(targets, node)
		}
	default:
		return nil, false
	}
	if len(targets) == 0 || len(targets) > maxLegacyCPUInventory {
		return nil, false
	}
	slices.Sort(targets)
	targets = slices.Compact(targets)
	for _, node := range targets {
		if len(node) == 0 || len(node) > 128 {
			return nil, false
		}
	}
	return targets, true
}

func (q *PluginJobQueue) legacyResults(inst *Instance, digest, id string) (any, error) {
	return q.legacySnapshotResults(inst, digest, id, pluginjobv1.PluginTask_PLUGIN_TASK_CPU_STEAL_SAMPLE, func(report *pluginjobv1.ReportPluginJobRequest) (string, error) {
		if sample := report.GetCpuStealSample(); sample != nil {
			return fmt.Sprintf("STEALV1 %d %d", sample.TotalTicks, sample.StealTicks), nil
		}
		return "", errors.New("CPU steal sample unavailable")
	})
}

func (q *PluginJobQueue) legacySnapshotResults(inst *Instance, digest, id string, task pluginjobv1.PluginTask, render func(*pluginjobv1.ReportPluginJobRequest) (string, error)) (any, error) {
	q.mu.Lock()
	batch := q.batches[id]
	if batch == nil || batch.pluginID != inst.info.Short || batch.digest != digest || batch.generation != inst.generation ||
		batch.task.ID != task || time.Since(batch.created) >= pluginJobRetention {
		q.mu.Unlock()
		return nil, errors.New("plugin task not found")
	}
	rows := make([]any, 0, len(batch.jobs)+len(batch.rejected))
	for node := range batch.rejected {
		rows = append(rows, map[string]any{"client": node, "status": "failed"})
	}
	reports := make(map[string]*pluginjobv1.ReportPluginJobRequest, len(batch.jobs))
	for node, job := range batch.jobs {
		if job.done != nil {
			reports[node] = job.done
		}
	}
	q.mu.Unlock()
	for node, report := range reports {
		row := map[string]any{"client": node, "status": "failed"}
		if report.Outcome == pluginjobv1.JobOutcome_JOB_OUTCOME_SUCCEEDED {
			result, err := render(report)
			if err == nil {
				row["status"] = "completed"
				row["result"] = result
			} else {
				row["error"] = err.Error()
			}
		}
		rows = append(rows, row)
	}
	return rows, nil
}
