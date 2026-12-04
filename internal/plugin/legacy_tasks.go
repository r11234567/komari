package plugin

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/komari-monitor/komari/pkg/rpc"
	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"github.com/r11234567/komari-proto/pluginjob"
)

// The complete legacy protocol literal maps to a fixed installed probe.
// Input commands never leave the panel, even for a granted package.
const legacyCPUCommand = `LC_ALL=C awk 'NR==1 && $1=="cpu" {total=0;for(i=2;i<=9;i++)total+=$i;printf("STEALV1 %.0f %.0f\n",total,$9);exit}' /proc/stat`
const legacyCPUProbe = pluginjobv1.PluginTask_PLUGIN_TASK_CPU_STEAL_SAMPLE

func scriptSHA256(script []byte) string {
	digest := sha256.Sum256(script)
	return hex.EncodeToString(digest[:])
}

func legacyJobTasks() []pluginjob.Task {
	task, _ := pluginjob.ByID(legacyCPUProbe)
	return []pluginjob.Task{task}
}

func legacySubmitTask(_ context.Context, inst *Instance, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	params, _ := req.Params.(map[string]any)
	if len(params) != 2 || params["command"] != legacyCPUCommand {
		return nil, rpc.MakeError(rpc.PermissionDenied, "legacy command has no approved typed probe", nil)
	}
	var input struct{ Clients []string }
	if err := req.BindParams(&input); err != nil || len(input.Clients) == 0 || len(input.Clients) > maxLegacyInventory {
		return nil, rpc.MakeError(rpc.InvalidParams, "invalid Agent targets", nil)
	}
	slices.Sort(input.Clients)
	input.Clients = slices.Compact(input.Clients)
	digest, selected, _, err := PluginJobTargets(inst.info.Short)
	if err != nil {
		return nil, rpc.MakeError(rpc.PermissionDenied, "plugin package needs Agent authorization", nil)
	}
	var allowed, denied []string
	for _, node := range input.Clients {
		if len(node) == 0 || len(node) > 128 {
			return nil, rpc.MakeError(rpc.InvalidParams, "invalid Agent target", nil)
		}
		if slices.Contains(selected, node) {
			allowed = append(allowed, node)
		} else {
			denied = append(denied, node)
		}
	}
	task, _ := pluginjob.ByID(legacyCPUProbe)
	id, err := PluginJobs.submit(inst.ctx, inst.info.Short, digest, inst.generation, task, []byte("{}"), allowed, denied)
	if err != nil {
		return nil, rpc.MakeError(rpc.Unavailable, err.Error(), nil)
	}
	return map[string]any{"task_id": id}, nil
}

func legacyGetTaskResults(_ context.Context, inst *Instance, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	params, _ := req.Params.(map[string]any)
	id, ok := params["task_id"].(string)
	if !ok || len(id) != 36 || len(params) != 1 {
		return nil, rpc.MakeError(rpc.InvalidParams, "invalid plugin task identifier", nil)
	}
	digest, _, _, err := PluginJobTargets(inst.info.Short)
	if err != nil {
		return nil, rpc.MakeError(rpc.PermissionDenied, "plugin package needs Agent authorization", nil)
	}
	result, err := PluginJobs.legacyResults(inst, digest, id)
	if err != nil {
		return nil, rpc.MakeError(rpc.Unavailable, err.Error(), nil)
	}
	return result, nil
}

func (q *PluginJobQueue) legacyResults(inst *Instance, digest, id string) (any, error) {
	q.mu.Lock()
	q.prunePendingLocked(time.Now())
	batch := q.batches[id]
	if batch == nil || batch.pluginID != inst.info.Short || batch.digest != digest || batch.generation != inst.generation ||
		batch.task.ID != legacyCPUProbe || time.Since(batch.created) >= pluginJobRetention {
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
			sample := report.GetCpuStealSample()
			if sample != nil {
				row["status"] = "completed"
				row["result"] = fmt.Sprintf("STEALV1 %d %d", sample.TotalTicks, sample.StealTicks)
			}
		}
		rows = append(rows, row)
	}
	return rows, nil
}
