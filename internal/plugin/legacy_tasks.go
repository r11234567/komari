package plugin

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/Calcium-Ion/moejs/syntax"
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

type legacyTaskAdapter struct {
	id     pluginjobv1.PluginTask
	result func(*pluginjobv1.ReportPluginJobRequest) (string, bool)
}

var legacyCommandTasks = map[string]legacyTaskAdapter{
	legacyCPUCommand: {
		id: legacyCPUProbe,
		result: func(report *pluginjobv1.ReportPluginJobRequest) (string, bool) {
			sample := report.GetCpuStealSample()
			if sample == nil {
				return "", false
			}
			return fmt.Sprintf("STEALV1 %d %d", sample.TotalTicks, sample.StealTicks), true
		},
	},
}

// Review uses the same command registry as dispatch. Literal discovery only
// exposes a candidate for review; dispatch still checks the complete request.
func reviewedLegacyTasks(entry string, source []byte) []string {
	names := []string{}
	script, err := syntax.ParseScript(entry, string(source), syntax.Options{})
	if err != nil {
		return names
	}
	seenExec := false
	tasks := make(map[string]bool)
	syntax.Inspect(script, func(node syntax.Node) bool {
		literal, ok := node.(*syntax.StringLit)
		if ok {
			seenExec = seenExec || literal.Value == "admin:exec"
			if task, known := pluginjob.ByID(legacyCommandTasks[literal.Value].id); known {
				tasks[task.Name] = true
			}
		}
		return true
	})
	if seenExec {
		for name := range tasks {
			names = append(names, name)
		}
		slices.Sort(names)
	}
	return names
}

func legacySubmitTask(_ context.Context, inst *Instance, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	params, _ := req.Params.(map[string]any)
	command, _ := params["command"].(string)
	task, known := pluginjob.ByID(legacyCommandTasks[command].id)
	if len(params) != 2 || !known {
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
	if !slices.ContainsFunc(PluginJobTasks(inst.info.Short, digest), func(approved pluginjob.Task) bool { return approved.ID == task.ID }) {
		return nil, rpc.MakeError(rpc.PermissionDenied, "legacy task is outside the package review", nil)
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
		time.Since(batch.created) >= pluginJobRetention {
		q.mu.Unlock()
		return nil, errors.New("plugin task not found")
	}
	var project func(*pluginjobv1.ReportPluginJobRequest) (string, bool)
	for _, adapter := range legacyCommandTasks {
		if adapter.id == batch.task.ID {
			project = adapter.result
			break
		}
	}
	if project == nil {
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
			if result, ok := project(report); ok {
				row["status"] = "completed"
				row["result"] = result
			}
		}
		rows = append(rows, row)
	}
	return rows, nil
}
