package plugin

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Calcium-Ion/moejs/syntax"
	"github.com/komari-monitor/komari/pkg/rpc"
	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"github.com/r11234567/komari-proto/pluginjob"
	"google.golang.org/protobuf/proto"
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
	task     pluginjob.TaskKey
	markers  []string
	detailed bool
	decode   func(string) (legacyTaskInput, bool)
	project  func(proto.Message) (string, bool)
}

type legacyTaskInput struct {
	parameters []byte
	runID      string
	action     legacyRunAction
}

type legacyRunAction uint8

const (
	legacyStart legacyRunAction = iota
	legacyRecover
	legacyCancel
)

var legacyTaskAdapters = []legacyTaskAdapter{
	{
		task: pluginjob.TaskKey{Name: "cpuSteal.sample", Version: 1}, markers: []string{legacyCPUCommand},
		decode: func(command string) (legacyTaskInput, bool) {
			return legacyTaskInput{parameters: []byte("{}")}, command == legacyCPUCommand
		},
		project: func(value proto.Message) (string, bool) {
			sample, _ := value.(*pluginjobv1.CpuStealSampleResult)
			if sample == nil {
				return "", false
			}
			return fmt.Sprintf("STEALV1 %d %d", sample.TotalTicks, sample.StealTicks), true
		},
	},
	legacyMediaAdapter,
	legacyIPQAAdapter,
}

// Review follows local code dependencies without evaluating the plugin. A
// marker only proposes a task for approval; dispatch validates the request.
func reviewedLegacyTasks(dir, entry string, source []byte) []string {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return []string{}
	}
	defer root.Close()
	const maxModuleBytes = 4 << 20
	const maxReviewBytes = 8 << 20
	const maxReviewModules = 48
	seenExec := false
	tasks := make(map[string]bool)
	markCandidate := func(text string) {
		for _, adapter := range legacyTaskAdapters {
			for _, marker := range adapter.markers {
				if strings.Contains(text, marker) {
					tasks[adapter.task.Name] = true
				}
			}
		}
	}
	seen := map[string]bool{filepath.Clean(entry): true}
	pending := []string{filepath.Clean(entry)}
	budget := maxReviewBytes
	for len(pending) > 0 && budget > 0 {
		file := pending[0]
		pending = pending[1:]
		code := source
		if file != filepath.Clean(entry) {
			module, err := root.Open(file)
			if err != nil {
				continue
			}
			code, err = io.ReadAll(io.LimitReader(module, int64(min(maxModuleBytes, budget))+1))
			_ = module.Close()
			if err != nil {
				continue
			}
		}
		budget -= len(code)
		if len(code) > maxModuleBytes || budget < 0 {
			continue
		}
		script, err := syntax.ParseScript(file, string(code), syntax.Options{})
		if err != nil {
			continue
		}
		syntax.Inspect(script, func(node syntax.Node) bool {
			switch node := node.(type) {
			case *syntax.StringLit:
				seenExec = seenExec || node.Value == "admin:exec"
				markCandidate(node.Value)
			case *syntax.TemplateLit:
				if len(node.Quasis) == 1 && node.Quasis[0].Cooked == "admin:exec" {
					seenExec = true
				}
				for _, text := range node.Quasis {
					markCandidate(text.Cooked)
				}
			case *syntax.CallExpr:
				for _, module := range legacyRequiredModules(file, node) {
					if !seen[module] && len(seen) < maxReviewModules {
						seen[module] = true
						pending = append(pending, module)
					}
				}
			}
			return true
		})
	}
	names := []string{}
	if seenExec {
		for name := range tasks {
			names = append(names, name)
		}
		slices.Sort(names)
	}
	return names
}

func legacyRequiredModules(file string, call *syntax.CallExpr) []string {
	callee, ok := call.Callee.(*syntax.Ident)
	if !ok || callee.Name != "require" || len(call.Args) != 1 {
		return nil
	}
	path, ok := call.Args[0].(*syntax.StringLit)
	if !ok || (!strings.HasPrefix(path.Value, "./") && !strings.HasPrefix(path.Value, "../")) {
		return nil
	}
	module := filepath.Join(filepath.Dir(file), path.Value)
	if !filepath.IsLocal(module) {
		return nil
	}
	if ext := filepath.Ext(module); ext == ".js" || ext == ".cjs" {
		return []string{module}
	}
	return []string{module + ".js", filepath.Join(module, "index.js")}
}

func legacySubmitTask(_ context.Context, inst *Instance, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	params, _ := req.Params.(map[string]any)
	command, _ := params["command"].(string)
	adapter, operation, known := decodeLegacyTask(command)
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
	if !slices.ContainsFunc(PluginJobTasks(inst.info.Short, digest), func(approved pluginjob.Task) bool { return approved.Key() == adapter.task }) {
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
	var id string
	if operation.action != legacyStart {
		if len(denied) != 0 {
			return nil, rpc.MakeError(rpc.PermissionDenied, "Agent is outside the plugin target selection", nil)
		}
		id, err = PluginJobs.legacyRun(inst, digest, adapter.task, operation, allowed)
	} else {
		task, _ := pluginjob.ByKey(adapter.task)
		id, err = PluginJobs.submitLegacy(inst.ctx, inst.info.Short, digest, inst.generation, task, operation.parameters, allowed, denied, operation.runID)
	}
	if err != nil {
		return nil, rpc.MakeError(rpc.Unavailable, err.Error(), nil)
	}
	return map[string]any{"task_id": id}, nil
}

func decodeLegacyTask(command string) (legacyTaskAdapter, legacyTaskInput, bool) {
	if len(command) <= 8<<10 {
		command = strings.ReplaceAll(command, "\r\n", "\n")
		for _, adapter := range legacyTaskAdapters {
			if operation, ok := adapter.decode(command); ok {
				return adapter, operation, true
			}
		}
	}
	return legacyTaskAdapter{}, legacyTaskInput{}, false
}

func (q *PluginJobQueue) legacyRun(inst *Instance, digest string, key pluginjob.TaskKey, operation legacyTaskInput, nodes []string) (string, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	now := time.Now()
	q.prunePendingLocked(now)
	for id, batch := range q.batches {
		if batch.legacyRun != operation.runID || batch.pluginID != inst.info.Short ||
			batch.generation != inst.generation || batch.digest != digest || batch.task.Key() != key ||
			now.Sub(batch.created) >= pluginJobRetention {
			continue
		}
		for _, node := range nodes {
			if _, rejected := batch.rejected[node]; batch.jobs[node] == nil && !rejected {
				return "", errors.New("Agent is outside the plugin run")
			}
		}
		if operation.action == legacyCancel {
			for _, node := range nodes {
				if job := batch.jobs[node]; job != nil {
					q.cancelLocked(job)
				}
			}
		}
		return id, nil
	}
	return "", errors.New("plugin run not found")
}

func legacyGetTaskResults(_ context.Context, inst *Instance, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	params, _ := req.Params.(map[string]any)
	id, ok := params["task_id"].(string)
	if !ok || len(id) != 36 || len(params) != 1 {
		return nil, rpc.MakeError(rpc.InvalidParams, "invalid plugin task identifier", nil)
	}
	digest, targets, _, err := PluginJobTargets(inst.info.Short)
	if err != nil {
		return nil, rpc.MakeError(rpc.PermissionDenied, "plugin package needs Agent authorization", nil)
	}
	detailed := req.Method == "admin:getTaskById"
	result, err := PluginJobs.legacyResults(inst, digest, id, detailed, targets)
	if err != nil {
		return nil, rpc.MakeError(rpc.Unavailable, err.Error(), nil)
	}
	if detailed {
		return map[string]any{"results": result}, nil
	}
	return result, nil
}

func (q *PluginJobQueue) legacyResults(inst *Instance, digest, id string, detailed bool, targets []string) ([]any, error) {
	q.mu.Lock()
	q.prunePendingLocked(time.Now())
	batch := q.batches[id]
	if batch == nil || batch.pluginID != inst.info.Short || batch.digest != digest || batch.generation != inst.generation ||
		time.Since(batch.created) >= pluginJobRetention {
		q.mu.Unlock()
		return nil, errors.New("plugin task not found")
	}
	var project func(proto.Message) (string, bool)
	for _, adapter := range legacyTaskAdapters {
		if adapter.task == batch.task.Key() {
			project = adapter.project
			detailed = detailed || adapter.detailed
			break
		}
	}
	if project == nil {
		q.mu.Unlock()
		return nil, errors.New("plugin task not found")
	}
	rows := make([]any, 0, len(batch.jobs)+len(batch.rejected))
	for node, outcome := range batch.rejected {
		rows = append(rows, legacyTaskRow(node, outcome, pluginjobv1.JobError_JOB_ERROR_UNSPECIFIED, batch.created, detailed))
	}
	type completed struct {
		report *pluginjobv1.ReportPluginJobRequest
		at     time.Time
	}
	reports := make(map[string]completed, len(batch.jobs))
	for node, job := range batch.jobs {
		if job.done != nil {
			if slices.Contains(targets, node) {
				reports[node] = completed{job.done, job.finishedAt}
			} else {
				rows = append(rows, legacyTaskRow(node, pluginjobv1.JobOutcome_JOB_OUTCOME_DENIED, pluginjobv1.JobError_JOB_ERROR_UNSPECIFIED, job.finishedAt, detailed))
			}
		}
	}
	q.mu.Unlock()
	for node, finished := range reports {
		report := finished.report
		row := legacyTaskRow(node, report.Outcome, report.Error, finished.at, detailed)
		if report.Outcome == pluginjobv1.JobOutcome_JOB_OUTCOME_SUCCEEDED {
			if value, valid := batch.task.Result(report); valid {
				result, ok := project(value)
				if ok {
					row["status"] = "completed"
					row["result"] = result
					if detailed {
						row["exit_code"] = 0
						delete(row, "error")
					}
				}
			}
		}
		rows = append(rows, row)
	}
	return rows, nil
}

func legacyTaskRow(node string, outcome pluginjobv1.JobOutcome, failure pluginjobv1.JobError, at time.Time, detailed bool) map[string]any {
	row := map[string]any{"client": node, "status": "failed"}
	if detailed {
		row["finished_at"] = at.UTC().Format(time.RFC3339Nano)
		row["exit_code"] = 1
		message := "Plugin probe " + pluginOutcome(outcome)
		if code := pluginJobErrorCode(failure); code != "" {
			row["error_code"] = code
			message += " (" + code + ")"
		}
		row["error"] = message
		row["result"] = message
	}
	return row
}
