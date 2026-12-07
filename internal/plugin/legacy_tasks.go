package plugin

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Calcium-Ion/moejs/syntax"
	"github.com/komari-monitor/komari/internal/plugin/legacyadapters"
	"github.com/komari-monitor/komari/pkg/rpc"
	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"github.com/r11234567/komari-proto/pluginjob"
	"google.golang.org/protobuf/proto"
)

// The complete legacy protocol literal maps to a fixed installed probe.
// Input commands never leave the panel, even for a granted package.
const legacyCPUCommand = legacyadapters.CPUCommand
const legacyCPUProbe = pluginjobv1.PluginTask_PLUGIN_TASK_CPU_STEAL_SAMPLE

func scriptSHA256(script []byte) string {
	digest := sha256.Sum256(script)
	return hex.EncodeToString(digest[:])
}

type legacyTaskAdapter = legacyadapters.Adapter
type legacyTaskInput = legacyadapters.Input

const (
	legacyStart   = legacyadapters.ActionRun
	legacyRecover = legacyadapters.ActionRecover
	legacyCancel  = legacyadapters.ActionCancel
)

const (
	ExecutionTierUnspecified     uint32 = 0
	ExecutionTierSandboxOffline  uint32 = 1
	ExecutionTierSandboxNetwork  uint32 = 2
	ExecutionTierHostUnsandboxed uint32 = 3
)

func manifestExecutionTier(tasks []string) uint32 {
	if slices.Contains(tasks, "host.exec") {
		return ExecutionTierHostUnsandboxed
	}
	if slices.Contains(tasks, "sandbox.execNet") {
		return ExecutionTierSandboxNetwork
	}
	if slices.Contains(tasks, "sandbox.exec") {
		return ExecutionTierSandboxOffline
	}
	return ExecutionTierUnspecified
}

var legacyTaskAdapters = legacyadapters.All()

func executionTierGenericTask(tier uint32) (pluginjob.TaskKey, bool) {
	switch tier {
	case ExecutionTierSandboxOffline:
		return pluginjob.TaskKey{Name: "sandbox.exec", Version: 1}, true
	case ExecutionTierSandboxNetwork:
		return pluginjob.TaskKey{Name: "sandbox.execNet", Version: 1}, true
	case ExecutionTierHostUnsandboxed:
		return pluginjob.TaskKey{Name: "host.exec", Version: 1}, true
	default:
		return pluginjob.TaskKey{}, false
	}
}

var hostExecIndicators = []string{
	"systemctl", "iptables", "nft ", "docker ", "podman ", "mount ", "umount ",
	"crontab", "/etc/shadow", "/etc/systemd", "/root/", "/var/lib/", "/var/log/",
	"apt-get", "dnf ", "yum ", "ufw ", "reboot", "shutdown",
	"ping ", "dig ", "nslookup", "traceroute", "mtr ", "nc ", "ncat", "netcat",
	"ssh ", "scp ", "socat", "openssl s_client",
}

var networkExecIndicators = []string{
	"curl ", "curl\t", "wget ", "wget\t", "fetch(", "urllib", "requests.", "http.get", "https.get",
}

// Review follows local code dependencies without evaluating the plugin. A
// marker only proposes a task or execution tier for approval; dispatch validates the request.
func reviewedLegacyTasks(dir, entry string, source []byte) []string {
	tasks, _ := reviewedLegacyExec(dir, entry, source)
	return tasks
}

func isStaticAdapterCommandExpr(expr syntax.Expr, adapterBindings map[string]bool) bool {
	switch v := expr.(type) {
	case *syntax.StringLit:
		_, _, matched := legacyadapters.Match(v.Value)
		return matched
	case *syntax.TemplateLit:
		if len(v.Quasis) != 1 {
			return false
		}
		_, _, matched := legacyadapters.Match(v.Quasis[0].Cooked)
		return matched
	case *syntax.Ident:
		return adapterBindings[v.Name]
	default:
		return false
	}
}

func reviewedLegacyExec(dir, entry string, source []byte) ([]string, uint32) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return []string{}, ExecutionTierUnspecified
	}
	defer root.Close()
	const maxModuleBytes = 4 << 20
	const maxReviewBytes = 8 << 20
	const maxReviewModules = 48
	seenExec := false
	hasNonAdapterExec := false
	tasks := make(map[string]bool)
	recommendedTier := ExecutionTierUnspecified
	markCandidate := func(text string) {
		matchedAdapter := false
		for _, adapter := range legacyTaskAdapters {
			for _, marker := range adapter.Markers {
				if strings.Contains(text, marker) {
					tasks[adapter.Task.Name] = true
					matchedAdapter = true
				}
			}
		}
		if matchedAdapter {
			return
		}
		lower := strings.ToLower(text)
		for _, indicator := range hostExecIndicators {
			if strings.Contains(lower, indicator) {
				if recommendedTier < ExecutionTierHostUnsandboxed {
					recommendedTier = ExecutionTierHostUnsandboxed
				}
				return
			}
		}
		for _, indicator := range networkExecIndicators {
			if strings.Contains(lower, indicator) {
				if recommendedTier < ExecutionTierSandboxNetwork {
					recommendedTier = ExecutionTierSandboxNetwork
				}
				return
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
		adapterBindings := make(map[string]bool)
		syntax.Inspect(script, func(node syntax.Node) bool {
			if decl, ok := node.(*syntax.Declarator); ok {
				if id, ok := decl.Target.(*syntax.Ident); ok {
					if sl, ok := decl.Init.(*syntax.StringLit); ok {
						if _, _, matched := legacyadapters.Match(sl.Value); matched {
							adapterBindings[id.Name] = true
						}
					}
				}
			}
			return true
		})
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
			case *syntax.Property:
				if !node.Computed {
					key := ""
					switch k := node.Key.(type) {
					case *syntax.Ident:
						key = k.Name
					case *syntax.StringLit:
						key = k.Value
					}
					if key == "command" && !isStaticAdapterCommandExpr(node.Value, adapterBindings) {
						hasNonAdapterExec = true
					}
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
		if (len(names) == 0 || hasNonAdapterExec) && recommendedTier == ExecutionTierUnspecified {
			recommendedTier = ExecutionTierSandboxOffline
		}
		return names, recommendedTier
	}
	return names, ExecutionTierUnspecified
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
	if len(params) != 2 || strings.TrimSpace(command) == "" {
		return nil, rpc.MakeError(rpc.PermissionDenied, fmt.Errorf("%w: legacy command is required", legacyadapters.ErrUnsupportedLegacyScript).Error(), nil)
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

	adapter, operation, known := legacyadapters.Match(command)
	var targetTask pluginjob.TaskKey
	if known {
		targetTask = adapter.Task
	} else {
		if len(command) > pluginjob.MaxExecCommandBytes || strings.ContainsRune(command, '\x00') {
			return nil, rpc.MakeError(rpc.InvalidParams, "legacy command exceeds bounds or contains invalid characters", nil)
		}
		review, revErr := readPackage(digest)
		if revErr != nil || review.ApprovedExecutionTier == ExecutionTierUnspecified {
			return nil, rpc.MakeError(rpc.PermissionDenied, fmt.Errorf("%w: legacy command has no approved execution tier", legacyadapters.ErrUnsupportedLegacyScript).Error(), nil)
		}
		key, ok := executionTierGenericTask(review.ApprovedExecutionTier)
		if !ok {
			return nil, rpc.MakeError(rpc.PermissionDenied, "legacy command execution tier is invalid", nil)
		}
		targetTask = key
		var escaped []byte
		escaped, err = marshalGenericExecParams(review.ApprovedExecutionTier, command)
		if err != nil {
			return nil, rpc.MakeError(rpc.InvalidParams, err.Error(), nil)
		}
		operation = legacyTaskInput{Parameters: escaped, Action: legacyStart}
	}
	if !slices.ContainsFunc(PluginJobTasks(inst.info.Short, digest), func(approved pluginjob.Task) bool { return approved.Key() == targetTask }) {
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
	if operation.Action != legacyStart {
		if len(denied) != 0 {
			return nil, rpc.MakeError(rpc.PermissionDenied, "Agent is outside the plugin target selection", nil)
		}
		id, err = PluginJobs.legacyRun(inst, digest, targetTask, operation, allowed)
	} else {
		task, _ := pluginjob.ByKey(targetTask)
		id, err = PluginJobs.submitLegacy(inst.ctx, inst.info.Short, digest, inst.generation, task, operation.Parameters, allowed, denied, operation.RunID)
	}
	if err != nil {
		return nil, rpc.MakeError(rpc.Unavailable, err.Error(), nil)
	}
	return map[string]any{"task_id": id}, nil
}

func marshalGenericExecParams(tier uint32, command string) ([]byte, error) {
	switch tier {
	case ExecutionTierSandboxOffline:
		return json.Marshal(map[string]any{
			"command":        command,
			"timeoutSeconds": 30,
			"networkMode":    "SANDBOX_NETWORK_MODE_NONE",
		})
	case ExecutionTierSandboxNetwork:
		return json.Marshal(map[string]any{
			"command":        command,
			"timeoutSeconds": 60,
			"networkMode":    "SANDBOX_NETWORK_MODE_EGRESS",
		})
	case ExecutionTierHostUnsandboxed:
		return json.Marshal(map[string]any{
			"command":        command,
			"timeoutSeconds": 60,
		})
	default:
		return nil, errors.New("unsupported execution tier")
	}
}

func (q *PluginJobQueue) legacyRun(inst *Instance, digest string, key pluginjob.TaskKey, operation legacyTaskInput, nodes []string) (string, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	now := time.Now()
	q.prunePendingLocked(now)
	for id, batch := range q.batches {
		if batch.legacyRun != operation.RunID || batch.pluginID != inst.info.Short ||
			batch.generation != inst.generation || batch.digest != digest || batch.task.Key() != key ||
			now.Sub(batch.created) >= pluginJobRetention {
			continue
		}
		for _, node := range nodes {
			if _, rejected := batch.rejected[node]; batch.jobs[node] == nil && !rejected {
				return "", errors.New("Agent is outside the plugin run")
			}
		}
		if operation.Action == legacyCancel {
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
	var execProject func(proto.Message) (int32, string, bool)
	for _, adapter := range legacyTaskAdapters {
		if adapter.Task == batch.task.Key() {
			project = adapter.Project
			detailed = detailed || adapter.Detailed
			break
		}
	}
	if project == nil {
		switch batch.task.Name {
		case "sandbox.exec", "sandbox.execNet":
			execProject = projectSandboxExecResult
		case "host.exec":
			execProject = projectHostExecResult
		default:
			q.mu.Unlock()
			return nil, errors.New("plugin task not found")
		}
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
				if project != nil {
					if result, ok := project(value); ok {
						row["status"] = "completed"
						row["result"] = result
						if detailed {
							row["exit_code"] = 0
							delete(row, "error")
						}
					}
				} else if exitCode, result, ok := execProject(value); ok {
					if exitCode != 0 && batch.task.Name == "sandbox.exec" && isOfflineNetworkError(result) {
						result += "\n[Komari Sandbox] This plugin is running in Tier 0 (offline sandbox). To allow outbound HTTP/HTTPS, upgrade its Execution Tier to Tier 1 in Admin -> Plugins -> Package Approvals."
					}
					row["result"] = result
					if exitCode == 0 {
						row["status"] = "completed"
						if detailed {
							row["exit_code"] = 0
							delete(row, "error")
						}
					} else {
						row["status"] = "failed"
						if detailed {
							row["exit_code"] = exitCode
							row["error"] = result
						}
					}
				}
			}
		}
		rows = append(rows, row)
	}
	return rows, nil
}

func isOfflineNetworkError(output string) bool {
	lower := strings.ToLower(output)
	for _, needle := range []string{
		"network is unreachable",
		"could not resolve host",
		"temporary failure in name resolution",
		"name or service not known",
		"failed to connect",
		"connection refused",
	} {
		if strings.Contains(lower, needle) {
			return true
		}
	}
	return false
}

func combineExecStreams(stdout, stderr string) string {
	if stderr == "" {
		return stdout
	}
	if stdout == "" {
		return stderr
	}
	if strings.HasSuffix(stdout, "\n") {
		return stdout + stderr
	}
	return stdout + "\n" + stderr
}

func projectSandboxExecResult(value proto.Message) (int32, string, bool) {
	res, ok := value.(*pluginjobv1.SandboxExecResult)
	if !ok || res == nil {
		return 1, "", false
	}
	return res.ExitCode, combineExecStreams(res.Stdout, res.Stderr), true
}

func projectHostExecResult(value proto.Message) (int32, string, bool) {
	res, ok := value.(*pluginjobv1.HostExecResult)
	if !ok || res == nil {
		return 1, "", false
	}
	return res.ExitCode, combineExecStreams(res.Stdout, res.Stderr), true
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
