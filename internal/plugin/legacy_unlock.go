package plugin

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/database/clients"
	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"github.com/r11234567/komari-proto/pluginjob"
)

const legacyUnlockShort = "unlock-test"
const legacyUnlockZIP = "56b225062068118f33ac7ba711e8298b2ef7ef2227706b68678baa5bbcc54c24"
const legacyUnlockEntry = "5b31e1038d0b710da39d6151695d9c4b6e29f82995dd7f336a9daed0ac47fc55"
const legacyUnlockPath = "/api/plugin/unlock-test"
const legacyUnlockPage = "pages/matrix.html"
const legacyUnlockPageDigest = "297bed82feefd473ad9b642c00f70419293141200920eb1b73f689875f56d277"
const legacyUnlockPublicPage = "matrix.html"
const legacyUnlockTask = pluginjobv1.PluginTask_PLUGIN_TASK_MEDIA_UNLOCK_PROBE

var legacyUnlockModules = map[string]string{
	"lib/probe.js":  "2ec1b1e3f7f0fb3f5f1b787cc4da94093b973e36f0227efcaa1c2bdbbbf39b35",
	"lib/parser.js": "03a14e846d75d6314917a9e9fed114e811e94e497e38047796389599d00f03fc",
}

func legacyUnlockEntrySource(source string) (string, error) {
	for _, edit := range [][2]string{
		{"  // 1. 挂载前端静态资源目录", "  // 2. 读路径接口"},
		{"  // 3. 诊断与透明度调试接口", "  // 4. 写路径接口"},
	} {
		var err error
		source, err = replaceLegacyUnlockSection(source, edit[0], edit[1], "")
		if err != nil {
			return "", err
		}
	}
	source, err := replaceLegacyUnlockSection(source, "  // 5. 注册插件 RPC", "  // Load configuration", "")
	return strings.Replace(source, "plugin loaded with /snapshot and /debug endpoints", "plugin loaded with sandboxed probes", 1), err
}

func (inst *Instance) legacyUnlockLoader(path string) ([]byte, error) {
	name, data, err := inst.readAuditedModule(path, legacyUnlockModules)
	if err != nil || name != "lib/probe.js" {
		return data, err
	}
	source, err := legacyUnlockProbeSource(string(data))
	return []byte(source), err
}

func replaceLegacyUnlockSection(source, start, end, replacement string) (string, error) {
	before, remainder, found := strings.Cut(source, start)
	if !found {
		return "", errors.New("unlock compatibility source marker is missing")
	}
	_, after, found := strings.Cut(remainder, end)
	if !found {
		return "", errors.New("unlock compatibility source marker is missing")
	}
	return before + replacement + end + after, nil
}

func legacyUnlockProbeSource(source string) (string, error) {
	for _, edit := range []struct{ start, end, replacement string }{
		{"// 构造在目标 VPS", "function createProbeManager", ""},
		{"  // 核心功能：主动探测 Agent", "  async function refreshClientMetadata", ""},
		{"    let webSshStatus", "    if (!isCurrent(task)) return;", `    const isWebSshDisabled = false;
    const error = exitCode !== 0 || !parsed.services.length ? (result.error || "Probe returned no service results") : null;

`},
		{"        if (task.runId && task.phase", "      } else {\n        pollTaskUntilDone", `        finishTask(task, pollError || "Timed out waiting for Agent plugin job results");
`},
		{"      if (!current.runId)", "      return { triggered: false, cancelled: true, message: \"Cancellation requested", `      if (!current.cancelRequested) {
        await server.call("compat:unlockCancel", { task_id: current.taskId });
        current.cancelRequested = true;
        saveSnapshotToDisk(snap);
      }
`},
		{"    const runId = Date.now()", "      const taskId = execResp", `    try {
      const execResp = await server.call("compat:unlockStart", {
        clients: resolved.uuids,
        groups: normalizedCfg.regions.map(Number),
        ipMode: Number(normalizedCfg.ipMode)
      });
`},
		{"      const task = snap.activeTask;", "\n    }\n\n    const sigChanged", `      return normalizedCfg;`},
	} {
		var err error
		source, err = replaceLegacyUnlockSection(source, edit.start, edit.end, edit.replacement)
		if err != nil {
			return "", err
		}
	}
	return strings.NewReplacer(
		`server.call("admin:listClients")`, `server.call("compat:unlockNodes")`,
		`server.call("common:getNodesLatestStatus")`, `server.call("compat:unlockReadyNodes")`,
		`server.call("admin:getTaskById", { task_id: task.recoveryTaskId || task.taskId })`, `server.call("compat:unlockResult", { task_id: task.taskId })`,
		`        runId: runId,`, "",
		"    buildRemoteCommand: buildRemoteCommand,\n", "",
		"  buildRecoveryCommand: buildRecoveryCommand,\n", "",
		"    checkNodeWebSsh: checkNodeWebSsh,\n", "",
		"  buildRemoteCommand: buildRemoteCommand,\n", "",
		`admin:exec`, `mediaUnlock.probe`,
		`      error: error, rawOutput: rawText`, `      error: error`,
		`          memorySnapshot.telemetry = memorySnapshot.telemetry || {};`, `          memorySnapshot.telemetry = memorySnapshot.telemetry || {};
          if (memorySnapshot.activeTask) {
            memorySnapshot.lastTask = Object.assign({}, memorySnapshot.activeTask, {finishedAt: new Date().toISOString()});
            memorySnapshot.activeTask = null;
            memorySnapshot.telemetry.lastError = "Previous probe ended when the plugin was reloaded";
          }`,
		`      " -show-active=false 2>/dev/null";`, `      " (sandboxed)";`,
		`"unlock-test -region 0,11 -conc 30 -show-active=false 2>/dev/null"`, `"mediaUnlock.probe -region 0,11 (sandboxed)"`,
		`"unlock-test -region " + normalizedCfg.regionArg`, `"mediaUnlock.probe -region " + normalizedCfg.regionArg`,
		`      if (!nodeData) continue;`, `      if (!nodeData || !currentMeta) continue;`,
		`      filteredNodes[uuid] = isAdmin ? nodeData : Object.assign({}, nodeData, {`, `      filteredNodes[uuid] = Object.assign({}, nodeData, {`,
		`error: nodeData.error ? "Last probe failed; administrator diagnostics required" : null`, `error: isAdmin ? nodeData.error : (nodeData.error ? "Last probe failed; administrator diagnostics required" : null)`,
		`      if (!task || isAdmin) return taskForDisplay(task);`, `      if (!task) return null;`,
		`return meta && !meta.hidden;`, `return meta && (isAdmin || !meta.hidden);`,
		`return { startedAt: task.startedAt, finishedAt: task.finishedAt,`, `return { taskId: isAdmin ? task.taskId : undefined,
        error: isAdmin ? task.error : undefined, startedAt: task.startedAt, finishedAt: task.finishedAt,`,
		`let concurrency = cfg.concurrency === undefined || cfg.concurrency === "" ? 30 : Number(cfg.concurrency);
  if (isNaN(concurrency) || concurrency < 0) concurrency = 30;
  concurrency = Math.floor(Math.min(concurrency, 200));`, `const concurrency = 12;`,
	).Replace(source), nil
}

// ServeLegacyUnlockRead serves the same guest projection on both listeners,
// including when a panel administrator views the public page in combined mode.
func ServeLegacyUnlockRead(c *gin.Context) bool {
	if c.Param("short") != legacyUnlockShort || c.Request.Method != http.MethodGet {
		return false
	}
	path := c.Param("filepath")
	if path != "/snapshot" && path != "/"+legacyUnlockPublicPage {
		return false
	}
	inst, _ := legacyAdminPage(legacyUnlockShort, legacyUnlockPage)
	if inst == nil {
		c.Status(http.StatusNotFound)
		return true
	}
	recorder := httptest.NewRecorder()
	guest, _ := gin.CreateTestContext(recorder)
	guest.Request = httptest.NewRequestWithContext(c.Request.Context(), http.MethodGet, legacyUnlockPath+"/snapshot", nil)
	global.routeHandler(legacyUnlockShort, "GET "+legacyUnlockPath+"/snapshot", func(current *Instance) bool {
		return current == inst
	})(guest)
	data := recorder.Body.Bytes()
	if recorder.Code != http.StatusOK || len(data) > 4<<20 || !json.Valid(data) {
		c.Status(http.StatusServiceUnavailable)
		return true
	}
	c.Header("X-Content-Type-Options", "nosniff")
	c.Header("Cache-Control", "no-store")
	if path == "/snapshot" {
		c.Data(http.StatusOK, "application/json; charset=utf-8", data)
		return true
	}
	file, err := OpenAdminPageFile(legacyUnlockShort, legacyUnlockPage)
	if err != nil {
		c.Status(http.StatusNotFound)
		return true
	}
	defer file.Close()
	document, err := io.ReadAll(io.LimitReader(file, 128<<10))
	if err != nil || scriptSHA256(document) != legacyUnlockPageDigest {
		c.Status(http.StatusNotFound)
		return true
	}
	encoded, _ := json.Marshal(string(data))
	source, err := replaceLegacyUnlockSection(string(document), "        const response = await fetch(\"/api/plugin/unlock-test/snapshot\"", "        if (!payload", "        const payload = JSON.parse("+string(encoded)+");\n")
	if err == nil {
		source, err = replaceLegacyUnlockSection(source, "    async function triggerProbeForVisibleNodes()", "    function renderMatrix()", "")
	}
	if err == nil {
		source, err = replaceLegacyUnlockSection(source, "    document.getElementById(\"probeVisibleBtn\").addEventListener", "  </script>", "    loadLiveSnapshot();\n")
	}
	if err != nil {
		c.Status(http.StatusNotFound)
		return true
	}
	source = strings.Replace(source, "</head>", "<style>.probe-action-box{display:none}</style></head>", 1)
	c.Header("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; sandbox allow-scripts; frame-ancestors 'self'")
	c.Data(http.StatusOK, "text/html; charset=utf-8", []byte(source))
	return true
}

func legacyUnlockCall(inst *Instance, method string, raw any) (any, error) {
	digest, selected, _, err := PluginJobTargets(inst.info.Short)
	if err != nil {
		return nil, err
	}
	task, _ := pluginjob.ByID(legacyUnlockTask)
	switch method {
	case "compat:unlockNodes":
		if raw != nil {
			return nil, errors.New("node inventory expects no parameters")
		}
		nodes, err := clients.GetClientBasicInfoByUUIDs(selected)
		if err != nil {
			return nil, errors.New("selected node inventory unavailable")
		}
		rows := make([]map[string]any, 0, len(nodes))
		for _, node := range nodes {
			rows = append(rows, map[string]any{"uuid": node.UUID, "name": node.Name, "group": node.Group, "region": node.Region, "hidden": node.Hidden})
		}
		return rows, nil
	case "compat:unlockReadyNodes":
		if raw != nil {
			return nil, errors.New("node status expects no parameters")
		}
		ready := make(map[string]map[string]bool, len(selected))
		for _, node := range selected {
			availability, approved := PluginJobs.Status(node, inst.info.Short, digest, task.ID)
			if approved && availability == pluginjobv1.Availability_AVAILABILITY_READY {
				ready[node] = map[string]bool{"online": true}
			}
		}
		return ready, nil
	case "compat:unlockStart":
		return legacyUnlockSubmit(inst, digest, selected, task, raw)
	}
	params, _ := raw.(map[string]any)
	taskID, _ := params["task_id"].(string)
	if len(params) != 1 || len(taskID) != 36 {
		return nil, errors.New("invalid media unlock task identifier")
	}
	if method == "compat:unlockCancel" {
		return nil, PluginJobs.cancelLegacyUnlock(inst, digest, taskID)
	}
	value, err := PluginJobs.legacySnapshotResults(inst, digest, taskID, task.ID, legacyUnlockResultText)
	if err != nil {
		return nil, err
	}
	results := value.([]any)
	for _, value := range results {
		row := value.(map[string]any)
		row["finished_at"] = time.Now().UTC().Format(time.RFC3339)
		row["exit_code"] = 0
		if row["status"] != "completed" {
			row["exit_code"] = 1
			row["error"] = "Agent plugin job failed or was unavailable"
		}
	}
	return map[string]any{"results": results}, nil
}

func legacyUnlockSubmit(inst *Instance, digest string, selected []string, task pluginjob.Task, raw any) (any, error) {
	var input struct {
		Clients []string `json:"clients"`
		Groups  []uint32 `json:"groups"`
		IPMode  uint32   `json:"ipMode"`
	}
	encoded, err := json.Marshal(raw)
	if err != nil || len(encoded) > 8<<10 {
		return nil, errors.New("invalid media unlock request")
	}
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		return nil, errors.New("invalid media unlock request")
	}
	requested, ok := legacyCPURequestedTargets(input.Clients)
	if !ok || len(requested) > MaxPluginJobTargets {
		return nil, errors.New("invalid media unlock target selection")
	}
	for _, id := range requested {
		if !slices.Contains(selected, id) {
			return nil, errors.New("media unlock target is not selected")
		}
	}
	params, err := json.Marshal(map[string]any{"groups": input.Groups, "ipMode": input.IPMode})
	if err != nil {
		return nil, err
	}
	id, err := PluginJobs.submit(inst.ctx, inst.info.Short, digest, inst.generation, task, params, requested, nil)
	if err != nil {
		return nil, err
	}
	return map[string]string{"task_id": id}, nil
}

func (q *PluginJobQueue) cancelLegacyUnlock(inst *Instance, digest, id string) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	batch := q.batches[id]
	if batch == nil || batch.pluginID != inst.info.Short || batch.digest != digest || batch.generation != inst.generation ||
		batch.task.ID != legacyUnlockTask || time.Since(batch.created) >= pluginJobRetention {
		return errors.New("plugin task not found")
	}
	for _, job := range batch.jobs {
		job.cancel()
	}
	return nil
}

// Rebuild the legacy parser's input from the typed result. Agent stdout,
// provider diagnostics and node network identifiers are not part of the contract.
func legacyUnlockResultText(report *pluginjobv1.ReportPluginJobRequest) (string, error) {
	result := report.GetMediaUnlockProbe()
	if result == nil || len(result.Services) == 0 {
		return "", errors.New("media unlock probe returned no service results")
	}
	status := [...]string{"", "YES", "NO", "Restricted", "Banned", "ERR"}
	var out strings.Builder
	services := slices.Clone(result.Services)
	slices.SortStableFunc(services, func(a, b *pluginjobv1.MediaUnlockServiceResult) int {
		if a.Group != b.Group {
			return int(a.Group) - int(b.Group)
		}
		if a.IpFamily != b.IpFamily {
			return int(a.IpFamily) - int(b.IpFamily)
		}
		return strings.Compare(a.Subgroup, b.Subgroup)
	})
	var last *pluginjobv1.MediaUnlockServiceResult
	for _, service := range services {
		if last == nil || service.Group != last.Group || service.IpFamily != last.IpFamily {
			fmt.Fprintf(&out, "[ %s (IPv%d) ]\n", pluginjob.MediaUnlockGroupName(service.Group), service.IpFamily)
			last = nil
		}
		if service.Subgroup != "" && (last == nil || service.Subgroup != last.Subgroup) {
			fmt.Fprintf(&out, "[ %s ]\n", service.Subgroup)
		}
		fmt.Fprintf(&out, "%s  %s", service.Service, status[service.Status])
		if service.Region != "" {
			fmt.Fprintf(&out, " (Region: %s)", service.Region)
		}
		out.WriteByte('\n')
		last = service
	}
	return out.String(), nil
}
