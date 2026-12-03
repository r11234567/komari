package plugin

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/komari-monitor/komari/database/clients"
	"github.com/komari-monitor/komari/pkg/config"
	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"github.com/r11234567/komari-proto/pluginjob"
)

const legacyIPQAZIP = "ec0e652ec59d6f7a9590b6bbf3dbb256ffd62b6b4566c5a59dfbfb332be3015b"
const legacyIPQAEntry = "29bb9639a1a2de334cfa269474b568c22da93f19f12852378f3735cfe6d027b1"

func legacyIPQASource(source string) (string, error) {
	for _, rewrite := range []struct{ start, end, replacement string }{
		{"function buildIpqaReadCommand(", "function sleep(", `function buildIpqaReadCommand(start, end) { return { view: "alerts", start, end }; }`},
		{"function buildManifestCommand(", "function parseManifestOutput(", `function buildManifestCommand() { return { view: "manifest" }; }`},
		{"function buildBatchFetchCommand(", "function parseBatchFetchOutput(", `function buildBatchFetchCommand(targets, snapshotTaskId) {
  return { view: "archives", snapshotTaskId, entries: targets.map(({ ipVersion, filename }) => ({ protocol: ipVersion, filename })) };
}`},
	} {
		before, rest, found := strings.Cut(source, rewrite.start)
		if !found {
			return "", errors.New("IPQA compatibility entry is incomplete")
		}
		_, after, found := strings.Cut(rest, rewrite.end)
		if !found {
			return "", errors.New("IPQA compatibility entry is incomplete")
		}
		source = before + rewrite.replacement + "\n" + rewrite.end + after
	}
	for _, rewrite := range []struct{ old, replacement string }{
		{`const execRes = await server2.call("admin:exec", {` + "\n    command,", `const { snapshotTaskId, ...operation } = command;
  const execRes = snapshotTaskId ? { task_id: snapshotTaskId } : await server2.call("compat:ipqaReadSnapshot", {
    operation,`},
		{`"admin:getTaskResultsByTaskId", {` + "\n        task_id: taskId", `"compat:ipqaReadResult", { task_id: taskId, operation`},
		{`const { results: manifestResults } = await runRemoteTask(`, `const { taskId: snapshotTaskId, results: manifestResults } = await runRemoteTask(`},
		{`buildBatchFetchCommand(batch)`, `buildBatchFetchCommand(batch, snapshotTaskId)`},
	} {
		if strings.Count(source, rewrite.old) != 1 {
			return "", errors.New("IPQA compatibility task boundary is unavailable")
		}
		source = strings.Replace(source, rewrite.old, rewrite.replacement, 1)
	}
	return source, nil
}

type legacyIPQAArchiveID struct {
	Protocol string `json:"protocol"`
	Filename string `json:"filename"`
}

type legacyIPQAOperation struct {
	View    string                `json:"view"`
	Start   int64                 `json:"start"`
	End     int64                 `json:"end"`
	Entries []legacyIPQAArchiveID `json:"entries"`
}

var legacyIPQAFilename = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}_\d{6}\.json$`)

func (id legacyIPQAArchiveID) valid() bool {
	return (id.Protocol == "v4" || id.Protocol == "v6") && legacyIPQAFilename.MatchString(id.Filename)
}

func (op legacyIPQAOperation) valid() bool {
	switch op.View {
	case "alerts":
		return len(op.Entries) == 0 && op.Start > 0 && op.End >= op.Start && op.End-op.Start <= 7*86400
	case "manifest":
		return op.Start == 0 && op.End == 0 && len(op.Entries) == 0
	case "archives":
		if op.Start != 0 || op.End != 0 || len(op.Entries) == 0 || len(op.Entries) > 128 {
			return false
		}
		seen := make(map[legacyIPQAArchiveID]bool, len(op.Entries))
		for _, item := range op.Entries {
			if !item.valid() || seen[item] {
				return false
			}
			seen[item] = true
		}
		return true
	default:
		return false
	}
}

func ipqaCompatibilityCall(inst *Instance, method string, raw any) (any, error) {
	digest, selected, _, err := PluginJobTargets(inst.info.Short)
	if err != nil {
		return nil, err
	}
	switch method {
	case "common:getNodes":
		if raw != nil {
			return nil, errors.New("node inventory expects no parameters")
		}
		nodes, err := clients.GetClientBasicInfoByUUIDs(selected)
		if err != nil {
			return nil, errors.New("selected node inventory unavailable")
		}
		rows := make([]any, 0, len(nodes))
		for _, node := range nodes {
			if !node.Hidden {
				rows = append(rows, map[string]any{"uuid": node.UUID, "name": node.Name, "weight": node.Weight})
			}
		}
		return rows, nil
	case "public:getPublicSettings":
		if raw != nil {
			return nil, errors.New("public settings expects no parameters")
		}
		private, err := config.GetAs[bool](config.PrivateSiteKey, false)
		return map[string]any{"private_site": private}, err
	}
	var input struct {
		Operation legacyIPQAOperation `json:"operation"`
		Clients   []string            `json:"clients"`
		TaskID    string              `json:"task_id"`
	}
	encoded, err := json.Marshal(raw)
	if err != nil || len(encoded) > 32<<10 {
		return nil, errors.New("invalid IPQA task parameters")
	}
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil || !input.Operation.valid() {
		return nil, errors.New("invalid IPQA snapshot operation")
	}
	task, _ := pluginjob.ByID(pluginjobv1.PluginTask_PLUGIN_TASK_IPQA_READ_SNAPSHOT)
	if method == "compat:ipqaReadResult" {
		if len(input.TaskID) != 36 || len(input.Clients) != 0 {
			return nil, errors.New("invalid IPQA task identifier")
		}
		return PluginJobs.legacySnapshotResults(inst, digest, input.TaskID, task.ID, input.Operation.render)
	}
	if input.Operation.View == "archives" {
		return nil, errors.New("IPQA archive batches require an existing snapshot")
	}
	requested, ok := legacyCPURequestedTargets(input.Clients)
	if !ok || len(requested) > MaxPluginJobTargets || input.TaskID != "" {
		return nil, errors.New("invalid IPQA target selection")
	}
	var allowed, denied []string
	for _, id := range requested {
		if slices.Contains(selected, id) {
			allowed = append(allowed, id)
		} else {
			denied = append(denied, id)
		}
	}
	id, err := PluginJobs.submit(inst.ctx, inst.info.Short, digest, inst.generation, task, []byte("{}"), allowed, denied)
	return map[string]any{"task_id": id}, err
}

type legacyIPQASnapshot struct {
	Version int `json:"version"`
	Alerts  []struct {
		Time     time.Time `json:"time"`
		Level    string    `json:"level"`
		Message  string    `json:"message"`
		Protocol string    `json:"protocol"`
	} `json:"alerts"`
	Archives []struct {
		legacyIPQAArchiveID
		ModifiedAt time.Time       `json:"modifiedAt"`
		Report     json.RawMessage `json:"report"`
	} `json:"archives"`
}

func (op legacyIPQAOperation) render(report *pluginjobv1.ReportPluginJobRequest) (string, error) {
	result := report.GetIpqaReadSnapshot()
	if result == nil {
		return "", errors.New("missing IPQA snapshot")
	}
	var snapshot legacyIPQASnapshot
	if err := json.Unmarshal([]byte(result.SnapshotJson), &snapshot); err != nil || snapshot.Version != 1 {
		return "", errors.New("unsupported IPQA snapshot format")
	}
	var out strings.Builder
	if op.View == "alerts" {
		out.WriteString("__IPQA_STATUS__|OK\n")
		for _, alert := range snapshot.Alerts {
			if alert.Time.Unix() < op.Start || alert.Time.Unix() > op.End || alert.Message == "" || strings.ContainsAny(alert.Message, "\r\n|") ||
				(alert.Protocol != "v4" && alert.Protocol != "v6") || !slices.Contains([]string{"INFO", "WARNING", "CRITICAL"}, alert.Level) {
				continue
			}
			beijing := time.FixedZone("UTC+8", 8*60*60)
			fmt.Fprintf(&out, "%s|%s|%s|%s\n", alert.Time.In(beijing).Format("2006-01-02 15:04:05"), alert.Level, alert.Message, alert.Protocol)
		}
		return out.String(), nil
	}
	if op.View == "manifest" {
		out.WriteString("__IPQA_MANIFEST_BEGIN__\n")
	}
	seen := make(map[legacyIPQAArchiveID]bool, len(snapshot.Archives))
	for _, item := range snapshot.Archives {
		data := bytes.TrimSpace(item.Report)
		if !item.valid() || len(data) == 0 || data[0] != '{' || item.ModifiedAt.IsZero() || seen[item.legacyIPQAArchiveID] {
			continue
		}
		seen[item.legacyIPQAArchiveID] = true
		if op.View == "manifest" {
			fmt.Fprintf(&out, "__IPQA_ENTRY__|%s|%s|%d|%d\n", item.Protocol, item.Filename, len(data), item.ModifiedAt.Unix())
		} else if slices.Contains(op.Entries, item.legacyIPQAArchiveID) {
			fmt.Fprintf(&out, "__IPQA_FILE_BEGIN__|%s|%s\n%s\n__IPQA_FILE_END__\n", item.Protocol, item.Filename, base64.StdEncoding.EncodeToString(data))
		}
	}
	if op.View == "manifest" {
		out.WriteString("__IPQA_MANIFEST_END__\n")
	}
	return out.String(), nil
}
