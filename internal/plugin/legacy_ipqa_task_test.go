package plugin

import (
	"archive/zip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/internal/plugin/legacyadapters"
	"github.com/komari-monitor/komari/pkg/jsruntime"
	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"github.com/r11234567/komari-proto/pluginjob"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestOriginalV1IPQAUsesTypedArchiveOperations(t *testing.T) {
	directory := os.Getenv("KOMARI_TEST_MARKET_DIR")
	if directory == "" {
		t.Skip("set KOMARI_TEST_MARKET_DIR to the audited market release fixtures")
	}
	withTempDataDir(t)
	Init(gin.New())
	path := filepath.Join(directory, "ipqa-alert-report.zip")
	staged, err := InstallOrStageZip(path, "market fixture", "", "", "test")
	require.NoError(t, err)
	require.NoError(t, DecidePackage(staged.Short, staged.Digest, "", "activate", "test", func(PackageReview) error { return nil }))
	t.Cleanup(func() { require.NoError(t, SetEnabled(staged.Short, false, false)) })
	inst := global.instanceFor(staged.Short)
	task, ok := pluginjob.ByKey(legacyadapters.IPQAAdapter.Task)
	require.True(t, ok)
	tasks := PluginJobTasks(staged.Short, staged.Digest)
	require.Len(t, tasks, 1)
	require.Equal(t, task.Key(), tasks[0].Key())

	archive, err := zip.OpenReader(path)
	require.NoError(t, err)
	defer archive.Close()
	entry, err := archive.Open(defaultEntry)
	require.NoError(t, err)
	source, err := io.ReadAll(entry)
	require.NoError(t, err)
	require.NoError(t, entry.Close())
	installed, err := os.ReadFile(filepath.Join(inst.dir, defaultEntry))
	require.NoError(t, err)
	require.Equal(t, source, installed)
	output := filepath.Join(t.TempDir(), "commands.json")
	runtime, err := jsruntime.New(string(source)+`
		function buildFixture(path) {
			init_archive_fetch();
			require("fs").writeFileSync(path, JSON.stringify([
				buildIpqaReadCommand(1800000000, 1800000100), buildManifestCommand(),
				buildBatchFetchCommand([{ipVersion:"v4",filename:"2027-01-15_080000.json"}])
			]));
		}
		function checkFixture(alerts, manifest, batch) {
			return alerts.startsWith("__IPQA_STATUS__|OK") &&
				parseManifestOutput(manifest)[0].filename === "2027-01-15_080000.json" &&
				parseBatchFetchOutput(batch)[0].rawJson.healthy === true;
		}
	`, jsruntime.Options{NodeJS: true, BaseDir: inst.dir, StorageDir: filepath.Dir(output)})
	require.NoError(t, err)
	defer runtime.Close()
	require.NoError(t, runtime.CallVoid("buildFixture", output))
	raw, err := os.ReadFile(output)
	require.NoError(t, err)
	var commands []string
	require.NoError(t, json.Unmarshal(raw, &commands))
	require.Len(t, commands, 3)
	previous := PluginJobs
	PluginJobs = newPluginJobQueue()
	t.Cleanup(func() { PluginJobs = previous })
	grant := &pluginjobv1.PluginGrant{PluginId: staged.Short, PackageSha256: staged.Digest, GrantId: strings.Repeat("2", 32), TaskRef: task.Key().Ref()}
	attach := func(challenge byte) *PluginJobAgent {
		t.Helper()
		agent, err := PluginJobs.Attach(&pluginjobv1.LeasePluginJobsRequest{
			AgentId: "export-node", StreamChallenge: []byte(strings.Repeat(string(challenge), 32)), Availability: pluginjobv1.Availability_AVAILABILITY_READY,
			Versioned: &pluginjobv1.VersionedTaskCapabilities{SupportedTasks: []*pluginjobv1.TaskRef{task.Key().Ref()}, Grants: []*pluginjobv1.PluginGrant{grant}},
		})
		require.NoError(t, err)
		return agent
	}
	file := &pluginjobv1.IpqaArchiveKey{Name: "2027-01-15_080000.json", IpFamily: 4}
	const sampleJSON = `{"healthy":true}`
	listEntry := &pluginjobv1.IpqaArchiveEntry{Key: file, Size: uint32(len(sampleJSON)), ModifiedEpoch: 1800000000}
	readEntry := &pluginjobv1.IpqaArchiveEntry{Key: file, Size: uint32(len(sampleJSON)), ModifiedEpoch: 1800000000, Json: sampleJSON}
	results := []*pluginjobv1.IpqaArchiveResult{
		{ObservedAt: timestamppb.Now(), Operation: &pluginjobv1.IpqaArchiveResult_Alerts{Alerts: &pluginjobv1.IpqaAlertResults{LogPresent: true}}},
		{ObservedAt: timestamppb.Now(), Operation: &pluginjobv1.IpqaArchiveResult_List{List: &pluginjobv1.IpqaArchiveEntries{Entries: []*pluginjobv1.IpqaArchiveEntry{listEntry}}}},
		{ObservedAt: timestamppb.Now(), Operation: &pluginjobv1.IpqaArchiveResult_Read{Read: &pluginjobv1.IpqaArchiveEntries{Entries: []*pluginjobv1.IpqaArchiveEntry{readEntry}}}},
	}
	outputs := make([]any, len(commands))
	for i, command := range commands {
		agent := attach(byte('A' + i))
		if i == 0 {
			require.NoError(t, SetPluginJobTargets(staged.Short, staged.Digest, []string{"export-node"}, 0, func() error { return nil }))
		}
		created, failure := global.callPluginHost(inst.ctx, inst, "admin:exec", map[string]any{"command": command, "clients": []string{"export-node"}})
		require.Nil(t, failure)
		require.Len(t, agent.Jobs, 1)
		lease := (<-agent.Jobs).Lease
		require.Nil(t, lease.Parameters)
		require.True(t, task.ResultMatches(lease, results[i]))
		report := &pluginjobv1.ReportPluginJobRequest{
			AgentId: lease.AgentId, StreamChallenge: lease.StreamChallenge, LeaseId: lease.LeaseId, JobId: lease.JobId,
			Outcome: pluginjobv1.JobOutcome_JOB_OUTCOME_SUCCEEDED,
		}
		require.True(t, task.SetWireResult(report, results[i], true))
		require.NoError(t, PluginJobs.Report(report))
		rows, failure := global.callPluginHost(inst.ctx, inst, "admin:getTaskResultsByTaskId", created)
		require.Nil(t, failure)
		result := rows.([]any)[0].(map[string]any)
		require.Equal(t, 0, result["exit_code"])
		outputs[i] = result["result"]
		PluginJobs.Detach(agent)
	}
	require.NoError(t, runtime.Call("checkFixture", outputs...))
	invalid := strings.ReplaceAll(commands[2], file.Name, "../outside.json")
	_, failure := global.callPluginHost(inst.ctx, inst, "admin:exec", map[string]any{"command": invalid, "clients": []string{"export-node"}})
	require.NotNil(t, failure)
}
