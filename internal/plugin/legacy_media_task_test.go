package plugin

import (
	"archive/zip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/internal/plugin/legacyadapters"
	"github.com/komari-monitor/komari/pkg/jsruntime"
	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"github.com/r11234567/komari-proto/pluginjob"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestLegacyDetailedTaskKeepsTheTypedFailureCode(t *testing.T) {
	result := legacyTaskRow("node", pluginjobv1.JobOutcome_JOB_OUTCOME_DENIED,
		pluginjobv1.JobError_JOB_ERROR_LOCAL_APPROVAL_REQUIRED, time.Now(), true)
	require.Equal(t, 1, result["exit_code"])
	require.Equal(t, "LOCAL_APPROVAL_REQUIRED", result["error_code"])
	require.Equal(t, "Plugin probe denied (LOCAL_APPROVAL_REQUIRED)", result["error"])
	require.Equal(t, result["error"], result["result"])
	require.Equal(t, "", pluginJobErrorCode(pluginjobv1.JobError(999)))
}

func TestOriginalV1MediaProbeUsesSignedTaskQueue(t *testing.T) {
	directory := os.Getenv("KOMARI_TEST_MARKET_DIR")
	if directory == "" {
		t.Skip("set KOMARI_TEST_MARKET_DIR to the audited market release fixtures")
	}
	withTempDataDir(t)
	Init(gin.New())
	previous := PluginJobs
	PluginJobs = newPluginJobQueue()
	t.Cleanup(func() { PluginJobs = previous })

	path := filepath.Join(directory, "unlock-test.zip")
	staged, err := InstallOrStageZip(path, "market fixture", "", "", "test")
	require.NoError(t, err)
	require.NoError(t, DecidePackage(staged.Short, staged.Digest, "", "activate", "test", func(PackageReview) error { return nil }))
	inst := global.instanceFor(staged.Short)
	task, ok := pluginjob.ByKey(legacyadapters.MediaAdapter.Task)
	require.True(t, ok)
	tasks := PluginJobTasks(staged.Short, staged.Digest)
	require.Len(t, tasks, 1)
	require.Equal(t, task.Key(), tasks[0].Key())

	zipFile, err := zip.OpenReader(path)
	require.NoError(t, err)
	defer zipFile.Close()
	for _, name := range []string{defaultEntry, "lib/probe.js", "lib/parser.js"} {
		file, err := zipFile.Open(name)
		require.NoError(t, err)
		source, err := io.ReadAll(file)
		require.NoError(t, err)
		require.NoError(t, file.Close())
		installed, err := os.ReadFile(filepath.Join(inst.dir, name))
		require.NoError(t, err)
		require.Equal(t, source, installed)
	}
	output := filepath.Join(t.TempDir(), "command.json")
	runtime, err := jsruntime.New(`
		const probe = require("./lib/probe.js");
		const parser = require("./lib/parser.js");
		function build(path) {
			const config = probe.normalizeConfig({ip_mode:"4"});
			require("fs").writeFileSync(path, JSON.stringify([
				probe.buildRemoteCommand(config, "fixture-run"),
				probe.buildRecoveryCommand("fixture-run"),
				probe.buildRemoteCommand(config, "fixture-cancel")
			]));
		}
		function check(output) {
			const result = parser.parseUnlockTestOutput(output);
			if (result.services.length !== 1 || !result.services[0].unlocked) throw new Error("unexpected media projection");
			return true;
		}
	`, jsruntime.Options{NodeJS: true, BaseDir: inst.dir, StorageDir: filepath.Dir(output)})
	require.NoError(t, err)
	defer runtime.Close()
	require.NoError(t, runtime.CallVoid("build", output))
	raw, err := os.ReadFile(output)
	require.NoError(t, err)
	var commands []string
	require.NoError(t, json.Unmarshal(raw, &commands))
	require.Len(t, commands, 3)

	call := func(method string, params map[string]any) any {
		t.Helper()
		result, failure := global.callPluginHost(inst.ctx, inst, method, params)
		require.Nil(t, failure)
		return result
	}
	submit := func(command string, nodes ...string) map[string]any {
		t.Helper()
		return call("admin:exec", map[string]any{"command": command, "clients": nodes}).(map[string]any)
	}
	for _, command := range []string{commands[0] + "\necho unrelated", strings.Replace(commands[0], "-region 0,11", "-region 0,0", 1)} {
		_, failure := global.callPluginHost(inst.ctx, inst, "admin:exec", map[string]any{"command": command, "clients": []string{"approved"}})
		require.NotNil(t, failure)
	}
	grant := &pluginjobv1.PluginGrant{PluginId: staged.Short, PackageSha256: staged.Digest, GrantId: strings.Repeat("1", 32), TaskRef: task.Key().Ref()}
	agent, err := PluginJobs.Attach(&pluginjobv1.LeasePluginJobsRequest{
		AgentId: "approved", StreamChallenge: make([]byte, 32), Availability: pluginjobv1.Availability_AVAILABILITY_READY,
		Versioned: &pluginjobv1.VersionedTaskCapabilities{SupportedTasks: []*pluginjobv1.TaskRef{task.Key().Ref()}, Grants: []*pluginjobv1.PluginGrant{grant}},
	})
	require.NoError(t, err)
	defer PluginJobs.Detach(agent)
	require.NoError(t, SetPluginJobTargets(staged.Short, staged.Digest, []string{"approved"}, 0, func() error { return nil }))
	created := submit(commands[0], "not-selected", "approved")
	require.Len(t, agent.Jobs, 1)
	job := <-agent.Jobs
	value, valid := task.Parameters(job.Lease)
	require.True(t, valid)
	require.Equal(t, []uint32{0, 11}, value.(*pluginjobv1.MediaUnlockProbeRequest).Groups)
	require.Equal(t, uint32(4), value.(*pluginjobv1.MediaUnlockProbeRequest).IpMode)
	report := &pluginjobv1.ReportPluginJobRequest{
		AgentId: job.Lease.AgentId, LeaseId: job.Lease.LeaseId, JobId: job.Lease.JobId, StreamChallenge: job.Lease.StreamChallenge,
		Outcome: pluginjobv1.JobOutcome_JOB_OUTCOME_SUCCEEDED,
	}
	require.True(t, task.SetWireResult(report, &pluginjobv1.MediaUnlockProbeResult{
		ObservedAt: timestamppb.Now(), Services: []*pluginjobv1.MediaUnlockServiceResult{{
			IpFamily: 4, Group: 11, Service: "ChatGPT", Status: pluginjobv1.MediaUnlockStatus_MEDIA_UNLOCK_STATUS_AVAILABLE, Region: "US",
		}},
	}, true))
	require.NoError(t, PluginJobs.Report(report))
	require.Equal(t, created, submit(commands[1], "approved"))
	require.Empty(t, agent.Jobs, "recovery only reads panel results")
	rows := call("admin:getTaskById", created).(map[string]any)["results"].([]any)
	require.Len(t, rows, 2)
	for _, item := range rows {
		row := item.(map[string]any)
		_, err := time.Parse(time.RFC3339Nano, row["finished_at"].(string))
		require.NoError(t, err)
		if row["client"] == "approved" {
			require.Equal(t, 0, row["exit_code"])
			require.NoError(t, runtime.Call("check", row["result"]))
		} else {
			require.Equal(t, 1, row["exit_code"])
		}
	}
	second := submit(commands[2], "approved")
	const cancel = `RUN_DIR="/tmp/km-unlock-fixture-cancel"
[ -d "$RUN_DIR" ] && [ -O "$RUN_DIR" ] && touch "$RUN_DIR/cancel"`
	_, failure := global.callPluginHost(inst.ctx, inst, "admin:exec", map[string]any{"command": cancel, "clients": []string{"not-selected"}})
	require.NotNil(t, failure)
	require.Equal(t, second, submit(cancel, "approved"))
	other := &Instance{info: inst.info, generation: inst.generation + 1}
	_, err = PluginJobs.legacyRun(other, staged.Digest, task.Key(), legacyTaskInput{RunID: "fixture-run", Action: legacyRecover}, []string{"approved"})
	require.Error(t, err)
	require.NoError(t, inst.ctx.Err())
}
