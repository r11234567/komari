package plugin

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/utils/messageSender"
	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestPluginJobsRequireSelectionLocalGrantAndActiveRuntime(t *testing.T) {
	withTempDataDir(t)
	Init(gin.New())
	originalQueue := PluginJobs
	PluginJobs = newPluginJobQueue()
	t.Cleanup(func() { PluginJobs = originalQueue })

	archive := writePluginZip(t, map[string]string{
		"komari-plugin.json": `{"name":"Sample","short":"v2-sample","version":"1","apiVersion":2,"agentTasks":["cpuSteal.sample"]}`,
		"script.js": `const {agentJobs} = require('@komari/plugin-sdk');
			let task;
			function load() {}
			function queueSample(node) {
				task = agentJobs.create({type:'cpuSteal.sample', nodeId: node});
				return !!task.id;
			}
			function verifyResult() {
				const result = agentJobs.get(task.id);
				return result.status === 'succeeded' && result.sample.totalTicks === '50' &&
					result.sample.stealTicks === '2' && result.nodeId === 'selected';
			}`,
	})
	staged, err := InstallOrStageZip(archive, "upload", "", "", "test")
	require.NoError(t, err)
	require.NoError(t, DecidePackage(staged.Short, staged.Digest, "", "activate", "test", func(PackageReview) error { return nil }))

	authCalls := 0
	approve := func() error { authCalls++; return nil }
	require.NoError(t, SetPluginJobTargets(staged.Short, staged.Digest, []string{"selected", "missing"}, 0, approve))
	require.Equal(t, 1, authCalls)
	require.ErrorIs(t, SetPluginJobTargets(staged.Short, staged.Digest, []string{"unselected"}, 0, approve), ErrPluginJobTargetConflict)
	inst := global.instanceFor(staged.Short)
	require.NotNil(t, inst)

	attach := func(node, digest string) *PluginJobAgent {
		agent, err := PluginJobs.Attach(&pluginjobv1.LeasePluginJobsRequest{
			AgentId: node, StreamChallenge: make([]byte, 32), Availability: pluginjobv1.Availability_AVAILABILITY_READY,
			Grants: []*pluginjobv1.PluginGrant{{PluginId: staged.Short, PackageSha256: digest,
				Task: pluginjobv1.PluginTask_PLUGIN_TASK_CPU_STEAL_SAMPLE, GrantId: strings.Repeat("1", 32)}},
		})
		require.NoError(t, err)
		t.Cleanup(func() { PluginJobs.Detach(agent) })
		return agent
	}
	allowed := attach("selected", staged.Digest)
	unselected := attach("unselected", staged.Digest)
	missing := attach("missing", strings.Repeat("a", 64))
	require.Error(t, inst.runtime.Call("queueSample", "unselected"))
	require.NoError(t, inst.runtime.Call("queueSample", "missing"))
	require.NoError(t, inst.runtime.Call("queueSample", "selected"))
	require.Empty(t, unselected.Jobs)
	require.Empty(t, missing.Jobs)
	job := <-allowed.Jobs
	require.True(t, PluginJobs.ConfirmDispatch(allowed, job))

	report := &pluginjobv1.ReportPluginJobRequest{AgentId: "selected", StreamChallenge: job.Lease.StreamChallenge,
		JobId: job.Lease.JobId, LeaseId: job.Lease.LeaseId, Outcome: pluginjobv1.JobOutcome_JOB_OUTCOME_SUCCEEDED,
		Result: &pluginjobv1.ReportPluginJobRequest_CpuStealSample{CpuStealSample: &pluginjobv1.CpuStealSampleResult{
			ObservedAt: timestamppb.Now(), TotalTicks: 50, StealTicks: 2,
		}},
	}
	wrong := proto.CloneOf(report)
	wrong.AgentId = "unselected"
	require.Error(t, PluginJobs.Report(wrong))
	wrong = proto.CloneOf(report)
	wrong.LeaseId = "different lease"
	require.Error(t, PluginJobs.Report(wrong))
	require.NoError(t, PluginJobs.Report(report))
	require.NoError(t, PluginJobs.Report(report))
	require.Equal(t, report.GetCpuStealSample().TotalTicks, job.done.GetCpuStealSample().TotalTicks)
	require.NoError(t, inst.runtime.Call("verifyResult"))

	PluginJobs.Detach(allowed)
	allowed = attach("selected", staged.Digest)
	_, err = PluginJobs.submit(inst.ctx, staged.Short, staged.Digest, inst.generation, []string{"selected"}, nil)
	require.NoError(t, err)
	job = <-allowed.Jobs
	require.NoError(t, SetPluginJobTargets(staged.Short, staged.Digest, nil, 1, approve))
	require.Equal(t, 1, authCalls, "permission removal must stay available without fresh 2FA")
	require.ErrorIs(t, job.Ctx.Err(), context.Canceled)
	require.False(t, PluginJobs.ConfirmDispatch(allowed, job))

	require.NoError(t, SetEnabled(staged.Short, false, false))
	require.ErrorIs(t, inst.ctx.Err(), context.Canceled)
}

func TestOriginalCPUPluginPackageSelectsOnlyTheAuditedAdapter(t *testing.T) {
	archive := os.Getenv("KOMARI_TEST_LEGACY_CPU_ZIP")
	if archive == "" {
		t.Skip("set KOMARI_TEST_LEGACY_CPU_ZIP to the audited original release")
	}
	withTempDataDir(t)
	Init(gin.New())
	staged, err := InstallOrStageZip(archive, "market fixture", cpuStealPluginID, "0.2.3", "test")
	require.NoError(t, err)
	require.Equal(t, cpuStealPackageSHA256, staged.Digest)
	require.NoError(t, DecidePackage(staged.Short, staged.Digest, "", "activate", "test", func(PackageReview) error { return nil }))
	inst := global.instanceFor(cpuStealPluginID)
	require.NotNil(t, inst)
	require.True(t, inst.legacyCPU)

	_, err = cpuCompatibilityCall(inst, "admin:exec", map[string]any{"clients": []string{"node-a"}, "command": legacyCPUCommand + " "})
	require.Error(t, err)
	created, err := cpuCompatibilityCall(inst, "admin:exec", map[string]any{"clients": []string{"node-a"}, "command": legacyCPUCommand})
	require.NoError(t, err)
	result, err := cpuCompatibilityCall(inst, "admin:getTaskResultsByTaskId", created)
	require.NoError(t, err)
	require.Equal(t, []any{map[string]any{"client": "node-a", "status": "failed"}}, result)
	_, err = cpuCompatibilityCall(inst, "admin:getTaskResultsByTaskId", map[string]any{"task_id": strings.Repeat("x", 36)})
	require.Error(t, err)
	require.False(t, legacyCPUAdapter(staged.Short, []byte("modified code")))
}

func TestPluginJobRootBoundaryBlocksDangerousPackages(t *testing.T) {
	withTempDataDir(t)
	Init(gin.New())
	for _, name := range []string{"admin-path", "komari-otp-login", "tailscale-status", "fix-1-5-0-theme-404", "renamed-host-exec"} {
		permissions := `{}`
		if name == "renamed-host-exec" {
			permissions = `{"allowExec":true}`
		}
		path := writePluginZip(t, map[string]string{
			"komari-plugin.json": `{"name":"Fixture","short":"` + name + `","version":"1","permissions":` + permissions + `}`,
			"script.js":          `function load(){};`,
		})
		_, err := InstallOrStageZip(path, "upload", "", "", "test")
		require.Error(t, err)
		require.Nil(t, global.instanceFor(name))
	}
}

func TestOriginalNotificationPackagesKeepChannelIDs(t *testing.T) {
	directory := os.Getenv("KOMARI_TEST_MARKET_DIR")
	if directory == "" {
		t.Skip("set KOMARI_TEST_MARKET_DIR to the audited market release fixtures")
	}
	withTempDataDir(t)
	Init(gin.New())
	channels := map[string]string{
		"bark-plus":                           "bark",
		"email-notification-plugin":           "email",
		"gotify-notification-plugin":          "gotify",
		"serverchan3-notification-plugin":     "Server酱³",
		"serverchanturbo-notification-plugin": "Server酱Turbo",
		"telegram-notification-plugin":        "telegram",
	}
	for name, channel := range channels {
		t.Run(name, func(t *testing.T) {
			staged, err := InstallOrStageZip(filepath.Join(directory, name+".zip"), "market fixture", "", "", "test")
			require.NoError(t, err)
			require.NoError(t, DecidePackage(staged.Short, staged.Digest, "", "activate", "test", func(PackageReview) error { return nil }))
			require.True(t, messageSender.NotificationChannelRegistered(channel))
			require.NoError(t, SetEnabled(staged.Short, false, false))
			require.False(t, messageSender.NotificationChannelRegistered(channel))
		})
	}
}
