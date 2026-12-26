package plugin

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/utils/messageSender"
	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"github.com/r11234567/komari-proto/pluginjob"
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
		"komari-plugin.json": `{"name":"Sample","short":"v2-sample","version":"1","apiVersion":2,"agentTasks":["cpuSteal.sample","ipqa.readSnapshot"]}`,
		"script.js": `const {agentJobs} = require('@komari/plugin-sdk');
			let task;
			function load() {}
			function queueSample(node) {
				task = agentJobs.create({type:'cpuSteal.sample', nodeId: node});
				return !!task.id;
			}
			function verifyResult() {
				const result = agentJobs.get(task.id);
				if (result.status !== 'succeeded' || result.sample.totalTicks !== '50' ||
					result.sample.stealTicks !== '2' || result.nodeId !== 'selected') throw new Error("CPU result mismatch");
				return true;
			}
			function queueIPQA(node, params) {
				task = agentJobs.create({type:'ipqa.readSnapshot', nodeId: node, params});
				return !!task.id;
			}
			function verifyIPQA(status) {
				const result = agentJobs.get(task.id);
				if (result.type !== 'ipqa.readSnapshot' || result.status !== status) throw new Error("IPQA status mismatch");
				if (status === 'succeeded' && !JSON.parse(result.snapshot.snapshotJson).healthy) throw new Error("IPQA result mismatch");
				return true;
			}`,
	})
	staged, err := InstallOrStageZip(archive, "upload", "", "", "test")
	require.NoError(t, err)
	require.NoError(t, DecidePackage(staged.Short, staged.Digest, "", "activate", "test", func(PackageReview) error { return nil }))

	authCalls := 0
	approve := func() error { authCalls++; return nil }
	require.ErrorIs(t, SetPluginJobTargets(staged.Short, staged.Digest, []string{"selected"}, 0, approve), ErrPluginJobTargetUnavailable)
	require.Zero(t, authCalls)
	inst := global.instanceFor(staged.Short)
	require.NotNil(t, inst)

	cpuTask := pluginjobv1.PluginTask_PLUGIN_TASK_CPU_STEAL_SAMPLE
	ipqaTask := pluginjobv1.PluginTask_PLUGIN_TASK_IPQA_READ_SNAPSHOT
	nextChallenge := byte(0)
	attach := func(node, digest string, grantCPU, grantIPQA bool) *PluginJobAgent {
		nextChallenge++
		request := &pluginjobv1.LeasePluginJobsRequest{
			AgentId: node, StreamChallenge: append(make([]byte, 31), nextChallenge), Availability: pluginjobv1.Availability_AVAILABILITY_READY,
		}
		if grantCPU {
			request.Grants = []*pluginjobv1.PluginGrant{{PluginId: staged.Short, PackageSha256: digest,
				Task: cpuTask, GrantId: strings.Repeat("1", 32)}}
		}
		if grantIPQA {
			request.SupportedTasks = []pluginjobv1.PluginTask{cpuTask, ipqaTask}
			request.Grants = append(request.Grants, &pluginjobv1.PluginGrant{
				PluginId: staged.Short, PackageSha256: digest, Task: ipqaTask, GrantId: strings.Repeat("2", 32),
			})
		}
		agent, err := PluginJobs.Attach(request)
		require.NoError(t, err)
		t.Cleanup(func() { PluginJobs.Detach(agent) })
		return agent
	}
	allowed := attach("selected", staged.Digest, true, true)
	unselected := attach("unselected", staged.Digest, true, true)
	missing := attach("missing", staged.Digest, true, true)
	require.ErrorIs(t, SetPluginJobTargets(staged.Short, staged.Digest, []string{"selected", "offline"}, 0, approve), ErrPluginJobTargetUnavailable)
	require.Zero(t, authCalls)
	require.NoError(t, SetPluginJobTargets(staged.Short, staged.Digest, []string{"selected"}, 0, approve))
	require.NoError(t, SetPluginJobTargets(staged.Short, staged.Digest, []string{"selected", "missing"}, 1, approve))
	require.Equal(t, 2, authCalls)
	require.ErrorIs(t, SetPluginJobTargets(staged.Short, staged.Digest, []string{"unselected"}, 0, approve), ErrPluginJobTargetConflict)
	PluginJobs.Detach(allowed)
	allowed = attach("selected", staged.Digest, true, false)
	PluginJobs.Detach(missing)
	missing = attach("missing", strings.Repeat("a", 64), true, false)
	ipqaKey := pluginjob.TaskKey{Name: "ipqa.readSnapshot", Version: 1}
	availability, approved := PluginJobs.Status("selected", staged.Short, staged.Digest, ipqaKey)
	require.Equal(t, pluginjobv1.Availability_AVAILABILITY_TASK_UNSUPPORTED, availability)
	require.False(t, approved)
	require.NoError(t, inst.runtime.Call("queueIPQA", "selected", map[string]any{}))
	require.Empty(t, allowed.Jobs)
	require.NoError(t, inst.runtime.Call("verifyIPQA", "denied"))
	require.Error(t, inst.runtime.Call("queueSample", "unselected"))
	require.NoError(t, inst.runtime.Call("queueSample", "missing"))
	require.NoError(t, inst.runtime.Call("queueSample", "selected"))
	require.Empty(t, unselected.Jobs)
	require.Empty(t, missing.Jobs)
	job := <-allowed.Jobs
	require.True(t, PluginJobs.ConfirmDispatch(allowed, job))

	task, _ := pluginjob.ByID(cpuTask)
	queued, err := PluginJobs.submit(inst.ctx, staged.Short, staged.Digest, inst.generation, task, []byte("{}"), []string{"selected"}, nil)
	require.NoError(t, err)
	queuedJob := PluginJobs.batches[queued].jobs["selected"]
	require.NotNil(t, queuedJob)
	require.Nil(t, queuedJob.Lease.Deadline)
	require.Empty(t, allowed.Jobs)
	require.False(t, PluginJobs.RefreshIdle(allowed))
	require.False(t, PluginJobs.Advance(allowed, job))
	cancelled, err := PluginJobs.submit(inst.ctx, staged.Short, staged.Digest, inst.generation, task, []byte("{}"), []string{"selected"}, nil)
	require.NoError(t, err)
	cancelledResult, err := PluginJobs.v2Result(inst, cancelled, true)
	require.NoError(t, err)
	require.Equal(t, "cancelled", cancelledResult.(map[string]any)["status"])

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
	require.True(t, PluginJobs.Advance(allowed, job))
	require.Len(t, allowed.Jobs, 1)
	dispatched := <-allowed.Jobs
	require.Same(t, queuedJob, dispatched)
	require.Equal(t, job.Lease.StreamChallenge, dispatched.Lease.StreamChallenge)
	require.True(t, PluginJobs.ConfirmDispatch(allowed, dispatched))
	// M-35: identical retry of the just-advanced job remains idempotent; tampered replay is rejected.
	require.NoError(t, PluginJobs.Report(report))
	tampered := proto.CloneOf(report)
	tampered.GetCpuStealSample().TotalTicks = 99
	require.Error(t, PluginJobs.Report(tampered))

	PluginJobs.Detach(allowed)
	reconnecting, err := PluginJobs.submit(inst.ctx, staged.Short, staged.Digest, inst.generation, task, []byte("{}"), []string{"selected"}, nil)
	require.NoError(t, err)
	gapJob := PluginJobs.batches[reconnecting].jobs["selected"]
	require.NotNil(t, gapJob)
	require.Nil(t, gapJob.Lease.Deadline)
	allowed = attach("selected", staged.Digest, true, true)
	require.Len(t, allowed.Jobs, 1)
	dispatched = <-allowed.Jobs
	require.Same(t, gapJob, dispatched)
	require.True(t, PluginJobs.ConfirmDispatch(allowed, dispatched))
	require.WithinDuration(t, time.Now().Add(task.Timeout), dispatched.Lease.Deadline.AsTime(), time.Second)
	reconnecting, err = PluginJobs.submit(inst.ctx, staged.Short, staged.Digest, inst.generation, task, []byte("{}"), []string{"selected"}, nil)
	require.NoError(t, err)
	gapJob = PluginJobs.batches[reconnecting].jobs["selected"]
	require.NotNil(t, gapJob)
	require.Nil(t, gapJob.Lease.Deadline)
	PluginJobs.Detach(allowed)
	allowed = attach("selected", staged.Digest, false, true)
	require.Empty(t, allowed.Jobs)
	require.Equal(t, pluginjobv1.JobOutcome_JOB_OUTCOME_DENIED, gapJob.done.GetOutcome())
	reconnecting, err = PluginJobs.submit(inst.ctx, staged.Short, staged.Digest, inst.generation, task, []byte("{}"), []string{"selected"}, nil)
	require.NoError(t, err)
	require.Equal(t, pluginjobv1.JobOutcome_JOB_OUTCOME_DENIED, PluginJobs.batches[reconnecting].rejected["selected"])
	ipqa, _ := pluginjob.ByID(ipqaTask)
	PluginJobs.Detach(allowed)
	reconnecting, err = PluginJobs.submit(inst.ctx, staged.Short, staged.Digest, inst.generation, ipqa, []byte("{}"), []string{"selected"}, nil)
	require.NoError(t, err)
	gapJob = PluginJobs.batches[reconnecting].jobs["selected"]
	require.NotNil(t, gapJob)
	require.Nil(t, gapJob.Lease.Deadline)
	allowed = attach("selected", staged.Digest, true, true)
	require.Same(t, gapJob, <-allowed.Jobs)
	require.Equal(t, allowed.Request.StreamChallenge, gapJob.Lease.StreamChallenge)
	require.True(t, PluginJobs.ConfirmDispatch(allowed, gapJob))
	PluginJobs.Detach(allowed)
	allowed = attach("selected", staged.Digest, true, true)
	require.Error(t, inst.runtime.Call("queueIPQA", "selected", map[string]any{"path": "/etc/passwd"}))
	require.Empty(t, allowed.Jobs)
	require.NoError(t, inst.runtime.Call("queueIPQA", "selected", map[string]any{}))
	job = <-allowed.Jobs
	require.Equal(t, ipqaTask, job.Lease.Grant.Task)
	require.NotNil(t, job.Lease.GetIpqaReadSnapshot())
	wrong = proto.CloneOf(report)
	wrong.JobId, wrong.LeaseId = job.Lease.JobId, job.Lease.LeaseId
	wrong.StreamChallenge = job.Lease.StreamChallenge
	require.Error(t, PluginJobs.Report(wrong), "an IPQA lease cannot accept a CPU result")
	wrong.Result = &pluginjobv1.ReportPluginJobRequest_IpqaReadSnapshot{IpqaReadSnapshot: &pluginjobv1.IpqaReadSnapshotResult{
		ObservedAt: timestamppb.Now(), SnapshotJson: `{"healthy":true}`,
	}}
	require.NoError(t, PluginJobs.Report(wrong))
	require.NoError(t, inst.runtime.Call("verifyIPQA", "succeeded"))

	PluginJobs.Detach(allowed)
	allowed = attach("selected", staged.Digest, true, false)
	require.NoError(t, inst.runtime.Call("queueSample", "selected"))
	job = <-allowed.Jobs
	require.NoError(t, SetPluginJobTargets(staged.Short, staged.Digest, nil, 2, approve))
	require.Equal(t, 2, authCalls, "permission removal must stay available without fresh 2FA")
	require.ErrorIs(t, job.Ctx.Err(), context.Canceled)
	require.False(t, PluginJobs.ConfirmDispatch(allowed, job))

	require.NoError(t, SetEnabled(staged.Short, false, false))
	require.ErrorIs(t, inst.ctx.Err(), context.Canceled)
}

func TestPluginJobTargetStatusDuringReconnect(t *testing.T) {
	task, _ := pluginjob.ByName("cpuSteal.sample")
	tasks := []pluginjob.Task{task}
	const node = "node"
	const short = "cpu"
	digest := strings.Repeat("a", 64)
	queue := newPluginJobQueue()
	attach := func(challenge byte, ready, approved bool) *PluginJobAgent {
		t.Helper()
		request := &pluginjobv1.LeasePluginJobsRequest{
			AgentId: node, StreamChallenge: append(make([]byte, 31), challenge),
			Availability: pluginjobv1.Availability_AVAILABILITY_SANDBOX_UNAVAILABLE,
		}
		if ready {
			request.Availability = pluginjobv1.Availability_AVAILABILITY_READY
		}
		if approved {
			request.Grants = []*pluginjobv1.PluginGrant{{
				PluginId: short, PackageSha256: digest, Task: task.ID, GrantId: strings.Repeat("b", 32),
			}}
		}
		agent, err := queue.Attach(request)
		require.NoError(t, err)
		return agent
	}
	status := func() *pluginjobv1.PluginJobTaskStatus {
		t.Helper()
		statuses := queue.TargetStatuses(node, short, digest, tasks, nil)
		require.Len(t, statuses, 1)
		return statuses[0]
	}

	queue.Detach(attach(1, false, false))
	require.Equal(t, pluginjobv1.Availability_AVAILABILITY_SANDBOX_UNAVAILABLE, status().GetAvailability())
	queue.Detach(attach(2, true, false))
	require.Equal(t, pluginjobv1.Availability_AVAILABILITY_READY, status().GetAvailability())
	require.False(t, status().GetLocallyApproved())
	require.False(t, queue.CanEnable(node, short, digest, tasks, nil))
	queue.reconnecting[node] = pluginJobReconnect{}
	require.Equal(t, pluginjobv1.Availability_AVAILABILITY_UNSPECIFIED, status().GetAvailability())

	ready := attach(3, true, true)
	require.True(t, status().GetLocallyApproved())
	queue.Detach(ready)
	require.Equal(t, pluginjobv1.Availability_AVAILABILITY_UNSPECIFIED, status().GetAvailability())
	require.False(t, queue.CanEnable(node, short, digest, tasks, nil))
	require.True(t, queue.CanDispatch(node, short, digest, tasks, nil))

	// Scheduled clean refresh preserves READY visibility in TargetStatuses across the brief reconnect gap
	// while still keeping CanEnable strict until the new live stream attaches.
	refreshed := attach(4, true, true)
	changes := queue.TargetChanges()
	require.True(t, queue.RefreshIdle(refreshed))
	select {
	case <-changes:
		t.Fatal("RefreshIdle must not emit an immediate offline flicker notification")
	default:
	}
	require.Equal(t, pluginjobv1.Availability_AVAILABILITY_READY, status().GetAvailability())
	require.True(t, status().GetLocallyApproved())
	require.False(t, queue.CanEnable(node, short, digest, tasks, nil))
	require.True(t, queue.CanDispatch(node, short, digest, tasks, nil))
	until := queue.reconnecting[node].until
	queue.expireReconnect(node, until)
	select {
	case <-changes:
	default:
		t.Fatal("expireReconnect must notify watchers when grace window expires without re-attach")
	}
	require.Equal(t, pluginjobv1.Availability_AVAILABILITY_UNSPECIFIED, status().GetAvailability())
	require.False(t, queue.CanDispatch(node, short, digest, tasks, nil))
}

func TestPluginJobUpgradeKeepsNodeSelectionAsDraft(t *testing.T) {
	withTempDataDir(t)
	Init(gin.New())
	stage := func(version string) PackageInstallResult {
		t.Helper()
		pkg, err := InstallOrStageZip(writePluginZip(t, map[string]string{
			manifestFile: `{"name":"Draft","short":"job-draft","version":"` + version + `","apiVersion":2,"agentTasks":["cpuSteal.sample"]}`,
			defaultEntry: `function load() {}`,
		}), "fixture", "", "", "test")
		require.NoError(t, err)
		return pkg
	}
	first := stage("1")
	approve := func(PackageReview) error { return nil }
	task, _ := pluginjob.ByName("cpuSteal.sample")
	attach := func(digest string, challenge byte) {
		t.Helper()
		agent, err := PluginJobs.Attach(&pluginjobv1.LeasePluginJobsRequest{
			AgentId: "node-a", StreamChallenge: append(make([]byte, 31), challenge), Availability: pluginjobv1.Availability_AVAILABILITY_READY,
			Grants: []*pluginjobv1.PluginGrant{{PluginId: first.Short, PackageSha256: digest, Task: task.ID, GrantId: strings.Repeat("7", 32)}},
		})
		require.NoError(t, err)
		t.Cleanup(func() { PluginJobs.Detach(agent) })
	}
	require.NoError(t, DecidePackage(first.Short, first.Digest, "", "activate", "test", approve))
	attach(first.Digest, 1)
	require.NoError(t, SetPluginJobTargets(first.Short, first.Digest, []string{"node-a"}, 0, func() error { return nil }))
	next := stage("2")
	require.NoError(t, DecidePackage(next.Short, next.Digest, first.Digest, "activate", "test", approve))
	digest, active, revision, err := PluginJobTargets(next.Short)
	require.NoError(t, err)
	require.Equal(t, next.Digest, digest)
	require.Empty(t, active)
	require.Empty(t, PluginJobTargetDraft(next.Short, first.Digest))
	require.Equal(t, []string{"node-a"}, PluginJobTargetDraft(next.Short, digest))
	attach(next.Digest, 2)
	decline := errors.New("missing 2FA")
	require.ErrorIs(t, SetPluginJobTargets(next.Short, digest, []string{"node-a"}, revision, func() error { return decline }), decline)
	require.NoError(t, SetPluginJobTargets(next.Short, digest, []string{"node-a"}, revision, func() error { return nil }))
	require.Empty(t, PluginJobTargetDraft(next.Short, digest))
}

func TestPluginJobCatalogUpdateKeepsSelectionButRequiresCurrentAgentGrant(t *testing.T) {
	withTempDataDir(t)
	Init(gin.New())
	stage := func(version string) PackageInstallResult {
		t.Helper()
		pkg, err := InstallOrStageZip(writePluginZip(t, map[string]string{
			manifestFile: `{"name":"Selection","short":"job-selection","version":"` + version + `","apiVersion":2,"agentTasks":["cpuSteal.sample"]}`,
			defaultEntry: `function load() {}`,
		}), "https://catalog.example/plugins.json\nhttps://download.example/"+version+".zip", "", "", "admin")
		require.NoError(t, err)
		return pkg
	}
	first := stage("1")
	require.NoError(t, DecidePackage(first.Short, first.Digest, "", "activate", "admin", func(PackageReview) error { return nil }))
	task, _ := pluginjob.ByName("cpuSteal.sample")
	agent, err := PluginJobs.Attach(&pluginjobv1.LeasePluginJobsRequest{
		AgentId: "node-a", StreamChallenge: make([]byte, 32), Availability: pluginjobv1.Availability_AVAILABILITY_READY,
		Grants: []*pluginjobv1.PluginGrant{{PluginId: first.Short, PackageSha256: first.Digest, Task: task.ID, GrantId: strings.Repeat("7", 32)}},
	})
	require.NoError(t, err)
	t.Cleanup(func() { PluginJobs.Detach(agent) })
	require.NoError(t, SetPluginJobTargets(first.Short, first.Digest, []string{"node-a"}, 0, func() error { return nil }))

	next := stage("2")
	require.False(t, next.RequiresApproval)
	digest, selected, _, err := PluginJobTargets(next.Short)
	require.NoError(t, err)
	require.Equal(t, next.Digest, digest)
	require.Equal(t, []string{"node-a"}, selected)
	require.False(t, PluginJobs.CanEnable("node-a", next.Short, digest, []pluginjob.Task{task}, nil))
}

func TestOriginalCPUPluginUsesTypedLegacyOperation(t *testing.T) {
	archive := os.Getenv("KOMARI_TEST_LEGACY_CPU_ZIP")
	if archive == "" {
		t.Skip("set KOMARI_TEST_LEGACY_CPU_ZIP to the audited original release")
	}
	withTempDataDir(t)
	Init(gin.New())
	staged, err := InstallOrStageZip(archive, "market fixture", "cpu-steal-monitor", "0.2.3", "test")
	require.NoError(t, err)
	require.NoError(t, DecidePackage(staged.Short, staged.Digest, "", "activate", "test", func(PackageReview) error { return nil }))
	inst := global.instanceFor(staged.Short)
	require.NotNil(t, inst)
	require.Len(t, PluginJobTasks(staged.Short, staged.Digest), 1)
	call := func(method string, params map[string]any) (any, error) {
		result, failure := global.callPluginHost(inst.ctx, inst, method, params)
		if failure != nil {
			return nil, failure
		}
		return result, nil
	}

	_, err = call("admin:exec", map[string]any{"clients": []string{"node-a"}, "command": legacyCPUCommand + " "})
	require.Error(t, err)
	created, err := call("admin:exec", map[string]any{"clients": []string{"node-a"}, "command": legacyCPUCommand})
	require.NoError(t, err)
	result, err := call("admin:getTaskResultsByTaskId", created.(map[string]any))
	require.NoError(t, err)
	require.Equal(t, []any{map[string]any{"client": "node-a", "status": "failed"}}, result)
	_, err = call("admin:getTaskResultsByTaskId", map[string]any{"task_id": strings.Repeat("x", 36)})
	require.Error(t, err)

	task, _ := pluginjob.ByID(legacyCPUProbe)
	grant := &pluginjobv1.PluginGrant{PluginId: staged.Short, PackageSha256: staged.Digest, GrantId: strings.Repeat("3", 32), TaskRef: task.Key().Ref()}
	agent, err := PluginJobs.Attach(&pluginjobv1.LeasePluginJobsRequest{
		AgentId: "node-a", StreamChallenge: make([]byte, 32), Availability: pluginjobv1.Availability_AVAILABILITY_READY,
		Versioned: &pluginjobv1.VersionedTaskCapabilities{
			SupportedTasks: []*pluginjobv1.TaskRef{task.Key().Ref()}, Grants: []*pluginjobv1.PluginGrant{grant},
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { PluginJobs.Detach(agent) })
	require.NoError(t, SetPluginJobTargets(staged.Short, staged.Digest, []string{"node-a"}, 0, func() error { return nil }))
	created, err = call("admin:exec", map[string]any{"clients": []string{"node-a"}, "command": legacyCPUCommand})
	require.NoError(t, err)
	require.Len(t, agent.Jobs, 1)
	job := <-agent.Jobs
	require.NotNil(t, job.Lease.TaskParameters)
	require.Nil(t, job.Lease.Parameters)
	require.True(t, task.HasParameters(job.Lease))
	report := &pluginjobv1.ReportPluginJobRequest{
		AgentId: job.Lease.AgentId, StreamChallenge: job.Lease.StreamChallenge, JobId: job.Lease.JobId, LeaseId: job.Lease.LeaseId,
		Outcome: pluginjobv1.JobOutcome_JOB_OUTCOME_SUCCEEDED,
	}
	sample := &pluginjobv1.CpuStealSampleResult{ObservedAt: timestamppb.Now(), TotalTicks: 1000, StealTicks: 10}
	require.True(t, task.SetResult(report, sample))
	require.Error(t, PluginJobs.Report(report))
	require.True(t, task.SetWireResult(report, sample, true))
	require.NoError(t, PluginJobs.Report(report))
	result, err = call("admin:getTaskResultsByTaskId", created.(map[string]any))
	require.NoError(t, err)
	require.Equal(t, []any{map[string]any{"client": "node-a", "status": "completed", "result": "STEALV1 1000 10"}}, result)
}

func TestPluginJobRootBoundaryBlocksDangerousPackages(t *testing.T) {
	withTempDataDir(t)
	Init(gin.New())
	for _, tc := range []struct {
		name        string
		permissions string
	}{
		{name: "admin-path", permissions: `{}`},
		{name: "komari-otp-login", permissions: `{}`},
		{name: "komari-passkey", permissions: `{}`},
		{name: "fix-1-5-0-theme-404", permissions: `{}`},
		{name: "renamed-host-exec", permissions: `{"allowExec":true}`},
		{name: "renamed-host-listen", permissions: `{"allowListen":true}`},
		{name: "renamed-host-files", permissions: `{"allowAllFileAccess":true}`},
	} {
		path := writePluginZip(t, map[string]string{
			"komari-plugin.json": `{"name":"Fixture","short":"` + tc.name + `","version":"1","permissions":` + tc.permissions + `}`,
			"script.js":          `function load(){};`,
		})
		_, err := InstallOrStageZip(path, "upload", "", "", "test")
		require.Error(t, err, tc.name)
		require.Nil(t, global.instanceFor(tc.name), tc.name)
	}
	for _, allowed := range []string{"cloudflare-ddns", "komari-gfw", "tailscale-status"} {
		require.Equal(t, "", MarketRestriction(allowed), allowed)
		path := writePluginZip(t, map[string]string{
			"komari-plugin.json": `{"name":"Fixture","short":"` + allowed + `","version":"1","permissions":{"allowSystemRPC":true}}`,
			"script.js":          `function load(){};`,
		})
		staged, err := InstallOrStageZip(path, "upload", "", "", "test")
		require.NoError(t, err, allowed)
		require.Equal(t, allowed, staged.Short)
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

func TestPluginJobDiagnosticsValidationAndProjection(t *testing.T) {
	queue := newPluginJobQueue()
	mediaTask, ok := pluginjob.ByID(pluginjobv1.PluginTask_PLUGIN_TASK_MEDIA_UNLOCK_PROBE)
	require.True(t, ok)
	ipqaTask, ok := pluginjob.ByID(pluginjobv1.PluginTask_PLUGIN_TASK_IPQA_READ_SNAPSHOT)
	require.True(t, ok)
	tasks := []pluginjob.Task{mediaTask, ipqaTask}

	// Legacy / minimal Agent without new diagnostic fields still attaches cleanly.
	legacyAgent, err := queue.Attach(&pluginjobv1.LeasePluginJobsRequest{
		AgentId:         "legacy-node",
		StreamChallenge: make([]byte, 32),
		Availability:    pluginjobv1.Availability_AVAILABILITY_SANDBOX_UNAVAILABLE,
		Versioned:       &pluginjobv1.VersionedTaskCapabilities{},
	})
	require.NoError(t, err)
	legacyStatuses := queue.TargetStatuses("legacy-node", "unlock-test", strings.Repeat("a", 64), tasks, nil)
	require.Len(t, legacyStatuses, 2)
	require.Equal(t, pluginjobv1.TaskDiagnostic_TASK_DIAGNOSTIC_UNSPECIFIED, legacyStatuses[0].GetDiagnostic())
	require.Equal(t, pluginjobv1.SandboxDiagnostic_SANDBOX_DIAGNOSTIC_UNSPECIFIED, legacyStatuses[0].GetSandboxDiagnostic())
	require.Equal(t, pluginjobv1.SandboxDiagnostic_SANDBOX_DIAGNOSTIC_UNSPECIFIED, queue.SandboxDiagnostic("legacy-node"))
	require.False(t, queue.SupportsPreparePlugin("legacy-node"))
	queue.Detach(legacyAgent)

	// New Agent reports SandboxDiagnostic, SandboxDiagnosticDetail, and per-task TaskDiagnostics + Detail.
	diagAgent, err := queue.Attach(&pluginjobv1.LeasePluginJobsRequest{
		AgentId:         "diag-node",
		StreamChallenge: make([]byte, 32),
		Availability:    pluginjobv1.Availability_AVAILABILITY_SANDBOX_UNAVAILABLE,
		Versioned: &pluginjobv1.VersionedTaskCapabilities{
			SandboxDiagnostic:       pluginjobv1.SandboxDiagnostic_SANDBOX_DIAGNOSTIC_USERNS_RESTRICTED,
			SandboxDiagnosticDetail: "bwrap: setting up uid map: Permission denied",
			SupportsPreparePlugin:   true,
			TaskDiagnostics: []*pluginjobv1.TaskReadiness{
				{Task: mediaTask.Key().Ref(), Diagnostic: pluginjobv1.TaskDiagnostic_TASK_DIAGNOSTIC_MISSING_POLICY, Detail: "local media unlock destination policy is unavailable"},
				{Task: ipqaTask.Key().Ref(), Diagnostic: pluginjobv1.TaskDiagnostic_TASK_DIAGNOSTIC_MISSING_EXPORT, Detail: "missing export dir"},
			},
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { queue.Detach(diagAgent) })

	statuses := queue.TargetStatuses("diag-node", "unlock-test", strings.Repeat("a", 64), tasks, nil)
	require.Len(t, statuses, 2)
	require.Equal(t, pluginjobv1.TaskDiagnostic_TASK_DIAGNOSTIC_MISSING_POLICY, statuses[0].GetDiagnostic())
	require.Equal(t, "local media unlock destination policy is unavailable", statuses[0].GetDiagnosticDetail())
	require.Equal(t, pluginjobv1.SandboxDiagnostic_SANDBOX_DIAGNOSTIC_USERNS_RESTRICTED, statuses[0].GetSandboxDiagnostic())
	require.Equal(t, "bwrap: setting up uid map: Permission denied", statuses[0].GetSandboxDiagnosticDetail())
	require.Equal(t, pluginjobv1.TaskDiagnostic_TASK_DIAGNOSTIC_MISSING_EXPORT, statuses[1].GetDiagnostic())
	require.Equal(t, "missing export dir", statuses[1].GetDiagnosticDetail())
	require.Equal(t, pluginjobv1.SandboxDiagnostic_SANDBOX_DIAGNOSTIC_USERNS_RESTRICTED, queue.SandboxDiagnostic("diag-node"))
	require.Equal(t, "bwrap: setting up uid map: Permission denied", queue.SandboxDiagnosticDetail("diag-node"))
	require.True(t, queue.SupportsPreparePlugin("diag-node"))

	// Reject oversized or control-character diagnostic details.
	_, err = queue.Attach(&pluginjobv1.LeasePluginJobsRequest{
		AgentId:         "bad-sandbox-detail",
		StreamChallenge: make([]byte, 32),
		Availability:    pluginjobv1.Availability_AVAILABILITY_SANDBOX_UNAVAILABLE,
		Versioned: &pluginjobv1.VersionedTaskCapabilities{
			SandboxDiagnostic:       pluginjobv1.SandboxDiagnostic_SANDBOX_DIAGNOSTIC_CHECK_FAILED,
			SandboxDiagnosticDetail: "line1\nline2",
		},
	})
	require.Error(t, err)

	_, err = queue.Attach(&pluginjobv1.LeasePluginJobsRequest{
		AgentId:         "oversized-task-detail",
		StreamChallenge: make([]byte, 32),
		Availability:    pluginjobv1.Availability_AVAILABILITY_READY,
		Versioned: &pluginjobv1.VersionedTaskCapabilities{
			TaskDiagnostics: []*pluginjobv1.TaskReadiness{
				{Task: mediaTask.Key().Ref(), Diagnostic: pluginjobv1.TaskDiagnostic_TASK_DIAGNOSTIC_CHECK_FAILED, Detail: strings.Repeat("x", 161)},
			},
		},
	})
	require.Error(t, err)

	// Reject invalid SandboxDiagnostic enum value.
	_, err = queue.Attach(&pluginjobv1.LeasePluginJobsRequest{
		AgentId:         "bad-sandbox-diag",
		StreamChallenge: make([]byte, 32),
		Availability:    pluginjobv1.Availability_AVAILABILITY_SANDBOX_UNAVAILABLE,
		Versioned: &pluginjobv1.VersionedTaskCapabilities{
			SandboxDiagnostic: pluginjobv1.SandboxDiagnostic(99),
		},
	})
	require.Error(t, err)

	// Reject invalid TaskDiagnostic enum value.
	_, err = queue.Attach(&pluginjobv1.LeasePluginJobsRequest{
		AgentId:         "bad-task-diag",
		StreamChallenge: make([]byte, 32),
		Availability:    pluginjobv1.Availability_AVAILABILITY_READY,
		Versioned: &pluginjobv1.VersionedTaskCapabilities{
			TaskDiagnostics: []*pluginjobv1.TaskReadiness{
				{Task: mediaTask.Key().Ref(), Diagnostic: pluginjobv1.TaskDiagnostic(99)},
			},
		},
	})
	require.Error(t, err)

	// Reject duplicate TaskDiagnostics entries.
	_, err = queue.Attach(&pluginjobv1.LeasePluginJobsRequest{
		AgentId:         "dup-task-diag",
		StreamChallenge: make([]byte, 32),
		Availability:    pluginjobv1.Availability_AVAILABILITY_READY,
		Versioned: &pluginjobv1.VersionedTaskCapabilities{
			TaskDiagnostics: []*pluginjobv1.TaskReadiness{
				{Task: mediaTask.Key().Ref(), Diagnostic: pluginjobv1.TaskDiagnostic_TASK_DIAGNOSTIC_MISSING_ARTIFACT},
				{Task: mediaTask.Key().Ref(), Diagnostic: pluginjobv1.TaskDiagnostic_TASK_DIAGNOSTIC_MISSING_POLICY},
			},
		},
	})
	require.Error(t, err)

	// Reject unknown fields on TaskReadiness.
	readinessWithUnknown := &pluginjobv1.TaskReadiness{
		Task:       mediaTask.Key().Ref(),
		Diagnostic: pluginjobv1.TaskDiagnostic_TASK_DIAGNOSTIC_READY,
	}
	readinessWithUnknown.ProtoReflect().SetUnknown([]byte{0x48, 0x01})
	_, err = queue.Attach(&pluginjobv1.LeasePluginJobsRequest{
		AgentId:         "unknown-field-diag",
		StreamChallenge: make([]byte, 32),
		Availability:    pluginjobv1.Availability_AVAILABILITY_READY,
		Versioned: &pluginjobv1.VersionedTaskCapabilities{
			TaskDiagnostics: []*pluginjobv1.TaskReadiness{readinessWithUnknown},
		},
	})
	require.Error(t, err)
}

func TestPluginJobReportIdempotentAfterAdvanceAndAcceptsCancelledOutcome(t *testing.T) {
	queue := newPluginJobQueue()
	challenge := append(make([]byte, 31), 0x42)
	task, _ := pluginjob.ByName("cpuSteal.sample")
	agent, err := queue.Attach(&pluginjobv1.LeasePluginJobsRequest{
		AgentId:         "node-idem",
		StreamChallenge: challenge,
		Availability:    pluginjobv1.Availability_AVAILABILITY_READY,
		Grants: []*pluginjobv1.PluginGrant{{
			PluginId: "demo", PackageSha256: strings.Repeat("c", 64), Task: task.ID, GrantId: strings.Repeat("d", 32),
		}},
	})
	require.NoError(t, err)

	// M-35: identical report retried after Advance clears agent.active must succeed idempotently.
	job := &PluginJob{
		Done: make(chan struct{}),
		Lease: &pluginjobv1.PluginLease{
			AgentId: "node-idem", JobId: "job-1", LeaseId: "lease-1", StreamChallenge: challenge,
			Grant: &pluginjobv1.PluginGrant{PluginId: "demo", PackageSha256: strings.Repeat("c", 64), Task: task.ID},
		},
		task: task,
	}
	job.Ctx, job.cancel = context.WithCancel(context.Background())
	report := &pluginjobv1.ReportPluginJobRequest{
		AgentId: "node-idem", StreamChallenge: challenge, JobId: "job-1", LeaseId: "lease-1",
		Outcome: pluginjobv1.JobOutcome_JOB_OUTCOME_FAILED,
	}
	queue.mu.Lock()
	agent.active = job
	queue.finishLocked(job, proto.CloneOf(report))
	queue.mu.Unlock()
	require.True(t, queue.Advance(agent, job))
	require.NoError(t, queue.Report(report))

	tampered := proto.CloneOf(report)
	tampered.Outcome = pluginjobv1.JobOutcome_JOB_OUTCOME_DENIED
	require.ErrorContains(t, queue.Report(tampered), "already final")

	// M-36: cancelled job accepts JOB_OUTCOME_CANCELLED even after job.Ctx is canceled.
	job2 := &PluginJob{
		Done: make(chan struct{}),
		Lease: &pluginjobv1.PluginLease{
			AgentId: "node-idem", JobId: "job-2", LeaseId: "lease-2", StreamChallenge: challenge,
			Grant: &pluginjobv1.PluginGrant{PluginId: "demo", PackageSha256: strings.Repeat("c", 64), Task: task.ID},
		},
		task: task,
	}
	job2.Ctx, job2.cancel = context.WithCancel(context.Background())
	job2.cancel()
	queue.mu.Lock()
	agent.active = job2
	queue.mu.Unlock()
	cancelReport := &pluginjobv1.ReportPluginJobRequest{
		AgentId: "node-idem", StreamChallenge: challenge, JobId: "job-2", LeaseId: "lease-2",
		Outcome: pluginjobv1.JobOutcome_JOB_OUTCOME_CANCELLED,
	}
	require.NoError(t, queue.Report(cancelReport))
	select {
	case <-job2.Done:
	default:
		t.Fatal("expected job2.Done to be closed after cancelled report")
	}
}

func TestPluginJobCancelDeselectedSealsDoneAndAllowsCancelledReport(t *testing.T) {
	queue := newPluginJobQueue()
	challenge := append(make([]byte, 31), 0x55)
	task, _ := pluginjob.ByName("cpuSteal.sample")
	digest := strings.Repeat("e", 64)
	agent, err := queue.Attach(&pluginjobv1.LeasePluginJobsRequest{
		AgentId:         "node-deselect",
		StreamChallenge: challenge,
		Availability:    pluginjobv1.Availability_AVAILABILITY_READY,
		Grants: []*pluginjobv1.PluginGrant{{
			PluginId: "demo", PackageSha256: digest, Task: task.ID, GrantId: strings.Repeat("f", 32),
		}},
	})
	require.NoError(t, err)

	job := &PluginJob{
		Done: make(chan struct{}),
		Lease: &pluginjobv1.PluginLease{
			AgentId: "node-deselect", JobId: "job-desel", LeaseId: "lease-desel", StreamChallenge: challenge,
			Grant: &pluginjobv1.PluginGrant{PluginId: "demo", PackageSha256: digest, Task: task.ID},
		},
		task: task,
	}
	job.Ctx, job.cancel = context.WithCancel(context.Background())
	queue.mu.Lock()
	agent.active = job
	queue.mu.Unlock()

	queue.cancelDeselected("demo", digest, nil)
	select {
	case <-job.Done:
	default:
		t.Fatal("expected cancelDeselected to seal job.Done immediately")
	}
	require.True(t, job.ServerCancelled())
	require.Equal(t, pluginjobv1.JobOutcome_JOB_OUTCOME_CANCELLED, job.done.GetOutcome())

	// Agent reporting cancelled with JOB_ERROR_CANCELLED is accepted idempotently.
	cancelReport := &pluginjobv1.ReportPluginJobRequest{
		AgentId: "node-deselect", StreamChallenge: challenge, JobId: "job-desel", LeaseId: "lease-desel",
		Outcome: pluginjobv1.JobOutcome_JOB_OUTCOME_CANCELLED,
		Error:   pluginjobv1.JobError_JOB_ERROR_CANCELLED,
	}
	require.NoError(t, queue.Report(cancelReport))

	// Payload-bearing cancel report, wrong outcome, or wrong challenge must be rejected.
	withPayload := proto.CloneOf(cancelReport)
	withPayload.Result = &pluginjobv1.ReportPluginJobRequest_CpuStealSample{CpuStealSample: &pluginjobv1.CpuStealSampleResult{}}
	require.ErrorContains(t, queue.Report(withPayload), "already final")

	wrongOutcome := proto.CloneOf(cancelReport)
	wrongOutcome.Outcome = pluginjobv1.JobOutcome_JOB_OUTCOME_FAILED
	require.ErrorContains(t, queue.Report(wrongOutcome), "already final")

	wrongChallenge := proto.CloneOf(cancelReport)
	wrongChallenge.StreamChallenge = append(make([]byte, 31), 0x99)
	require.ErrorContains(t, queue.Report(wrongChallenge), "does not match")

	// Still accepted after Advance moves the sealed report to recentReports.
	require.True(t, queue.Advance(agent, job))
	require.NoError(t, queue.Report(cancelReport))

	// Still accepted during Detach reconnect grace window with the same StreamChallenge.
	queue.Detach(agent)
	require.NoError(t, queue.Report(cancelReport))
	require.ErrorContains(t, queue.Report(wrongChallenge), "does not match")
	require.ErrorContains(t, queue.Report(withPayload), "already final")
}
