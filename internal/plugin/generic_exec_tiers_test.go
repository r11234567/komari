package plugin

import (
	"context"
	"strconv"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"github.com/r11234567/komari-proto/pluginjob"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestReviewedLegacyExecClassifiesTiersAndCPUZeroSSH(t *testing.T) {
	withTempDataDir(t)
	Init(gin.New())

	tier0Zip := writePluginZip(t, map[string]string{
		manifestFile: `{"name":"Tier0","short":"v1-tier0","version":"1","permissions":{"allowSystemRPC":true}}`,
		defaultEntry: `function ui() { return "See https://example.com/docs"; } function run(c) { return admin.rpc("admin:exec", { command: "uname -a", clients: [c] }); }`,
	})
	staged0, err := InstallOrStageZip(tier0Zip, "upload", "", "", "test")
	require.NoError(t, err)
	require.True(t, staged0.RequiresApproval)
	reviews, err := ListPackages()
	require.NoError(t, err)
	require.Len(t, reviews, 1)
	require.Equal(t, ExecutionTierSandboxOffline, reviews[0].RecommendedExecutionTier)

	mixedZip := writePluginZip(t, map[string]string{
		manifestFile: `{"name":"Mixed","short":"v1-mixed","version":"1","permissions":{"allowSystemRPC":true}}`,
		defaultEntry: `function check(c) { admin.rpc("admin:exec", { command: ` + strconv.Quote(legacyCPUCommand) + `, clients: [c] }); return admin.rpc("admin:exec", { command: "uname -m", clients: [c] }); }`,
	})
	stagedMixed, err := InstallOrStageZip(mixedZip, "upload", "", "", "test")
	require.NoError(t, err)
	reviews, err = ListPackages()
	require.NoError(t, err)
	var recMixed uint32
	for _, r := range reviews {
		if r.Digest == stagedMixed.Digest {
			recMixed = r.RecommendedExecutionTier
		}
	}
	require.Equal(t, ExecutionTierSandboxOffline, recMixed)

	rawSocketZip := writePluginZip(t, map[string]string{
		manifestFile: `{"name":"PingTool","short":"v1-ping","version":"1","permissions":{"allowSystemRPC":true}}`,
		defaultEntry: `function run(c) { return admin.rpc("admin:exec", { command: "ping -c 1 1.1.1.1", clients: [c] }); }`,
	})
	stagedRaw, err := InstallOrStageZip(rawSocketZip, "upload", "", "", "test")
	require.NoError(t, err)
	reviews, err = ListPackages()
	require.NoError(t, err)
	var recRaw uint32
	for _, r := range reviews {
		if r.Digest == stagedRaw.Digest {
			recRaw = r.RecommendedExecutionTier
		}
	}
	require.Equal(t, ExecutionTierHostUnsandboxed, recRaw)

	tier1Zip := writePluginZip(t, map[string]string{
		manifestFile: `{"name":"Tier1","short":"v1-tier1","version":"1","permissions":{"allowSystemRPC":true}}`,
		defaultEntry: `function run(c) { return admin.rpc("admin:exec", { command: "curl -s https://example.com", clients: [c] }); }`,
	})
	staged1, err := InstallOrStageZip(tier1Zip, "upload", "", "", "test")
	require.NoError(t, err)
	reviews, err = ListPackages()
	require.NoError(t, err)
	var rec1 uint32
	for _, r := range reviews {
		if r.Digest == staged1.Digest {
			rec1 = r.RecommendedExecutionTier
		}
	}
	require.Equal(t, ExecutionTierSandboxNetwork, rec1)

	tier2Zip := writePluginZip(t, map[string]string{
		manifestFile: `{"name":"Tier2","short":"v1-tier2","version":"1","permissions":{"allowSystemRPC":true}}`,
		defaultEntry: `function run(c) { return admin.rpc("admin:exec", { command: "systemctl status komari-agent", clients: [c] }); }`,
	})
	staged2, err := InstallOrStageZip(tier2Zip, "upload", "", "", "test")
	require.NoError(t, err)
	reviews, err = ListPackages()
	require.NoError(t, err)
	var rec2 uint32
	for _, r := range reviews {
		if r.Digest == staged2.Digest {
			rec2 = r.RecommendedExecutionTier
		}
	}
	require.Equal(t, ExecutionTierHostUnsandboxed, rec2)
}

func TestTier2HostExecNeverReusesApprovalAcrossUpgrades(t *testing.T) {
	withTempDataDir(t)
	Init(gin.New())

	v1 := writePluginZip(t, map[string]string{
		manifestFile: `{"name":"HostTool","short":"host-tool","version":"1","permissions":{"allowSystemRPC":true}}`,
		defaultEntry: `function run(c) { return admin.rpc("admin:exec", { command: "systemctl status nginx", clients: [c] }); }`,
	})
	stagedV1, err := InstallOrStageZip(v1, "https://catalog.example/index.json\nhttps://catalog.example/v1.zip", "", "", "test")
	require.NoError(t, err)
	require.NoError(t, DecidePackageWithActivation(stagedV1.Short, stagedV1.Digest, "", "activate", "test",
		&PackageActivation{Enable: true, ExecutionTier: ExecutionTierHostUnsandboxed},
		func(PackageReview) error { return nil }))

	v2 := writePluginZip(t, map[string]string{
		manifestFile: `{"name":"HostTool","short":"host-tool","version":"2","permissions":{"allowSystemRPC":true}}`,
		defaultEntry: `function run(c) { return admin.rpc("admin:exec", { command: "systemctl status nginx", clients: [c] }); }`,
	})
	stagedV2, err := InstallOrStageZip(v2, "https://catalog.example/index.json\nhttps://catalog.example/v2.zip", "", "", "test")
	require.NoError(t, err)
	require.True(t, stagedV2.RequiresApproval, "Tier 2 packages must never auto-reuse approval across updates")
}

func TestGenericV1ExecDispatchAndTieredAgentCapabilities(t *testing.T) {
	withTempDataDir(t)
	Init(gin.New())
	previous := PluginJobs
	PluginJobs = newPluginJobQueue()
	t.Cleanup(func() { PluginJobs = previous })

	db := dbcore.GetDBInstance()
	require.NoError(t, db.Create(&models.Client{UUID: "node-1", Name: "Node 1", Token: "tok-1"}).Error)
	t.Cleanup(func() { _ = db.Delete(&models.Client{}, "uuid = ?", "node-1").Error })

	// 1. CPU zero-SSH proc.sample
	cpuZip := writePluginZip(t, map[string]string{
		manifestFile: `{"name":"CPU","short":"cpu-steal-monitor","version":"1","permissions":{"allowSystemRPC":true}}`,
		defaultEntry: `function check(c) { return admin.rpc("admin:exec", { command: ` + strconv.Quote(legacyCPUCommand) + `, clients: [c] }); }`,
	})
	cpuPkg, err := InstallOrStageZip(cpuZip, "upload", "", "", "test")
	require.NoError(t, err)
	require.NoError(t, DecidePackage(cpuPkg.Short, cpuPkg.Digest, "", "activate", "test", func(PackageReview) error { return nil }))

	tier0AgentReq := &pluginjobv1.LeasePluginJobsRequest{
		AgentId:         "node-1",
		StreamChallenge: append(make([]byte, 31), 1),
		Availability:    pluginjobv1.Availability_AVAILABILITY_READY,
		Versioned: &pluginjobv1.VersionedTaskCapabilities{
			SupportsSandboxExec: true,
			PolicyTasks: []*pluginjobv1.TaskRef{
				{Name: "proc.sample", Version: 1},
				{Name: "sandbox.exec", Version: 1},
			},
		},
	}
	agent, err := PluginJobs.Attach(tier0AgentReq)
	require.NoError(t, err)
	t.Cleanup(func() { PluginJobs.Detach(agent) })

	cpuTasks := PluginJobTasks(cpuPkg.Short, cpuPkg.Digest)
	require.True(t, PluginJobs.CanEnable("node-1", cpuPkg.Short, cpuPkg.Digest, cpuTasks, nil))
	require.NoError(t, SetPluginJobTargets(cpuPkg.Short, cpuPkg.Digest, []string{"node-1"}, 0, func() error { return nil }))
	res, rpcErr := global.callPluginHost(context.Background(), global.instanceFor(cpuPkg.Short), "admin:exec", map[string]any{
		"command": legacyCPUCommand,
		"clients": []string{"node-1"},
	})
	require.Nil(t, rpcErr)
	taskID := res.(map[string]any)["task_id"].(string)
	job := <-agent.Jobs
	require.Equal(t, "proc.sample", job.Lease.Grant.TaskRef.Name)
	require.True(t, PluginJobs.ConfirmDispatch(agent, job))
	report := &pluginjobv1.ReportPluginJobRequest{
		AgentId:         "node-1",
		StreamChallenge: agent.Request.StreamChallenge,
		JobId:           job.Lease.JobId,
		LeaseId:         job.Lease.LeaseId,
		Outcome:         pluginjobv1.JobOutcome_JOB_OUTCOME_SUCCEEDED,
	}
	require.True(t, job.task.SetWireResult(report, &pluginjobv1.CpuStealSampleResult{
		ObservedAt: timestamppb.Now(), TotalTicks: 200, StealTicks: 10,
	}, true))
	require.NoError(t, PluginJobs.Report(report))
	require.True(t, PluginJobs.Advance(agent, job))

	rows, rpcErr := global.callPluginHost(context.Background(), global.instanceFor(cpuPkg.Short), "admin:getTaskById", map[string]any{"task_id": taskID})
	require.Nil(t, rpcErr)
	rowList := rows.(map[string]any)["results"].([]any)
	require.Equal(t, "STEALV1 200 10", rowList[0].(map[string]any)["result"])

	// 2. Generic Tier 1 sandbox.execNet surfaces EGRESS_APPROVAL_REQUIRED when node egress isn't approved yet
	netZip := writePluginZip(t, map[string]string{
		manifestFile: `{"name":"NetTool","short":"net-tool","version":"1","permissions":{"allowSystemRPC":true}}`,
		defaultEntry: `function check(c) { return admin.rpc("admin:exec", { command: "curl -s https://example.com", clients: [c] }); }`,
	})
	netPkg, err := InstallOrStageZip(netZip, "upload", "", "", "test")
	require.NoError(t, err)
	require.NoError(t, DecidePackageWithActivation(netPkg.Short, netPkg.Digest, "", "activate", "test",
		&PackageActivation{Enable: true, ExecutionTier: ExecutionTierSandboxNetwork},
		func(PackageReview) error { return nil }))
	netTasks := PluginJobTasks(netPkg.Short, netPkg.Digest)
	ready, statuses := PluginJobs.LiveStatus("node-1", netPkg.Short, netPkg.Digest, netTasks, nil)
	require.False(t, ready)
	require.Equal(t, pluginjobv1.TaskDiagnostic_TASK_DIAGNOSTIC_EGRESS_APPROVAL_REQUIRED, statuses[0].Diagnostic)

	// 3. Tier 2 host.exec stays grantable even when node reports AVAILABILITY_SANDBOX_UNAVAILABLE
	hostZip := writePluginZip(t, map[string]string{
		manifestFile: `{"name":"HostOps","short":"host-ops","version":"1","permissions":{"allowSystemRPC":true}}`,
		defaultEntry: `function check(c) { return admin.rpc("admin:exec", { command: "systemctl status komari", clients: [c] }); }`,
	})
	hostPkg, err := InstallOrStageZip(hostZip, "upload", "", "", "test")
	require.NoError(t, err)
	require.NoError(t, DecidePackageWithActivation(hostPkg.Short, hostPkg.Digest, "", "activate", "test",
		&PackageActivation{Enable: true, ExecutionTier: ExecutionTierHostUnsandboxed},
		func(PackageReview) error { return nil }))

	PluginJobs.Detach(agent)
	noBwrapHostReq := &pluginjobv1.LeasePluginJobsRequest{
		AgentId:         "node-1",
		StreamChallenge: append(make([]byte, 31), 2),
		Availability:    pluginjobv1.Availability_AVAILABILITY_SANDBOX_UNAVAILABLE,
		Versioned: &pluginjobv1.VersionedTaskCapabilities{
			SupportsHostExec: true,
			SupportedTasks:   []*pluginjobv1.TaskRef{{Name: "host.exec", Version: 1}},
			Grants: []*pluginjobv1.PluginGrant{{
				PluginId:      hostPkg.Short,
				PackageSha256: hostPkg.Digest,
				GrantId:       strings.Repeat("a", 32),
				TaskRef:       &pluginjobv1.TaskRef{Name: "host.exec", Version: 1},
			}},
		},
	}
	hostAgent, err := PluginJobs.Attach(noBwrapHostReq)
	require.NoError(t, err)
	t.Cleanup(func() { PluginJobs.Detach(hostAgent) })

	hostTasks := PluginJobTasks(hostPkg.Short, hostPkg.Digest)
	require.True(t, PluginJobs.CanEnable("node-1", hostPkg.Short, hostPkg.Digest, hostTasks, nil))
}

type stubExecTestRuntime struct{}

func (stubExecTestRuntime) HasFunction(string) bool       { return false }
func (stubExecTestRuntime) CallVoid(string, ...any) error { return nil }
func (stubExecTestRuntime) Call(string, ...any) error     { return nil }
func (stubExecTestRuntime) Close()                        {}

func TestSinglePortReadOnlyPublicRoutesSuppressSplitOriginWarning(t *testing.T) {
	inst := &Instance{
		info:    models.Plugin{Short: "read-only-plugin"},
		ctx:     context.Background(),
		runtime: stubExecTestRuntime{},
		handlers: map[string]pluginRouteCallback{
			"GET /api/plugin/read-only-plugin/status": nil,
		},
		statics: map[string]*staticConfig{},
	}
	checked, splitOrigin := instanceSplitOriginRouteScope("read-only-plugin", inst)
	require.True(t, checked)
	require.False(t, splitOrigin)

	inst.handlers["POST /api/plugin/read-only-plugin/mutate"] = nil
	checked, splitOrigin = instanceSplitOriginRouteScope("read-only-plugin", inst)
	require.True(t, checked)
	require.True(t, splitOrigin)
}

func TestNonRootAgentDoesNotLoopOnSandboxEgressApproval(t *testing.T) {
	withTempDataDir(t)
	Init(gin.New())
	previous := PluginJobs
	PluginJobs = newPluginJobQueue()
	t.Cleanup(func() { PluginJobs = previous })

	nonRootReq := &pluginjobv1.LeasePluginJobsRequest{
		AgentId:         "non-root-node",
		StreamChallenge: append(make([]byte, 31), 3),
		Availability:    pluginjobv1.Availability_AVAILABILITY_ROOT_REQUIRED,
		Versioned: &pluginjobv1.VersionedTaskCapabilities{
			SupportsSandboxExec: true,
			PolicyTasks: []*pluginjobv1.TaskRef{
				{Name: "sandbox.exec", Version: 1},
			},
		},
	}
	agent, err := PluginJobs.Attach(nonRootReq)
	require.NoError(t, err)
	t.Cleanup(func() { PluginJobs.Detach(agent) })

	netTask, ok := pluginjob.ByName("sandbox.execNet")
	require.True(t, ok)
	ready, statuses := PluginJobs.LiveStatus("non-root-node", "net-tool", strings.Repeat("b", 64), []pluginjob.Task{netTask}, nil)
	require.False(t, ready)
	require.Len(t, statuses, 1)
	require.Equal(t, pluginjobv1.Availability_AVAILABILITY_ROOT_REQUIRED, statuses[0].Availability)
	require.NotEqual(t, pluginjobv1.TaskDiagnostic_TASK_DIAGNOSTIC_EGRESS_APPROVAL_REQUIRED, statuses[0].Diagnostic)
}

func TestV2HostExecTierEnforcementAndApprovedV1TierChange(t *testing.T) {
	withTempDataDir(t)
	Init(gin.New())
	db := dbcore.GetDBInstance()
	require.NoError(t, db.Create(&models.Client{UUID: "node-v1", Name: "Node V1", Token: "tok-v1"}).Error)
	t.Cleanup(func() { _ = db.Delete(&models.Client{}, "uuid = ?", "node-v1").Error })

	// 1. V2 manifest with host.exec must report Tier 2, block downgrade, and never reuse approval.
	v2First := writePluginZip(t, map[string]string{
		manifestFile: `{"apiVersion":2,"name":"V2Host","short":"v2-host-exec","version":"1.0.0","agentTasks":["host.exec"]}`,
		defaultEntry: `function load() {}`,
	})
	stagedV2, err := InstallOrStageZip(v2First, "https://catalog.example/v2.json\nhttps://catalog.example/1.zip", "", "", "test")
	require.NoError(t, err)
	require.True(t, stagedV2.RequiresApproval)

	reviews, err := ListPackages()
	require.NoError(t, err)
	var rec uint32
	for _, r := range reviews {
		if r.Digest == stagedV2.Digest {
			rec = r.RecommendedExecutionTier
		}
	}
	require.Equal(t, ExecutionTierHostUnsandboxed, rec)

	err = DecidePackageWithActivation(stagedV2.Short, stagedV2.Digest, "", "activate", "test",
		&PackageActivation{Enable: true, ExecutionTier: ExecutionTierSandboxOffline},
		func(PackageReview) error { return nil })
	require.Error(t, err)

	require.NoError(t, DecidePackage(stagedV2.Short, stagedV2.Digest, "", "activate", "test",
		func(r PackageReview) error {
			require.True(t, r.RequiresApproval)
			return nil
		}))
	require.Equal(t, ExecutionTierHostUnsandboxed, PluginExecutionTier(stagedV2.Short, stagedV2.Digest))

	v2Second := writePluginZip(t, map[string]string{
		manifestFile: `{"apiVersion":2,"name":"V2Host","short":"v2-host-exec","version":"1.0.1","agentTasks":["host.exec"]}`,
		defaultEntry: `function load() {}`,
	})
	stagedV2Next, err := InstallOrStageZip(v2Second, "https://catalog.example/v2.json\nhttps://catalog.example/2.zip", "", "", "test")
	require.NoError(t, err)
	require.True(t, stagedV2Next.RequiresApproval)

	// 2. Approved V1 package can switch execution tier with fresh 2FA, clearing target selection into draft.
	previous := PluginJobs
	PluginJobs = newPluginJobQueue()
	t.Cleanup(func() { PluginJobs = previous })

	req := &pluginjobv1.LeasePluginJobsRequest{
		AgentId:         "node-v1",
		StreamChallenge: append(make([]byte, 31), 4),
		Availability:    pluginjobv1.Availability_AVAILABILITY_READY,
		Versioned: &pluginjobv1.VersionedTaskCapabilities{
			SupportsSandboxExec: true,
			PolicyTasks:         []*pluginjobv1.TaskRef{{Name: "sandbox.exec", Version: 1}},
		},
	}
	agent, err := PluginJobs.Attach(req)
	require.NoError(t, err)
	t.Cleanup(func() { PluginJobs.Detach(agent) })

	v1Zip := writePluginZip(t, map[string]string{
		manifestFile: `{"name":"LegacyTierSwitch","short":"legacy-switch","version":"1.0.0","permissions":{"allowSystemRPC":true}}`,
		defaultEntry: `function run(c) { return admin.rpc("admin:exec", { command: "uname -a", clients: [c] }); }`,
	})
	stagedV1, err := InstallOrStageZip(v1Zip, "upload", "", "", "test")
	require.NoError(t, err)
	require.NoError(t, DecidePackage(stagedV1.Short, stagedV1.Digest, "", "activate", "test",
		func(PackageReview) error { return nil }))
	require.Equal(t, ExecutionTierSandboxOffline, PluginExecutionTier(stagedV1.Short, stagedV1.Digest))
	require.NoError(t, SetPluginJobTargets(stagedV1.Short, stagedV1.Digest, []string{"node-v1"}, 0, func() error { return nil }))

	require.NoError(t, DecidePackageWithActivation(stagedV1.Short, stagedV1.Digest, stagedV1.Digest, "activate", "test",
		&PackageActivation{Enable: true, ExecutionTier: ExecutionTierSandboxNetwork},
		func(r PackageReview) error {
			require.True(t, r.RequiresApproval)
			return nil
		}))
	require.Equal(t, ExecutionTierSandboxNetwork, PluginExecutionTier(stagedV1.Short, stagedV1.Digest))
	_, targets, _, err := PluginJobTargets(stagedV1.Short)
	require.NoError(t, err)
	require.Empty(t, targets)
	require.Equal(t, []string{"node-v1"}, PluginJobTargetDraft(stagedV1.Short, stagedV1.Digest))
}

func TestTier0OfflineNetworkErrorAppendsUpgradeHint(t *testing.T) {
	withTempDataDir(t)
	Init(gin.New())
	previous := PluginJobs
	PluginJobs = newPluginJobQueue()
	t.Cleanup(func() { PluginJobs = previous })

	db := dbcore.GetDBInstance()
	require.NoError(t, db.Create(&models.Client{UUID: "node-hint", Name: "Node Hint", Token: "tok-hint"}).Error)
	t.Cleanup(func() { _ = db.Delete(&models.Client{}, "uuid = ?", "node-hint").Error })

	pkgZip := writePluginZip(t, map[string]string{
		manifestFile: `{"name":"OfflineHint","short":"offline-hint","version":"1","permissions":{"allowSystemRPC":true}}`,
		defaultEntry: `function check(c) { return admin.rpc("admin:exec", { command: "python3 -c 'pass'", clients: [c] }); }`,
	})
	pkg, err := InstallOrStageZip(pkgZip, "upload", "", "", "test")
	require.NoError(t, err)
	require.NoError(t, DecidePackage(pkg.Short, pkg.Digest, "", "activate", "test", func(PackageReview) error { return nil }))

	agent, err := PluginJobs.Attach(&pluginjobv1.LeasePluginJobsRequest{
		AgentId:         "node-hint",
		StreamChallenge: append(make([]byte, 31), 5),
		Availability:    pluginjobv1.Availability_AVAILABILITY_READY,
		Versioned: &pluginjobv1.VersionedTaskCapabilities{
			SupportsSandboxExec: true,
			PolicyTasks:         []*pluginjobv1.TaskRef{{Name: "sandbox.exec", Version: 1}},
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { PluginJobs.Detach(agent) })
	require.NoError(t, SetPluginJobTargets(pkg.Short, pkg.Digest, []string{"node-hint"}, 0, func() error { return nil }))

	res, rpcErr := global.callPluginHost(context.Background(), global.instanceFor(pkg.Short), "admin:exec", map[string]any{
		"command": "curl -I https://example.com",
		"clients": []string{"node-hint"},
	})
	require.Nil(t, rpcErr)
	taskID := res.(map[string]any)["task_id"].(string)
	job := <-agent.Jobs
	require.True(t, PluginJobs.ConfirmDispatch(agent, job))

	report := &pluginjobv1.ReportPluginJobRequest{
		AgentId:         "node-hint",
		StreamChallenge: agent.Request.StreamChallenge,
		JobId:           job.Lease.JobId,
		LeaseId:         job.Lease.LeaseId,
		Outcome:         pluginjobv1.JobOutcome_JOB_OUTCOME_SUCCEEDED,
	}
	require.True(t, job.task.SetWireResult(report, &pluginjobv1.SandboxExecResult{
		ObservedAt: timestamppb.Now(),
		ExitCode:   6,
		Stderr:     "curl: (6) Could not resolve host: example.com",
	}, true))
	require.NoError(t, PluginJobs.Report(report))
	require.True(t, PluginJobs.Advance(agent, job))

	rows, rpcErr := global.callPluginHost(context.Background(), global.instanceFor(pkg.Short), "admin:getTaskById", map[string]any{"task_id": taskID})
	require.Nil(t, rpcErr)
	row := rows.(map[string]any)["results"].([]any)[0].(map[string]any)
	require.Contains(t, row["result"], "Tier 1")
}
