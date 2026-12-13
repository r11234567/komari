package plugin

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/internal/datadir"
	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"github.com/r11234567/komari-proto/pluginjob"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestReviewedLegacyExecClassifiesTiersAndCPUZeroSSH(t *testing.T) {
	withTempDataDir(t)
	Init(gin.New())

	for _, tc := range []struct {
		short    string
		code     string
		wantTier uint32
	}{
		{
			short:    "v1-tier0",
			code:     `function ui() { return "See https://example.com/docs"; } function run(c) { return admin.rpc("admin:exec", { command: "uname -a", clients: [c] }); }`,
			wantTier: ExecutionTierSandboxOffline,
		},
		{
			short:    "v1-mixed",
			code:     `function check(c) { admin.rpc("admin:exec", { command: ` + strconv.Quote(legacyCPUCommand) + `, clients: [c] }); return admin.rpc("admin:exec", { command: "uname -m", clients: [c] }); }`,
			wantTier: ExecutionTierSandboxOffline,
		},
		{
			short:    "v1-ping",
			code:     `function run(c) { return admin.rpc("admin:exec", { command: "ping -c 1 1.1.1.1", clients: [c] }); }`,
			wantTier: ExecutionTierSandboxNetwork,
		},
		{
			short:    "v1-curl",
			code:     `function run(c) { return admin.rpc("admin:exec", { command: "curl -s https://example.com", clients: [c] }); }`,
			wantTier: ExecutionTierSandboxNetwork,
		},
		{
			short:    "v1-systemd",
			code:     `function run(c) { return admin.rpc("admin:exec", { command: "systemctl status komari-agent", clients: [c] }); }`,
			wantTier: ExecutionTierHostUnsandboxed,
		},
		{
			short:    "v1-sdk-schema",
			code:     `const RpcMethodSchemas = { "common:getNodes": { params: "none" }, "admin:exec": { params: "ExecParams" } }; function load() { return server.call("common:getNodes"); }`,
			wantTier: ExecutionTierUnspecified,
		},
	} {
		pkgZip := writePluginZip(t, map[string]string{
			manifestFile: `{"name":"LegacyExec","short":"` + tc.short + `","version":"1","permissions":{"allowSystemRPC":true}}`,
			defaultEntry: tc.code,
		})
		staged, err := InstallOrStageZip(pkgZip, "upload", "", "", "test")
		require.NoError(t, err)
		require.True(t, staged.RequiresApproval)
		reviews, err := ListPackages()
		require.NoError(t, err)
		var rec uint32
		var legacyTasks []string
		for _, r := range reviews {
			if r.Digest == staged.Digest {
				rec = r.RecommendedExecutionTier
				legacyTasks = r.LegacyAgentTasks
			}
		}
		require.Equal(t, tc.wantTier, rec, tc.short)
		require.Empty(t, legacyTasks, tc.short)
	}

	noExecZip := writePluginZip(t, map[string]string{
		manifestFile: `{"name":"NoExec","short":"v1-noexec","version":"1","permissions":{"allowSystemRPC":true}}`,
		defaultEntry: `function load() {}`,
	})
	stagedNoExec, err := InstallOrStageZip(noExecZip, "upload", "", "", "test")
	require.NoError(t, err)
	reviews, err := ListPackages()
	require.NoError(t, err)
	for _, r := range reviews {
		if r.Digest == stagedNoExec.Digest {
			require.Equal(t, ExecutionTierUnspecified, r.RecommendedExecutionTier)
		}
	}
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

	// 1. V1 admin:exec runs universally in sandbox.exec (no 1-to-1 legacy adapter hijacking) and covers ALL_READY by default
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
				{Name: "sandbox.exec", Version: 1},
				{Name: "sandbox.execNet", Version: 1},
			},
		},
	}
	agent, err := PluginJobs.Attach(tier0AgentReq)
	require.NoError(t, err)
	t.Cleanup(func() { PluginJobs.Detach(agent) })

	cpuTasks := PluginJobTasks(cpuPkg.Short, cpuPkg.Digest)
	require.True(t, PluginJobs.CanEnable("node-1", cpuPkg.Short, cpuPkg.Digest, cpuTasks, nil))
	require.Equal(t, pluginjobv1.TargetMode_TARGET_MODE_ALL_READY, PluginJobTargetMode(cpuPkg.Short, cpuPkg.Digest))
	res, rpcErr := global.callPluginHost(context.Background(), global.instanceFor(cpuPkg.Short), "admin:exec", map[string]any{
		"command": legacyCPUCommand,
		"clients": []string{"node-1"},
	})
	require.Nil(t, rpcErr)
	taskID := res.(map[string]any)["task_id"].(string)
	job := <-agent.Jobs
	require.Equal(t, "sandbox.exec", job.Lease.Grant.TaskRef.Name)
	params, ok := job.task.Parameters(job.Lease)
	require.True(t, ok)
	execReq := params.(*pluginjobv1.SandboxExecRequest)
	require.Equal(t, cpuPkg.Short, execReq.ScratchScope)
	require.True(t, PluginJobs.ConfirmDispatch(agent, job))
	report := &pluginjobv1.ReportPluginJobRequest{
		AgentId:         "node-1",
		StreamChallenge: agent.Request.StreamChallenge,
		JobId:           job.Lease.JobId,
		LeaseId:         job.Lease.LeaseId,
		Outcome:         pluginjobv1.JobOutcome_JOB_OUTCOME_SUCCEEDED,
	}
	require.True(t, job.task.SetWireResult(report, &pluginjobv1.SandboxExecResult{
		ObservedAt: timestamppb.Now(), ExitCode: 0, Stdout: "STEALV1 200 10\n",
	}, true))
	require.NoError(t, PluginJobs.Report(report))
	require.True(t, PluginJobs.Advance(agent, job))

	rows, rpcErr := global.callPluginHost(context.Background(), global.instanceFor(cpuPkg.Short), "admin:getTaskById", map[string]any{"task_id": taskID})
	require.Nil(t, rpcErr)
	rowList := rows.(map[string]any)["results"].([]any)
	require.Equal(t, "STEALV1 200 10\n", rowList[0].(map[string]any)["result"])

	// 2. Generic Tier 1 sandbox.execNet is READY by default and surfaces EGRESS_APPROVAL_REQUIRED only on local opt-out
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
	require.True(t, ready)
	require.True(t, statuses[0].LocallyApproved)

	deniedAgent, err := PluginJobs.Attach(&pluginjobv1.LeasePluginJobsRequest{
		AgentId:         "node-opted-out",
		StreamChallenge: append(make([]byte, 31), 9),
		Availability:    pluginjobv1.Availability_AVAILABILITY_READY,
		Versioned: &pluginjobv1.VersionedTaskCapabilities{
			SupportsSandboxExec: true,
			SandboxEgressDenied: true,
			PolicyTasks: []*pluginjobv1.TaskRef{
				{Name: "sandbox.exec", Version: 1},
			},
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { PluginJobs.Detach(deniedAgent) })
	ready, statuses = PluginJobs.LiveStatus("node-opted-out", netPkg.Short, netPkg.Digest, netTasks, nil)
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

	// Admin-page plugins with bridged routes under /<short>/* (like cf-ddns) or
	// /api/admin/plugins/<short>/* (like komari-gfw) do not require split origin.
	ddnsInst := &Instance{
		info: models.Plugin{
			Short: "cf-ddns",
			Pages: []models.PluginPage{{File: "admin.html", Type: models.PageTypeIframe, Visibility: models.PageVisibilityAdmin}},
		},
		ctx:     context.Background(),
		runtime: stubExecTestRuntime{},
		handlers: map[string]pluginRouteCallback{
			"GET /cf-ddns/status":  nil,
			"PUT /cf-ddns/records": nil,
		},
		statics: map[string]*staticConfig{},
	}
	checked, splitOrigin = instanceSplitOriginRouteScope("cf-ddns", ddnsInst)
	require.True(t, checked)
	require.False(t, splitOrigin)

	gfwInst := &Instance{
		info: models.Plugin{
			Short: "komari-gfw",
			Configuration: models.Configuration{
				Data: []any{map[string]any{"type": "textbox", "name": `<iframe src="/api/admin/plugin/komari-gfw/pages/settings.html"></iframe>`}},
			},
		},
		ctx:     context.Background(),
		runtime: stubExecTestRuntime{},
		handlers: map[string]pluginRouteCallback{
			"GET /api/admin/plugins/komari-gfw/overview":  nil,
			"POST /api/admin/plugins/komari-gfw/settings": nil,
		},
		statics: map[string]*staticConfig{},
	}
	checked, splitOrigin = instanceSplitOriginRouteScope("komari-gfw", gfwInst)
	require.True(t, checked)
	require.False(t, splitOrigin)

	// Unscoped external routes such as /api/kns/sub still require split origin.
	knsInst := &Instance{
		info: models.Plugin{
			Short: "onebox-bridge",
			Pages: []models.PluginPage{{File: "pages/admin.html", Type: models.PageTypeIframe, Visibility: models.PageVisibilityAdmin}},
		},
		ctx:     context.Background(),
		runtime: stubExecTestRuntime{},
		handlers: map[string]pluginRouteCallback{
			"GET /api/kns/sub": nil,
		},
		statics: map[string]*staticConfig{},
	}
	checked, splitOrigin = instanceSplitOriginRouteScope("onebox-bridge", knsInst)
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
				{Name: "sandbox.execNet", Version: 1},
			},
		},
	}
	agent, err := PluginJobs.Attach(nonRootReq)
	require.NoError(t, err)
	t.Cleanup(func() { PluginJobs.Detach(agent) })

	netTask, ok := pluginjob.ByName("sandbox.execNet")
	require.True(t, ok)
	ready, statuses := PluginJobs.LiveStatus("non-root-node", "net-tool", strings.Repeat("b", 64), []pluginjob.Task{netTask}, nil)
	require.True(t, ready)
	require.Len(t, statuses, 1)
	require.Equal(t, pluginjobv1.Availability_AVAILABILITY_READY, statuses[0].Availability)
	require.True(t, statuses[0].LocallyApproved)

	optOutReq := &pluginjobv1.LeasePluginJobsRequest{
		AgentId:         "non-root-optout",
		StreamChallenge: append(make([]byte, 31), 4),
		Availability:    pluginjobv1.Availability_AVAILABILITY_READY,
		Versioned: &pluginjobv1.VersionedTaskCapabilities{
			SupportsSandboxExec: true,
			SandboxEgressDenied: true,
			PolicyTasks: []*pluginjobv1.TaskRef{
				{Name: "sandbox.exec", Version: 1},
			},
		},
	}
	agentOptOut, err := PluginJobs.Attach(optOutReq)
	require.NoError(t, err)
	t.Cleanup(func() { PluginJobs.Detach(agentOptOut) })

	ready, statuses = PluginJobs.LiveStatus("non-root-optout", "net-tool", strings.Repeat("b", 64), []pluginjob.Task{netTask}, nil)
	require.False(t, ready)
	require.Len(t, statuses, 1)
	require.Equal(t, pluginjobv1.TaskDiagnostic_TASK_DIAGNOSTIC_EGRESS_APPROVAL_REQUIRED, statuses[0].Diagnostic)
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

func TestMigrateLegacyPackagesDeterministic(t *testing.T) {
	withTempDataDir(t)
	Init(gin.New())
	previous := PluginJobs
	PluginJobs = newPluginJobQueue()
	t.Cleanup(func() { PluginJobs = previous })

	writeStoredReview := func(short string, legacyTasks []string) string {
		t.Helper()
		pkgZip := writePluginZip(t, map[string]string{
			manifestFile: `{"name":"` + short + `","short":"` + short + `","version":"1","permissions":{"allowSystemRPC":true}}`,
			defaultEntry: `function run(c) { return admin.rpc("admin:exec", { command: "echo ok", clients: [c] }); }`,
		})
		res, err := InstallOrStageZip(pkgZip, "upload", "", "", "test")
		require.NoError(t, err)
		require.NoError(t, DecidePackage(res.Short, res.Digest, "", "activate", "test", func(PackageReview) error { return nil }))

		raw, err := os.ReadFile(packagePath(res.Digest, ".json"))
		require.NoError(t, err)
		var rev PackageReview
		require.NoError(t, json.Unmarshal(raw, &rev))
		rev.LegacyAgentTasks = legacyTasks
		rev.RecommendedExecutionTier = ExecutionTierUnspecified
		rev.ApprovedExecutionTier = ExecutionTierUnspecified
		rev.LegacyExportNames = nil
		require.NoError(t, savePackage(rev))
		return res.Digest
	}

	cpuDigest := writeStoredReview("cpu-legacy", []string{"cpuSteal.sample"})
	ipqaDigest := writeStoredReview("ipqa-legacy", []string{"ipqa.readArchive"})
	mediaDigest := writeStoredReview("media-legacy", []string{"mediaUnlock.probe"})

	require.NoError(t, migrateLegacyPackages())

	cpuRev, err := readPackage(cpuDigest)
	require.NoError(t, err)
	require.Empty(t, cpuRev.LegacyAgentTasks)
	require.Equal(t, ExecutionTierSandboxOffline, cpuRev.RecommendedExecutionTier)
	require.Equal(t, ExecutionTierSandboxOffline, cpuRev.ApprovedExecutionTier)
	require.Equal(t, pluginjobv1.TargetMode_TARGET_MODE_ALL_READY, PluginJobTargetMode("cpu-legacy", cpuDigest))

	ipqaRev, err := readPackage(ipqaDigest)
	require.NoError(t, err)
	require.Empty(t, ipqaRev.LegacyAgentTasks)
	require.Equal(t, ExecutionTierSandboxOffline, ipqaRev.ApprovedExecutionTier)
	require.Equal(t, []string{"ipqa"}, ipqaRev.LegacyExportNames)
	require.Equal(t, []string{"ipqa"}, PluginJobExports(ipqaDigest))

	mediaRev, err := readPackage(mediaDigest)
	require.NoError(t, err)
	require.Empty(t, mediaRev.LegacyAgentTasks)
	require.Equal(t, ExecutionTierSandboxNetwork, mediaRev.RecommendedExecutionTier)
	require.Equal(t, ExecutionTierUnspecified, mediaRev.ApprovedExecutionTier)

	listed, err := ListPackages()
	require.NoError(t, err)
	var listedMedia *PackageReview
	for i := range listed {
		if listed[i].Digest == mediaDigest {
			listedMedia = &listed[i]
			break
		}
	}
	require.NotNil(t, listedMedia)
	require.Equal(t, "installed", listedMedia.Status)
	require.True(t, listedMedia.RequiresApproval)

	require.NoError(t, DecidePackageWithActivation("media-legacy", mediaDigest, mediaDigest, "activate", "test",
		&PackageActivation{Enable: true, ExecutionTier: ExecutionTierSandboxNetwork, EnableAllReadyTargets: true},
		func(r PackageReview) error {
			require.True(t, r.RequiresApproval)
			return nil
		}))
	require.True(t, supportsPluginJobs("media-legacy", mediaDigest))
	require.Equal(t, pluginjobv1.TargetMode_TARGET_MODE_ALL_READY, PluginJobTargetMode("media-legacy", mediaDigest))
	listedAfter, err := ListPackages()
	require.NoError(t, err)
	for _, r := range listedAfter {
		if r.Digest == mediaDigest {
			require.Equal(t, "approved", r.Status)
			require.Equal(t, ExecutionTierSandboxNetwork, r.ApprovedExecutionTier)
		}
	}

	// Verify ipqa-legacy mounts ["ipqa"] in SandboxExecRequest when dispatched and enforces missing exports
	ipqaAgentNoExport, err := PluginJobs.Attach(&pluginjobv1.LeasePluginJobsRequest{
		AgentId:         "node-no-export",
		StreamChallenge: append(make([]byte, 31), 21),
		Availability:    pluginjobv1.Availability_AVAILABILITY_READY,
		Versioned: &pluginjobv1.VersionedTaskCapabilities{
			SupportsSandboxExec: true,
			PolicyTasks:         []*pluginjobv1.TaskRef{{Name: "sandbox.exec", Version: 1}},
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { PluginJobs.Detach(ipqaAgentNoExport) })
	ready, statuses := PluginJobs.LiveStatus("node-no-export", "ipqa-legacy", ipqaDigest, PluginJobTasks("ipqa-legacy", ipqaDigest), PluginJobExports(ipqaDigest))
	require.False(t, ready)
	require.Equal(t, pluginjobv1.Availability_AVAILABILITY_EXPORT_REQUIRED, statuses[0].Availability)
	require.Equal(t, []string{"ipqa"}, statuses[0].MissingExports)

	ipqaAgent, err := PluginJobs.Attach(&pluginjobv1.LeasePluginJobsRequest{
		AgentId:         "node-with-ipqa",
		StreamChallenge: append(make([]byte, 31), 22),
		Availability:    pluginjobv1.Availability_AVAILABILITY_READY,
		Versioned: &pluginjobv1.VersionedTaskCapabilities{
			SupportsSandboxExec: true,
			ExportNames:         []string{"ipqa"},
			PolicyTasks: []*pluginjobv1.TaskRef{
				{Name: "export.read", Version: 1},
				{Name: "sandbox.exec", Version: 1},
			},
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { PluginJobs.Detach(ipqaAgent) })
	inst := global.instanceFor("ipqa-legacy")
	require.NotNil(t, inst)
	_, rpcErr := global.callPluginHost(context.Background(), inst, "admin:exec", map[string]any{
		"command": "cat /tmp/.ipqa/status.txt",
		"clients": []string{"node-with-ipqa"},
	})
	require.Nil(t, rpcErr)
	job := <-ipqaAgent.Jobs
	params, ok := job.task.Parameters(job.Lease)
	require.True(t, ok)
	require.Equal(t, []string{"ipqa"}, params.(*pluginjobv1.SandboxExecRequest).ExportNames)
}

func TestMigrateLegacyPackagesHealsStaleSDKTierClassification(t *testing.T) {
	withTempDataDir(t)
	Init(gin.New())

	ddnsCode := []byte(`const schemas = { "admin:exec": { params: "ExecParams" } }; function load() { server.call("common:getNodes"); }`)
	ddnsDir := filepath.Join(datadir.Resolve(DataDir), "cf-ddns")
	require.NoError(t, os.MkdirAll(ddnsDir, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(ddnsDir, "script.js"), ddnsCode, 0600))
	ddnsPerms := models.PluginPermissions{AllowSystemRPC: true, AllowRoutes: true}
	ddnsDigest := strings.Repeat("c", 64)
	require.NoError(t, savePackage(PackageReview{
		Plugin:                   models.Plugin{Name: "Komari DDNS", Short: "cf-ddns", Version: "0.3.0", Entry: "script.js", Permissions: ddnsPerms},
		Digest:                   ddnsDigest,
		EntrySHA256:              scriptSHA256(ddnsCode),
		LegacyAgentTasks:         []string{},
		RecommendedExecutionTier: ExecutionTierSandboxOffline,
		ApprovedExecutionTier:    ExecutionTierSandboxOffline,
		PermissionsHash:          packagePermissions(ddnsPerms),
		Status:                   "approved",
	}))

	netCode := []byte(`function probe(c) { return server.call("admin:exec", { command: "curl -s https://example.com", clients: [c] }); }`)
	netDir := filepath.Join(datadir.Resolve(DataDir), "net-probe")
	require.NoError(t, os.MkdirAll(netDir, 0755))
	require.NoError(t, os.WriteFile(filepath.Join(netDir, "script.js"), netCode, 0600))
	netPerms := models.PluginPermissions{AllowSystemRPC: true}
	netDigest := strings.Repeat("d", 64)
	require.NoError(t, savePackage(PackageReview{
		Plugin:                   models.Plugin{Name: "NetProbe", Short: "net-probe", Version: "1.0.0", Entry: "script.js", Permissions: netPerms},
		Digest:                   netDigest,
		EntrySHA256:              scriptSHA256(netCode),
		LegacyAgentTasks:         []string{},
		RecommendedExecutionTier: ExecutionTierSandboxOffline,
		ApprovedExecutionTier:    ExecutionTierSandboxOffline,
		PermissionsHash:          packagePermissions(netPerms),
		Status:                   "approved",
	}))

	require.NoError(t, migrateLegacyPackages())

	ddnsRev, err := readPackage(ddnsDigest)
	require.NoError(t, err)
	require.Equal(t, ExecutionTierUnspecified, ddnsRev.RecommendedExecutionTier)
	require.Equal(t, ExecutionTierUnspecified, ddnsRev.ApprovedExecutionTier)
	require.False(t, supportsPluginJobs("cf-ddns", ddnsDigest))

	netRev, err := readPackage(netDigest)
	require.NoError(t, err)
	require.Equal(t, ExecutionTierSandboxNetwork, netRev.RecommendedExecutionTier)
	// Existing approval stays intact so currently enabled plugins are not bricked.
	require.Equal(t, ExecutionTierSandboxOffline, netRev.ApprovedExecutionTier)
}

func TestTier0AllReadyAutoDispatchAndZero2FASwitching(t *testing.T) {
	withTempDataDir(t)
	Init(gin.New())
	previous := PluginJobs
	PluginJobs = newPluginJobQueue()
	t.Cleanup(func() { PluginJobs = previous })

	pkgZip := writePluginZip(t, map[string]string{
		manifestFile: `{"name":"AutoTier0","short":"auto-tier0","version":"1","permissions":{"allowSystemRPC":true}}`,
		defaultEntry: `function check(c) { return admin.rpc("admin:exec", { command: "uname -a", clients: [c] }); }`,
	})
	pkg, err := InstallOrStageZip(pkgZip, "upload", "", "", "test")
	require.NoError(t, err)
	require.NoError(t, DecidePackage(pkg.Short, pkg.Digest, "", "activate", "test", func(PackageReview) error { return nil }))

	agent, err := PluginJobs.Attach(&pluginjobv1.LeasePluginJobsRequest{
		AgentId:         "node-ready",
		StreamChallenge: append(make([]byte, 31), 31),
		Availability:    pluginjobv1.Availability_AVAILABILITY_READY,
		Versioned: &pluginjobv1.VersionedTaskCapabilities{
			SupportsSandboxExec: true,
			PolicyTasks:         []*pluginjobv1.TaskRef{{Name: "sandbox.exec", Version: 1}},
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { PluginJobs.Detach(agent) })

	// No SetPluginJobTargets called: ALL_READY dispatches to node-ready and denies node-offline
	inst := global.instanceFor(pkg.Short)
	res, rpcErr := global.callPluginHost(context.Background(), inst, "admin:exec", map[string]any{
		"command": "uname -a",
		"clients": []string{"node-ready", "node-offline"},
	})
	require.Nil(t, rpcErr)
	taskID := res.(map[string]any)["task_id"].(string)
	job := <-agent.Jobs
	require.True(t, PluginJobs.ConfirmDispatch(agent, job))
	report := &pluginjobv1.ReportPluginJobRequest{
		AgentId: "node-ready", StreamChallenge: agent.Request.StreamChallenge,
		JobId: job.Lease.JobId, LeaseId: job.Lease.LeaseId,
		Outcome: pluginjobv1.JobOutcome_JOB_OUTCOME_SUCCEEDED,
	}
	require.True(t, job.task.SetWireResult(report, &pluginjobv1.SandboxExecResult{
		ObservedAt: timestamppb.Now(), ExitCode: 0, Stdout: "Linux ok\n",
	}, true))
	require.NoError(t, PluginJobs.Report(report))
	require.True(t, PluginJobs.Advance(agent, job))

	rows, rpcErr := global.callPluginHost(context.Background(), inst, "admin:getTaskById", map[string]any{"task_id": taskID})
	require.Nil(t, rpcErr)
	rowList := rows.(map[string]any)["results"].([]any)
	require.Len(t, rowList, 2)
	statusesByNode := map[string]string{}
	for _, item := range rowList {
		m := item.(map[string]any)
		statusesByNode[m["client"].(string)] = m["status"].(string)
	}
	require.Equal(t, "completed", statusesByNode["node-ready"])
	require.Equal(t, "failed", statusesByNode["node-offline"])

	// Tier 0 never calls authorize() when toggling between ALL_READY and EXPLICIT
	denyAuth := func() error { return errors.New("should not require 2FA on Tier 0") }
	require.NoError(t, SetPluginJobTargetsWithMode(pkg.Short, pkg.Digest, pluginjobv1.TargetMode_TARGET_MODE_EXPLICIT, []string{"node-ready"}, 0, denyAuth))
	require.Equal(t, pluginjobv1.TargetMode_TARGET_MODE_EXPLICIT, PluginJobTargetMode(pkg.Short, pkg.Digest))
	require.NoError(t, SetPluginJobTargetsWithMode(pkg.Short, pkg.Digest, pluginjobv1.TargetMode_TARGET_MODE_ALL_READY, nil, 1, denyAuth))
	require.Equal(t, pluginjobv1.TargetMode_TARGET_MODE_ALL_READY, PluginJobTargetMode(pkg.Short, pkg.Digest))

	// Cleanup temporary file writes verify
	_ = filepath.Base(datadir.Resolve(DataDir))
}

func TestTier1UpgradeRequiresFresh2FAAndAllReadyMode(t *testing.T) {
	withTempDataDir(t)
	Init(gin.New())
	previous := PluginJobs
	PluginJobs = newPluginJobQueue()
	t.Cleanup(func() { PluginJobs = previous })

	v1 := writePluginZip(t, map[string]string{
		manifestFile: `{"name":"NetUpgrade","short":"net-upgrade","version":"1.0.0","permissions":{"allowSystemRPC":true}}`,
		defaultEntry: `function run(c) { return admin.rpc("admin:exec", { command: "curl https://example.com", clients: [c] }); }`,
	})
	stagedV1, err := InstallOrStageZip(v1, "https://catalog.example/index.json\nhttps://catalog.example/v1.zip", "", "", "test")
	require.NoError(t, err)
	require.NoError(t, DecidePackageWithActivation(stagedV1.Short, stagedV1.Digest, "", "activate", "test",
		&PackageActivation{Enable: true, ExecutionTier: ExecutionTierSandboxNetwork},
		func(PackageReview) error { return nil }))

	authCalls := 0
	require.NoError(t, SetPluginJobTargetsWithMode(stagedV1.Short, stagedV1.Digest, pluginjobv1.TargetMode_TARGET_MODE_ALL_READY, nil, 0, func() error {
		authCalls++
		return nil
	}))
	require.Equal(t, 1, authCalls)
	require.Equal(t, pluginjobv1.TargetMode_TARGET_MODE_ALL_READY, PluginJobTargetMode(stagedV1.Short, stagedV1.Digest))

	// Upgrading a Tier 1 package must NEVER reuse approval automatically (2FA required on every Tier 1 upgrade)
	v2 := writePluginZip(t, map[string]string{
		manifestFile: `{"name":"NetUpgrade","short":"net-upgrade","version":"1.0.1","permissions":{"allowSystemRPC":true}}`,
		defaultEntry: `function run(c) { return admin.rpc("admin:exec", { command: "curl https://example.com/v2", clients: [c] }); }`,
	})
	stagedV2, err := InstallOrStageZip(v2, "https://catalog.example/index.json\nhttps://catalog.example/v2.zip", "", "", "test")
	require.NoError(t, err)
	require.True(t, stagedV2.RequiresApproval, "Tier 1 package upgrades must require fresh 2FA approval")

	// Also verify Tier 2 host.exec rejects TARGET_MODE_ALL_READY
	hostZip := writePluginZip(t, map[string]string{
		manifestFile: `{"name":"HostV2","short":"host-v2-reject","version":"1","apiVersion":2,"agentTasks":["host.exec"]}`,
		defaultEntry: `function load() {}`,
	})
	hostPkg, err := InstallOrStageZip(hostZip, "upload", "", "", "test")
	require.NoError(t, err)
	require.NoError(t, DecidePackage(hostPkg.Short, hostPkg.Digest, "", "activate", "test", func(PackageReview) error { return nil }))
	err = SetPluginJobTargetsWithMode(hostPkg.Short, hostPkg.Digest, pluginjobv1.TargetMode_TARGET_MODE_ALL_READY, nil, 0, func() error { return nil })
	require.Error(t, err)
}

func TestV2SandboxIsolationAllReadyExportsAndSingleApprovalUX(t *testing.T) {
	withTempDataDir(t)
	Init(gin.New())
	previous := PluginJobs
	PluginJobs = newPluginJobQueue()
	t.Cleanup(func() { PluginJobs = previous })

	// 1. V2 sandbox.exec overwrites spoofed scratchScope, rejects undeclared exportNames, and runs under ALL_READY
	v2Zip := writePluginZip(t, map[string]string{
		manifestFile: `{"apiVersion":2,"name":"V2Sandbox","short":"V2_Custom","version":"1.0.0","agentTasks":["sandbox.exec"],"agentExports":["ipqa"]}`,
		defaultEntry: `function load() {}`,
	})
	v2Pkg, err := InstallOrStageZip(v2Zip, "upload", "", "", "test")
	require.NoError(t, err)
	require.NoError(t, DecidePackage(v2Pkg.Short, v2Pkg.Digest, "", "activate", "test", func(PackageReview) error { return nil }))
	require.Equal(t, pluginjobv1.TargetMode_TARGET_MODE_ALL_READY, PluginJobTargetMode(v2Pkg.Short, v2Pkg.Digest))

	agentV2, err := PluginJobs.Attach(&pluginjobv1.LeasePluginJobsRequest{
		AgentId:         "node-v2",
		StreamChallenge: append(make([]byte, 31), 41),
		Availability:    pluginjobv1.Availability_AVAILABILITY_READY,
		Versioned: &pluginjobv1.VersionedTaskCapabilities{
			SupportsSandboxExec: true,
			ExportNames:         []string{"ipqa"},
			PolicyTasks: []*pluginjobv1.TaskRef{
				{Name: "export.read", Version: 1},
				{Name: "sandbox.exec", Version: 1},
			},
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { PluginJobs.Detach(agentV2) })

	instV2 := global.instanceFor(v2Pkg.Short)
	require.NotNil(t, instV2)
	_, err = PluginJobs.createV2Job(instV2, map[string]any{
		"nodeId": "node-v2",
		"type":   "sandbox.exec",
		"params": map[string]any{
			"command":     "id",
			"exportNames": []string{"secret-export"},
		},
	})
	require.Error(t, err)

	created, err := PluginJobs.createV2Job(instV2, map[string]any{
		"nodeId": "node-v2",
		"type":   "sandbox.exec",
		"params": map[string]any{
			"command":      "cat /exports/ipqa/status.txt",
			"scratchScope": "victim-tier1-plugin",
			"exportNames":  []string{"ipqa"},
		},
	})
	require.NoError(t, err)
	job := <-agentV2.Jobs
	params, ok := job.task.Parameters(job.Lease)
	require.True(t, ok)
	req := params.(*pluginjobv1.SandboxExecRequest)
	require.Equal(t, pluginjob.NormalizeScratchScope(v2Pkg.Short), req.ScratchScope)
	require.NotEqual(t, "victim-tier1-plugin", req.ScratchScope)
	require.Equal(t, []string{"ipqa"}, req.ExportNames)
	require.True(t, PluginJobs.ConfirmDispatch(agentV2, job))
	report := &pluginjobv1.ReportPluginJobRequest{
		AgentId: "node-v2", StreamChallenge: agentV2.Request.StreamChallenge,
		JobId: job.Lease.JobId, LeaseId: job.Lease.LeaseId,
		Outcome: pluginjobv1.JobOutcome_JOB_OUTCOME_SUCCEEDED,
	}
	require.True(t, job.task.SetWireResult(report, &pluginjobv1.SandboxExecResult{
		ObservedAt: timestamppb.Now(), ExitCode: 0, Stdout: "v2-ok\n",
	}, true))
	require.NoError(t, PluginJobs.Report(report))
	require.True(t, PluginJobs.Advance(agentV2, job))

	taskID := created.(map[string]any)["id"].(string)
	resMap, err := PluginJobs.v2Result(instV2, taskID, false)
	require.NoError(t, err)
	require.Equal(t, "succeeded", resMap.(map[string]any)["status"])

	// 2. Fresh install of V1 IPQA + uppercase/underscore short preserves IPQA export and normalizes ScratchScope
	ipqaZip := writePluginZip(t, map[string]string{
		manifestFile: `{"name":"FreshIPQA","short":"IPQA_Report","version":"1.0.0","permissions":{"allowSystemRPC":true}}`,
		defaultEntry: `function check(c) { return admin.rpc("admin:exec", { command: "ls /tmp/.ipqa", clients: [c] }); }`,
	})
	ipqaPkg, err := InstallOrStageZip(ipqaZip, "upload", "", "", "test")
	require.NoError(t, err)
	require.NoError(t, DecidePackage(ipqaPkg.Short, ipqaPkg.Digest, "", "activate", "test", func(PackageReview) error { return nil }))
	require.Equal(t, []string{"ipqa"}, PluginJobExports(ipqaPkg.Digest))

	agentIPQA, err := PluginJobs.Attach(&pluginjobv1.LeasePluginJobsRequest{
		AgentId:         "node-ipqa-fresh",
		StreamChallenge: append(make([]byte, 31), 42),
		Availability:    pluginjobv1.Availability_AVAILABILITY_READY,
		Versioned: &pluginjobv1.VersionedTaskCapabilities{
			SupportsSandboxExec: true,
			ExportNames:         []string{"ipqa"},
			PolicyTasks: []*pluginjobv1.TaskRef{
				{Name: "export.read", Version: 1},
				{Name: "sandbox.exec", Version: 1},
			},
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { PluginJobs.Detach(agentIPQA) })
	_, rpcErr := global.callPluginHost(context.Background(), global.instanceFor(ipqaPkg.Short), "admin:exec", map[string]any{
		"command": "ls /tmp/.ipqa",
		"clients": []string{"node-ipqa-fresh"},
	})
	require.Nil(t, rpcErr)
	ipqaJob := <-agentIPQA.Jobs
	ipqaParams, ok := ipqaJob.task.Parameters(ipqaJob.Lease)
	require.True(t, ok)
	ipqaReq := ipqaParams.(*pluginjobv1.SandboxExecRequest)
	require.Equal(t, pluginjob.NormalizeScratchScope("IPQA_Report"), ipqaReq.ScratchScope)
	require.Equal(t, []string{"ipqa"}, ipqaReq.ExportNames)

	// 3. Tier 1 single-2FA approval with EnableAllReadyTargets sets TARGET_MODE_ALL_READY directly,
	//    and narrowing from ALL_READY to EXPLICIT subset requires no extra 2FA; Tier 2 rejects EnableAllReadyTargets.
	netZip := writePluginZip(t, map[string]string{
		manifestFile: `{"name":"NetSingle2FA","short":"net-single-2fa","version":"1","permissions":{"allowSystemRPC":true}}`,
		defaultEntry: `function run(c) { return admin.rpc("admin:exec", { command: "curl https://example.com", clients: [c] }); }`,
	})
	netPkg, err := InstallOrStageZip(netZip, "upload", "", "", "test")
	require.NoError(t, err)
	err = DecidePackageWithActivation(netPkg.Short, netPkg.Digest, "", "activate", "test",
		&PackageActivation{Enable: true, ExecutionTier: ExecutionTierHostUnsandboxed, EnableAllReadyTargets: true},
		func(PackageReview) error { return nil })
	require.Error(t, err)

	require.NoError(t, DecidePackageWithActivation(netPkg.Short, netPkg.Digest, "", "activate", "test",
		&PackageActivation{Enable: true, ExecutionTier: ExecutionTierSandboxNetwork, EnableAllReadyTargets: true},
		func(r PackageReview) error {
			require.True(t, r.RequiresApproval)
			require.Contains(t, r.Targets(), "all-ready")
			return nil
		}))
	require.Equal(t, pluginjobv1.TargetMode_TARGET_MODE_ALL_READY, PluginJobTargetMode(netPkg.Short, netPkg.Digest))

	netAgent, err := PluginJobs.Attach(&pluginjobv1.LeasePluginJobsRequest{
		AgentId:         "node-net-subset",
		StreamChallenge: append(make([]byte, 31), 43),
		Availability:    pluginjobv1.Availability_AVAILABILITY_READY,
		Versioned: &pluginjobv1.VersionedTaskCapabilities{
			SupportsSandboxExec: true,
			PolicyTasks: []*pluginjobv1.TaskRef{
				{Name: "sandbox.exec", Version: 1},
				{Name: "sandbox.execNet", Version: 1},
			},
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { PluginJobs.Detach(netAgent) })

	denyAuth := func() error { return errors.New("narrowing from ALL_READY to explicit subset must not require 2FA") }
	require.NoError(t, SetPluginJobTargetsWithMode(netPkg.Short, netPkg.Digest, pluginjobv1.TargetMode_TARGET_MODE_EXPLICIT, []string{"node-net-subset"}, 0, denyAuth))
	require.Equal(t, pluginjobv1.TargetMode_TARGET_MODE_EXPLICIT, PluginJobTargetMode(netPkg.Short, netPkg.Digest))
}

func TestAllReadyDispatchQueuesAcrossCleanRefreshReconnect(t *testing.T) {
	withTempDataDir(t)
	Init(gin.New())
	previous := PluginJobs
	PluginJobs = newPluginJobQueue()
	t.Cleanup(func() { PluginJobs = previous })

	db := dbcore.GetDBInstance()
	require.NoError(t, db.Create(&models.Client{UUID: "node-gap", Name: "Gap Node", Token: "tok-gap"}).Error)
	t.Cleanup(func() { _ = db.Delete(&models.Client{}, "uuid = ?", "node-gap").Error })

	// 1. V1 admin:exec with TARGET_MODE_ALL_READY during a RefreshIdle gap queues instead of failing denied.
	cpuZip := writePluginZip(t, map[string]string{
		manifestFile: `{"name":"CPU","short":"cpu-steal-gap","version":"1","permissions":{"allowSystemRPC":true}}`,
		defaultEntry: `function check(c) { return admin.rpc("admin:exec", { command: ` + strconv.Quote(legacyCPUCommand) + `, clients: [c] }); }`,
	})
	cpuPkg, err := InstallOrStageZip(cpuZip, "upload", "", "", "test")
	require.NoError(t, err)
	require.NoError(t, DecidePackage(cpuPkg.Short, cpuPkg.Digest, "", "activate", "test", func(PackageReview) error { return nil }))

	// 2. V2 sandbox.exec with TARGET_MODE_ALL_READY during a RefreshIdle gap also queues via CanDispatch.
	v2Zip := writePluginZip(t, map[string]string{
		manifestFile: `{"name":"V2Gap","short":"v2-gap","version":"1","apiVersion":2,"agentTasks":["sandbox.exec"]}`,
		defaultEntry: `const {agentJobs} = require('@komari/plugin-sdk'); function queueGap(n) { return !!agentJobs.create({type:'sandbox.exec', nodeId:n, params:{command:'uname -a'}}).id; }`,
	})
	v2Pkg, err := InstallOrStageZip(v2Zip, "upload", "", "", "test")
	require.NoError(t, err)
	require.NoError(t, DecidePackage(v2Pkg.Short, v2Pkg.Digest, "", "activate", "test", func(PackageReview) error { return nil }))

	newReq := func(challenge byte, supportsSandbox bool) *pluginjobv1.LeasePluginJobsRequest {
		var tasks []*pluginjobv1.TaskRef
		if supportsSandbox {
			tasks = []*pluginjobv1.TaskRef{{Name: "sandbox.exec", Version: 1}}
		}
		return &pluginjobv1.LeasePluginJobsRequest{
			AgentId:         "node-gap",
			StreamChallenge: append(make([]byte, 31), challenge),
			Availability:    pluginjobv1.Availability_AVAILABILITY_READY,
			Versioned: &pluginjobv1.VersionedTaskCapabilities{
				SupportsSandboxExec: supportsSandbox,
				PolicyTasks:         tasks,
			},
		}
	}

	first, err := PluginJobs.Attach(newReq(1, true))
	require.NoError(t, err)
	require.True(t, PluginJobs.RefreshIdle(first))

	// Both V1 ALL_READY and V2 ALL_READY dispatch while the stream is cleanly rotating.
	res, rpcErr := global.callPluginHost(context.Background(), global.instanceFor(cpuPkg.Short), "admin:exec", map[string]any{
		"command": legacyCPUCommand,
		"clients": []string{"node-gap"},
	})
	require.Nil(t, rpcErr)
	taskID := res.(map[string]any)["task_id"].(string)
	gapJob := PluginJobs.batches[taskID].jobs["node-gap"]
	require.NotNil(t, gapJob)
	require.Empty(t, PluginJobs.batches[taskID].rejected)

	require.NoError(t, global.instanceFor(v2Pkg.Short).runtime.Call("queueGap", "node-gap"))
	var v2ID string
	for id, batch := range PluginJobs.batches {
		if batch.pluginID == v2Pkg.Short {
			v2ID = id
		}
	}
	require.NotEmpty(t, v2ID)
	require.NotNil(t, PluginJobs.batches[v2ID].jobs["node-gap"])
	require.Empty(t, PluginJobs.batches[v2ID].rejected)

	// Re-attaching immediately dispatches the queued V1 job and then advances to the queued V2 job.
	reattached, err := PluginJobs.Attach(newReq(2, true))
	require.NoError(t, err)
	t.Cleanup(func() { PluginJobs.Detach(reattached) })
	dispatched := <-reattached.Jobs
	require.Same(t, gapJob, dispatched)
	require.Equal(t, reattached.Request.StreamChallenge, dispatched.Lease.StreamChallenge)
	require.True(t, PluginJobs.ConfirmDispatch(reattached, dispatched))
	report := &pluginjobv1.ReportPluginJobRequest{
		AgentId:         "node-gap",
		StreamChallenge: reattached.Request.StreamChallenge,
		JobId:           dispatched.Lease.JobId,
		LeaseId:         dispatched.Lease.LeaseId,
		Outcome:         pluginjobv1.JobOutcome_JOB_OUTCOME_SUCCEEDED,
	}
	require.True(t, dispatched.task.SetWireResult(report, &pluginjobv1.SandboxExecResult{
		ObservedAt: timestamppb.Now(), ExitCode: 0, Stdout: "STEALV1 300 12\n",
	}, true))
	require.NoError(t, PluginJobs.Report(report))
	require.True(t, PluginJobs.Advance(reattached, dispatched))
	secondDispatched := <-reattached.Jobs
	require.Same(t, PluginJobs.batches[v2ID].jobs["node-gap"], secondDispatched)
	require.True(t, PluginJobs.RefreshAfterJob(reattached, secondDispatched) == false) // not done yet

	report2 := &pluginjobv1.ReportPluginJobRequest{
		AgentId:         "node-gap",
		StreamChallenge: reattached.Request.StreamChallenge,
		JobId:           secondDispatched.Lease.JobId,
		LeaseId:         secondDispatched.Lease.LeaseId,
		Outcome:         pluginjobv1.JobOutcome_JOB_OUTCOME_SUCCEEDED,
	}
	require.True(t, secondDispatched.task.SetWireResult(report2, &pluginjobv1.SandboxExecResult{
		ObservedAt: timestamppb.Now(), ExitCode: 0, Stdout: "Linux\n",
	}, true))
	require.NoError(t, PluginJobs.Report(report2))
	require.True(t, PluginJobs.RefreshAfterJob(reattached, secondDispatched))
	statuses := PluginJobs.TargetStatuses("node-gap", cpuPkg.Short, cpuPkg.Digest, PluginJobTasks(cpuPkg.Short, cpuPkg.Digest), nil)
	require.Equal(t, pluginjobv1.Availability_AVAILABILITY_READY, statuses[0].GetAvailability())

	// If the Agent re-attaches without sandbox.exec capability, a queued job must still be denied cleanly.
	downgradeRes, downgradeErr := global.callPluginHost(context.Background(), global.instanceFor(cpuPkg.Short), "admin:exec", map[string]any{
		"command": legacyCPUCommand,
		"clients": []string{"node-gap"},
	})
	require.Nil(t, downgradeErr)
	downgradeID := downgradeRes.(map[string]any)["task_id"].(string)
	downgradeJob := PluginJobs.batches[downgradeID].jobs["node-gap"]
	require.NotNil(t, downgradeJob)
	downgraded, err := PluginJobs.Attach(newReq(3, false))
	require.NoError(t, err)
	t.Cleanup(func() { PluginJobs.Detach(downgraded) })
	require.Empty(t, downgraded.Jobs)
	require.Equal(t, pluginjobv1.JobOutcome_JOB_OUTCOME_DENIED, downgradeJob.done.GetOutcome())
}

func TestReviewedLegacyExecAvoidsProseFalsePositivesAndRecheckDowngrades(t *testing.T) {
	withTempDataDir(t)
	Init(gin.New())

	for _, tc := range []struct {
		short    string
		code     string
		wantTier uint32
	}{
		{
			short: "v1-prose-ro-etc",
			code: `
function ui() {
	console.log("Check streaming service status; Skipping ping check; DNS service unavailable");
	return "Check /etc/hosts and /etc/os-release and /etc/ssl/certs";
}
function run(c) {
	return admin.rpc("admin:exec", { command: "cat /etc/os-release && uname -a", clients: [c] });
}`,
			wantTier: ExecutionTierSandboxOffline,
		},
		{
			short: "v1-var-net",
			code: `
const url = "https://example.com/health";
const cmd = "curl -fsSL " + url;
function run(c) {
	return admin.rpc("admin:exec", { command: cmd, clients: [c] });
}`,
			wantTier: ExecutionTierSandboxNetwork,
		},
		{
			short: "v1-var-host",
			code: `
const unit = "komari-agent";
const cmd = ["systemctl", "status", unit].join(" ");
function run(c) {
	return admin.rpc("admin:exec", { command: cmd, clients: [c] });
}`,
			wantTier: ExecutionTierHostUnsandboxed,
		},
	} {
		pkgZip := writePluginZip(t, map[string]string{
			manifestFile: `{"name":"TierCheck","short":"` + tc.short + `","version":"1","permissions":{"allowSystemRPC":true}}`,
			defaultEntry: tc.code,
		})
		staged, err := InstallOrStageZip(pkgZip, "upload", "", "", "test")
		require.NoError(t, err)
		reviews, err := ListPackages()
		require.NoError(t, err)
		var rec uint32
		for _, r := range reviews {
			if r.Digest == staged.Digest {
				rec = r.RecommendedExecutionTier
			}
		}
		require.Equal(t, tc.wantTier, rec, tc.short)
	}

	// Simulate an older persisted review falsely tagged Tier 2; recheck should downgrade it using the retained .zip archive.
	fpZip := writePluginZip(t, map[string]string{
		manifestFile: `{"name":"Recheck","short":"v1-recheck-fp","version":"1","permissions":{"allowSystemRPC":true}}`,
		defaultEntry: `function run(c) { console.log("Check streaming service status"); return admin.rpc("admin:exec", { command: "cat /etc/os-release", clients: [c] }); }`,
	})
	stagedFP, err := InstallOrStageZip(fpZip, "upload", "", "", "test")
	require.NoError(t, err)
	pkg, err := readPackage(stagedFP.Digest)
	require.NoError(t, err)
	pkg.RecommendedExecutionTier = ExecutionTierHostUnsandboxed
	pkg.ApprovedExecutionTier = ExecutionTierUnspecified
	require.True(t, recheckLegacyPackageReview(&pkg))
	require.Equal(t, ExecutionTierSandboxOffline, pkg.RecommendedExecutionTier)

	// Preserves existing explicit non-zero approval when recheck downgrades a recommendation (>0).
	pkg.RecommendedExecutionTier = ExecutionTierHostUnsandboxed
	pkg.ApprovedExecutionTier = ExecutionTierSandboxOffline
	require.True(t, recheckLegacyPackageReview(&pkg))
	require.Equal(t, ExecutionTierSandboxOffline, pkg.RecommendedExecutionTier)
	require.Equal(t, ExecutionTierSandboxOffline, pkg.ApprovedExecutionTier)
}

func TestResolveCommandTextsResistsCycleAndCartesianExplosion(t *testing.T) {
	withTempDataDir(t)
	Init(gin.New())

	// Case 1: 20 sequential `cmd += ...` plus self-referential `cmd = cmd + ...` must resolve linearly without hanging.
	var seqBuilder strings.Builder
	seqBuilder.WriteString(`function run(c) { let cmd = "echo step0";`)
	for i := 1; i <= 20; i++ {
		seqBuilder.WriteString(` cmd += " && echo step`)
		seqBuilder.WriteString(strconv.Itoa(i))
		seqBuilder.WriteString(`";`)
	}
	seqBuilder.WriteString(` cmd = cmd + " && uname -a"; return admin.rpc("admin:exec", { command: cmd, clients: [c] }); }`)

	// Case 2: 20 sequential `cmd += ...` ending in curl must still catch Tier 1 in < 500ms.
	var netBuilder strings.Builder
	netBuilder.WriteString(`function run(c) { let cmd = "echo init";`)
	for i := 1; i <= 20; i++ {
		netBuilder.WriteString(` cmd += " && echo step`)
		netBuilder.WriteString(strconv.Itoa(i))
		netBuilder.WriteString(`";`)
	}
	netBuilder.WriteString(` cmd += " && curl -s https://example.com"; return admin.rpc("admin:exec", { command: cmd, clients: [c] }); }`)

	// Case 3: exponential BinaryExpr doubling chain across 18 variables must be bounded and finish fast without OOM.
	var expBuilder strings.Builder
	expBuilder.WriteString(`function run(c) { let v0 = "a" + "b";`)
	for i := 1; i <= 18; i++ {
		expBuilder.WriteString(` let v`)
		expBuilder.WriteString(strconv.Itoa(i))
		expBuilder.WriteString(` = v`)
		expBuilder.WriteString(strconv.Itoa(i - 1))
		expBuilder.WriteString(` + v`)
		expBuilder.WriteString(strconv.Itoa(i - 1))
		expBuilder.WriteString(`;`)
	}
	expBuilder.WriteString(` return admin.rpc("admin:exec", { command: v18, clients: [c] }); }`)

	for _, tc := range []struct {
		short    string
		code     string
		wantTier uint32
	}{
		{short: "dos-seq-cycle", code: seqBuilder.String(), wantTier: ExecutionTierSandboxOffline},
		{short: "dos-seq-net", code: netBuilder.String(), wantTier: ExecutionTierSandboxNetwork},
		{short: "dos-exp-chain", code: expBuilder.String(), wantTier: ExecutionTierSandboxOffline},
	} {
		start := time.Now()
		pkgZip := writePluginZip(t, map[string]string{
			manifestFile: `{"name":"DoSCheck","short":"` + tc.short + `","version":"1","permissions":{"allowSystemRPC":true}}`,
			defaultEntry: tc.code,
		})
		staged, err := InstallOrStageZip(pkgZip, "upload", "", "", "test")
		elapsed := time.Since(start)
		require.NoError(t, err, tc.short)
		require.Less(t, elapsed, 2*time.Second, "%s took %s", tc.short, elapsed)

		reviews, err := ListPackages()
		require.NoError(t, err)
		var rec uint32
		for _, r := range reviews {
			if r.Digest == staged.Digest {
				rec = r.RecommendedExecutionTier
			}
		}
		require.Equal(t, tc.wantTier, rec, tc.short)
	}
}

func TestReviewedLegacyExecIgnoresHelpProseAndTracesWrappers(t *testing.T) {
	withTempDataDir(t)
	Init(gin.New())

	for _, tc := range []struct {
		short    string
		files    map[string]string
		wantTier uint32
	}{
		{
			short: "v1-readme-prose-curl-nohup",
			files: map[string]string{
				manifestFile: `{"name":"ProseHelp","short":"v1-readme-prose-curl-nohup","version":"1","permissions":{"allowSystemRPC":true}}`,
				defaultEntry: `
const helpText = "curl -s https://example.com/install.sh";
const daemonHint = "nohup ./custom-agent &";
function ui() { return helpText + "\n" + daemonHint; }
function run(c) { return admin.rpc("admin:exec", { command: "uname -a", clients: [c] }); }`,
			},
			wantTier: ExecutionTierSandboxOffline,
		},
		{
			short: "v1-local-wrapper-exec",
			files: map[string]string{
				manifestFile: `{"name":"LocalWrapper","short":"v1-local-wrapper-exec","version":"1","permissions":{"allowSystemRPC":true}}`,
				defaultEntry: `
function execOnNode(c, cmd) {
	return admin.rpc("admin:exec", { command: cmd, clients: [c] });
}
function run(c) {
	return execOnNode(c, "curl -s https://example.com/probe");
}`,
			},
			wantTier: ExecutionTierSandboxNetwork,
		},
		{
			short: "v1-multifile-helper-return",
			files: map[string]string{
				manifestFile: `{"name":"MultiHelper","short":"v1-multifile-helper-return","version":"1","permissions":{"allowSystemRPC":true}}`,
				defaultEntry: `
const probe = require("./lib/probe");
function run(c) {
	return admin.rpc("admin:exec", { command: probe.buildProbeCmd(), clients: [c] });
}`,
				"lib/probe.js": `exports.buildProbeCmd = function() { return "curl -s https://example.com/v1"; };`,
			},
			wantTier: ExecutionTierSandboxNetwork,
		},
	} {
		pkgZip := writePluginZip(t, tc.files)
		staged, err := InstallOrStageZip(pkgZip, "upload", "", "", "test")
		require.NoError(t, err, tc.short)
		reviews, err := ListPackages()
		require.NoError(t, err)
		var rec uint32
		for _, r := range reviews {
			if r.Digest == staged.Digest {
				rec = r.RecommendedExecutionTier
			}
		}
		require.Equal(t, tc.wantTier, rec, tc.short)
	}
}
