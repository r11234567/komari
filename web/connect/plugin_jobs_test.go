package connectapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/internal/credentialaction"
	pluginapp "github.com/komari-monitor/komari/internal/plugin"
	credential "github.com/komari-monitor/komari/internal/trustedcredential"
	"github.com/komari-monitor/komari/pkg/rpc"
	commonv1 "github.com/r11234567/komari-proto/gen/go/komari/common/v1"
	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1/pluginjobv1connect"
	"github.com/stretchr/testify/require"
)

func TestPluginJobServiceRejectsLegacyAndForeignAgentIdentity(t *testing.T) {
	ctx := rpc.NewContextWithMeta(context.Background(), &rpc.ContextMeta{Principal: rpc.NewUserPrincipal("admin")})
	agent := rpc.NewContextWithMeta(ctx, &rpc.ContextMeta{Principal: rpc.NewAgentPrincipal("agent-a")})
	legacy := http.Header{}
	legacy.Set("Authorization", "Bearer test")
	if _, err := requirePluginJobAgent(agent, "agent-a", legacy); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("legacy agent was not rejected: %v", err)
	}
	enrolled := http.Header{}
	enrolled.Set("Authorization", "DPoP test")
	enrolled.Set("DPoP", strings.Repeat("x", 32))
	if _, err := requirePluginJobAgent(agent, "agent-b", enrolled); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("foreign Agent ID was not rejected: %v", err)
	}
	if _, err := requirePluginJobAgent(ctx, "agent-a", enrolled); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("administrator identity was accepted on the Agent stream: %v", err)
	}
}

func TestWatchPluginJobTargetsPublishesEligibilityAndPause(t *testing.T) {
	admin, _, _ := actionFixture(t)
	row := pluginManifestFixture(t, `{"short":"proof","name":"Probe fixture","version":"1","apiVersion":2,"agentTasks":["http.probe","export.read"],"agentExports":["reports"]}`)
	require.NoError(t, pluginapp.DecidePackage("proof", row.Digest, "", "activate", "test-setup", func(pluginapp.PackageReview) error { return nil }))
	for _, node := range []models.Client{
		{UUID: "target-linux", Token: "test-linux", Name: "Linux"},
		{UUID: "target-offline", Token: "test-offline", Name: "Offline"},
	} {
		require.NoError(t, dbcore.GetDBInstance().Create(&node).Error)
		t.Cleanup(func() { dbcore.GetDBInstance().Delete(&node) })
	}
	_, handler := pluginjobv1connect.NewPluginJobServiceHandler(&pluginJobService{})
	panel := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(w, r.WithContext(rpc.NewContextWithMeta(r.Context(), rpc.MetaFromContext(admin))))
	}))
	defer panel.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	client := pluginjobv1connect.NewPluginJobServiceClient(panel.Client(), panel.URL)
	stream, err := client.WatchPluginJobTargets(ctx, connect.NewRequest(&pluginjobv1.WatchPluginJobTargetsRequest{PluginId: "proof"}))
	require.NoError(t, err)
	defer stream.Close()
	next := func() *pluginjobv1.GetPluginJobTargetsResponse {
		t.Helper()
		require.True(t, stream.Receive(), "%v", stream.Err())
		return stream.Msg().GetSnapshot()
	}
	nodeStatus := func() *pluginjobv1.PluginJobTarget {
		t.Helper()
		targets := next().GetTargets()
		offline := slices.IndexFunc(targets, func(target *pluginjobv1.PluginJobTarget) bool { return target.GetAgentId() == "target-offline" })
		require.NotEqual(t, -1, offline)
		require.Equal(t, pluginjobv1.Availability_AVAILABILITY_UNSPECIFIED, targets[offline].GetTasks()[0].GetAvailability())
		linux := slices.IndexFunc(targets, func(target *pluginjobv1.PluginJobTarget) bool { return target.GetAgentId() == "target-linux" })
		require.NotEqual(t, -1, linux)
		return targets[linux]
	}
	taskStatus := func(target *pluginjobv1.PluginJobTarget, name string) *pluginjobv1.PluginJobTaskStatus {
		t.Helper()
		index := slices.IndexFunc(target.GetTasks(), func(task *pluginjobv1.PluginJobTaskStatus) bool { return task.GetTask() == name })
		require.NotEqual(t, -1, index)
		return target.GetTasks()[index]
	}
	require.Equal(t, pluginjobv1.Availability_AVAILABILITY_UNSPECIFIED, nodeStatus().GetTasks()[0].GetAvailability())
	attach := func(challenge byte, state pluginjobv1.ProbePolicyState, exports []string, tasks ...*pluginjobv1.TaskRef) *pluginapp.PluginJobAgent {
		t.Helper()
		agent, err := pluginapp.PluginJobs.Attach(&pluginjobv1.LeasePluginJobsRequest{
			AgentId: "target-linux", Availability: pluginjobv1.Availability_AVAILABILITY_ROOT_REQUIRED,
			StreamChallenge: append(make([]byte, 31), challenge),
			Versioned:       &pluginjobv1.VersionedTaskCapabilities{PolicyTasks: tasks, ExportNames: exports, ProbePolicyState: state},
		})
		require.NoError(t, err)
		t.Cleanup(func() { pluginapp.PluginJobs.Detach(agent) })
		return agent
	}
	attach(1, pluginjobv1.ProbePolicyState_PROBE_POLICY_STATE_DISABLED, nil)
	require.Equal(t, pluginjobv1.Availability_AVAILABILITY_PROBES_DISABLED, taskStatus(nodeStatus(), "http.probe").GetAvailability())
	attach(2, pluginjobv1.ProbePolicyState_PROBE_POLICY_STATE_PANEL_KEY_REQUIRED, nil)
	require.Equal(t, pluginjobv1.Availability_AVAILABILITY_PANEL_KEY_REQUIRED, taskStatus(nodeStatus(), "http.probe").GetAvailability())
	httpProbe := &pluginjobv1.TaskRef{Name: "http.probe", Version: 1}
	attach(3, pluginjobv1.ProbePolicyState_PROBE_POLICY_STATE_ENABLED, nil, httpProbe)
	status := taskStatus(nodeStatus(), "export.read")
	require.Equal(t, pluginjobv1.Availability_AVAILABILITY_EXPORT_REQUIRED, status.GetAvailability())
	require.Equal(t, []string{"reports"}, status.GetMissingExports())
	attach(4, pluginjobv1.ProbePolicyState_PROBE_POLICY_STATE_ENABLED, []string{"reports"}, httpProbe, &pluginjobv1.TaskRef{Name: "export.read", Version: 1})
	node := nodeStatus()
	require.False(t, node.GetSelected())
	require.True(t, taskStatus(node, "export.read").GetLocallyApproved())
	require.NoError(t, pluginapp.SetPluginJobTargets("proof", row.Digest, []string{"target-linux"}, 0, func() error { return nil }))
	require.True(t, nodeStatus().GetSelected())
	attach(5, pluginjobv1.ProbePolicyState_PROBE_POLICY_STATE_DISABLED, nil)
	node = nodeStatus()
	require.True(t, node.GetSelected())
	require.Equal(t, pluginjobv1.Availability_AVAILABILITY_PROBES_DISABLED, taskStatus(node, "http.probe").GetAvailability())
}

func TestSetPluginJobTargetsBindsOneProofToTheWholeBatch(t *testing.T) {
	admin, _, _ := actionFixture(t)
	row := pluginManifestFixture(t, `{"short":"proof","name":"Probe fixture","version":"1","apiVersion":2,"agentTasks":["http.probe"]}`)
	require.NoError(t, pluginapp.DecidePackage("proof", row.Digest, "", "activate", "test-setup", func(pluginapp.PackageReview) error { return nil }))
	for _, id := range []string{"batch-a", "batch-b", "batch-offline"} {
		node := models.Client{UUID: id, Token: id}
		require.NoError(t, dbcore.GetDBInstance().Create(&node).Error)
		t.Cleanup(func() { dbcore.GetDBInstance().Delete(&node) })
	}
	attach := func(id string) *pluginapp.PluginJobAgent {
		t.Helper()
		agent, err := pluginapp.PluginJobs.Attach(&pluginjobv1.LeasePluginJobsRequest{
			AgentId: id, StreamChallenge: make([]byte, 32), Availability: pluginjobv1.Availability_AVAILABILITY_ROOT_REQUIRED,
			Versioned: &pluginjobv1.VersionedTaskCapabilities{PolicyTasks: []*pluginjobv1.TaskRef{{Name: "http.probe", Version: 1}}},
		})
		require.NoError(t, err)
		t.Cleanup(func() { pluginapp.PluginJobs.Detach(agent) })
		return agent
	}
	attach("batch-a")
	second := attach("batch-b")
	called := 0
	require.ErrorIs(t, pluginapp.SetPluginJobTargets("proof", row.Digest, []string{"batch-a", "batch-b"}, 0, func() error {
		called++
		pluginapp.PluginJobs.Detach(second)
		return nil
	}), pluginapp.ErrPluginJobTargetUnavailable)
	require.Equal(t, 1, called)
	attach("batch-b")

	resource := credentialaction.ScopedResource("plugin-job:set-targets", "proof", row.Digest, "0", "batch-a", "batch-b")
	token := actionAuthorization(t, admin, credential.SensitiveOperation, resource)
	service := &pluginJobService{}
	save := func(revision uint64, token string, ids ...string) error {
		_, err := service.SetPluginJobTargets(admin, connect.NewRequest(&pluginjobv1.SetPluginJobTargetsRequest{
			PluginId: "proof", PackageSha256: row.Digest, AgentIds: ids, ExpectedRevision: revision,
			TwoFactor: &commonv1.TwoFactorProof{AuthorizationToken: token},
		}))
		return err
	}
	require.Equal(t, connect.CodeFailedPrecondition, connect.CodeOf(save(0, token, "batch-a", "batch-offline")))
	require.Equal(t, connect.CodePermissionDenied, connect.CodeOf(save(0, token, "batch-a")))
	require.NoError(t, save(0, token, "batch-b", "batch-a"))
	_, targets, revision, err := pluginapp.PluginJobTargets("proof")
	require.NoError(t, err)
	require.Equal(t, []string{"batch-a", "batch-b"}, targets)
	require.EqualValues(t, 1, revision)
	require.Equal(t, connect.CodeAborted, connect.CodeOf(save(0, token, "batch-a", "batch-b")))
	require.NoError(t, save(1, "", "batch-b"))
}

func TestPluginJobTargetsSnapshotMarksNonLinuxPlatformUnsupported(t *testing.T) {
	_, _, _ = actionFixture(t)
	row := pluginManifestFixture(t, `{"short":"proof","name":"Probe fixture","version":"1","apiVersion":2,"agentTasks":["http.probe"]}`)
	require.NoError(t, pluginapp.DecidePackage("proof", row.Digest, "", "activate", "test-setup", func(pluginapp.PackageReview) error { return nil }))
	winNode := models.Client{UUID: "target-windows", Token: "tok-windows", Name: "WinNode", OS: "Microsoft Windows 11"}
	require.NoError(t, dbcore.GetDBInstance().Create(&winNode).Error)
	t.Cleanup(func() { dbcore.GetDBInstance().Delete(&winNode) })

	snapshot, err := pluginJobTargetsSnapshot("proof")
	require.NoError(t, err)
	idx := slices.IndexFunc(snapshot.GetTargets(), func(target *pluginjobv1.PluginJobTarget) bool {
		return target.GetAgentId() == "target-windows"
	})
	require.NotEqual(t, -1, idx)
	winTarget := snapshot.GetTargets()[idx]
	require.Len(t, winTarget.GetTasks(), 1)
	require.Equal(t, pluginjobv1.TaskDiagnostic_TASK_DIAGNOSTIC_PLATFORM_UNSUPPORTED, winTarget.GetTasks()[0].GetDiagnostic())
	require.Equal(t, "requires-linux", winTarget.GetTasks()[0].GetDiagnosticDetail())
}

func TestSetPluginJobTargetsTargetMode2FAAndTier0Zero2FA(t *testing.T) {
	admin, _, _ := actionFixture(t)
	service := &pluginJobService{}

	// 1. Tier 0 defaults to ALL_READY and switches modes without 2FA
	t0Row := pluginManifestFixture(t, `{"short":"proof","name":"Tier0","version":"1","apiVersion":2,"agentTasks":["sandbox.exec"]}`)
	require.NoError(t, pluginapp.DecidePackage("proof", t0Row.Digest, "", "activate", "test-setup", func(pluginapp.PackageReview) error { return nil }))

	snap0, err := service.GetPluginJobTargets(admin, connect.NewRequest(&pluginjobv1.GetPluginJobTargetsRequest{PluginId: "proof"}))
	require.NoError(t, err)
	require.Equal(t, pluginjobv1.TargetMode_TARGET_MODE_ALL_READY, snap0.Msg.GetTargetMode())

	_, err = service.SetPluginJobTargets(admin, connect.NewRequest(&pluginjobv1.SetPluginJobTargetsRequest{
		PluginId: "proof", PackageSha256: t0Row.Digest, TargetMode: pluginjobv1.TargetMode_TARGET_MODE_EXPLICIT,
	}))
	require.NoError(t, err)
	snap0After, err := service.GetPluginJobTargets(admin, connect.NewRequest(&pluginjobv1.GetPluginJobTargetsRequest{PluginId: "proof"}))
	require.NoError(t, err)
	require.Equal(t, pluginjobv1.TargetMode_TARGET_MODE_EXPLICIT, snap0After.Msg.GetTargetMode())

	// 2. Tier 1 defaults to EXPLICIT and binds "mode:all-ready" into the 2FA proof when enabling ALL_READY
	t1Row := pluginManifestFixture(t, `{"short":"proof","name":"Tier1","version":"1","apiVersion":2,"agentTasks":["sandbox.execNet"]}`)
	require.NoError(t, pluginapp.DecidePackage("proof", t1Row.Digest, "", "activate", "test-setup", func(pluginapp.PackageReview) error { return nil }))

	_, err = service.SetPluginJobTargets(admin, connect.NewRequest(&pluginjobv1.SetPluginJobTargetsRequest{
		PluginId: "proof", PackageSha256: t1Row.Digest, TargetMode: pluginjobv1.TargetMode_TARGET_MODE_ALL_READY,
	}))
	require.Equal(t, connect.CodePermissionDenied, connect.CodeOf(err))

	resAllReady := credentialaction.ScopedResource("plugin-job:set-targets", "proof", t1Row.Digest, "0", "mode:all-ready")
	tokAllReady := actionAuthorization(t, admin, credential.SensitiveOperation, resAllReady)
	_, err = service.SetPluginJobTargets(admin, connect.NewRequest(&pluginjobv1.SetPluginJobTargetsRequest{
		PluginId: "proof", PackageSha256: t1Row.Digest, TargetMode: pluginjobv1.TargetMode_TARGET_MODE_ALL_READY,
		TwoFactor: &commonv1.TwoFactorProof{AuthorizationToken: tokAllReady},
	}))
	require.NoError(t, err)
	snap1, err := service.GetPluginJobTargets(admin, connect.NewRequest(&pluginjobv1.GetPluginJobTargetsRequest{PluginId: "proof"}))
	require.NoError(t, err)
	require.Equal(t, pluginjobv1.TargetMode_TARGET_MODE_ALL_READY, snap1.Msg.GetTargetMode())

	// Narrowing Tier 1 from ALL_READY to EXPLICIT subset must succeed without another 2FA prompt
	node := models.Client{UUID: "narrow-node", Token: "tok-narrow"}
	require.NoError(t, dbcore.GetDBInstance().Create(&node).Error)
	t.Cleanup(func() { dbcore.GetDBInstance().Delete(&node) })
	narrowAgent, err := pluginapp.PluginJobs.Attach(&pluginjobv1.LeasePluginJobsRequest{
		AgentId: "narrow-node", Availability: pluginjobv1.Availability_AVAILABILITY_READY,
		StreamChallenge: append(make([]byte, 31), 51),
		Versioned: &pluginjobv1.VersionedTaskCapabilities{
			SupportsSandboxExec: true,
			PolicyTasks: []*pluginjobv1.TaskRef{
				{Name: "sandbox.exec", Version: 1},
				{Name: "sandbox.execNet", Version: 1},
			},
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { pluginapp.PluginJobs.Detach(narrowAgent) })
	_, err = service.SetPluginJobTargets(admin, connect.NewRequest(&pluginjobv1.SetPluginJobTargetsRequest{
		PluginId: "proof", PackageSha256: t1Row.Digest, TargetMode: pluginjobv1.TargetMode_TARGET_MODE_EXPLICIT,
		AgentIds: []string{"narrow-node"}, ExpectedRevision: 1,
	}))
	require.NoError(t, err)
	snapNarrow, err := service.GetPluginJobTargets(admin, connect.NewRequest(&pluginjobv1.GetPluginJobTargetsRequest{PluginId: "proof"}))
	require.NoError(t, err)
	require.Equal(t, pluginjobv1.TargetMode_TARGET_MODE_EXPLICIT, snapNarrow.Msg.GetTargetMode())
}
