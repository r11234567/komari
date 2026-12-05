package plugin

import (
	"context"
	"testing"

	"github.com/gin-gonic/gin"
	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"github.com/stretchr/testify/require"
)

func TestPolicyProbeUsesLiveCapabilityWithoutPerPackageGrant(t *testing.T) {
	withTempDataDir(t)
	Init(gin.New())
	previous := PluginJobs
	PluginJobs = newPluginJobQueue()
	t.Cleanup(func() { PluginJobs = previous })

	install := func(short string) PackageInstallResult {
		t.Helper()
		pkg, err := InstallOrStageZip(writePluginZip(t, map[string]string{
			manifestFile: `{"name":"Probe","short":"` + short + `","version":"1","apiVersion":2,"agentTasks":["http.probe"]}`,
			defaultEntry: `function load() {}`,
		}), "fixture", "", "", "test")
		require.NoError(t, err)
		require.NoError(t, DecidePackage(pkg.Short, pkg.Digest, "", "activate", "test", func(PackageReview) error { return nil }))
		return pkg
	}
	a, b := install("probe-a"), install("probe-b")
	request := func(challenge byte) *pluginjobv1.LeasePluginJobsRequest {
		return &pluginjobv1.LeasePluginJobsRequest{
			AgentId: "node", StreamChallenge: append(make([]byte, 31), challenge),
			Availability: pluginjobv1.Availability_AVAILABILITY_ROOT_REQUIRED,
			Versioned:    &pluginjobv1.VersionedTaskCapabilities{},
		}
	}
	key := &pluginjobv1.TaskRef{Name: "http.probe", Version: 1}
	bad := request(1)
	bad.Versioned.SupportedTasks = []*pluginjobv1.TaskRef{key}
	_, err := PluginJobs.Attach(bad)
	require.Error(t, err)

	wire := request(2)
	wire.Versioned.PolicyTasks = []*pluginjobv1.TaskRef{key}
	node, err := PluginJobs.Attach(wire)
	require.NoError(t, err)
	t.Cleanup(func() { PluginJobs.Detach(node) })
	pluginTasks := PluginJobTasks(a.Short, a.Digest)
	require.True(t, PluginJobs.CanEnable("node", a.Short, a.Digest, pluginTasks, nil))
	PluginJobs.Detach(node)
	require.False(t, PluginJobs.CanEnable("node", a.Short, a.Digest, pluginTasks, nil))
	noApproval := func() error { t.Fatal("offline node reached the approval prompt"); return nil }
	require.ErrorIs(t, SetPluginJobTargets(a.Short, a.Digest, []string{"node"}, 0, noApproval), ErrPluginJobTargetUnavailable)
	wire.StreamChallenge[31]++
	node, err = PluginJobs.Attach(wire)
	require.NoError(t, err)
	approve := func() error { return nil }
	for _, pkg := range []PackageInstallResult{a, b} {
		require.NoError(t, SetPluginJobTargets(pkg.Short, pkg.Digest, []string{"node"}, 0, approve))
		inst := global.instanceFor(pkg.Short)
		require.NotNil(t, inst)
		result, err := PluginJobs.createV2Job(inst, map[string]any{
			"nodeId": "node", "type": "http.probe", "params": map[string]any{
				"steps": []any{map[string]any{"id": "probe", "url": "https://example.com", "method": "GET", "ipFamily": 4}},
			},
		})
		require.NoError(t, err)
		require.NotEmpty(t, result)
		require.Len(t, node.Jobs, 1)
		job := <-node.Jobs
		require.Equal(t, pkg.Short, job.Lease.GetGrant().GetPluginId())
		require.Empty(t, job.Lease.GetGrant().GetGrantId())
		require.True(t, PluginJobs.ConfirmDispatch(node, job))
		PluginJobs.Finish(job, pluginjobv1.JobOutcome_JOB_OUTCOME_FAILED)
		require.True(t, PluginJobs.Advance(node, job))
	}
	PluginJobs.Detach(node)
	ready, status := PluginJobs.LiveStatus("node", a.Short, a.Digest, pluginTasks, nil)
	require.False(t, ready)
	require.Equal(t, pluginjobv1.Availability_AVAILABILITY_UNSPECIFIED, status[0].Availability)
	require.NoError(t, SetPluginJobTargets(a.Short, a.Digest, nil, 1, func() error { return context.Canceled }))
}
