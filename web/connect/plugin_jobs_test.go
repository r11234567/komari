package connectapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	pluginapp "github.com/komari-monitor/komari/internal/plugin"
	"github.com/komari-monitor/komari/pkg/rpc"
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
	row := pluginManifestFixture(t, `{"short":"proof","name":"Probe fixture","version":"1","apiVersion":2,"agentTasks":["http.probe"]}`)
	require.NoError(t, pluginapp.DecidePackage("proof", row.Digest, "", "activate", "test-setup", func(pluginapp.PackageReview) error { return nil }))
	for _, node := range []models.Client{
		{UUID: "target-linux", Token: "test-linux", Name: "Linux"},
		{UUID: "target-offline", Token: "test-offline", Name: "Offline"},
	} {
		require.NoError(t, dbcore.GetDBInstance().Create(&node).Error)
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
	require.Empty(t, next().GetTargets())
	attach := func(challenge byte, tasks ...*pluginjobv1.TaskRef) *pluginapp.PluginJobAgent {
		t.Helper()
		agent, err := pluginapp.PluginJobs.Attach(&pluginjobv1.LeasePluginJobsRequest{
			AgentId: "target-linux", Availability: pluginjobv1.Availability_AVAILABILITY_ROOT_REQUIRED,
			StreamChallenge: append(make([]byte, 31), challenge), Versioned: &pluginjobv1.VersionedTaskCapabilities{PolicyTasks: tasks},
		})
		require.NoError(t, err)
		t.Cleanup(func() { pluginapp.PluginJobs.Detach(agent) })
		return agent
	}
	attach(1, &pluginjobv1.TaskRef{Name: "http.probe", Version: 1})
	targets := next().GetTargets()
	require.Len(t, targets, 1)
	require.Equal(t, "target-linux", targets[0].GetAgentId())
	require.False(t, targets[0].GetSelected())
	require.NoError(t, pluginapp.SetPluginJobTargets("proof", row.Digest, []string{"target-linux"}, 0, func() error { return nil }))
	require.True(t, next().GetTargets()[0].GetSelected())
	attach(2)
	targets = next().GetTargets()
	require.Len(t, targets, 1)
	require.True(t, targets[0].GetSelected())
	require.Equal(t, pluginjobv1.Availability_AVAILABILITY_TASK_UNSUPPORTED, targets[0].GetTasks()[0].GetAvailability())
}
