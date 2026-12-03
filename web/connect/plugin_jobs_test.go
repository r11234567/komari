package connectapi

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/komari-monitor/komari/pkg/rpc"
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
