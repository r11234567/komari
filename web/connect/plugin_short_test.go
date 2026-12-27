package connectapi

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	"github.com/komari-monitor/komari/pkg/rpc"
	pluginv1 "github.com/r11234567/komari-proto/gen/go/komari/plugin/v1"
)

func TestPluginLogsRejectInvalidShortName(t *testing.T) {
	ctx := rpc.NewContextWithMeta(context.Background(), &rpc.ContextMeta{
		Principal:    rpc.NewUserPrincipal("admin-user"),
		UserUUID:     "admin-user",
		SessionToken: "synthetic-session",
	})
	svc := &pluginService{}
	if _, err := svc.GetPluginLogs(ctx, connect.NewRequest(&pluginv1.GetPluginLogsRequest{ShortName: "../../etc"})); err == nil || connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("GetPluginLogs invalid short err = %v, want CodeInvalidArgument", err)
	}
	if _, err := svc.ClearPluginLogs(ctx, connect.NewRequest(&pluginv1.ClearPluginLogsRequest{ShortName: "../../etc"})); err == nil || connect.CodeOf(err) != connect.CodeInvalidArgument {
		t.Fatalf("ClearPluginLogs invalid short err = %v, want CodeInvalidArgument", err)
	}
}
