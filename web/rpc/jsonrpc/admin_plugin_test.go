package jsonrpc

import (
	"context"
	"testing"

	"github.com/komari-monitor/komari/pkg/rpc"
)

func TestAdminGetPluginLogsRejectsInvalidShort(t *testing.T) {
	ctx := rpc.NewContextWithMeta(context.Background(), &rpc.ContextMeta{
		Principal: rpc.NewUserPrincipal("admin-user"),
	})
	req := &rpc.JsonRpcRequest{
		Params: map[string]any{"short": "../../etc"},
	}
	_, rpcErr := adminGetPluginLogs(ctx, req)
	if rpcErr == nil {
		t.Fatal("expected invalid params error for traversal short name")
	}
	if rpcErr.Code != rpc.InvalidParams {
		t.Fatalf("rpc error code = %d, want InvalidParams (%d): %s", rpcErr.Code, rpc.InvalidParams, rpcErr.Message)
	}
}
