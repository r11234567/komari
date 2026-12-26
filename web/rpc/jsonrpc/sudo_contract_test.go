package jsonrpc

import (
	"context"
	"reflect"
	"testing"

	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/internal/credentialaction"
	"github.com/komari-monitor/komari/pkg/rpc"
)

func TestPublicGetMeIncludesStrictFreshPolicy(t *testing.T) {
	ctx := rpc.NewContextWithMeta(context.Background(), &rpc.ContextMeta{
		User: &models.User{
			UUID:     "synthetic-user",
			Username: "synthetic",
		},
	})
	resp, rpcErr := publicGetMe(ctx, nil)
	if rpcErr != nil {
		t.Fatalf("publicGetMe failed: %v", rpcErr)
	}
	payload, ok := resp.(map[string]any)
	if !ok {
		t.Fatalf("unexpected payload type %T", resp)
	}
	got, ok := payload["sudo_strict_fresh"].(credentialaction.StrictFreshPolicy)
	if !ok {
		t.Fatalf("expected sudo_strict_fresh in /api/me response, got %T", payload["sudo_strict_fresh"])
	}
	want := credentialaction.StrictFreshPolicyMetadata()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("sudo_strict_fresh mismatch:\n got=%+v\nwant=%+v", got, want)
	}
}
