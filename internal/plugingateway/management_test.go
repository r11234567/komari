package plugingateway

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/komari-monitor/komari/pkg/rpc"
)

func TestManagementRequiresAdminBeforeSideEffects(t *testing.T) {
	for _, principal := range []*rpc.Principal{nil, rpc.NewAnonymousPrincipal(), rpc.NewAgentPrincipal("node")} {
		ctx := rpc.NewContextWithMeta(context.Background(), &rpc.ContextMeta{Principal: principal})
		if _, err := List(ctx); !errors.Is(err, ErrPermissionDenied) {
			t.Fatalf("list: %v", err)
		}
		if err := SetEnabled(ctx, "example", true); !errors.Is(err, ErrPermissionDenied) {
			t.Fatalf("enable: %v", err)
		}
		if _, err := Logs(ctx, "example"); !errors.Is(err, ErrPermissionDenied) {
			t.Fatalf("logs: %v", err)
		}
		if err := Delete(ctx, "example"); !errors.Is(err, ErrPermissionDenied) {
			t.Fatalf("delete: %v", err)
		}
		if _, _, err := Configuration(ctx, "example"); !errors.Is(err, ErrPermissionDenied) {
			t.Fatalf("get config: %v", err)
		}
		if err := SaveConfiguration(ctx, "example", nil); !errors.Is(err, ErrPermissionDenied) {
			t.Fatalf("save config: %v", err)
		}
	}
}

func TestManagementValidatesNamesAndCancellation(t *testing.T) {
	ctx := rpc.NewContextWithMeta(context.Background(), &rpc.ContextMeta{Principal: rpc.NewUserPrincipal("user")})
	if err := SetEnabled(ctx, " \t", true); !errors.Is(err, ErrShortRequired) {
		t.Fatalf("blank name: %v", err)
	}
	if _, _, err := Configuration(ctx, ""); !errors.Is(err, ErrShortRequired) {
		t.Fatalf("blank config: %v", err)
	}
	for _, invalid := range []string{"../../etc", "../invalid-name", "default", "bad/name", "bad\\name"} {
		if _, err := Logs(ctx, invalid); !errors.Is(err, ErrInvalidShort) {
			t.Fatalf("logs(%q): got %v, want ErrInvalidShort", invalid, err)
		}
		if _, _, err := Configuration(ctx, invalid); !errors.Is(err, ErrInvalidShort) {
			t.Fatalf("config(%q): got %v, want ErrInvalidShort", invalid, err)
		}
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := Delete(canceled, "example"); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled delete: %v", err)
	}
}

func TestPluginLifecycleRequiresOperationProofAndHumanIdentity(t *testing.T) {
	ctx := rpc.NewContextWithMeta(context.Background(), &rpc.ContextMeta{Principal: rpc.NewUserPrincipal("human")})
	if err := SetEnabled(ctx, "not-installed", true); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("enable without operation proof: %v", err)
	}
	for _, principal := range []*rpc.Principal{rpc.NewAPITokenPrincipal(rpc.APITokenPolicy{}), rpc.PrincipalFromRole(rpc.RoleAdmin)} {
		ctx = rpc.NewContextWithMeta(context.Background(), &rpc.ContextMeta{Principal: principal})
		if err := SetEnabled(ctx, "target", true); !errors.Is(err, ErrPermissionDenied) {
			t.Fatalf("machine/plugin enable: %v", err)
		}
		if err := Delete(ctx, "target"); !errors.Is(err, ErrPermissionDenied) {
			t.Fatalf("machine/plugin delete: %v", err)
		}
	}
}

func TestManifestLookupPreservesErrorClassification(t *testing.T) {
	ctx := rpc.NewContextWithMeta(context.Background(), &rpc.ContextMeta{Principal: rpc.NewUserPrincipal("user")})
	_, _, err := Configuration(ctx, "missing-plugin")
	if !errors.Is(err, ErrManifestLookup) {
		t.Fatalf("manifest error lost classification: %v", err)
	}
}

func TestPluginListAllowsPluginsReadAPITokenOnly(t *testing.T) {
	validToken := rpc.NewAPITokenPrincipal(rpc.APITokenPolicy{
		ID:        "tok-plugins-read",
		Scopes:    []string{rpc.ScopePluginsRead},
		AllAgents: true,
		ExpiresAt: time.Now().Add(time.Hour),
	})
	ctx := rpc.NewContextWithMeta(context.Background(), &rpc.ContextMeta{Principal: validToken})
	if _, err := List(ctx); err != nil {
		t.Fatalf("List with valid plugins:read token failed: %v", err)
	}
	if _, err := Logs(ctx, "example"); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("Logs with plugins:read token: got %v, want ErrPermissionDenied", err)
	}
	if _, _, err := Configuration(ctx, "example"); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("Configuration with plugins:read token: got %v, want ErrPermissionDenied", err)
	}
	if err := SaveConfiguration(ctx, "example", nil); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("SaveConfiguration with plugins:read token: got %v, want ErrPermissionDenied", err)
	}
	if err := SetEnabled(ctx, "example", true); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("SetEnabled with plugins:read token: got %v, want ErrPermissionDenied", err)
	}
	if err := Delete(ctx, "example"); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("Delete with plugins:read token: got %v, want ErrPermissionDenied", err)
	}
	if err := Uninstall(ctx, "example", true); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("Uninstall with plugins:read token: got %v, want ErrPermissionDenied", err)
	}

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := List(canceled); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled List: got %v, want context.Canceled", err)
	}

	for _, tc := range []struct {
		name      string
		principal *rpc.Principal
	}{
		{
			name: "other scope",
			principal: rpc.NewAPITokenPrincipal(rpc.APITokenPolicy{
				ID:        "tok-nodes-only",
				Scopes:    []string{rpc.ScopeNodesRead},
				AllAgents: true,
				ExpiresAt: time.Now().Add(time.Hour),
			}),
		},
		{
			name: "expired plugins:read",
			principal: rpc.NewAPITokenPrincipal(rpc.APITokenPolicy{
				ID:        "tok-plugins-expired",
				Scopes:    []string{rpc.ScopePluginsRead},
				AllAgents: true,
				ExpiresAt: time.Now().Add(-time.Minute),
			}),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deniedCtx := rpc.NewContextWithMeta(context.Background(), &rpc.ContextMeta{Principal: tc.principal})
			if _, err := List(deniedCtx); !errors.Is(err, ErrPermissionDenied) {
				t.Fatalf("List(%s): got %v, want ErrPermissionDenied", tc.name, err)
			}
		})
	}
}
