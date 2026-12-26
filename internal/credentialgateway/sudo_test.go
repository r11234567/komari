package credentialgateway

import (
	"testing"
	"time"

	"github.com/komari-monitor/komari/internal/credentialaction"
	credential "github.com/komari-monitor/komari/internal/trustedcredential"
)

func TestSudoGraceWindowAndStrictFreshPolicies(t *testing.T) {
	if !credentialaction.IsStrictFreshAction("privileged:confirm") {
		t.Fatal("privileged:confirm must stay strict-fresh")
	}
	if credentialaction.IsStrictFreshAction("settings:edit") {
		t.Fatal("settings:edit should allow 3-min sudo window")
	}
	for _, res := range []string{
		"account:password:u1",
		"rest:POST:/api/admin/2fa/disable",
		"rest:POST:/api/admin/upload/backup",
		"rest:POST:/api/admin/upload/init",
		"rest:POST:/api/admin/agent-credentials/policy",
		"rest:POST:/api/admin/agent-credentials/node-1/reapprove",
	} {
		if !credentialaction.IsStrictFreshResource(res) {
			t.Fatalf("resource %q must stay strict-fresh", res)
		}
	}
	if credentialaction.IsStrictFreshResource("rest:POST:/api/admin/agent-credentials//reapprove") {
		t.Fatal("empty agent segment should not match reapprove strict-fresh pattern")
	}
	for _, res := range []string{
		"rest:GET:/api/admin/download/backup",
		"rest:POST:/api/admin/settings/https/reload",
		credentialaction.AccountEntry,
		credentialaction.LoginSettings,
	} {
		if credentialaction.IsStrictFreshResource(res) {
			t.Fatalf("resource %q should allow 3-min sudo window", res)
		}
	}
	meta := credentialaction.StrictFreshPolicyMetadata()
	for _, action := range meta.Actions {
		if !credentialaction.IsStrictFreshAction(action) {
			t.Fatalf("metadata action %q rejected by IsStrictFreshAction", action)
		}
	}
	meta.Actions[0] = "mutated"
	if credentialaction.StrictFreshPolicyMetadata().Actions[0] == "mutated" {
		t.Fatal("StrictFreshPolicyMetadata must return a deep copy")
	}

	now := time.Date(2026, 12, 23, 6, 0, 0, 0, time.UTC)
	g := New()
	g.now = func() time.Time { return now }
	b := credential.Binding{UserID: "u1", SessionDigest: "s1", SecurityVersion: "v1"}
	exp := g.grantSudoBinding(b)
	if got := exp.Sub(now); got != 3*time.Minute {
		t.Fatalf("sudo window = %v, want 3m", got)
	}
	g.sudoMu.Lock()
	if _, ok := g.sudoGrants[b]; !ok {
		g.sudoMu.Unlock()
		t.Fatal("expected sudo grant to be stored")
	}
	g.sudoMu.Unlock()

	g.RevokeUser("u1")
	g.sudoMu.Lock()
	if _, ok := g.sudoGrants[b]; ok {
		g.sudoMu.Unlock()
		t.Fatal("expected RevokeUser to clear sudo grants")
	}
	g.sudoMu.Unlock()
}
