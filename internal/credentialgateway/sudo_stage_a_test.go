package credentialgateway

import (
	"testing"

	"github.com/komari-monitor/komari/internal/credentialaction"
)

func TestStrictFreshHighRiskActions(t *testing.T) {
	for _, action := range []string{
		"privileged:confirm",
		"api-token:create",
		"rescue:create",
		"enrollment:revoke",
		"execution:create",
		"plugin-package:activate",
	} {
		if !credentialaction.IsStrictFreshAction(action) {
			t.Fatalf("high-risk action %q must require a fresh step-up proof", action)
		}
	}
	if credentialaction.IsStrictFreshAction("settings:edit") {
		t.Fatal("settings:edit should still allow 3-minute sudo window")
	}
	if credentialaction.IsStrictFreshAction("forensics:export") {
		t.Fatal("forensics:export should allow 3-minute sudo window")
	}
}
