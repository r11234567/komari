package rpc

import (
	"net/http"
	"testing"
	"time"
)

func TestScopedAPITokenCannotAcquireUndeclaredOrInteractivePermissions(t *testing.T) {
	p := &Principal{Type: PrincipalAPIKey, IsAPIKey: true, Roles: []string{RoleGuest}, APIToken: &APITokenPolicy{ID: "test", Scopes: []string{ScopeNodesRead}, AgentIDs: []string{"allowed"}, ExpiresAt: time.Now().Add(time.Hour)}}
	if !p.AllowsAPIProcedure("/komari.browser.v1.BrowserService/GetAgent") || !p.AllowsAgent("allowed") {
		t.Fatal("explicit scope rejected")
	}
	for _, path := range []string{
		"/komari.metrics.v1.MetricsService/QueryMetrics",
		"/komari.metrics.v1.MetricsService/GetPingStats",
		"/komari.metrics.v1.MetricsService/GetTrafficEvidenceOverview",
		"/komari.metrics.v1.MetricsService/MarkTrafficEvidenceRead",
		"/komari.diag.v1.SealedRecordService/List",
		"/komari.diag.v1.SealedRecordService/Download",
		"/komari.plugin.v1.PluginService/ListPlugins",
		"/komari.plugin.v1.PluginService/GetPluginLogs",
		"/komari.plugin.v1.PluginService/GetPluginConfiguration",
		"/komari.admin.v1.ApiTokenService/CreateApiToken",
		"/komari.webssh.v1.WebSSHService/CreateSession",
		"/komari.exec.v1.ExecutionService/CreateExecution",
		"/komari.file.v1.FileService/ListDirectory",
		"/api/admin/settings",
		"/rpc2",
		"/future.Service/GetEverything",
	} {
		if p.AllowsAPIProcedure(path) {
			t.Fatalf("unreviewed procedure accepted: %s", path)
		}
	}
	if p.AllowsAgent("other") {
		t.Fatal("cross-node permission leak")
	}
	for _, method := range []string{"admin:exec", "admin:editClient", "public:getNodes"} {
		if CheckPrincipal(p, method) {
			t.Fatalf("legacy role fallback accepted %s", method)
		}
	}
	p.APIToken.ExpiresAt = time.Now().Add(-time.Second)
	if p.AllowsAgent("allowed") || p.AllowsAPIProcedure("/komari.browser.v1.BrowserService/GetAgent") {
		t.Fatal("expired token accepted")
	}
}

func TestGranularReadOnlyScopesAndHTTPMethodChecks(t *testing.T) {
	exp := time.Now().Add(time.Hour)
	makeToken := func(scopes ...string) *Principal {
		return &Principal{Type: PrincipalAPIKey, IsAPIKey: true, Roles: []string{RoleGuest}, APIToken: &APITokenPolicy{ID: "t", Scopes: scopes, AllAgents: true, ExpiresAt: exp}}
	}

	// metrics:read must NOT include latency:read endpoints.
	metrics := makeToken(ScopeMetricsRead)
	if !metrics.AllowsAPIProcedure("/komari.metrics.v1.MetricsService/QueryMetrics") {
		t.Fatal("metrics:read rejected QueryMetrics")
	}
	if metrics.AllowsAPIProcedure("/komari.metrics.v1.MetricsService/GetPingStats") || metrics.AllowsAPIProcedure("/komari.metrics.v1.MetricsService/ListPingTasks") {
		t.Fatal("metrics:read must not grant latency endpoints")
	}

	// latency:read grants ping tasks and stats, nothing else.
	latency := makeToken(ScopeLatencyRead)
	if !latency.AllowsAPIProcedure("/komari.metrics.v1.MetricsService/GetPingStats") || !latency.AllowsAPIProcedure("/komari.metrics.v1.MetricsService/ListPingTasks") {
		t.Fatal("latency:read rejected ping endpoints")
	}
	if latency.AllowsAPIProcedure("/komari.metrics.v1.MetricsService/QueryMetrics") {
		t.Fatal("latency:read must not grant QueryMetrics")
	}

	// traffic:read grants read-only evidence, never MarkTrafficEvidenceRead.
	traffic := makeToken(ScopeTrafficRead)
	if !traffic.AllowsAPIProcedure("/komari.metrics.v1.MetricsService/GetTrafficEvidenceOverview") ||
		!traffic.AllowsAPIProcedure("/komari.metrics.v1.MetricsService/ListTrafficEvidence") ||
		!traffic.AllowsAPIProcedure("/komari.metrics.v1.MetricsService/GetTrafficEvidenceIncident") {
		t.Fatal("traffic:read rejected read evidence procedures")
	}
	if traffic.AllowsAPIProcedure("/komari.metrics.v1.MetricsService/MarkTrafficEvidenceRead") {
		t.Fatal("traffic:read must not allow mutating MarkTrafficEvidenceRead")
	}

	// qga:read grants operations + archive listing, NOT archive download.
	qga := makeToken(ScopeQGARead)
	if !qga.AllowsAPIRequest(http.MethodGet, "/api/admin/qga/operations") || !qga.AllowsAPIProcedure("/komari.diag.v1.SealedRecordService/List") {
		t.Fatal("qga:read rejected QGA read endpoints")
	}
	if qga.AllowsAPIRequest(http.MethodPost, "/api/admin/qga/operations") {
		t.Fatal("qga:read must require GET for /api/admin/qga/operations")
	}
	if qga.AllowsAPIProcedure("/komari.diag.v1.SealedRecordService/Download") {
		t.Fatal("qga:read must not allow downloading archives")
	}

	// qga:archives:read is required separately for archive downloads.
	arch := makeToken(ScopeQGAArchivesRead)
	if !arch.AllowsAPIProcedure("/komari.diag.v1.SealedRecordService/Download") {
		t.Fatal("qga:archives:read rejected SealedRecordService/Download")
	}
	if arch.AllowsAPIProcedure("/komari.diag.v1.SealedRecordService/List") {
		t.Fatal("qga:archives:read must not implicitly grant list")
	}

	// plugins:read grants ListPlugins and GET/HEAD /api/plugin/*, never logs/config/POST.
	plugins := makeToken(ScopePluginsRead)
	if !plugins.AllowsAPIProcedure("/komari.plugin.v1.PluginService/ListPlugins") ||
		!plugins.AllowsAPIRequest(http.MethodGet, "/api/plugin/demo/status") ||
		!plugins.AllowsAPIRequest(http.MethodHead, "/api/plugin/demo/status") {
		t.Fatal("plugins:read rejected allowed read-only plugin endpoints")
	}
	if plugins.AllowsAPIRequest(http.MethodPost, "/api/plugin/demo/action") ||
		plugins.AllowsAPIProcedure("/komari.plugin.v1.PluginService/GetPluginLogs") ||
		plugins.AllowsAPIProcedure("/komari.plugin.v1.PluginService/GetPluginConfiguration") {
		t.Fatal("plugins:read must deny logs, config secrets, and mutating plugin calls")
	}

	// /api/mcp accepts POST for any valid non-empty read token, rejects GET.
	if !metrics.AllowsAPIRequest(http.MethodPost, "/api/mcp") || metrics.AllowsAPIRequest(http.MethodGet, "/api/mcp") {
		t.Fatal("MCP HTTP method check mismatch")
	}
}
