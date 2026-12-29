package rpc

import (
	"net/http"
	"slices"
	"strings"
	"time"
)

const (
	ScopeNodesRead       = "nodes:read"
	ScopeMetricsRead     = "metrics:read"
	ScopeLatencyRead     = "latency:read"
	ScopeTrafficRead     = "traffic:read"
	ScopeQGARead         = "qga:read"
	ScopeQGAArchivesRead = "qga:archives:read"
	ScopePluginsRead     = "plugins:read"
)

var allAPITokenScopes = []string{
	ScopeNodesRead,
	ScopeMetricsRead,
	ScopeLatencyRead,
	ScopeTrafficRead,
	ScopeQGARead,
	ScopeQGAArchivesRead,
	ScopePluginsRead,
}

func AllAPITokenScopes() []string {
	return slices.Clone(allAPITokenScopes)
}

func ValidAPITokenScope(scope string) bool {
	return slices.Contains(allAPITokenScopes, scope)
}

type APITokenPolicy struct {
	ID        string
	OwnerUUID string
	Scopes    []string
	AgentIDs  []string
	AllAgents bool
	ExpiresAt time.Time
}

func (p *Principal) HasAPIScope(scope string) bool {
	if p == nil || p.APIToken == nil {
		return p != nil && p.Type != PrincipalAPIKey
	}
	return time.Now().Before(p.APIToken.ExpiresAt) && slices.Contains(p.APIToken.Scopes, scope)
}

// AllowsAPIRequest checks whether an API token (or non-API-key principal) may
// invoke a specific HTTP method and path. Only individually reviewed read
// endpoints are permitted; future endpoints remain denied by default.
func (p *Principal) AllowsAPIRequest(method, path string) bool {
	if p == nil || p.APIToken == nil {
		return p != nil && p.Type != PrincipalAPIKey
	}
	if !time.Now().Before(p.APIToken.ExpiresAt) {
		return false
	}
	if path == "/api/mcp" {
		return method == http.MethodPost && len(p.APIToken.Scopes) > 0
	}
	if strings.HasPrefix(path, "/api/plugin/") {
		return (method == http.MethodGet || method == http.MethodHead) &&
			slices.Contains(p.APIToken.Scopes, ScopePluginsRead)
	}
	if path == "/api/admin/qga/operations" {
		return method == http.MethodGet && slices.Contains(p.APIToken.Scopes, ScopeQGARead)
	}
	if method != http.MethodPost {
		return false
	}
	return p.allowsProcedure(path)
}

// Only individually reviewed read procedures are available. An admin role is
// never inferred from a token; future procedures remain denied by default.
func (p *Principal) AllowsAPIProcedure(procedure string) bool {
	return p.AllowsAPIRequest(http.MethodPost, procedure)
}

func (p *Principal) allowsProcedure(procedure string) bool {
	var scope string
	switch procedure {
	case "/komari.browser.v1.BrowserService/ListAgents",
		"/komari.browser.v1.BrowserService/GetAgent":
		scope = ScopeNodesRead
	case "/komari.metrics.v1.MetricsService/QueryMetrics",
		"/komari.metrics.v1.MetricsService/ListMetricDefinitions":
		scope = ScopeMetricsRead
	case "/komari.metrics.v1.MetricsService/ListPingTasks",
		"/komari.metrics.v1.MetricsService/GetPingStats":
		scope = ScopeLatencyRead
	case "/komari.metrics.v1.MetricsService/GetTrafficEvidenceOverview",
		"/komari.metrics.v1.MetricsService/ListTrafficEvidence",
		"/komari.metrics.v1.MetricsService/GetTrafficEvidenceIncident":
		scope = ScopeTrafficRead
	case "/komari.diag.v1.SealedRecordService/List":
		scope = ScopeQGARead
	case "/komari.diag.v1.SealedRecordService/Download":
		scope = ScopeQGAArchivesRead
	case "/komari.plugin.v1.PluginService/ListPlugins":
		scope = ScopePluginsRead
	default:
		return false
	}
	return slices.Contains(p.APIToken.Scopes, scope)
}

func (p *Principal) AllowsAgent(agentID string) bool {
	if p == nil {
		return true
	}
	if p.APIToken == nil {
		return p.Type != PrincipalAPIKey
	}
	return time.Now().Before(p.APIToken.ExpiresAt) &&
		(p.APIToken.AllAgents || slices.Contains(p.APIToken.AgentIDs, agentID))
}
