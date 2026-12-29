package mcp

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/pkg/rpc"
	"github.com/komari-monitor/komari/web/api"
	"github.com/stretchr/testify/require"
)

func setupMCPRouter(p *rpc.Principal) *gin.Engine {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	if p != nil {
		r.Use(func(c *gin.Context) {
			api.SetPrincipal(c, p)
			c.Next()
		})
	}
	Register(r)
	return r
}

func postMCP(r *gin.Engine, payload map[string]any) *httptest.ResponseRecorder {
	body, _ := json.Marshal(payload)
	req := httptest.NewRequest(http.MethodPost, "/api/mcp", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	return rec
}

func TestMCPEndpointAuthAndProtocol(t *testing.T) {
	// GET must return 405 Method Not Allowed.
	r := setupMCPRouter(nil)
	getReq := httptest.NewRequest(http.MethodGet, "/api/mcp", nil)
	getRec := httptest.NewRecorder()
	r.ServeHTTP(getRec, getReq)
	require.Equal(t, http.StatusMethodNotAllowed, getRec.Code)
	require.Equal(t, http.MethodPost, getRec.Header().Get("Allow"))

	// Unauthenticated POST must return 401.
	rec := postMCP(r, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize"})
	require.Equal(t, http.StatusUnauthorized, rec.Code)

	token := rpc.NewAPITokenPrincipal(rpc.APITokenPolicy{
		ID:        "tok-1",
		Scopes:    []string{rpc.ScopeNodesRead, rpc.ScopeLatencyRead},
		AgentIDs:  []string{"node-a"},
		ExpiresAt: time.Now().Add(time.Hour),
	})
	authed := setupMCPRouter(token)

	// initialize
	initRec := postMCP(authed, map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize"})
	require.Equal(t, http.StatusOK, initRec.Code)
	require.Contains(t, initRec.Body.String(), protocolVersion)

	// notifications/initialized
	notifRec := postMCP(authed, map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"})
	require.Equal(t, http.StatusAccepted, notifRec.Code)

	// ping
	pingRec := postMCP(authed, map[string]any{"jsonrpc": "2.0", "id": 2, "method": "ping"})
	require.Equal(t, http.StatusOK, pingRec.Code)

	// tools/list must ONLY expose tools for nodes:read and latency:read.
	listRec := postMCP(authed, map[string]any{"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
	require.Equal(t, http.StatusOK, listRec.Code)
	var listResp struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	require.NoError(t, json.Unmarshal(listRec.Body.Bytes(), &listResp))
	names := make(map[string]bool)
	for _, tool := range listResp.Result.Tools {
		names[tool.Name] = true
	}
	require.True(t, names["list_nodes"])
	require.True(t, names["list_ping_tasks"])
	require.True(t, names["get_ping_stats"])
	require.True(t, names["get_return_route_status"])
	require.False(t, names["query_metrics"])
	require.False(t, names["get_traffic_evidence_overview"])
	require.False(t, names["list_qga_operations"])
	require.False(t, names["download_qga_archive"])
	require.False(t, names["list_plugins"])

	// Calling out-of-scope tool must return JSON-RPC permission error.
	deniedRec := postMCP(authed, map[string]any{
		"jsonrpc": "2.0",
		"id":      4,
		"method":  "tools/call",
		"params":  map[string]any{"name": "download_qga_archive", "arguments": map[string]any{"name": "x"}},
	})
	require.Equal(t, http.StatusOK, deniedRec.Code)
	var deniedResp rpcResponse
	require.NoError(t, json.Unmarshal(deniedRec.Body.Bytes(), &deniedResp))
	require.NotNil(t, deniedResp.Error)
	require.Equal(t, -32003, deniedResp.Error.Code)

	// Calling authorized tool for unauthorized node must fail cleanly.
	crossNodeRec := postMCP(authed, map[string]any{
		"jsonrpc": "2.0",
		"id":      5,
		"method":  "tools/call",
		"params":  map[string]any{"name": "get_ping_stats", "arguments": map[string]any{"agent_ids": []string{"node-b"}}},
	})
	require.Equal(t, http.StatusOK, crossNodeRec.Code)
	var crossResp struct {
		Result struct {
			IsError bool `json:"isError"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	require.NoError(t, json.Unmarshal(crossNodeRec.Body.Bytes(), &crossResp))
	require.True(t, crossResp.Result.IsError)
	require.Contains(t, crossResp.Result.Content[0].Text, errForbiddenTool.Error())

	// plugins:read PAT must be able to call list_plugins without admin role error.
	pluginToken := rpc.NewAPITokenPrincipal(rpc.APITokenPolicy{
		ID:        "tok-plugins",
		Scopes:    []string{rpc.ScopePluginsRead},
		AllAgents: true,
		ExpiresAt: time.Now().Add(time.Hour),
	})
	pluginAuthed := setupMCPRouter(pluginToken)
	pluginRec := postMCP(pluginAuthed, map[string]any{
		"jsonrpc": "2.0",
		"id":      6,
		"method":  "tools/call",
		"params":  map[string]any{"name": "list_plugins"},
	})
	require.Equal(t, http.StatusOK, pluginRec.Code)
	var pluginResp struct {
		Error  *rpcError `json:"error"`
		Result struct {
			IsError bool `json:"isError"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
	}
	require.NoError(t, json.Unmarshal(pluginRec.Body.Bytes(), &pluginResp))
	require.Nil(t, pluginResp.Error)
	require.False(t, pluginResp.Result.IsError, "list_plugins failed: %+v", pluginResp.Result.Content)

	// query_metrics inputSchema must require metric_names with minItems: 1.
	metricsToken := rpc.NewAPITokenPrincipal(rpc.APITokenPolicy{
		ID:        "tok-metrics",
		Scopes:    []string{rpc.ScopeMetricsRead},
		AllAgents: true,
		ExpiresAt: time.Now().Add(time.Hour),
	})
	metricsAuthed := setupMCPRouter(metricsToken)
	metricsListRec := postMCP(metricsAuthed, map[string]any{"jsonrpc": "2.0", "id": 7, "method": "tools/list"})
	require.Equal(t, http.StatusOK, metricsListRec.Code)
	var schemaListResp struct {
		Result struct {
			Tools []struct {
				Name        string         `json:"name"`
				InputSchema map[string]any `json:"inputSchema"`
			} `json:"tools"`
		} `json:"result"`
	}
	require.NoError(t, json.Unmarshal(metricsListRec.Body.Bytes(), &schemaListResp))
	var foundQueryMetrics bool
	for _, tool := range schemaListResp.Result.Tools {
		if tool.Name != "query_metrics" {
			continue
		}
		foundQueryMetrics = true
		require.Equal(t, []any{"metric_names"}, tool.InputSchema["required"])
		props := tool.InputSchema["properties"].(map[string]any)
		metricNames := props["metric_names"].(map[string]any)
		require.Equal(t, float64(1), metricNames["minItems"])
	}
	require.True(t, foundQueryMetrics)

	// Standard JSON-RPC notifications (including notifications/cancelled and any
	// notification without id) must return 202 Accepted with an empty body.
	for _, payload := range []map[string]any{
		{"jsonrpc": "2.0", "method": "notifications/cancelled", "params": map[string]any{"requestId": 1}},
		{"jsonrpc": "2.0", "method": "notifications/custom"},
		{"jsonrpc": "2.0", "method": "ping"},
	} {
		nRec := postMCP(authed, payload)
		require.Equal(t, http.StatusAccepted, nRec.Code, payload["method"])
		require.Empty(t, nRec.Body.String(), payload["method"])
	}

	// Admin browser session must NOT see or call download_qga_archive over MCP.
	adminSession := rpc.NewUserPrincipal("admin-1")
	adminAuthed := setupMCPRouter(adminSession)
	adminListRec := postMCP(adminAuthed, map[string]any{"jsonrpc": "2.0", "id": 8, "method": "tools/list"})
	require.Equal(t, http.StatusOK, adminListRec.Code)
	var adminListResp struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	require.NoError(t, json.Unmarshal(adminListRec.Body.Bytes(), &adminListResp))
	adminNames := make(map[string]bool)
	for _, tool := range adminListResp.Result.Tools {
		adminNames[tool.Name] = true
	}
	require.True(t, adminNames["list_nodes"])
	require.True(t, adminNames["list_plugins"])
	require.True(t, adminNames["list_qga_archives"])
	require.False(t, adminNames["download_qga_archive"])

	adminDownloadRec := postMCP(adminAuthed, map[string]any{
		"jsonrpc": "2.0",
		"id":      9,
		"method":  "tools/call",
		"params":  map[string]any{"name": "download_qga_archive", "arguments": map[string]any{"name": "x"}},
	})
	require.Equal(t, http.StatusOK, adminDownloadRec.Code)
	var adminDownloadResp rpcResponse
	require.NoError(t, json.Unmarshal(adminDownloadRec.Body.Bytes(), &adminDownloadResp))
	require.NotNil(t, adminDownloadResp.Error)
	require.Equal(t, -32003, adminDownloadResp.Error.Code)
	require.Contains(t, adminDownloadResp.Error.Message, "qga:archives:read")

	// API token with qga:archives:read must still see download_qga_archive.
	archiveToken := rpc.NewAPITokenPrincipal(rpc.APITokenPolicy{
		ID:        "tok-archives",
		Scopes:    []string{rpc.ScopeQGAArchivesRead},
		AllAgents: true,
		ExpiresAt: time.Now().Add(time.Hour),
	})
	archiveAuthed := setupMCPRouter(archiveToken)
	archiveListRec := postMCP(archiveAuthed, map[string]any{"jsonrpc": "2.0", "id": 10, "method": "tools/list"})
	require.Equal(t, http.StatusOK, archiveListRec.Code)
	require.Contains(t, archiveListRec.Body.String(), `"download_qga_archive"`)
}
