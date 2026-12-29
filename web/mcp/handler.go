package mcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/database/clients"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/database/tasks"
	"github.com/komari-monitor/komari/internal/plugingateway"
	"github.com/komari-monitor/komari/internal/qgaalerts"
	"github.com/komari-monitor/komari/pkg/rpc"
	"github.com/komari-monitor/komari/utils"
	"github.com/komari-monitor/komari/web/agent"
	"github.com/komari-monitor/komari/web/api"
	connectapi "github.com/komari-monitor/komari/web/connect"
	metricsv1 "github.com/r11234567/komari-proto/gen/go/komari/metrics/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	protocolVersion    = "2025-03-26"
	maxRequestBytes    = 64 << 10
	toolCallTimeout    = 15 * time.Second
	maxArchiveRawBytes = 4 << 20
)

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type toolSpec struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Scope       string         `json:"-"`
	InputSchema map[string]any `json:"inputSchema"`
	Annotations map[string]any `json:"annotations"`
	run         func(ctx context.Context, p *rpc.Principal, args json.RawMessage) (any, error)
}

var errForbiddenTool = errors.New("API token lacks permission for this tool")

var protoMarshal = protojson.MarshalOptions{
	EmitUnpopulated: false,
	UseProtoNames:   true,
}

func readOnlyAnnotations() map[string]any {
	return map[string]any{
		"readOnlyHint":    true,
		"destructiveHint": false,
		"idempotentHint":  true,
		"openWorldHint":   false,
	}
}

func marshalProto(msg proto.Message) (json.RawMessage, error) {
	raw, err := protoMarshal.Marshal(msg)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(raw), nil
}

func defaultTools() []toolSpec {
	return []toolSpec{
		{
			Name:        "list_nodes",
			Description: "List monitored server nodes authorized for this credential (no secrets or agent tokens).",
			Scope:       rpc.ScopeNodesRead,
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false},
			Annotations: readOnlyAnnotations(),
			run:         toolListNodes,
		},
		{
			Name:        "list_metric_definitions",
			Description: "List available performance metric definitions and units.",
			Scope:       rpc.ScopeMetricsRead,
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false},
			Annotations: readOnlyAnnotations(),
			run: func(ctx context.Context, _ *rpc.Principal, _ json.RawMessage) (any, error) {
				resp, err := connectapi.ListMetricDefinitionsForMCP(ctx)
				if err != nil {
					return nil, err
				}
				return marshalProto(resp)
			},
		},
		{
			Name:        "query_metrics",
			Description: "Query performance metric time series for authorized nodes.",
			Scope:       rpc.ScopeMetricsRead,
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"metric_names"},
				"properties": map[string]any{
					"agent_ids":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"metric_names": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "minItems": 1},
					"hours":        map[string]any{"type": "integer", "minimum": 1, "maximum": 168, "default": 1},
					"max_points":   map[string]any{"type": "integer", "minimum": 1, "maximum": 500, "default": 120},
				},
				"additionalProperties": false,
			},
			Annotations: readOnlyAnnotations(),
			run:         toolQueryMetrics,
		},
		{
			Name:        "list_ping_tasks",
			Description: "List latency probe (ping) tasks visible to this credential.",
			Scope:       rpc.ScopeLatencyRead,
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false},
			Annotations: readOnlyAnnotations(),
			run: func(ctx context.Context, _ *rpc.Principal, _ json.RawMessage) (any, error) {
				resp, err := connectapi.ListPingTasksForMCP(ctx)
				if err != nil {
					return nil, err
				}
				return marshalProto(resp)
			},
		},
		{
			Name:        "get_ping_stats",
			Description: "Query latency and packet-loss statistics for authorized nodes.",
			Scope:       rpc.ScopeLatencyRead,
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"agent_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"task_ids":   map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
					"hours":      map[string]any{"type": "integer", "minimum": 1, "maximum": 168, "default": 1},
					"max_points": map[string]any{"type": "integer", "minimum": 1, "maximum": 500, "default": 120},
				},
				"additionalProperties": false,
			},
			Annotations: readOnlyAnnotations(),
			run:         toolGetPingStats,
		},
		{
			Name:        "get_return_route_status",
			Description: "Get return-route monitoring tasks and current states for authorized nodes.",
			Scope:       rpc.ScopeLatencyRead,
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false},
			Annotations: readOnlyAnnotations(),
			run:         toolGetReturnRouteStatus,
		},
		{
			Name:        "get_traffic_evidence_overview",
			Description: "Get traffic monitoring overview and incident counts for authorized nodes.",
			Scope:       rpc.ScopeTrafficRead,
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false},
			Annotations: readOnlyAnnotations(),
			run: func(ctx context.Context, _ *rpc.Principal, _ json.RawMessage) (any, error) {
				resp, err := connectapi.GetTrafficEvidenceOverviewForMCP(ctx)
				if err != nil {
					return nil, err
				}
				return marshalProto(resp)
			},
		},
		{
			Name:        "get_traffic_evidence_node",
			Description: "Get hourly traffic monitoring evidence and recent incidents for one authorized node.",
			Scope:       rpc.ScopeTrafficRead,
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"agent_id"},
				"properties": map[string]any{
					"agent_id":   map[string]any{"type": "string"},
					"hour_limit": map[string]any{"type": "integer", "minimum": 1, "maximum": 168, "default": 24},
				},
				"additionalProperties": false,
			},
			Annotations: readOnlyAnnotations(),
			run:         toolGetTrafficEvidenceNode,
		},
		{
			Name:        "list_qga_operations",
			Description: "List recent QEMU Guest Agent audit operations for authorized nodes.",
			Scope:       rpc.ScopeQGARead,
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false},
			Annotations: readOnlyAnnotations(),
			run:         toolListQGAOperations,
		},
		{
			Name:        "list_qga_archives",
			Description: "List sealed QGA/forensic diagnostic archive metadata for authorized nodes.",
			Scope:       rpc.ScopeQGARead,
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false},
			Annotations: readOnlyAnnotations(),
			run: func(ctx context.Context, _ *rpc.Principal, _ json.RawMessage) (any, error) {
				raw, err := connectapi.ListSealedRecordsForMCP(ctx)
				if err != nil {
					return nil, err
				}
				return json.RawMessage(raw), nil
			},
		},
		{
			Name:        "download_qga_archive",
			Description: "Download a specific sealed diagnostic archive (returns base64 content + sha256, max 4 MiB). Requires qga:archives:read.",
			Scope:       rpc.ScopeQGAArchivesRead,
			InputSchema: map[string]any{
				"type":     "object",
				"required": []string{"name"},
				"properties": map[string]any{
					"name": map[string]any{"type": "string"},
				},
				"additionalProperties": false,
			},
			Annotations: readOnlyAnnotations(),
			run:         toolDownloadQGAArchive,
		},
		{
			Name:        "list_plugins",
			Description: "List installed plugins and runtime status (no logs and no configuration secrets).",
			Scope:       rpc.ScopePluginsRead,
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false},
			Annotations: readOnlyAnnotations(),
			run:         toolListPlugins,
		},
	}
}

func toolAvailable(p *rpc.Principal, tool toolSpec) bool {
	if tool.Scope == rpc.ScopeQGAArchivesRead {
		return p != nil && p.APIToken != nil && p.HasAPIScope(rpc.ScopeQGAArchivesRead)
	}
	return p != nil && p.HasAPIScope(tool.Scope)
}

// Register mounts the read-only Streamable HTTP MCP endpoint at /api/mcp.
func Register(r *gin.Engine) {
	tools := defaultTools()
	toolMap := make(map[string]toolSpec, len(tools))
	for _, tool := range tools {
		toolMap[tool.Name] = tool
	}
	r.GET("/api/mcp", func(c *gin.Context) {
		c.Header("Allow", http.MethodPost)
		c.Header("Cache-Control", "no-store")
		api.RespondError(c, http.StatusMethodNotAllowed, "MCP endpoint accepts POST requests only")
	})
	r.POST("/api/mcp", func(c *gin.Context) {
		c.Header("Cache-Control", "no-store")
		p := api.GetPrincipal(c)
		if p == nil || (p.APIToken == nil && !p.HasRole(rpc.RoleAdmin)) {
			c.JSON(http.StatusUnauthorized, rpcResponse{JSONRPC: "2.0", Error: &rpcError{Code: -32001, Message: "authentication required"}})
			return
		}
		if p.APIToken != nil && !p.AllowsAPIRequest(c.Request.Method, c.Request.URL.Path) {
			c.JSON(http.StatusForbidden, rpcResponse{JSONRPC: "2.0", Error: &rpcError{Code: -32003, Message: "API token lacks permission for MCP"}})
			return
		}
		body, err := io.ReadAll(io.LimitReader(c.Request.Body, maxRequestBytes+1))
		if err != nil {
			c.JSON(http.StatusBadRequest, rpcResponse{JSONRPC: "2.0", Error: &rpcError{Code: -32700, Message: "failed to read request body"}})
			return
		}
		if len(body) > maxRequestBytes {
			c.JSON(http.StatusRequestEntityTooLarge, rpcResponse{JSONRPC: "2.0", Error: &rpcError{Code: -32600, Message: "request body too large"}})
			return
		}
		var req rpcRequest
		if err := json.Unmarshal(body, &req); err != nil || req.JSONRPC != "2.0" || strings.TrimSpace(req.Method) == "" {
			c.JSON(http.StatusBadRequest, rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32600, Message: "invalid JSON-RPC 2.0 request"}})
			return
		}
		if len(bytes.TrimSpace(req.ID)) == 0 || strings.HasPrefix(req.Method, "notifications/") {
			c.Status(http.StatusAccepted)
			return
		}
		switch req.Method {
		case "initialize":
			c.JSON(http.StatusOK, rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result: map[string]any{
					"protocolVersion": protocolVersion,
					"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
					"serverInfo":      map[string]any{"name": "komari", "version": utils.CurrentVersion},
				},
			})
		case "ping":
			c.JSON(http.StatusOK, rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}})
		case "tools/list":
			visible := make([]toolSpec, 0, len(tools))
			for _, tool := range tools {
				if toolAvailable(p, tool) {
					visible = append(visible, tool)
				}
			}
			c.JSON(http.StatusOK, rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{"tools": visible}})
		case "tools/call":
			var call struct {
				Name      string          `json:"name"`
				Arguments json.RawMessage `json:"arguments"`
			}
			if err := json.Unmarshal(req.Params, &call); err != nil || call.Name == "" {
				c.JSON(http.StatusOK, rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "invalid tools/call params"}})
				return
			}
			tool, ok := toolMap[call.Name]
			if !ok {
				c.JSON(http.StatusOK, rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32602, Message: "unknown tool: " + call.Name}})
				return
			}
			if !toolAvailable(p, tool) {
				msg := errForbiddenTool.Error()
				if tool.Scope == rpc.ScopeQGAArchivesRead && p.APIToken == nil {
					msg = "download_qga_archive requires an API token with qga:archives:read scope"
				}
				c.JSON(http.StatusOK, rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32003, Message: msg}})
				return
			}
			callCtx, cancel := context.WithTimeout(c.Request.Context(), toolCallTimeout)
			defer cancel()
			callCtx = rpc.NewContextWithMeta(callCtx, &rpc.ContextMeta{
				Principal:    p,
				UserUUID:     p.UserUUID,
				SessionToken: c.GetString("session"),
			})
			out, runErr := tool.run(callCtx, p, call.Arguments)
			if runErr != nil {
				c.JSON(http.StatusOK, rpcResponse{
					JSONRPC: "2.0",
					ID:      req.ID,
					Result: map[string]any{
						"isError": true,
						"content": []map[string]any{{"type": "text", "text": runErr.Error()}},
					},
				})
				return
			}
			encoded, err := json.Marshal(out)
			if err != nil {
				c.JSON(http.StatusOK, rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32603, Message: "failed to encode tool result"}})
				return
			}
			c.JSON(http.StatusOK, rpcResponse{
				JSONRPC: "2.0",
				ID:      req.ID,
				Result: map[string]any{
					"isError": false,
					"content": []map[string]any{{"type": "text", "text": string(encoded)}},
				},
			})
		default:
			c.JSON(http.StatusOK, rpcResponse{JSONRPC: "2.0", ID: req.ID, Error: &rpcError{Code: -32601, Message: "method not found: " + req.Method}})
		}
	})
}

func toolListNodes(_ context.Context, p *rpc.Principal, _ json.RawMessage) (any, error) {
	rows, err := clients.GetAllClientBasicInfo()
	if err != nil {
		return nil, err
	}
	type nodeView struct {
		UUID      string `json:"uuid"`
		Name      string `json:"name"`
		Region    string `json:"region"`
		Group     string `json:"group"`
		OS        string `json:"os"`
		Arch      string `json:"arch"`
		CPUCores  int    `json:"cpu_cores"`
		MemTotal  int64  `json:"mem_total"`
		DiskTotal int64  `json:"disk_total"`
		Version   string `json:"version"`
		Tags      string `json:"tags"`
		Online    bool   `json:"online"`
	}
	out := make([]nodeView, 0, len(rows))
	for _, row := range rows {
		if !p.AllowsAgent(row.UUID) {
			continue
		}
		out = append(out, nodeView{
			UUID:      row.UUID,
			Name:      row.Name,
			Region:    row.Region,
			Group:     row.Group,
			OS:        row.OS,
			Arch:      row.Arch,
			CPUCores:  row.CpuCores,
			MemTotal:  row.MemTotal,
			DiskTotal: row.DiskTotal,
			Version:   row.Version,
			Tags:      row.Tags,
			Online:    agent.IsAgentOnline(row.UUID),
		})
	}
	return map[string]any{"nodes": out}, nil
}

func boundedHours(hours int) int {
	if hours <= 0 {
		return 1
	}
	return min(hours, 168)
}

func boundedPoints(points int) uint32 {
	if points <= 0 {
		return 120
	}
	return uint32(min(points, 500))
}

func toolQueryMetrics(ctx context.Context, p *rpc.Principal, args json.RawMessage) (any, error) {
	var in struct {
		AgentIDs    []string `json:"agent_ids"`
		MetricNames []string `json:"metric_names"`
		Hours       int      `json:"hours"`
		MaxPoints   int      `json:"max_points"`
	}
	if len(args) > 0 {
		if err := json.Unmarshal(args, &in); err != nil {
			return nil, fmt.Errorf("invalid arguments: %w", err)
		}
	}
	for _, id := range in.AgentIDs {
		if !p.AllowsAgent(id) {
			return nil, errForbiddenTool
		}
	}
	now := time.Now().UTC()
	start := now.Add(-time.Duration(boundedHours(in.Hours)) * time.Hour)
	resp, err := connectapi.QueryMetricsForMCP(ctx, &metricsv1.QueryMetricsRequest{
		AgentIds:  in.AgentIDs,
		Metrics:   in.MetricNames,
		StartTime: timestamppb.New(start),
		EndTime:   timestamppb.New(now),
		MaxPoints: boundedPoints(in.MaxPoints),
	})
	if err != nil {
		return nil, err
	}
	return marshalProto(resp)
}

func toolGetPingStats(ctx context.Context, p *rpc.Principal, args json.RawMessage) (any, error) {
	var in struct {
		AgentIDs  []string `json:"agent_ids"`
		TaskIDs   []uint64 `json:"task_ids"`
		Hours     int      `json:"hours"`
		MaxPoints int      `json:"max_points"`
	}
	if len(args) > 0 {
		if err := json.Unmarshal(args, &in); err != nil {
			return nil, fmt.Errorf("invalid arguments: %w", err)
		}
	}
	for _, id := range in.AgentIDs {
		if !p.AllowsAgent(id) {
			return nil, errForbiddenTool
		}
	}
	now := time.Now().UTC()
	start := now.Add(-time.Duration(boundedHours(in.Hours)) * time.Hour)
	resp, err := connectapi.GetPingStatsForMCP(ctx, &metricsv1.GetPingStatsRequest{
		AgentIds:  in.AgentIDs,
		TaskIds:   in.TaskIDs,
		StartTime: timestamppb.New(start),
		EndTime:   timestamppb.New(now),
		MaxPoints: boundedPoints(in.MaxPoints),
	})
	if err != nil {
		return nil, err
	}
	return marshalProto(resp)
}

func toolGetReturnRouteStatus(_ context.Context, p *rpc.Principal, _ json.RawMessage) (any, error) {
	overview, err := tasks.GetReturnRouteOverview()
	if err != nil {
		return nil, err
	}
	allowedTasks := make(map[uint]bool, len(overview.Tasks))
	filteredTasks := make([]models.ReturnRouteTask, 0, len(overview.Tasks))
	for _, task := range overview.Tasks {
		if !p.AllowsAgent(task.Client) {
			continue
		}
		allowedTasks[task.Id] = true
		filteredTasks = append(filteredTasks, task)
	}
	filteredStatuses := make([]models.ReturnRouteStatus, 0, len(overview.Statuses))
	for _, status := range overview.Statuses {
		if allowedTasks[status.TaskId] {
			filteredStatuses = append(filteredStatuses, status)
		}
	}
	return map[string]any{"tasks": filteredTasks, "statuses": filteredStatuses}, nil
}

func toolGetTrafficEvidenceNode(ctx context.Context, p *rpc.Principal, args json.RawMessage) (any, error) {
	var in struct {
		AgentID   string `json:"agent_id"`
		HourLimit uint32 `json:"hour_limit"`
	}
	if err := json.Unmarshal(args, &in); err != nil || strings.TrimSpace(in.AgentID) == "" {
		return nil, errors.New("agent_id is required")
	}
	if !p.AllowsAgent(in.AgentID) {
		return nil, errForbiddenTool
	}
	limit := in.HourLimit
	if limit == 0 {
		limit = 24
	}
	if limit > 168 {
		limit = 168
	}
	resp, err := connectapi.ListTrafficEvidenceForMCP(ctx, &metricsv1.ListTrafficEvidenceRequest{
		AgentId:   in.AgentID,
		HourLimit: limit,
	})
	if err != nil {
		return nil, err
	}
	return marshalProto(resp)
}

func toolListQGAOperations(ctx context.Context, p *rpc.Principal, _ json.RawMessage) (any, error) {
	rows, err := qgaalerts.Recent(ctx, dbcore.GetDBInstance())
	if err != nil {
		return nil, err
	}
	filtered := make([]qgaalerts.Observation, 0, len(rows))
	for _, row := range rows {
		if p.AllowsAgent(row.Node) {
			filtered = append(filtered, row)
		}
	}
	return map[string]any{"operations": filtered}, nil
}

func toolDownloadQGAArchive(ctx context.Context, _ *rpc.Principal, args json.RawMessage) (any, error) {
	var in struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(args, &in); err != nil || strings.TrimSpace(in.Name) == "" {
		return nil, errors.New("name is required")
	}
	data, err := connectapi.DownloadSealedRecordForMCP(ctx, in.Name)
	if err != nil {
		return nil, err
	}
	if len(data) > maxArchiveRawBytes {
		return nil, fmt.Errorf("archive exceeds MCP inline download limit (%d bytes); use SealedRecordService/Download directly", maxArchiveRawBytes)
	}
	sum := sha256.Sum256(data)
	return map[string]any{
		"name":           in.Name,
		"size_bytes":     len(data),
		"sha256":         hex.EncodeToString(sum[:]),
		"content_base64": base64.StdEncoding.EncodeToString(data),
	}, nil
}

func toolListPlugins(ctx context.Context, _ *rpc.Principal, _ json.RawMessage) (any, error) {
	items, err := plugingateway.List(ctx)
	if err != nil {
		return nil, err
	}
	type pluginSummary struct {
		Short       string `json:"short"`
		Name        any    `json:"name"`
		Version     string `json:"version"`
		Description any    `json:"description"`
		Enabled     bool   `json:"enabled"`
		Running     bool   `json:"running"`
	}
	out := make([]pluginSummary, 0, len(items))
	for _, item := range items {
		out = append(out, pluginSummary{
			Short:       item.Short,
			Name:        item.Name,
			Version:     item.Version,
			Description: item.Description,
			Enabled:     item.Enabled,
			Running:     item.Running,
		})
	}
	return map[string]any{"plugins": out}, nil
}
