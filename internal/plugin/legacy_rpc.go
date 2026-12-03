package plugin

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/komari-monitor/komari/database/clients"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/database/trafficledger"
	"github.com/komari-monitor/komari/pkg/config"
	"github.com/komari-monitor/komari/pkg/rpc"
	"github.com/komari-monitor/komari/utils/messageSender"
	"gorm.io/gorm"
)

// A legacy RPC operation only receives its bounded request and server context.
type legacyRPCOperation func(context.Context, *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError)

type legacyRPCPolicy struct {
	reads       []string
	readAliases map[string]string
	readScope   func(context.Context, *rpc.ContextMeta) *rpc.JsonRpcError
	operations  map[string]legacyRPCOperation
	// intrinsicReads implements a reviewed package's existing read-only behavior.
	intrinsicReads map[string]legacyRPCOperation
	redirects      func(*http.Request, []*http.Request) error
	notifications  bool
	iframeOnly     bool
	presence       bool
}

// V1 packages with the approved system RPC capability can use these guest
// projections without registering a release adapter. Private sites expose
// only the same site metadata used to render the login page.
var legacyPublicMetadata = legacyRPCPolicy{reads: []string{
	"common:getPublicInfo", "common:getVersion", "public:getPublicSettings", "public:getVersion",
}}

var legacyPublicMonitoring = legacyRPCPolicy{reads: []string{
	"common:getNodes", "common:getNodesLatestStatus", "public:getNodesInformation", "public:getClientRecentRecords",
	"public:getRecordsByUUID", "public:getPingRecords", "public:getPublicPingTasks", "public:queryMetrics", "public:listMetricDefinitions", "public:getPingMetricStats",
}, readAliases: map[string]string{"admin:listMetricDefinitions": "public:listMetricDefinitions"}}

func (p *legacyRPCPolicy) httpClient(timeout time.Duration) *http.Client {
	if p.redirects == nil {
		return nil
	}
	return &http.Client{Timeout: timeout, CheckRedirect: p.redirects}
}

func denyLegacyRedirect(_ *http.Request, _ []*http.Request) error {
	return errors.New("plugin provider redirect is outside the approved scope")
}

func sameOriginLegacyRedirect(next *http.Request, via []*http.Request) error {
	if len(via) > 0 && len(via) < 4 && next.URL.Scheme == "https" && next.URL.User == nil && next.URL.Host == via[0].URL.Host {
		return nil
	}
	return denyLegacyRedirect(next, via)
}

func legacyRequestOnly(operation func(*rpc.JsonRpcRequest) (any, *rpc.JsonRpcError)) legacyRPCOperation {
	return func(_ context.Context, request *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
		return operation(request)
	}
}

func legacyAvailabilityNodes(ctx context.Context, _ *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	var ids []string
	if err := dbcore.GetDBInstance().WithContext(ctx).Model(&models.Client{}).Where("hidden = ?", false).Limit(maxLegacyCPUInventory+1).Pluck("uuid", &ids).Error; err != nil || len(ids) > maxLegacyCPUInventory {
		return nil, rpc.MakeError(rpc.Unavailable, "availability inventory unavailable", nil)
	}
	return ids, nil
}

func legacyReportInventory(ctx context.Context, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	return legacyReportNodeRead(ctx, req.Method)
}

func legacyReportMetricScope(ctx context.Context, meta *rpc.ContextMeta) *rpc.JsonRpcError {
	nodes, err := legacyReportNodes(ctx)
	if err != nil {
		return err
	}
	meta.InternalMetricNodes = make(map[string]struct{}, len(nodes))
	for _, node := range nodes {
		meta.InternalMetricNodes[node.UUID] = struct{}{}
	}
	return nil
}

func legacyAvailabilityEntry(source string) string {
	return strings.Replace(source,
		"const summary = calculateAvailabilitySummary(events, uuids, windowStart, now);",
		`const allowed = new Set(await server.call("compat:visibleAvailabilityNodes"));
      const visibleEvents = events.filter(ev => ev.type === "observer_gap" || allowed.has(ev.nodeUuid));
      const selected = uuids.length ? uuids.filter(uuid => allowed.has(uuid)) : Array.from(allowed);
      const summary = calculateAvailabilitySummary(selected.length ? visibleEvents : visibleEvents.filter(ev => ev.type === "observer_gap"), selected, windowStart, now);`, 1)
}

type legacyNotificationBudget struct {
	mu     sync.Mutex
	window time.Time
	count  int
}

func (b *legacyNotificationBudget) allow(now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if now.Sub(b.window) >= time.Minute {
		b.window, b.count = now, 0
	}
	if b.count >= 24 {
		return false
	}
	b.count++
	return true
}

func (m *Manager) callPluginHost(ctx context.Context, inst *Instance, method string, params any) (any, *rpc.JsonRpcError) {
	if handled, result, err := m.legacyAgentTaskCall(inst, method, params); handled {
		return result, err
	}
	if adapter := inst.legacy; adapter != nil && m.instanceFor(inst.info.Short) == inst && ctx.Err() == nil {
		if handled, result, err := adapter.rpc.call(ctx, inst, method, params); handled {
			return result, err
		}
	}
	if inst.info.APIVersion != 2 && inst.info.Permissions.AllowSystemRPC && m.instanceFor(inst.info.Short) == inst && ctx.Err() == nil {
		if handled, result, err := legacyPublicMetadata.call(ctx, inst, method, params); handled {
			return result, err
		}
		if private, err := config.GetAs[bool](config.PrivateSiteKey); (err == nil || errors.Is(err, gorm.ErrRecordNotFound)) && !private {
			if handled, result, err := legacyPublicMonitoring.call(ctx, inst, method, params); handled {
				return result, err
			}
		}
	}
	meta, err := m.authorizePluginRPC(inst, method)
	if err != nil {
		return nil, err
	}
	response := rpc.CallWithContext(rpc.NewContextWithMeta(ctx, meta), nil, method, params)
	return response.Result, response.Error
}

func (p *legacyRPCPolicy) call(ctx context.Context, inst *Instance, method string, params any) (bool, any, *rpc.JsonRpcError) {
	if alias := p.readAliases[method]; alias != "" {
		method = alias
	}
	operation := p.operations[method]
	intrinsicRead := p.intrinsicReads[method]
	guestRead := slices.Contains(p.reads, method)
	notify := p.notifications && method == "admin:sendNotification"
	if operation == nil && intrinsicRead == nil && !guestRead && !notify {
		return false, nil, nil
	}
	if intrinsicRead == nil && !inst.info.Permissions.AllowSystemRPC {
		return true, nil, rpc.MakeError(rpc.PermissionDenied, "plugin capability denied", nil)
	}
	encoded, err := json.Marshal(params)
	if err != nil || len(encoded) > 64<<10 {
		return true, nil, rpc.MakeError(rpc.InvalidParams, "plugin query parameters exceed the limit", nil)
	}
	request := rpc.NewRequest(nil, method, params)
	if intrinsicRead != nil {
		result, err := intrinsicRead(ctx, request)
		return true, result, err
	}
	if operation != nil {
		result, err := operation(ctx, request)
		return true, result, err
	}
	if notify {
		return true, nil, inst.legacyNotifications.send(ctx, request)
	}
	principal := rpc.NewAnonymousPrincipal()
	if !rpc.HasMethod(method) || !rpc.CheckPrincipal(principal, method) || rpc.IsPluginMethod(method) || isForbiddenPluginRPCNamespace(method) {
		return true, nil, rpc.MakeError(rpc.PermissionDenied, "plugin read capability unavailable", nil)
	}
	meta := &rpc.ContextMeta{Permission: rpc.RoleGuest, Principal: principal, RemoteIP: "plugin:" + inst.info.Short}
	if p.readScope != nil {
		if err := p.readScope(ctx, meta); err != nil {
			return true, nil, err
		}
	}
	response := rpc.CallWithContext(rpc.NewContextWithMeta(ctx, meta), nil, method, params)
	return true, response.Result, response.Error
}

func legacyCloudflareClients(req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	result, rpcErr := legacyDDNSNodes(req)
	if rpcErr != nil {
		return nil, rpcErr
	}
	nodes := result.(map[string]map[string]string)
	rows := make([]map[string]string, 0, len(nodes))
	for id, node := range nodes {
		node["uuid"] = id
		rows = append(rows, node)
	}
	return rows, nil
}

func legacyDDNSNodes(req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	if params, _ := req.Params.(map[string]any); req.Params != nil && (params == nil || len(params) > 0) {
		return nil, rpc.MakeError(rpc.InvalidParams, "DNS source inventory expects no parameters", nil)
	}
	var nodes []models.Client
	if err := dbcore.GetDBInstance().Select("uuid", "name", "ipv4", "ipv6").Where("hidden = ?", false).Limit(maxLegacyCPUInventory + 1).Find(&nodes).Error; err != nil || len(nodes) > maxLegacyCPUInventory {
		return nil, rpc.MakeError(rpc.Unavailable, "DNS source inventory unavailable", nil)
	}
	visible := make(map[string]map[string]string, len(nodes))
	for _, node := range nodes {
		visible[node.UUID] = map[string]string{"name": node.Name, "ipv4": legacyDNSAddress(node.IPv4, false), "ipv6": legacyDNSAddress(node.IPv6, true)}
	}
	return visible, nil
}

func legacyDNSAddress(value string, ipv6 bool) string {
	ip, err := netip.ParseAddr(value)
	if err != nil || ip.Zone() != "" {
		return ""
	}
	ip = ip.Unmap()
	if ip.Is6() != ipv6 || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return ""
	}
	return ip.String()
}

func legacyVisibleClientList(req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	if params, _ := req.Params.(map[string]any); req.Params != nil && (params == nil || len(params) > 0) {
		return nil, rpc.MakeError(rpc.InvalidParams, "node inventory expects no parameters", nil)
	}
	nodes, err := clients.GetAllClientBasicInfo()
	if err != nil || len(nodes) > maxLegacyCPUInventory {
		return nil, rpc.MakeError(rpc.Unavailable, "node inventory unavailable", nil)
	}
	visible := make([]any, 0, len(nodes))
	for _, node := range nodes {
		if node.Hidden {
			continue
		}
		visible = append(visible, map[string]any{
			"uuid": node.UUID, "name": node.Name, "region": node.Region, "group": node.Group, "tags": node.Tags,
			"weight": node.Weight, "cpu_name": node.CpuName, "cpu_cores": node.CpuCores, "cpu_physical_cores": node.CpuPhysicalCores,
			"gpu_name": node.GpuName, "arch": node.Arch, "os": node.OS, "kernel_version": node.KernelVersion, "virtualization": node.Virtualization,
			"mem_total": node.MemTotal, "swap_total": node.SwapTotal, "disk_total": node.DiskTotal,
			"price": node.Price, "currency": node.Currency, "billing_cycle": node.BillingCycle, "auto_renewal": node.AutoRenewal, "expired_at": node.ExpiredAt,
			"traffic_limit": node.TrafficLimit, "traffic_limit_type": trafficledger.TrafficCountingRule(node),
			"public_remark": node.PublicRemark, "created_at": node.CreatedAt,
		})
	}
	return visible, nil
}

func (b *legacyNotificationBudget) send(ctx context.Context, req *rpc.JsonRpcRequest) *rpc.JsonRpcError {
	event, err := messageSender.BindLegacyNotification(req)
	if err != nil {
		return rpc.MakeError(rpc.InvalidParams, err.Error(), nil)
	}
	impliedKind := messageSender.KindForEvent(event.Event)
	if strings.EqualFold(strings.TrimSpace(event.Event), "login") || (event.Kind != "" && event.Kind != impliedKind) {
		return rpc.MakeError(rpc.PermissionDenied, "notification kind unavailable to plugins", nil)
	}
	if len(event.Event) > 128 || len(event.Message) > 24<<10 || len(event.Emoji) > 64 || len(event.Clients) > 64 {
		return rpc.MakeError(rpc.InvalidParams, "plugin notification exceeds the limit", nil)
	}
	if len(event.Clients) > 0 {
		ids := make([]string, 0, len(event.Clients))
		for _, node := range event.Clients {
			ids = append(ids, node.UUID)
		}
		var visible int64
		if err := dbcore.GetDBInstance().WithContext(ctx).Model(&models.Client{}).Where("uuid IN ? AND hidden = ?", ids, false).Count(&visible).Error; err != nil || visible != int64(len(ids)) {
			return rpc.MakeError(rpc.InvalidParams, "notification nodes must be visible and unique", nil)
		}
	}
	if ctx.Err() != nil || !b.allow(time.Now()) {
		return rpc.MakeError(rpc.Unavailable, "plugin notification unavailable or rate limited", nil)
	}
	if err := messageSender.SendNotification(event); err != nil {
		return rpc.MakeError(rpc.InternalError, "plugin notification delivery failed", nil)
	}
	return nil
}

var legacyLoadRuleColumns = []string{"id", "name", "clients", "metric", "threshold", "ratio", "interval", "last_notified"}

func legacyLoadRules(ctx context.Context, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	const maxRules = 10_000
	var params struct {
		Database string `json:"database"`
		SQL      string `json:"sql"`
		Limit    int    `json:"limit"`
	}
	const knownQuery = "SELECT id, name, clients, metric, threshold, ratio, interval, last_notified FROM load_notifications ORDER BY id ASC"
	if fields, ok := req.Params.(map[string]any); !ok || len(fields) != 3 {
		return nil, rpc.MakeError(rpc.PermissionDenied, "only load-rule migration is available", nil)
	}
	if err := req.BindParams(&params); err != nil || params.Database != "main" || params.Limit != maxRules || strings.Join(strings.Fields(params.SQL), " ") != knownQuery {
		return nil, rpc.MakeError(rpc.PermissionDenied, "only load-rule migration is available", nil)
	}
	var records []models.LoadNotification
	if err := dbcore.GetDBInstance().WithContext(ctx).Order("id ASC").Limit(maxRules + 1).Find(&records).Error; err != nil {
		return nil, rpc.MakeError(rpc.InternalError, "could not read previous load rules", nil)
	}
	truncated := len(records) > maxRules
	if truncated {
		records = records[:maxRules]
	}
	var nodeIDs []string
	if len(records) != 0 {
		if err := dbcore.GetDBInstance().WithContext(ctx).Model(&models.Client{}).Where("hidden = ?", false).Pluck("uuid", &nodeIDs).Error; err != nil {
			return nil, rpc.MakeError(rpc.InternalError, "could not read node visibility", nil)
		}
	}
	visibleNodes := make(map[string]struct{}, len(nodeIDs))
	for _, id := range nodeIDs {
		visibleNodes[id] = struct{}{}
	}
	rows := make([][]any, 0, len(records))
	for _, row := range records {
		nodes := make([]string, 0, len(row.Clients))
		for _, id := range row.Clients {
			if _, ok := visibleNodes[id]; ok {
				nodes = append(nodes, id)
			}
		}
		if len(nodes) != 0 {
			rows = append(rows, []any{row.Id, row.Name, nodes, row.Metric, row.Threshold, row.Ratio, row.Interval, row.LastNotified})
		}
	}
	return map[string]any{"columns": legacyLoadRuleColumns, "rows": rows, "row_count": len(rows), "truncated": truncated}, nil
}
