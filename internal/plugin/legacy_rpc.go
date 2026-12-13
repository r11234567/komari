package plugin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/database/trafficledger"
	"github.com/komari-monitor/komari/internal/outboundpolicy"
	"github.com/komari-monitor/komari/pkg/config"
	"github.com/komari-monitor/komari/pkg/rpc"
	"github.com/komari-monitor/komari/utils/messageSender"
)

const maxLegacyInventory = 2048

type legacyOperation func(context.Context, *Instance, *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError)

// V1 extensions attach at a host operation. The package identity and its
// version play no part in resolving an API call.
var legacyOperations = map[string]legacyOperation{
	"admin:listClients": func(ctx context.Context, inst *Instance, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
		if !inst.legacyMonitoringAllowed() {
			return nil, rpc.MakeError(rpc.PermissionDenied, "node inventory is private", nil)
		}
		return legacyVisibleClientList(ctx, req, inst.legacyDataAccess().PublicAddresses)
	},
	"admin:sendNotification": func(ctx context.Context, inst *Instance, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
		return nil, inst.legacyNotifications.send(ctx, req, inst.legacyMonitoringAllowed)
	},
	"admin:exec":                   legacySubmitTask,
	"admin:getTaskById":            legacyGetTaskResults,
	"admin:getTaskResultsByTaskId": legacyGetTaskResults,
	"admin:getSpecificTaskResult":  legacyGetSpecificTaskResult,
	"admin:getSettings": func(ctx context.Context, inst *Instance, _ *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
		if !inst.legacyMonitoringAllowed() {
			return nil, rpc.MakeError(rpc.PermissionDenied, "site settings unavailable", nil)
		}
		values, err := config.GetMany(map[string]any{
			config.NotificationEnabledKey:  nil,
			config.NotificationMethodKey:   nil,
			config.NotificationTemplateKey: nil,
			config.SitenameKey:             nil,
			config.DescriptionKey:          nil,
			config.PrivateSiteKey:          nil,
		})
		if err != nil {
			return nil, rpc.MakeError(rpc.InternalError, "failed to load safe site settings", nil)
		}
		out := make(map[string]any, len(values)+1)
		for k, v := range values {
			out[k] = v
		}
		method, _ := out[config.NotificationMethodKey].(string)
		method = strings.TrimSpace(method)
		if method == "" || method == "none" || method == "empty" {
			if channels, err := messageSender.PluginNotificationChannels(); err == nil && len(channels) > 0 {
				out[config.NotificationMethodKey] = channels[0]
			}
		}
		out["metric_table_prefix"] = "metric_"
		return out, nil
	},
	"admin:getAllPingTasks":         legacyGetAllPingTasks,
	"admin:addPingTask":             legacyAddPingTask,
	"admin:editPingTask":            legacyEditPingTask,
	"admin:deletePingTask":          legacyDeletePingTask,
	"common:getPublicInfo":          legacyGuestRead("common:getPublicInfo", false),
	"common:getVersion":             legacyGuestRead("common:getVersion", false),
	"public:getPublicSettings":      legacyGuestRead("public:getPublicSettings", false),
	"public:getVersion":             legacyGuestRead("public:getVersion", false),
	"common:getNodes":               legacyGuestRead("common:getNodes", true),
	"common:getNodesLatestStatus":   legacyGuestRead("common:getNodesLatestStatus", true),
	"public:getNodesInformation":    legacyGuestRead("public:getNodesInformation", true),
	"public:getClientRecentRecords": legacyGuestRead("public:getClientRecentRecords", true),
	"public:getRecordsByUUID":       legacyGuestRead("public:getRecordsByUUID", true),
	"public:getPingRecords":         legacyGuestRead("public:getPingRecords", true),
	"public:getPublicPingTasks":     legacyGuestRead("public:getPublicPingTasks", true),
	"public:queryMetrics":           legacyGuestRead("public:queryMetrics", true),
	"public:listMetricDefinitions":  legacyGuestRead("public:listMetricDefinitions", true),
	"admin:listMetricDefinitions":   legacyGuestRead("public:listMetricDefinitions", true),
	"public:getPingMetricStats":     legacyGuestRead("public:getPingMetricStats", true),
}

func (inst *Instance) legacyMonitoringAllowed() bool {
	private, err := config.GetAs[bool](config.PrivateSiteKey, false)
	return err == nil && (!private || inst.legacyDataAccess().PrivateMonitoring)
}

func legacyGuestRead(method string, requiresPublicSite bool) legacyOperation {
	return func(ctx context.Context, inst *Instance, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
		principal := rpc.NewAnonymousPrincipal()
		if (requiresPublicSite && !inst.legacyMonitoringAllowed()) || !rpc.HasMethod(method) ||
			!rpc.CheckPrincipal(principal, method) || rpc.IsPluginMethod(method) || isForbiddenPluginRPCNamespace(method) {
			return nil, rpc.MakeError(rpc.PermissionDenied, "plugin read capability unavailable", nil)
		}
		meta := &rpc.ContextMeta{Permission: rpc.RoleGuest, Principal: principal, RemoteIP: "plugin:" + inst.info.Short}
		response := rpc.CallWithContext(rpc.NewContextWithMeta(ctx, meta), nil, method, req.Params)
		if response.Error == nil && method == "common:getNodes" {
			return legacyNodeAddresses(ctx, response.Result, inst.legacyDataAccess().PublicAddresses)
		}
		return response.Result, response.Error
	}
}

func (m *Manager) callPluginHost(ctx context.Context, inst *Instance, method string, params any) (any, *rpc.JsonRpcError) {
	if inst == nil || !inst.info.Permissions.AllowSystemRPC {
		return nil, rpc.MakeError(rpc.PermissionDenied, "server.call requires allowSystemRPC", nil)
	}
	if m.instanceFor(inst.info.Short) != inst || ctx.Err() != nil || inst.ctx.Err() != nil {
		return nil, rpc.MakeError(rpc.PermissionDenied, "plugin system RPC capability unavailable", nil)
	}
	encoded, err := json.Marshal(params)
	if err != nil || len(encoded) > 64<<10 {
		return nil, rpc.MakeError(rpc.InvalidParams, "plugin query parameters exceed the limit", nil)
	}
	if inst.info.APIVersion < 2 {
		if operation := legacyOperations[method]; operation != nil {
			return operation(ctx, inst, rpc.NewRequest(nil, method, params))
		}
	}
	meta, failure := m.authorizePluginRPC(inst, method)
	if failure != nil {
		return nil, failure
	}
	response := rpc.CallWithContext(rpc.NewContextWithMeta(ctx, meta), nil, method, params)
	return response.Result, response.Error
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

func bindPluginNotification(req *rpc.JsonRpcRequest) (models.EventMessage, error) {
	var event models.EventMessage
	invalid := errors.New("expected a notification event with client UUIDs")
	encoded, err := json.Marshal(req.Params)
	if err != nil {
		return event, invalid
	}
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &envelope); err != nil {
		return event, invalid
	}
	if raw := bytes.TrimSpace(envelope["event"]); len(raw) > 0 && raw[0] == '{' {
		if len(envelope) != 1 {
			return event, invalid
		}
		encoded = raw
	}
	var payload struct {
		Kind    string
		Event   string
		Time    time.Time
		Message string
		Emoji   string
		Clients []json.RawMessage
	}
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&payload); err != nil || strings.TrimSpace(payload.Event) == "" {
		return event, invalid
	}
	event.Kind, event.Event, event.Time, event.Message, event.Emoji = payload.Kind, payload.Event, payload.Time, payload.Message, payload.Emoji
	for _, raw := range payload.Clients {
		var node struct{ UUID string }
		if err := json.Unmarshal(raw, &node); err != nil || strings.TrimSpace(node.UUID) == "" {
			return models.EventMessage{}, invalid
		}
		event.Clients = append(event.Clients, models.Client{UUID: node.UUID})
	}
	return event, nil
}

func legacyVisibleClientList(ctx context.Context, req *rpc.JsonRpcRequest, addresses bool) (any, *rpc.JsonRpcError) {
	if params, _ := req.Params.(map[string]any); req.Params != nil && (params == nil || len(params) > 0) {
		return nil, rpc.MakeError(rpc.InvalidParams, "node inventory expects no parameters", nil)
	}
	var nodes []models.Client
	err := dbcore.GetDBInstance().WithContext(ctx).Where("hidden = ?", false).Order("uuid").Limit(maxLegacyInventory + 1).Find(&nodes).Error
	if err != nil || len(nodes) > maxLegacyInventory {
		return nil, rpc.MakeError(rpc.Unavailable, "node inventory unavailable", nil)
	}
	visible := make([]any, 0, len(nodes))
	for _, node := range nodes {
		item := map[string]any{
			"uuid": node.UUID, "name": node.Name, "region": node.Region, "group": node.Group, "tags": node.Tags,
			"weight": node.Weight, "cpu_name": node.CpuName, "cpu_cores": node.CpuCores, "cpu_physical_cores": node.CpuPhysicalCores,
			"gpu_name": node.GpuName, "arch": node.Arch, "os": node.OS, "kernel_version": node.KernelVersion, "virtualization": node.Virtualization,
			"mem_total": node.MemTotal, "swap_total": node.SwapTotal, "disk_total": node.DiskTotal,
			"price": node.Price, "currency": node.Currency, "billing_cycle": node.BillingCycle, "auto_renewal": node.AutoRenewal, "expired_at": node.ExpiredAt,
			"traffic_limit": node.TrafficLimit, "traffic_limit_type": trafficledger.TrafficCountingRule(node),
			"public_remark": node.PublicRemark, "created_at": node.CreatedAt,
		}
		if addresses {
			if ip := legacyPublicAddress(node.IPv4, true); ip != "" {
				item["ipv4"] = ip
			}
			if ip := legacyPublicAddress(node.IPv6, false); ip != "" {
				item["ipv6"] = ip
			}
		}
		visible = append(visible, item)
	}
	return visible, nil
}

func legacyPublicAddress(value string, ipv4 bool) string {
	ip := net.ParseIP(value)
	if outboundpolicy.BlockedAddress(ip) || (ip.To4() != nil) != ipv4 {
		return ""
	}
	return ip.String()
}

func legacyNodeAddresses(ctx context.Context, result any, allowed bool) (any, *rpc.JsonRpcError) {
	// Reuse the public node projection, including its hidden-node filtering.
	// Fetch only the separately approved fields and only for visible nodes.
	var rows map[string]models.Client
	single, isSingle := result.(models.Client)
	if isSingle {
		rows = map[string]models.Client{single.UUID: single}
	} else {
		rows, _ = result.(map[string]models.Client)
	}
	if rows == nil || len(rows) > maxLegacyInventory {
		return nil, rpc.MakeError(rpc.Unavailable, "node inventory unavailable", nil)
	}
	out := make(map[string]models.Client, len(rows))
	for id, node := range rows {
		node.IPv4, node.IPv6 = "", ""
		out[id] = node
	}
	if allowed && len(out) != 0 {
		ids := make([]string, 0, len(out))
		for id := range out {
			ids = append(ids, id)
		}
		var addresses []models.Client
		err := dbcore.GetDBInstance().WithContext(ctx).Select("UUID", "IPv4", "IPv6").
			Where("hidden = ? AND uuid IN ?", false, ids).Find(&addresses).Error
		if err != nil {
			return nil, rpc.MakeError(rpc.Unavailable, "node addresses unavailable", nil)
		}
		for _, address := range addresses {
			node := out[address.UUID]
			node.IPv4 = legacyPublicAddress(address.IPv4, true)
			node.IPv6 = legacyPublicAddress(address.IPv6, false)
			out[address.UUID] = node
		}
	}
	if isSingle {
		return out[single.UUID], nil
	}
	return out, nil
}

func (b *legacyNotificationBudget) send(ctx context.Context, req *rpc.JsonRpcRequest, monitoringAllowed func() bool) *rpc.JsonRpcError {
	event, err := bindPluginNotification(req)
	if err != nil {
		return rpc.MakeError(rpc.InvalidParams, err.Error(), nil)
	}
	impliedKind := messageSender.KindForEvent(event.Event)
	if strings.EqualFold(strings.TrimSpace(event.Event), "login") {
		return rpc.MakeError(rpc.PermissionDenied, "notification kind unavailable to plugins", nil)
	}
	if impliedKind == "" {
		if event.Kind != "" && event.Kind != messageSender.KindPlugin {
			return rpc.MakeError(rpc.PermissionDenied, "notification kind unavailable to plugins", nil)
		}
		event.Kind = messageSender.KindPlugin
	} else if event.Kind != "" && event.Kind != impliedKind {
		return rpc.MakeError(rpc.PermissionDenied, "notification kind unavailable to plugins", nil)
	}
	if len(event.Event) > 128 || len(event.Message) > 24<<10 || len(event.Emoji) > 64 || len(event.Clients) > 64 {
		return rpc.MakeError(rpc.InvalidParams, "plugin notification exceeds the limit", nil)
	}
	if len(event.Clients) > 0 {
		if !monitoringAllowed() {
			return rpc.MakeError(rpc.PermissionDenied, "notification node inventory is private", nil)
		}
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
