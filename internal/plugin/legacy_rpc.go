package plugin

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/komari-monitor/komari/database/clients"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/database/trafficledger"
	"github.com/komari-monitor/komari/pkg/rpc"
	"github.com/komari-monitor/komari/utils/messageSender"
)

// Legacy names map to operations with the plugin's own authority. Package
// metadata selects operations, and the ZIP and entry hashes bind that selection.
type legacyRPCPolicy struct {
	zip, entry string
	reads      []string
	notify     *legacyNotificationBudget
	clients    bool
	loadRules  bool
}

var legacyRPCPackages = map[string]legacyRPCPolicy{
	"api": {
		zip: "99147d93bff3f5123a5cb86539a023a41332c770da529d23c57bd0683eaba125", entry: "019f8e004e47d03236c3fc189894dacd64ea57d0befd9433172567af04a6d8a0",
		clients: true, reads: []string{"common:getNodesLatestStatus", "public:getPingRecords", "public:getPublicPingTasks", "public:getPublicSettings", "public:getRecordsByUUID", "public:getVersion"},
	},
	"domain-watch": {
		zip: "e0e34b976c912335bd5bdf1ed295c9d32eb49e19762ebc866020d893979e5284", entry: "32e5fd6595fbce7dd54181fde23a362c55d383d0d8a4edc19315d8919cc26cb9",
	},
	"ipqa-alert-report": {zip: legacyIPQAZIP, entry: legacyIPQAEntry},
	"komari-daily-weekly-reports": {
		zip: "c94d48d47fbf3e4ef3f3e1b6376ac2901e69f3961b6baef0bf524db4b425c826", entry: "ea1bae0dd85e717ba130e3fb320562ed034188e91ca793261ef61527cec7aa4d",
		reads: []string{"common:getNodes", "common:getNodesLatestStatus", "public:getPingMetricStats", "public:queryMetrics"},
	},
	"komari-traffic-pool": {
		zip: "7db46fe2637819b583b8fc8f876502dc823f398711363eb31e37c978f3a99077", entry: "0921a0351ca487d636a9b080c26d09a8d7263af0554fefe66c3a659778139a51",
		reads: []string{"common:getNodes", "public:queryMetrics"},
	},
	"load-notification": {
		zip: "746f067ba266b0dbf08c2b1090e3215466a2ec87d63d2558f86692de82b7be69", entry: "34ba81722b1e08da93e95910ad34a7cc144f0c15029c89d5c68a7c33eab8cefa",
		loadRules: true, reads: []string{"common:getNodes", "public:listMetricDefinitions", "public:queryMetrics"},
	},
	"mjpeg": {
		zip: "94b6cb3952da82ed91dfec4781332c57bb19d3937b936a725a483aa17a4180d1", entry: "18fb77044233638e70382f6bb244a2543e7a03a216211da3d61e6093f6d9e0ba",
		reads: []string{"common:getNodes", "common:getNodesLatestStatus", "common:getPublicInfo"},
	},
	"traffic-report": {
		zip: "8c8ff265cdfcb005f5e90e9aaa58c142b17f1cc919a498b297c1286f8aa1c4d7", entry: "dbf43cb912e25fe0c12dea30b4cc1c2d077da2522dee019e3479a6c7b886873c",
		reads: []string{"common:getNodes", "public:queryMetrics"},
	},
}

func matchLegacyRPCPolicy(short, digest string, script []byte) *legacyRPCPolicy {
	policy, ok := legacyRPCPackages[short]
	if !ok || digest != policy.zip || receiptDigest(short) != digest || scriptSHA256(script) != policy.entry {
		return nil
	}
	if short != "api" && short != "mjpeg" {
		policy.notify = &legacyNotificationBudget{}
	}
	return &policy
}

func (p *legacyRPCPolicy) entrySource(short string, script []byte) string {
	source := string(script)
	if p != nil && short == "api" {
		// The upstream bundle defaults the rule to max even without a quota.
		// Keep the old field name and report the validated value from the host.
		return strings.Replace(source, "traffic_limit_type: c.traffic_limit_type || 'max'", "traffic_limit_type: c.traffic_limit_type || ''", 1)
	}
	return source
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
	if policy := inst.legacyRPC; policy != nil && m.instanceFor(inst.info.Short) == inst && ctx.Err() == nil {
		if handled, result, err := policy.call(ctx, inst, method, params); handled {
			return result, err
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
	if p.loadRules && method == "admin:listMetricDefinitions" {
		method = "public:listMetricDefinitions"
	}
	request := rpc.NewRequest(nil, method, params)
	switch {
	case slices.Contains(p.reads, method):
		principal := rpc.NewAnonymousPrincipal()
		if !rpc.HasMethod(method) || !rpc.CheckPrincipal(principal, method) || rpc.IsPluginMethod(method) {
			return true, nil, rpc.MakeError(rpc.PermissionDenied, "plugin read capability unavailable", nil)
		}
		encoded, err := json.Marshal(params)
		if err != nil || len(encoded) > 64<<10 {
			return true, nil, rpc.MakeError(rpc.InvalidParams, "plugin query parameters exceed the limit", nil)
		}
		meta := &rpc.ContextMeta{Permission: rpc.RoleGuest, Principal: principal, RemoteIP: "plugin:" + inst.info.Short}
		response := rpc.CallWithContext(rpc.NewContextWithMeta(ctx, meta), nil, method, params)
		return true, response.Result, response.Error
	case p.clients && method == "admin:listClients":
		result, err := legacyVisibleClientList(request)
		return true, result, err
	case p.notify != nil && method == "admin:sendNotification":
		return true, nil, p.sendNotification(ctx, request)
	case p.loadRules && method == "admin:dbQuery":
		result, err := legacyLoadRules(ctx, request)
		return true, result, err
	default:
		return false, nil, nil
	}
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

func (p *legacyRPCPolicy) sendNotification(ctx context.Context, req *rpc.JsonRpcRequest) *rpc.JsonRpcError {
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
	if ctx.Err() != nil || !p.notify.allow(time.Now()) {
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
