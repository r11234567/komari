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
	ddnsNodes  bool
	iframeOnly bool
	presence   bool
}

var legacyRPCPackages = map[string]legacyRPCPolicy{
	"api": {
		zip: "99147d93bff3f5123a5cb86539a023a41332c770da529d23c57bd0683eaba125", entry: "019f8e004e47d03236c3fc189894dacd64ea57d0befd9433172567af04a6d8a0",
		clients: true, reads: []string{"common:getNodesLatestStatus", "public:getPingRecords", "public:getPublicPingTasks", "public:getPublicSettings", "public:getRecordsByUUID", "public:getVersion"},
	},
	"availability-history": {
		zip: "7c333a361305ea61275127e0e7498eab533eae6e3ffde9b32dc77408d19d4ebf", entry: "1696221be24405ccb9e08cc09abf42f35c59ce791876a1c24e65c6a231f3f62f",
		presence: true,
	},
	"cf-ddns": {
		zip: "2fcd38b71bcccaec19a4ed4d7bb281835ee8adaf043813a4852db18b017383d1", entry: "fa80ddec3a42e48073e8ec9dc2c343146cc1153d819ed30e0ba9e2e19e899ebc",
		ddnsNodes: true, reads: []string{"common:getNodesLatestStatus"},
	},
	legacyCloudflareShort: {
		zip: "7ecba07a0d8dda6d30785e02aa1fe573126dd4c089cd3021ccb1a8845fa3844b", entry: "02d241d7a41799d287ab6dff42f13e3d078483f29e903891b8715ca0dc1478d4",
	},
	"domain-watch": {
		zip: "e0e34b976c912335bd5bdf1ed295c9d32eb49e19762ebc866020d893979e5284", entry: "32e5fd6595fbce7dd54181fde23a362c55d383d0d8a4edc19315d8919cc26cb9",
		iframeOnly: true,
	},
	"ipqa-alert-report": {zip: legacyIPQAZIP, entry: legacyIPQAEntry},
	legacyUnlockShort:   {zip: legacyUnlockZIP, entry: legacyUnlockEntry, iframeOnly: true},
	legacyUsageReportsShort: {
		zip: "c94d48d47fbf3e4ef3f3e1b6376ac2901e69f3961b6baef0bf524db4b425c826", entry: "ea1bae0dd85e717ba130e3fb320562ed034188e91ca793261ef61527cec7aa4d",
		reads: []string{"public:getPingMetricStats", "public:queryMetrics"},
	},
	legacyTrafficPoolShort: {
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
	legacyForecastShort: {
		zip: "3d7a8d1227036ddd9d6b2171abcb9576bfb1e4ba1404ad386a8d5eaeca879b04", entry: "558f152a27b738ac12fcb14a41f509cd7c81dc568e80cbaa4177d14a66f8dea7",
	},
	"traffic-report": {
		zip: "8c8ff265cdfcb005f5e90e9aaa58c142b17f1cc919a498b297c1286f8aa1c4d7", entry: "dbf43cb912e25fe0c12dea30b4cc1c2d077da2522dee019e3479a6c7b886873c",
		reads: []string{"common:getNodes", "public:queryMetrics"},
	},
}

func (p *legacyRPCPolicy) httpClient(short string, timeout time.Duration) *http.Client {
	if p == nil || (short != "cf-ddns" && short != "domain-watch" && short != legacyCloudflareShort) {
		return nil
	}
	return &http.Client{Timeout: timeout, CheckRedirect: func(next *http.Request, via []*http.Request) error {
		if short == "domain-watch" && len(via) < 4 && next.URL.Scheme == "https" && next.URL.User == nil && next.URL.Host == via[0].URL.Host {
			return nil
		}
		return errors.New("plugin provider redirect is outside the approved scope")
	}}
}

func matchLegacyRPCPolicy(short, digest string, script []byte) *legacyRPCPolicy {
	policy, ok := legacyRPCPackages[short]
	if !ok || digest != policy.zip || receiptDigest(short) != digest || scriptSHA256(script) != policy.entry {
		return nil
	}
	switch short {
	case "cf-ddns", "domain-watch", "ipqa-alert-report", "komari-daily-weekly-reports", "komari-traffic-pool", "load-notification", "traffic-report":
		policy.notify = &legacyNotificationBudget{}
	}
	return &policy
}

func (p *legacyRPCPolicy) entrySource(short string, script []byte) string {
	source := string(script)
	if p != nil && short == "traffic-report" {
		return legacyTrafficReportSource(source)
	}
	if p != nil && short == legacyUsageReportsShort {
		return legacyUsageReportsSource(source)
	}
	if p != nil && short == "cf-ddns" {
		return legacyCFDDNSEntryEdits.Replace(source)
	}
	if p != nil && short == "domain-watch" {
		return legacyDomainWatchEntryEdits.Replace(source)
	}
	if p != nil && p.loadRules {
		return legacyLoadNotificationSource(source)
	}
	if p != nil && short == "api" {
		// The upstream bundle defaults the rule to max even without a quota.
		// Keep the old field name and report the validated value from the host.
		return strings.Replace(source, "traffic_limit_type: c.traffic_limit_type || 'max'", "traffic_limit_type: c.traffic_limit_type || ''", 1)
	}
	if p != nil && short == legacyTrafficPoolShort {
		return legacyTrafficPoolEntry(source)
	}
	if p != nil && short == legacyCloudflareShort {
		return legacyCloudflareEntryEdits.Replace(source)
	}
	if p != nil && short == legacyForecastShort {
		return legacyForecastSource(source)
	}
	if p != nil && p.presence {
		return strings.Replace(source,
			"const summary = calculateAvailabilitySummary(events, uuids, windowStart, now);",
			`const allowed = new Set(await server.call("compat:visibleAvailabilityNodes"));
      const visibleEvents = events.filter(ev => ev.type === "observer_gap" || allowed.has(ev.nodeUuid));
      const selected = uuids.length ? uuids.filter(uuid => allowed.has(uuid)) : Array.from(allowed);
      const summary = calculateAvailabilitySummary(selected.length ? visibleEvents : visibleEvents.filter(ev => ev.type === "observer_gap"), selected, windowStart, now);`, 1)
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
	case inst.info.Short == legacyForecastShort && method == "compat:forecastNodes":
		result, err := legacyForecastInventory(ctx)
		return true, result, err
	case inst.info.Short == legacyTrafficPoolShort && method == "compat:trafficPoolCycle":
		result, err := legacyTrafficPoolCycle(ctx, request)
		return true, result, err
	case p.presence && method == "compat:visibleAvailabilityNodes":
		var ids []string
		if err := dbcore.GetDBInstance().WithContext(ctx).Model(&models.Client{}).Where("hidden = ?", false).Limit(maxLegacyCPUInventory+1).Pluck("uuid", &ids).Error; err != nil || len(ids) > maxLegacyCPUInventory {
			return true, nil, rpc.MakeError(rpc.Unavailable, "availability inventory unavailable", nil)
		}
		return true, ids, nil
	case p.ddnsNodes && method == "common:getNodes":
		result, err := legacyDDNSNodes(request)
		return true, result, err
	case inst.info.Short == legacyUsageReportsShort && (method == "common:getNodes" || method == "common:getNodesLatestStatus"):
		result, err := legacyReportNodeRead(ctx, method)
		return true, result, err
	case inst.info.Short == legacyCloudflareShort && method == "admin:listClients":
		result, err := legacyCloudflareClients(request)
		return true, result, err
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
		if inst.info.Short == legacyUsageReportsShort {
			nodes, scopeErr := legacyReportNodes(ctx)
			if scopeErr != nil {
				return true, nil, scopeErr
			}
			meta.InternalMetricNodes = make(map[string]struct{}, len(nodes))
			for _, node := range nodes {
				meta.InternalMetricNodes[node.UUID] = struct{}{}
			}
		}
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
