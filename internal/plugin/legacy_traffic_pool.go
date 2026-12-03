package plugin

import (
	"context"
	"strings"
	"time"

	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/database/trafficledger"
	"github.com/komari-monitor/komari/pkg/rpc"
	agentstate "github.com/komari-monitor/komari/web/agent"
)

const legacyTrafficPoolShort = "komari-traffic-pool"

var legacyTrafficPoolLabels = strings.NewReplacer(
	`return "出站(计费)";`, `return metric === "billed" ? "节点计费流量" : "原始出站";`,
	`var metricList = [["up", "出站 / 上传（计费）"]`, `var metricList = [["billed", "节点计费流量"], ["up", "原始出站 / 上传"]`,
	`"Oracle 出站上限只算上行，选「出站」"`, `"节点计费流量汇总已设置月度限额和规则的节点。原始流量按池的统计周期累计。"`,
)

func legacyTrafficPoolEntry(source string) string {
	source = legacyTrafficPoolLabels.Replace(source)
	source = strings.Replace(source, `["up", "down", "both"].indexOf(raw.metric)`, `["up", "down", "both", "billed"].indexOf(raw.metric)`, 1)
	source = strings.Replace(source, `const runtime = old`, `const runtime = old && old.metric === cfg.metric`, 1)
	source = strings.Replace(source, `if (!(g.backfill_bytes > 0)) return 0;`, `if (g.metric === "billed" || !(g.backfill_bytes > 0)) return 0;`, 1)
	source = strings.Replace(source, `aggregation: "max", // 单调 counter：max 降采样 == 桶内最新值`, `aggregation: "last",`, 1)
	source = strings.Replace(source, `if (!isFinite(v)) continue;`, `if (typeof best.value !== "number" || !isFinite(v) || v < 0) continue;`, 1)
	return strings.Replace(source, `  const keys = metricKeys(g.metric);`, `  if (g.metric === "billed") {
    const billed = await server.call("compat:trafficPoolCycle", { uuids: nodeIds });
    g.nodes = Object.create(null);
    g.used = 0;
    for (const uuid of nodeIds) {
      if (!Object.prototype.hasOwnProperty.call(billed, uuid)) continue;
      const used = billed[uuid];
      g.nodes[uuid] = { used };
      g.used += used;
    }
    g.last_error = null;
    await maybeAlert(g, names, cfg);
    return;
  }
  const keys = metricKeys(g.metric);`, 1)
}

func legacyTrafficPoolCycle(ctx context.Context, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	var params struct {
		UUIDs []string `json:"uuids"`
	}
	if err := req.BindParams(&params); err != nil || len(params.UUIDs) == 0 || len(params.UUIDs) > 200 {
		return nil, rpc.MakeError(rpc.InvalidParams, "traffic pool requires 1–200 node IDs", nil)
	}
	database := dbcore.GetDBInstance()
	var nodes []models.Client
	if err := database.WithContext(ctx).Where("hidden = ? AND uuid IN ? AND traffic_limit > 0", false, params.UUIDs).Find(&nodes).Error; err != nil {
		return nil, rpc.MakeError(rpc.Unavailable, "traffic pool inventory unavailable", nil)
	}
	result := make(map[string]int64, len(nodes))
	if len(nodes) == 0 {
		return result, nil
	}
	calibrated, err := trafficledger.CurrentCalibratedCycleUsages(ctx, database, time.Now().UTC())
	if err != nil {
		return nil, rpc.MakeError(rpc.Unavailable, "traffic cycle accounting unavailable", nil)
	}
	latest := agentstate.GetLatestReport()
	for _, node := range nodes {
		rule := trafficledger.TrafficCountingRule(node)
		if rule == "" {
			continue
		}
		usage, available := calibrated[node.UUID]
		if !available {
			report := latest[node.UUID]
			if report == nil {
				continue
			}
			usage = trafficledger.Usage{Up: report.Network.TotalUp, Down: report.Network.TotalDown}
		}
		result[node.UUID] = max(0, trafficledger.BillableUsage(rule, usage.Up, usage.Down))
	}
	return result, nil
}
