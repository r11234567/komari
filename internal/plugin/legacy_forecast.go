package plugin

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/database/trafficledger"
	"github.com/komari-monitor/komari/pkg/rpc"
)

const legacyForecastShort = "net-forecast"
const legacyForecastOverview = "/api/plugin/net-forecast/overview"

var legacyForecastPages = map[string]string{
	"pages/admin.html":  "6650ff082cdb13cdeb6dffcb16a4cf880f2556bb01ca7b161f0f3c7988215268",
	"pages/public.html": "e97ff23ca07993876c957961d5e19b9f6246e12e387d6e8be99b2f995b7fb70b",
}

func legacyForecastSource(source string) string {
	start := strings.LastIndex(source, "\nasync function load() {")
	end := strings.LastIndex(source, "\nfunction unload() {")
	source = source[:start] + `
async function load() {
  async function overview() {
    const config = await server.getConfig();
    const nodes = await server.call("compat:forecastNodes");
    const now = new Date();
    const results = nodes.map(node => calculateNodeForecast(node.history, node,
      Number(config.warning_threshold) || 90, now, 8, Number(config.default_reset_day) || 1));
    return { ok: true, summary: { timezone_offset: 8 }, nodes: results };
  }
  server.route("GET", "` + legacyForecastOverview + `", async (req, res) => {
    try { sendJSON(res, await overview(), 200); }
    catch (_) { sendJSON(res, { ok: false, error: "无法读取流量预测数据" }, 503); }
  });
  server.registerRPC("netForecast:getOverview", overview);
}
` + source[end:]
	return strings.NewReplacer(
		`const mode = (node.traffic_limit_type || "sum");`, `const mode = node.traffic_limit_type || "";`,
		`const m = (mode || "sum").toLowerCase();`, `const m = (mode || "").toLowerCase();`,
		`function computeBillableAmount(inBytes, outBytes, mode = "sum") {`, `function computeBillableAmount(inBytes, outBytes, mode) {
  if (!mode) return 0;`,
		`const hasQuota = rawQuota > 0;`, `const hasQuota = rawQuota > 0 && Boolean(mode);`,
		`const resetDay = extracted.resetDay;`, `const resetDay = Number(node.traffic_reset_day) || Number(defaultResetDay) || 1;`,
		`const cycle = calculateBillingCycle(resetDay, now, tzOffsetHours);`, `const cycle = calculateBillingCycle(resetDay, now, tzOffsetHours);
  if (node.cycle_start && node.cycle_end) {
    const start = new Date(node.cycle_start), end = new Date(node.cycle_end);
    const day = 24 * 60 * 60 * 1000;
    const chartStart = new Date(Math.floor((start.getTime() + 8 * 3600000) / day) * day - 8 * 3600000);
    const chartEnd = new Date(Math.floor((end.getTime() + 8 * 3600000) / day) * day - 8 * 3600000);
    cycle.cycleStartDate = chartStart;
    cycle.cycleEndDate = chartEnd;
    cycle.cycleStart = formatDateToYMD(chartStart, tzOffsetHours);
    cycle.cycleEnd = formatDateToYMD(chartEnd, tzOffsetHours);
    cycle.daysTotal = Math.max(1, (chartEnd - chartStart) / day);
    cycle.daysElapsed = Math.max(1, Math.ceil((now - start) / day));
    cycle.daysRemaining = Math.max(0, Math.ceil((end - now) / day));
    cycle.resetAt = end.toISOString();
  }`,
		`const dailyHistory = indexDailyHistory(history, "", today);`, `const dailyHistory = indexDailyHistory(history, "", today);
  const noSamples = !node.cycle_usage && Object.keys(dailyHistory).length === 0;`,
		`} else {
    usageRatio = projectedBillable / rawQuota;`, `} else if (noSamples || node.fetch_failed) {
    status = "NO_DATA";
  } else {
    usageRatio = projectedBillable / rawQuota;`,
		`const cumulativePhysicalTotal = cumulativeIn + cumulativeOut;`, `if (node.cycle_usage) {
    cumulativeIn = node.cycle_usage.down;
    cumulativeOut = node.cycle_usage.up;
  }
  const cumulativePhysicalTotal = cumulativeIn + cumulativeOut;`,
	).Replace(source)
}

type legacyForecastDay struct {
	Date string `json:"date"`
	In   int64  `json:"in_bytes"`
	Out  int64  `json:"out_bytes"`
}

type legacyForecastNode struct {
	UUID        string               `json:"uuid"`
	Name        string               `json:"name"`
	Group       string               `json:"group"`
	Tags        string               `json:"tags"`
	Quota       int64                `json:"traffic_limit"`
	Rule        string               `json:"traffic_limit_type"`
	ResetDay    int                  `json:"traffic_reset_day"`
	CycleStart  string               `json:"cycle_start,omitempty"`
	CycleEnd    string               `json:"cycle_end,omitempty"`
	CycleUsage  *trafficledger.Usage `json:"cycle_usage,omitempty"`
	History     []legacyForecastDay  `json:"history"`
	FetchFailed bool                 `json:"fetch_failed,omitempty"`
	FetchError  string               `json:"fetch_error,omitempty"`
}

func legacyForecastInventory(ctx context.Context) (any, *rpc.JsonRpcError) {
	db := dbcore.GetDBInstance()
	now := time.Now().UTC()
	today := trafficledger.BeijingDay(now)
	first := today.AddDate(0, 0, -30)
	var nodes []models.Client
	result := make([]legacyForecastNode, 0)
	if err := db.WithContext(ctx).Where("hidden = ?", false).Order("uuid").Limit(maxLegacyCPUInventory + 1).Find(&nodes).Error; err != nil || len(nodes) > maxLegacyCPUInventory {
		return nil, rpc.MakeError(rpc.Unavailable, "forecast inventory unavailable", nil)
	}
	if len(nodes) == 0 {
		return result, nil
	}
	ids := make([]string, 0, len(nodes))
	for _, node := range nodes {
		ids = append(ids, node.UUID)
	}
	var ledger []models.TrafficDailyLedger
	if err := db.WithContext(ctx).Where("client IN ? AND day >= ? AND day <= ?", ids, first.Format(time.DateOnly), today.Format(time.DateOnly)).Order("day").Find(&ledger).Error; err != nil {
		return nil, rpc.MakeError(rpc.Unavailable, "forecast traffic history unavailable", nil)
	}
	latest, err := trafficledger.ReadDailyUsage(ctx, db, today, "")
	if err != nil {
		return nil, rpc.MakeError(rpc.Unavailable, "forecast current day unavailable", nil)
	}
	calibrated, calibrationErr := trafficledger.CurrentCalibratedCycleUsages(ctx, db, now)
	history := make(map[string][]legacyForecastDay, len(ids))
	for _, row := range ledger {
		if row.Day != today.Format(time.DateOnly) {
			history[row.Client] = append(history[row.Client], legacyForecastDay{Date: row.Day, In: row.DownBytes, Out: row.UpBytes})
		}
	}
	for _, node := range nodes {
		rule := trafficledger.TrafficCountingRule(node)
		view := legacyForecastNode{UUID: node.UUID, Name: node.Name, Group: node.Group, Tags: node.Tags,
			ResetDay: trafficledger.DisplayTrafficSchedule(node).Day, History: history[node.UUID]}
		if usage, found := latest[node.UUID]; found {
			view.History = append(view.History, legacyForecastDay{Date: today.Format(time.DateOnly), In: usage.Down, Out: usage.Up})
		}
		if rule != "" {
			view.Quota, view.Rule = node.TrafficLimit, rule
			schedule, scheduleErr := trafficledger.TrafficScheduleAt(ctx, db, node, now)
			if schedule.Active() {
				view.ResetDay = schedule.Day
				view.CycleStart = schedule.Last(now).Format(time.RFC3339)
				view.CycleEnd = schedule.Next(now).Format(time.RFC3339)
			}
			if usage, ok := calibrated[node.UUID]; ok {
				view.CycleUsage = &usage
			} else if scheduleErr != nil || calibrationErr != nil || (schedule.Active() && !schedule.UsesLegacyCycleKey()) {
				view.FetchFailed = true
				view.FetchError = "账期用量尚未就绪"
			}
		}
		result = append(result, view)
	}
	return result, nil
}

// ServeLegacyForecast serves the reviewed board and its read-only overview.
func ServeLegacyForecast(c *gin.Context, short, file string, admin bool) bool {
	if short != legacyForecastShort {
		return false
	}
	if file == "overview" && !admin {
		global.routeHandler(short, "GET "+legacyForecastOverview, func(inst *Instance) bool { return inst.legacyRPC != nil })(c)
		return true
	}
	if (admin && file != "pages/admin.html") || (!admin && file != "pages/public.html") {
		return false
	}
	if admin {
		principal := rpcPrincipalFromGin(c)
		if principal == nil || principal.Type != rpc.PrincipalUser || principal.UserUUID == "" || principal.IsAPIKey || !principal.HasRole(rpc.RoleAdmin) {
			c.Status(http.StatusForbidden)
			return true
		}
	}
	var page *os.File
	var err error
	if admin {
		page, err = OpenAdminPageFile(short, file)
	} else {
		page, err = OpenPublicFile(short, file)
	}
	if err != nil {
		c.Status(http.StatusNotFound)
		return true
	}
	defer page.Close()
	document, err := io.ReadAll(io.LimitReader(page, 512<<10))
	if err != nil || scriptSHA256(document) != legacyForecastPages[file] {
		c.Status(http.StatusNotFound)
		return true
	}
	recorder := httptest.NewRecorder()
	request, _ := gin.CreateTestContext(recorder)
	request.Request = httptest.NewRequestWithContext(c.Request.Context(), http.MethodGet, legacyForecastOverview, nil)
	global.routeHandler(short, "GET "+legacyForecastOverview, func(inst *Instance) bool { return inst.legacyRPC != nil })(request)
	data := recorder.Body.Bytes()
	if !json.Valid(data) || len(data) > 4<<20 {
		data = []byte(`{"ok":false}`)
	}
	if admin && c.Query("format") == "json" {
		c.Header("Cache-Control", "no-store")
		c.Data(request.Writer.Status(), "application/json; charset=utf-8", data)
		return true
	}
	source := legacyForecastDocument(string(document), data, admin)
	c.Header("X-Content-Type-Options", "nosniff")
	c.Header("Cache-Control", "no-store")
	c.Header("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; sandbox allow-scripts; frame-ancestors 'self'")
	c.Data(http.StatusOK, "text/html; charset=utf-8", []byte(source))
	return true
}

func legacyForecastDocument(source string, data []byte, admin bool) string {
	encoded, _ := json.Marshal(string(data))
	start := strings.Index(source, "    async function loadAllNodes(")
	end := strings.Index(source, "    function renderFilterBar() {")
	source = source[:start] + `    async function loadAllNodes(forceRefresh = false) {
      if (forceRefresh) { location.reload(); return; }
      const overview = JSON.parse(` + string(encoded) + `);
      if (!overview.ok) { setSyncProgress(100, "同步异常"); return; }
      state.timezoneOffset = overview.summary.timezone_offset;
      state.rawNodes = overview.nodes;
      document.getElementById("footerNodeCount").textContent = state.rawNodes.length + " 个节点已加载";
      document.getElementById("footerTzInfo").textContent = "时区: UTC+8";
      updateGlobalRetryBanner();
      renderFilterBar();
      renderNodeCards();
      applyFilter();
      setSyncProgress(100, "同步就绪");
    }
` + source[end:]
	source = strings.NewReplacer(
		`${node.node_name || node.node_id}`, `${escapeHtml(node.node_name || node.node_id)}`,
		`id="wrap-${node.node_id}"`, `id="wrap-${escapeHtml(node.node_id)}"`,
		`id="chart-${node.node_id}"`, `id="chart-${escapeHtml(node.node_id)}"`,
		`id="tip-${node.node_id}"`, `id="tip-${escapeHtml(node.node_id)}"`,
		`id="btn-retry-${node.node_id}" onclick="retrySingleNode('${node.node_id}')"`, `onclick="location.reload()"`,
		` onclick="openNodeModal('${node.node_id}')"`, "",
		`⚖️ 计费: ${modeDef.badge}`, `⚖️ ${node.has_quota ? '计费: ' + modeDef.badge : '未启用计费'}`,
		`} else if (node.status === "CRITICAL") {`, `} else if (node.status === "NO_DATA") {
          badgeHtml = '<span class="summary-badge badge-neutral">流量数据不足</span>';
        } else if (node.status === "CRITICAL") {`,
		`${node.cumulative.billable_formatted}`, `${node.has_quota && node.status !== 'NO_DATA' ? node.cumulative.billable_formatted : '—'}`,
		`${node.daily_avg.billable_formatted} / 天`, `${node.has_quota && node.status !== 'NO_DATA' ? node.daily_avg.billable_formatted + ' / 天' : '—'}`,
		`${node.projected.billable_formatted}`, `${node.has_quota && node.status !== 'NO_DATA' ? node.projected.billable_formatted : '—'}`,
	).Replace(source)
	hidden := `.node-edit-btn, #nodeConfigModal`
	if !admin {
		hidden += `, #btnExportDebug`
	}
	source = strings.Replace(source, `</head>`, `<style>`+hidden+` { display: none !important; }</style></head>`, 1)
	if admin {
		source = strings.Replace(source, `onclick="downloadDebugJson()"`, `onclick="showForecastJSON()"`, 1)
		source = strings.Replace(source, `    async function loadAllNodes(`, `    function showForecastJSON() {
      const result = document.createElement("pre");
      result.textContent = JSON.stringify({ nodes: state.rawNodes }, null, 2);
      result.style.whiteSpace = "pre-wrap";
      document.body.append(result);
      result.scrollIntoView();
    }
    async function loadAllNodes(`, 1)
	}
	return source
}
