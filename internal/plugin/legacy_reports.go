package plugin

import (
	"context"
	"html"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/Calcium-Ion/moejs"
	"github.com/Calcium-Ion/moejs/engine"
	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/internal/managedconfig"
	"github.com/komari-monitor/komari/pkg/jsruntime/native"
	"github.com/komari-monitor/komari/pkg/rpc"
	agentstate "github.com/komari-monitor/komari/web/agent"
)

const (
	legacyUsageReportsShort = "komari-daily-weekly-reports"
	legacyUsageReportsPath  = "/api/plugins/" + legacyUsageReportsShort
	legacyUsageReportsPage  = "reports.html"
)

func legacyTrafficReportSource(source string) string {
	return strings.NewReplacer(
		`[...nodeIds].sort(`, `[...new Set(nodeIds)].filter(id => nodeMap.has(id)).sort(`,
		`"Daily report"`, `"Daily report (raw traffic)"`,
		`"Weekly report"`, `"Weekly report (raw traffic)"`,
		`"Monthly report"`, `"Monthly report (raw traffic)"`,
	).Replace(source)
}

func legacyUsageReportsSource(source string) string {
	start := strings.Index(source, "  var formatters =")
	end := strings.Index(source, "  function localDateTime(")
	source = source[:start] + `  function parts(time, zone) {
    if (!Number.isFinite(time)) throw Error("Invalid time");
    return server.reportDateParts(time, zone);
  }
` + source[end:]
	// The host's same-origin bridge authenticates the action and binds it to
	// the approved package generation. The plugin's API does not expose this action directly.
	source = strings.Replace(source,
		`if (req.method === "POST" && !this.secret("Bearer " + this.header(req, "x-komari-reports-csrf"), this.csrfToken))`,
		`if (req.method === "POST" && req.context?.principal?.is_api_key !== false)`, 1)
	return strings.Replace(source, `[-32601, -32602, -32040, -32041]`, `[-32601, -32602, -32040, -32041, -32051]`, 1)
}

func bindLegacyReportTime(vm *moejs.Runtime, exports *engine.Object) {
	var cachedName string
	var cachedLocation *time.Location
	_ = native.Function(vm, exports, "reportDateParts", func(_ *moejs.Realm, _ moejs.Value, args []moejs.Value) (moejs.Value, error) {
		zone := native.String(vm, moejs.Arg(args, 1))
		if zone == "" || zone == "Local" || len(zone) > 128 {
			return moejs.Undefined(), native.TypeError(vm, "invalid report timezone")
		}
		if zone != cachedName {
			loc, err := time.LoadLocation(zone)
			if err != nil {
				return moejs.Undefined(), native.TypeError(vm, "invalid report timezone")
			}
			cachedName, cachedLocation = zone, loc
		}
		local := time.UnixMilli(native.Int(vm, moejs.Arg(args, 0))).In(cachedLocation)
		return native.From(vm, map[string]int{
			"year": local.Year(), "month": int(local.Month()), "day": local.Day(), "hour": local.Hour(), "minute": local.Minute(),
		}), nil
	})
}

var legacyUsageReportsPageEdits = strings.NewReplacer(
	`if(body){const status=await request('/status');if(typeof status.csrfToken!=='string')throw Error('请求校验失败，请刷新插件配置后重试');headers['X-Komari-Reports-CSRF']=status.csrfToken;}`, "",
	`<button id="backup">下载备份</button>`, "",
	`el('backup').onclick=()=>{location.href=BASE+'/export';};`, "",
)

// LegacyEmbeddedAdminPage extracts the original report controls from the
// reviewed configuration text. LegacyAdminPageSession checks the HTML digest.
func LegacyEmbeddedAdminPage(short, file string) []byte {
	if short != legacyUsageReportsShort || file != legacyUsageReportsPage {
		return nil
	}
	inst, _ := legacyAdminPage(short, file)
	if inst == nil {
		return nil
	}
	for _, item := range managedconfig.Items(inst.info.Configuration) {
		name, _ := item.Name.(string)
		if item.Type != "textbox" || !strings.HasPrefix(name, "<iframe ") {
			continue
		}
		_, srcdoc, exists := strings.Cut(name, ` srcdoc="`)
		document, _, closed := strings.Cut(srcdoc, `"`)
		if exists && closed {
			return []byte(html.UnescapeString(document))
		}
	}
	return nil
}

func legacyUsageReportsInstance(inst *Instance) bool { return inst.legacyRPC != nil }

func legacyReportNodes(ctx context.Context) ([]models.Client, *rpc.JsonRpcError) {
	configuration, err := GetConfiguration(legacyUsageReportsShort)
	if err != nil {
		return nil, rpc.MakeError(rpc.Unavailable, "report node settings unavailable", nil)
	}
	configured, _ := configuration["nodeIds"].(string)
	ids := strings.FieldsFunc(configured, func(r rune) bool { return r == ',' || r == ';' || unicode.IsSpace(r) })
	if len(ids) > maxLegacyCPUInventory {
		return nil, rpc.MakeError(rpc.InvalidParams, "report node selection exceeds the limit", nil)
	}
	includeHidden, _ := configuration["includeHidden"].(bool)
	query := dbcore.GetDBInstance().WithContext(ctx).Select("uuid", "name", "hidden", "created_at", "expired_at").Order("uuid")
	if len(ids) > 0 {
		query = query.Where("uuid IN ?", ids)
	}
	if !includeHidden || len(ids) == 0 {
		query = query.Where("hidden = ?", false)
	}
	var nodes []models.Client
	if err := query.Limit(maxLegacyCPUInventory + 1).Find(&nodes).Error; err != nil || len(nodes) > maxLegacyCPUInventory {
		return nil, rpc.MakeError(rpc.Unavailable, "report node inventory unavailable", nil)
	}
	return nodes, nil
}

func legacyReportNodeRead(ctx context.Context, method string) (any, *rpc.JsonRpcError) {
	nodes, err := legacyReportNodes(ctx)
	if err != nil {
		return nil, err
	}
	result := make(map[string]any, len(nodes))
	if method == "common:getNodes" {
		for _, node := range nodes {
			result[node.UUID] = map[string]any{
				"uuid": node.UUID, "name": node.Name, "hidden": node.Hidden, "created_at": node.CreatedAt, "expired_at": node.ExpiredAt,
			}
		}
	} else {
		online := agentstate.GetAllOnlineUUIDs()
		for _, node := range nodes {
			result[node.UUID] = map[string]bool{"online": slices.Contains(online, node.UUID)}
		}
	}
	return result, nil
}

// OwnsLegacyUsageReportEventRoute lets the package validate its own webhook
// bearer credential on this exact route.
func OwnsLegacyUsageReportEventRoute(method, pattern string) bool {
	if method != http.MethodPost || pattern != legacyUsageReportsPath+"/events" {
		return false
	}
	inst := global.instanceFor(legacyUsageReportsShort)
	return inst != nil && legacyUsageReportsInstance(inst) && inst.ctx.Err() == nil
}

func MountLegacyUsageReportRoutes(r *gin.Engine) {
	r.GET(legacyUsageReportsPath+"/export", func(c *gin.Context) {
		p := rpcPrincipalFromGin(c)
		if p == nil || p.Type != rpc.PrincipalUser || p.UserUUID == "" || p.IsAPIKey || !p.HasRole(rpc.RoleAdmin) {
			c.Status(http.StatusForbidden)
			return
		}
		global.routeHandler(legacyUsageReportsShort, "GET "+legacyUsageReportsPath+"/export", legacyUsageReportsInstance)(c)
	})
	r.POST(legacyUsageReportsPath+"/events", func(c *gin.Context) {
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 32768)
		global.routeHandler(legacyUsageReportsShort, "POST "+legacyUsageReportsPath+"/events", legacyUsageReportsInstance)(c)
	})
}
