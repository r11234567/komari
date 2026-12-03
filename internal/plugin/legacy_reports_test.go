package plugin

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/pkg/config"
	"github.com/komari-monitor/komari/pkg/jsruntime"
	"github.com/komari-monitor/komari/pkg/rpc"
	"github.com/komari-monitor/komari/utils/messageSender"
	"github.com/komari-monitor/komari/web/api"
	"github.com/stretchr/testify/require"
)

type reportDeliveries chan messageSender.Notification

func (d reportDeliveries) Send(ctx context.Context, n messageSender.Notification, _ map[string]any) error {
	select {
	case d <- n:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (d reportDeliveries) Unload() error { return nil }

func activateReportFixture(t *testing.T, short string, configuration map[string]any) {
	t.Helper()
	dir := os.Getenv("KOMARI_TEST_MARKET_DIR")
	if dir == "" {
		t.Skip("set KOMARI_TEST_MARKET_DIR to the audited market release fixtures")
	}
	db := dbcore.GetDBInstance()
	t.Cleanup(func() {
		_ = SetEnabled(short, false, false)
		_ = db.Delete(&models.PluginConfiguration{}, "short = ?", short).Error
	})
	archive, err := InstallOrStageZip(filepath.Join(dir, short+".zip"), "market fixture", short, "0.1.0", "test")
	require.NoError(t, err)
	require.NoError(t, SaveConfiguration(short, configuration))
	require.NoError(t, DecidePackage(short, archive.Digest, "", "activate", "test", func(PackageReview) error { return nil }), GetLogs(short))
}

func TestOriginalV1UsageReportPreviewEventsAndBackup(t *testing.T) {
	withTempDataDir(t)
	Init(gin.New())
	const secret = "synthetic-usage-reports-fixture-secret"
	location, err := time.LoadLocation("Europe/Berlin")
	require.NoError(t, err)
	day := time.Date(time.Now().In(location).Year()-1, time.October, 31, 0, 0, 0, 0, location)
	day = day.AddDate(0, 0, -int(day.Weekday()))
	db := dbcore.GetDBInstance()
	for _, id := range []string{"usage-private-selected", "usage-private-unselected"} {
		require.NoError(t, db.Create(&models.Client{
			UUID: id, Name: id, Token: id + "-token", Hidden: true,
			CreatedAt: day.AddDate(0, 0, -1),
		}).Error)
		t.Cleanup(func() { _ = db.Delete(&models.Client{}, "uuid = ?", id).Error })
	}
	activateReportFixture(t, legacyUsageReportsShort, map[string]any{
		"dailyEnabled": false, "weeklyEnabled": false, "timezone": "Europe/Berlin",
		"eventForwarding": true, "eventSecret": secret,
		"includeHidden": true, "nodeIds": "usage-private-selected",
	})
	const eventPath = legacyUsageReportsPath + "/events"
	const exportPath = legacyUsageReportsPath + "/export"
	const actionPath = legacyUsageReportsPath + "/action"
	const statusPath = legacyUsageReportsPath + "/status"
	const jobsPath = legacyUsageReportsPath + "/jobs"
	page := LegacyEmbeddedAdminPage(legacyUsageReportsShort, legacyUsageReportsPage)
	generation, token, _, document := LegacyAdminPageSession(legacyUsageReportsShort, legacyUsageReportsPage, page)
	require.NotZero(t, generation)
	require.NotEmpty(t, token)
	require.Contains(t, string(document), `id="sendToday"`)
	require.NotContains(t, string(document), `X-Komari-Reports-CSRF`)

	engine := gin.New()
	engine.Use(api.APIAuthenticationMiddleware(OwnsLegacyUsageReportEventRoute))
	engine.Use(func(c *gin.Context) {
		if c.GetHeader("X-Test-Admin") == "yes" {
			c.Set(principalContextKey, rpc.NewUserPrincipal("report-admin"))
		}
	})
	MountLegacyUsageReportRoutes(engine)
	engine.POST("/bridge", func(c *gin.Context) {
		ServeLegacyAdminPageHTTP(c, legacyUsageReportsShort, legacyUsageReportsPage, generation, token,
			c.GetHeader("X-Test-Method"), c.GetHeader("X-Test-Target"), c.GetHeader("X-Test-Body"))
	})
	request := func(method, target, body, auth string, admin bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		if auth != "" {
			req.Header.Set("Authorization", "Bearer "+auth)
		}
		if admin {
			req.Header.Set("X-Test-Admin", "yes")
		}
		r := httptest.NewRecorder()
		engine.ServeHTTP(r, req)
		return r
	}
	bridge := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/bridge", nil)
		req.Header.Set("X-Test-Admin", "yes")
		req.Header.Set("X-Test-Method", method)
		req.Header.Set("X-Test-Target", path)
		req.Header.Set("X-Test-Body", body)
		r := httptest.NewRecorder()
		engine.ServeHTTP(r, req)
		return r
	}
	require.Equal(t, 404, request(http.MethodPost, actionPath, `{}`, "", true).Code)
	require.Equal(t, 403, request(http.MethodGet, exportPath, "", "", false).Code)
	require.Equal(t, 403, bridge(http.MethodGet, exportPath, "").Code)
	status := bridge(http.MethodGet, statusPath, "")
	require.Equal(t, 200, status.Code, status.Body.String())
	event, err := json.Marshal(map[string]any{"event": "Test", "message": "original report fixture", "time": time.Now().UTC()})
	require.NoError(t, err)
	require.Equal(t, 401, request(http.MethodPost, eventPath, string(event), "incorrect", false).Code)
	accepted := request(http.MethodPost, eventPath, string(event), secret, false)
	require.Equal(t, 200, accepted.Code, accepted.Body.String())
	require.JSONEq(t, `{"accepted":1}`, accepted.Body.String())
	require.JSONEq(t, `{"accepted":0}`, request(http.MethodPost, eventPath, string(event), secret, false).Body.String())

	// The selected day has 25 hours because Berlin returns to standard time.
	preview := bridge(http.MethodPost, actionPath, `{"action":"preview","kind":"daily","date":"`+day.Format(time.DateOnly)+`"}`)
	require.Equal(t, 200, preview.Code, preview.Body.String())
	var queued struct{ ID string }
	require.NoError(t, json.Unmarshal(preview.Body.Bytes(), &queued))
	require.NotEmpty(t, queued.ID)
	var job struct {
		Status string
		Error  string
		Result json.RawMessage
	}
	require.Eventually(t, func() bool {
		r := bridge(http.MethodGet, jobsPath+"?id="+queued.ID, "")
		return r.Code == 200 && json.Unmarshal(r.Body.Bytes(), &job) == nil && (job.Status == "completed" || job.Status == "failed")
	}, 6*time.Second, 20*time.Millisecond)
	require.Equal(t, "completed", job.Status, job.Error)
	var result struct {
		Report struct {
			Period struct{ Start, End int64 }
		}
	}
	require.NoError(t, json.Unmarshal(job.Result, &result))
	require.Equal(t, day.UnixMilli(), result.Report.Period.Start)
	require.Equal(t, int64(25*time.Hour/time.Millisecond), result.Report.Period.End-result.Report.Period.Start)
	require.Contains(t, string(job.Result), `"uuid":"usage-private-selected"`)
	require.NotContains(t, string(job.Result), "usage-private-unselected")
	require.NotContains(t, string(job.Result), "usage-private-selected-token")
	backup := request(http.MethodGet, exportPath, "", "", true)
	require.Equal(t, 200, backup.Code, backup.Body.String())
	require.Contains(t, backup.Header().Get("Content-Disposition"), `komari-reports-backup.json`)
	require.Contains(t, backup.Body.String(), "original report fixture")
	require.NotContains(t, backup.Body.String(), secret)
	require.True(t, json.Valid(backup.Body.Bytes()))

	require.NoError(t, SetEnabled(legacyUsageReportsShort, false, false))
	require.Equal(t, 403, bridge(http.MethodGet, statusPath, "").Code)
	require.NoError(t, SetEnabled(legacyUsageReportsShort, true, false))
	_, renewed, _, _ := LegacyAdminPageSession(legacyUsageReportsShort, legacyUsageReportsPage, page)
	require.NotEmpty(t, renewed)
	require.NotEqual(t, token, renewed)
	require.JSONEq(t, `{"accepted":0}`, request(http.MethodPost, eventPath, string(event), secret, false).Body.String())
}

func TestOriginalV1UsageReportMultipartRetryAndCatchup(t *testing.T) {
	archive := readProviderFixture(t, legacyUsageReportsShort)
	entry, err := archive.Open("script.js")
	require.NoError(t, err)
	data, err := io.ReadAll(entry)
	require.NoError(t, err)
	require.NoError(t, entry.Close())
	policy := legacyRPCPackages[legacyUsageReportsShort]
	require.Equal(t, policy.entry, scriptSHA256(data))
	source := policy.entrySource(legacyUsageReportsShort, data)
	const marker = `  var application = null;`
	require.Contains(t, source, marker)
	source = strings.Replace(source, `  var server = __require("server");`, `
  const now = Date.parse("2025-01-06T16:30:00Z");
  let at = now;
  Date.now = () => at;
  const sent = [];
  const attempts = [];
  const reportConfig = {timezone:"UTC", dailyEnabled:true, dailyTime:"12:00", weeklyEnabled:false, catchupDays:2,
    retries:2, retrySeconds:10, messageLength:512};
  let failSecond = false;
  const server = {
    reportDateParts(time) {
      const date = new Date(time);
      return {year:date.getUTCFullYear(), month:date.getUTCMonth()+1, day:date.getUTCDate(),
        hour:date.getUTCHours(), minute:date.getUTCMinutes()};
    },
    async getConfig() { return reportConfig; },
    async call(method, params) {
      if (method !== "admin:sendNotification" || params.event.event !== "DailyReport") throw Error("unexpected report call");
      const message = params.event.message;
      attempts.push(message);
      if (failSecond && attempts.length === 2) throw Object.assign(Error("temporarily unavailable"), {code:-32051});
      if (message.length > reportConfig.messageLength || message.includes("<fixture>")) throw Error("unsafe or oversized page");
      sent.push(message);
    },
  };`, 1)
	source = strings.Replace(source, marker, `
  function createFixtureApp() {
    const app = new App(server, fs, __storageDir__);
    app.collector.observe = async () => {};
    app.collector.collect = async (kind, period, c, generated) => ({kind, period, generated, scope:scope(c),
      nodes:[], events:[], notes:[period.startDate + " <fixture>".repeat(100)], complete:false, total:null, previousTotal:null});
    return app;
  }
  globalThis.first = async function () {
    const app = createFixtureApp();
    const c = configuration(await server.getConfig());
    const report = await app.collect("daily", reportPeriod(now, c.timezone, "daily"), c, now);
    const record = app.dispatch.prepare(report, c);
    if (record.parts.length < 3) throw Error("report was not split");
    failSecond = true;
    const partial = await app.dispatch.send(record, c, now);
    if (partial.status !== "partial" || partial.parts[0].state !== "accepted" || partial.parts[1].state !== "failed") {
      throw Error("the second page cannot be retried: " + partial.status);
    }
    await app.dispatch.send(record, c, now + 9999);
    if (attempts.length !== 2 || sent.length !== 1) throw Error("retry deadline was ignored");
    return true;
  };
  globalThis.recover = async function () {
    const app = createFixtureApp();
    const before = app.storage.records()[0];
    at += 10000;
    await app.tick();
    await app.tick();
    const records = app.storage.records();
    if (records.length !== 3 || records.some(record => record.status !== "accepted")) throw Error("bad catch-up records");
    if (records.map(record => record.period.startDate).sort().join() !== "2025-01-04,2025-01-05,2025-01-06") throw Error("bad catch-up periods");
    const resumed = records.find(record => record.id === before.id);
    if (resumed.parts[0].attempts !== 1 || resumed.parts[1].attempts !== 2 || sent.includes(before.parts[0].text)) {
      throw Error("restart repeated an accepted page or skipped the failed page");
    }
    const count = sent.length;
    await app.tick();
    if (sent.length !== count) throw Error("catch-up ran twice");
    return true;
  };
`+marker, 1)
	options := jsruntime.Options{NodeJS: true, BaseDir: t.TempDir(), StorageDir: t.TempDir()}
	for _, method := range []string{"first", "recover"} {
		runtime, err := jsruntime.New(source, options)
		require.NoError(t, err)
		err = runtime.Call(method)
		runtime.Close()
		require.NoError(t, err)
	}
}

func TestOriginalV1TrafficReportSchedulesOnlyVisibleSelections(t *testing.T) {
	withTempDataDir(t)
	Init(gin.New())
	const short = "traffic-report"
	const channel = "fixture-legacy-traffic-reports"
	delivered := make(reportDeliveries, 16)
	require.NoError(t, messageSender.RegisterNotificationChannel(channel, models.Configuration{}, delivered))
	t.Cleanup(func() { _ = messageSender.UnregisterNotificationChannel(channel) })
	settings := map[string]any{
		config.NotificationEnabledKey: true, config.NotificationTemplateKey: "{{message}}",
		config.NotificationRoutesKey: map[string][]string{
			messageSender.KindTrafficReportDaily: {channel}, messageSender.KindTrafficReportWeekly: {channel}, messageSender.KindTrafficReportMonthly: {channel},
		},
	}
	previous, err := config.GetMany(settings)
	require.NoError(t, err)
	t.Cleanup(func() { _ = config.SetMany(previous) })
	require.NoError(t, config.SetMany(settings))
	db := dbcore.GetDBInstance()
	nodes := []models.Client{
		{UUID: "report-visible", Token: "report-visible-secret"},
		{UUID: "report-hidden", Token: "report-hidden-secret", Hidden: true},
	}
	require.NoError(t, db.Create(&nodes).Error)
	t.Cleanup(func() {
		_ = db.Delete(&models.Client{}, "uuid IN ?", []string{"report-visible", "report-hidden"}).Error
	})
	require.NoError(t, rpc.Register("common:getNodes", func(context.Context, *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
		return map[string]any{"report-visible": map[string]any{"name": "Report Visible", "weight": 0}}, nil
	}))
	t.Cleanup(func() { rpc.Unregister("common:getNodes") })
	require.NoError(t, rpc.Register("public:queryMetrics", func(ctx context.Context, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
		var params struct {
			IDs     []string          `json:"entity_ids"`
			Metrics []string          `json:"metric_keys"`
			Agg     map[string]string `json:"aggregation_by_metric"`
			Start   time.Time         `json:"start"`
			End     time.Time         `json:"end"`
		}
		if err := req.BindParams(&params); err != nil || len(params.IDs) != 1 || params.IDs[0] != "report-visible" ||
			len(params.Metrics) != 2 || params.Agg["traffic.up"] != "sum" || params.Agg["traffic.down"] != "sum" || !params.End.After(params.Start) ||
			rpc.MetaFromContext(ctx).Principal.Type != rpc.PrincipalAnonymous {
			return nil, rpc.MakeError(rpc.InvalidParams, "unexpected scoped traffic query", nil)
		}
		return map[string]any{"series": []map[string]any{
			{"entity_id": "report-visible", "metric_key": "traffic.up", "count": 2, "points": []map[string]any{{"value": 30}, {"value": 10}}},
			{"entity_id": "report-visible", "metric_key": "traffic.down", "count": 1, "points": []map[string]any{{"value": 12}}},
		}}, nil
	}))
	rpc.Allow("public:queryMetrics", rpc.RoleGuest)
	t.Cleanup(func() { rpc.Unregister("public:queryMetrics") })
	activateReportFixture(t, short, map[string]any{
		"nodes":      []string{"report-visible", "report-hidden", "report-deleted", "report-visible"},
		"daily_cron": "@every 1s", "weekly_cron": "@every 1s", "monthly_cron": "@every 1s",
		"daily_enabled": true, "weekly_enabled": true, "monthly_enabled": true,
		"template": "{{period}}\n{{nodes}}",
	})
	want := map[string]string{"DReport": "Daily", "WReport": "Weekly", "MReport": "Monthly"}
	deadline := time.After(6 * time.Second)
	for len(want) > 0 {
		select {
		case n := <-delivered:
			if name, exists := want[n.Event.Event]; exists {
				require.Contains(t, n.Event.Message, name+" report (raw traffic)")
				require.Equal(t, 1, strings.Count(n.Event.Message, "Report Visible"))
				require.Contains(t, n.Event.Message, "40 B + ↓ 12 B = 52 B")
				require.NotContains(t, n.Event.Message, "Report Hidden")
				require.NotContains(t, n.Event.Message, "report-deleted")
				delete(want, n.Event.Event)
			}
		case <-deadline:
			t.Fatalf("missing deliveries: %v; logs: %s", want, GetLogs(short))
		}
	}
}
