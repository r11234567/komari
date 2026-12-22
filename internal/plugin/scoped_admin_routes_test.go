package plugin

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/metricstore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/database/tasks"
	"github.com/komari-monitor/komari/pkg/config"
	"github.com/komari-monitor/komari/pkg/rpc"
	"github.com/komari-monitor/komari/utils/messageSender"
	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestScopedAdminPluginRoutesAndConfigIframeBridge(t *testing.T) {
	withTempDataDir(t)
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	Init(engine)

	gfwZip := writePluginZip(t, map[string]string{
		manifestFile: `{
			"name": "GFW",
			"short": "komari-gfw",
			"version": "1",
			"permissions": {"allowRoutes": true},
			"configuration": {
				"type": "managed",
				"data": [
					{"type": "textbox", "name": "<iframe title=\"Settings\" src=\"/api/admin/plugin/komari-gfw/pages/settings.html\"></iframe>"}
				]
			},
			"pages": [
				{"file": "pages/overview.html", "title": "Overview", "type": "iframe", "visibility": "admin"}
			]
		}`,
		"pages/overview.html": "<!doctype html><html><body>overview</body></html>",
		"pages/settings.html": "<!doctype html><html><body>settings</body></html>",
		defaultEntry: `
			const server = require("server");
			function load() {
				server.route("GET", "/api/admin/plugins/komari-gfw/overview", (req, res) => {
					res.setHeader("Content-Type", "application/json");
					res.end(JSON.stringify({ ok: true }));
				});
				server.route("POST", "/api/admin/plugins/komari-gfw/settings", (req, res) => {
					res.setHeader("Content-Type", "application/json");
					res.end(JSON.stringify({ header: req.headers["x-komari-gfw"] || "", xff: req.headers["x-forwarded-for"] || "" }));
				});
				server.route("GET", "/api/admin/plugins/komari-gfw/item/:id", (req, res) => {
					res.setHeader("Content-Type", "application/json");
					res.end(JSON.stringify({ id: req.params.id || "" }));
				});
			}
		`,
	})
	staged, err := InstallOrStageZip(gfwZip, "upload", "", "", "test")
	require.NoError(t, err)
	require.NoError(t, DecidePackage(staged.Short, staged.Digest, "", "activate", "test", func(PackageReview) error { return nil }))
	t.Cleanup(func() { _ = SetEnabled(staged.Short, false, false) })

	// 1. /api/admin/plugins/komari-gfw/* is NEVER mounted unauthenticated on the public Gin engine.
	publicRec := httptest.NewRecorder()
	engine.ServeHTTP(publicRec, httptest.NewRequest(http.MethodGet, "/api/admin/plugins/komari-gfw/overview", nil))
	require.Equal(t, http.StatusNotFound, publicRec.Code)

	// 2. Declared config-textbox iframe (pages/settings.html) opens a valid admin bridge session,
	//    while cross-plugin or non-declared files are rejected.
	require.NotNil(t, legacyPageInstance("komari-gfw", "pages/settings.html"))
	require.Nil(t, legacyPageInstance("komari-gfw", "../other.html"))
	gen, token, routes := LegacyAdminPageSession("komari-gfw", "pages/settings.html", "admin-session-1")
	require.NotZero(t, gen)
	require.NotEmpty(t, token)
	require.Contains(t, routes, "GET /api/admin/plugins/komari-gfw/overview")
	require.Contains(t, routes, "POST /api/admin/plugins/komari-gfw/settings")
	require.Contains(t, routes, "GET /api/admin/plugins/komari-gfw/item/:id")

	// 3. Bridge dispatches custom x-* header and parameterized route cleanly.
	ctxRec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(ctxRec)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/admin/plugin-page/bridge", nil)
	ServeLegacyAdminPageHTTP(c, "komari-gfw", "pages/settings.html", "admin-session-1", gen, token, LegacyPageHTTPRequest{
		Method:  http.MethodPost,
		Target:  "/api/admin/plugins/komari-gfw/settings",
		Headers: map[string]string{"x-komari-gfw": "1"},
	})
	require.Equal(t, http.StatusOK, ctxRec.Code)
	var postPayload struct {
		Status     int    `json:"status"`
		BodyBase64 string `json:"bodyBase64"`
	}
	require.NoError(t, json.Unmarshal(ctxRec.Body.Bytes(), &postPayload))
	require.Equal(t, http.StatusOK, postPayload.Status)
	rawBody, err := base64.StdEncoding.DecodeString(postPayload.BodyBase64)
	require.NoError(t, err)
	require.JSONEq(t, `{"header":"1","xff":""}`, string(rawBody))

	// Parameterized route match under /api/admin/plugins/<short>/*.
	paramRec := httptest.NewRecorder()
	cParam, _ := gin.CreateTestContext(paramRec)
	cParam.Request = httptest.NewRequest(http.MethodPost, "/api/admin/plugin-page/bridge", nil)
	ServeLegacyAdminPageHTTP(cParam, "komari-gfw", "pages/settings.html", "admin-session-1", gen, token, LegacyPageHTTPRequest{
		Method: http.MethodGet,
		Target: "/api/admin/plugins/komari-gfw/item/abc-123",
	})
	require.Equal(t, http.StatusOK, paramRec.Code)
	require.NoError(t, json.Unmarshal(paramRec.Body.Bytes(), &postPayload))
	rawParam, err := base64.StdEncoding.DecodeString(postPayload.BodyBase64)
	require.NoError(t, err)
	require.JSONEq(t, `{"id":"abc-123"}`, string(rawParam))

	// Forwarding/auth spoofing and reserved Komari headers must be rejected cleanly.
	for _, blockedHeader := range []string{
		"x-forwarded-for", "x-komari-workspace-grant", "x-komari-session",
		"x-2fa-code", "x-two-factor-code", "x-komari-credential-authorization",
		"x-csrf-token", "x-install-token", "x-komari-future-internal",
	} {
		badHdrRec := httptest.NewRecorder()
		cBadHdr, _ := gin.CreateTestContext(badHdrRec)
		cBadHdr.Request = httptest.NewRequest(http.MethodPost, "/api/admin/plugin-page/bridge", nil)
		ServeLegacyAdminPageHTTP(cBadHdr, "komari-gfw", "pages/settings.html", "admin-session-1", gen, token, LegacyPageHTTPRequest{
			Method:  http.MethodPost,
			Target:  "/api/admin/plugins/komari-gfw/settings",
			Headers: map[string]string{blockedHeader: "blocked"},
		})
		require.Equal(t, http.StatusBadRequest, cBadHdr.Writer.Status(), blockedHeader)
	}

	// 4. Cross-plugin /api/admin/plugins/<other>/* and core /api/admin/settings remain strictly rejected.
	for _, forbiddenPath := range []string{"/api/admin/plugins/other-plugin/overview", "/api/admin/settings"} {
		badZip := writePluginZip(t, map[string]string{
			manifestFile: `{"name":"Forbidden","short":"bad-route","version":"1","permissions":{"allowRoutes":true}}`,
			defaultEntry: `const server = require("server"); function load() { server.route("GET", "` + forbiddenPath + `", () => {}); }`,
		})
		badStaged, err := InstallOrStageZip(badZip, "upload", "", "", "test")
		require.NoError(t, err)
		err = DecidePackage(badStaged.Short, badStaged.Digest, "", "activate", "test", func(PackageReview) error { return nil })
		require.Error(t, err, forbiddenPath)
		require.Contains(t, err.Error(), "reserved for core application controls")
	}
}

func TestLegacyPluginSafeSettingsPingTasksAndSpecificResult(t *testing.T) {
	withTempDataDir(t)
	require.NoError(t, metricstore.InitializeStoreContext(t.Context()))
	Init(gin.New())
	previous := PluginJobs
	PluginJobs = newPluginJobQueue()
	t.Cleanup(func() { PluginJobs = previous })

	db := dbcore.GetDBInstance()
	require.NoError(t, config.Set(config.PrivateSiteKey, false))
	require.NoError(t, config.Set(config.NotificationEnabledKey, true))
	require.NoError(t, config.Set(config.NotificationMethodKey, "telegram"))
	require.NoError(t, config.Set(config.NotificationTemplateKey, "Event: {{message}}"))
	require.NoError(t, config.Set(config.OAuthProviderKey, "secret-oauth-provider"))
	t.Cleanup(func() {
		_ = config.Delete(config.PrivateSiteKey)
		_ = config.Delete(config.NotificationEnabledKey)
		_ = config.Delete(config.NotificationMethodKey)
		_ = config.Delete(config.NotificationTemplateKey)
		_ = config.Delete(config.OAuthProviderKey)
	})

	require.NoError(t, db.Create(&models.Client{UUID: "ping-node", Name: "Ping Node", Token: "tok-ping"}).Error)
	t.Cleanup(func() { _ = db.Delete(&models.Client{}, "uuid = ?", "ping-node").Error })

	// Create an existing admin ping task that plugins must never list, edit, or delete.
	adminTaskID, err := tasks.AddPingTask([]string{"ping-node"}, false, "admin-owned", "1.1.1.1:443", "tcp", 60)
	require.NoError(t, err)
	t.Cleanup(func() { _ = tasks.DeletePingTask([]uint{adminTaskID}) })

	stageV1 := func(short string) PackageInstallResult {
		zipPath := writePluginZip(t, map[string]string{
			manifestFile: `{"name":"` + short + `","short":"` + short + `","version":"1","permissions":{"allowSystemRPC":true}}`,
			defaultEntry: `function run(c) { return admin.rpc("admin:exec", { command: "uname -a", clients: [c] }); }`,
		})
		pkg, err := InstallOrStageZip(zipPath, "upload", "", "", "test")
		require.NoError(t, err)
		require.NoError(t, DecidePackage(pkg.Short, pkg.Digest, "", "activate", "test", func(PackageReview) error { return nil }))
		t.Cleanup(func() { _ = SetEnabled(pkg.Short, false, false) })
		return pkg
	}

	pkgA := stageV1("ping-plugin-a")
	pkgB := stageV1("ping-plugin-b")
	instA := global.instanceFor(pkgA.Short)
	instB := global.instanceFor(pkgB.Short)

	// 1. admin:getSettings returns ONLY safe fields without secrets.
	settingsAny, rpcErr := global.callPluginHost(context.Background(), instA, "admin:getSettings", nil)
	require.Nil(t, rpcErr)
	settings := settingsAny.(map[string]any)
	require.Equal(t, true, settings[config.NotificationEnabledKey])
	require.Equal(t, "telegram", settings[config.NotificationMethodKey])
	require.Equal(t, "Event: {{message}}", settings[config.NotificationTemplateKey])
	require.Equal(t, "metric_", settings["metric_table_prefix"])
	require.NotContains(t, settings, config.OAuthProviderKey)

	// 2. Private / localhost / metadata targets rejected.
	for _, badTarget := range []string{"127.0.0.1:80", "169.254.169.254:80", "10.0.0.1:443", "[::1]:443", "localhost:80"} {
		_, rpcErr = global.callPluginHost(context.Background(), instA, "admin:addPingTask", map[string]any{
			"clients": []string{"ping-node"}, "default_on": false, "name": "bad", "target": badTarget, "type": "tcp", "interval": 60,
		})
		require.NotNil(t, rpcErr, badTarget)
		require.Equal(t, rpc.InvalidParams, rpcErr.Code, badTarget)
	}

	// 3. Plugin A creates its own public ping task; sees only its own task; Plugin B cannot see, edit, or delete A's or Admin's tasks.
	addRes, rpcErr := global.callPluginHost(context.Background(), instA, "admin:addPingTask", map[string]any{
		"clients": []string{"ping-node"}, "default_on": false, "name": "gfw-probe", "target": "1.0.0.1:443", "type": "tcp", "interval": 60,
	})
	require.Nil(t, rpcErr)
	aTaskID := uint(addRes.(map[string]any)["task_id"].(uint))
	t.Cleanup(func() { _ = tasks.DeletePingTask([]uint{aTaskID}) })

	listA, rpcErr := global.callPluginHost(context.Background(), instA, "admin:getAllPingTasks", nil)
	require.Nil(t, rpcErr)
	tasksA := listA.([]models.PingTask)
	require.Len(t, tasksA, 1)
	require.Equal(t, aTaskID, tasksA[0].Id)

	listB, rpcErr := global.callPluginHost(context.Background(), instB, "admin:getAllPingTasks", nil)
	require.Nil(t, rpcErr)
	require.Empty(t, listB.([]models.PingTask))

	for _, foreignID := range []uint{adminTaskID, aTaskID} {
		_, rpcErr = global.callPluginHost(context.Background(), instB, "admin:editPingTask", map[string]any{
			"tasks": []map[string]any{{"id": foreignID, "clients": []string{"ping-node"}, "name": "hijack", "target": "8.8.8.8:443", "type": "tcp", "interval": 60}},
		})
		require.NotNil(t, rpcErr)
		require.Equal(t, rpc.PermissionDenied, rpcErr.Code)

		_, rpcErr = global.callPluginHost(context.Background(), instB, "admin:deletePingTask", map[string]any{"id": []uint{foreignID}})
		require.NotNil(t, rpcErr)
		require.Equal(t, rpc.PermissionDenied, rpcErr.Code)
	}

	_, rpcErr = global.callPluginHost(context.Background(), instA, "admin:editPingTask", map[string]any{
		"tasks": []map[string]any{{"id": aTaskID, "clients": []string{"ping-node"}, "name": "gfw-probe-v2", "target": "8.8.8.8:443", "type": "tcp", "interval": 30}},
	})
	require.Nil(t, rpcErr)
	_, rpcErr = global.callPluginHost(context.Background(), instA, "admin:deletePingTask", map[string]any{"id": []uint{aTaskID}})
	require.Nil(t, rpcErr)

	// 4. admin:getSpecificTaskResult returns single completed row for own plugin task.
	agent, err := PluginJobs.Attach(&pluginjobv1.LeasePluginJobsRequest{
		AgentId:         "ping-node",
		StreamChallenge: append(make([]byte, 31), 7),
		Availability:    pluginjobv1.Availability_AVAILABILITY_READY,
		Versioned: &pluginjobv1.VersionedTaskCapabilities{
			SupportsSandboxExec: true,
			PolicyTasks:         []*pluginjobv1.TaskRef{{Name: "sandbox.exec", Version: 1}},
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { PluginJobs.Detach(agent) })

	execRes, rpcErr := global.callPluginHost(context.Background(), instA, "admin:exec", map[string]any{
		"command": "uname -a", "clients": []string{"ping-node"},
	})
	require.Nil(t, rpcErr)
	execTaskID := execRes.(map[string]any)["task_id"].(string)
	job := <-agent.Jobs
	report := &pluginjobv1.ReportPluginJobRequest{
		AgentId: "ping-node", StreamChallenge: agent.Request.StreamChallenge,
		JobId: job.Lease.JobId, LeaseId: job.Lease.LeaseId, Outcome: pluginjobv1.JobOutcome_JOB_OUTCOME_SUCCEEDED,
	}
	require.True(t, job.task.SetWireResult(report, &pluginjobv1.SandboxExecResult{
		ObservedAt: timestamppb.Now(), ExitCode: 0, Stdout: "Linux ok\n",
	}, true))
	require.NoError(t, PluginJobs.Report(report))

	single, rpcErr := global.callPluginHost(context.Background(), instA, "admin:getSpecificTaskResult", map[string]any{
		"task_id": execTaskID, "uuid": "ping-node",
	})
	require.Nil(t, rpcErr)
	row := single.(map[string]any)
	require.Equal(t, "ping-node", row["client"])
	require.Equal(t, "completed", row["status"])
	require.Equal(t, "Linux ok\n", row["result"])

	_, rpcErr = global.callPluginHost(context.Background(), instB, "admin:getSpecificTaskResult", map[string]any{
		"task_id": execTaskID, "uuid": "ping-node",
	})
	require.NotNil(t, rpcErr)
	require.False(t, strings.Contains(rpcErr.Message, "Linux ok"))
}

type testPluginNotifyChannel struct {
	mu       sync.Mutex
	received []messageSender.Notification
}

func (c *testPluginNotifyChannel) Send(_ context.Context, note messageSender.Notification, _ map[string]any) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.received = append(c.received, note)
	return nil
}

func (c *testPluginNotifyChannel) Unload() error { return nil }

func TestLegacyPluginNotificationRoutingDDNSAndGFW(t *testing.T) {
	withTempDataDir(t)
	Init(gin.New())

	channelID := "plugin-notify-test-ch"
	ch := &testPluginNotifyChannel{}
	require.NoError(t, messageSender.RegisterNotificationChannel(channelID, models.Configuration{}, ch))
	t.Cleanup(func() { _ = messageSender.UnregisterNotificationChannel(channelID) })

	oldEnabled, _ := config.GetAs[bool](config.NotificationEnabledKey, false)
	oldMethod, _ := config.GetAs[string](config.NotificationMethodKey, "none")
	oldTemplate, _ := config.GetAs[string](config.NotificationTemplateKey, "{{message}}")
	oldRoutes, _ := config.GetAs[map[string][]string](config.NotificationRoutesKey, map[string][]string{})
	oldMigrated, _ := config.GetAs[bool](config.NotificationRoutesMigratedKey, false)
	t.Cleanup(func() {
		_ = config.SetMany(map[string]any{
			config.NotificationEnabledKey:        oldEnabled,
			config.NotificationMethodKey:         oldMethod,
			config.NotificationTemplateKey:       oldTemplate,
			config.NotificationRoutesKey:         oldRoutes,
			config.NotificationRoutesMigratedKey: oldMigrated,
		})
	})

	require.NoError(t, messageSender.SaveSettings(map[string]any{
		config.NotificationEnabledKey:        true,
		config.NotificationMethodKey:         "none",
		config.NotificationTemplateKey:       "{{event}}: {{message}}",
		config.NotificationRoutesKey:         map[string][]string{messageSender.KindPlugin: {channelID}},
		config.NotificationRoutesMigratedKey: true,
	}))

	db := dbcore.GetDBInstance()
	require.NoError(t, db.Create(&models.Client{UUID: "ddns-node", Name: "Edge Node", Token: "tok-ddns"}).Error)
	t.Cleanup(func() { _ = db.Delete(&models.Client{}, "uuid = ?", "ddns-node").Error })

	pkgZip := writePluginZip(t, map[string]string{
		manifestFile: `{"name":"NotifyTest","short":"notify-test","version":"1","permissions":{"allowSystemRPC":true}}`,
		defaultEntry: `function load(){}`,
	})
	pkg, err := InstallOrStageZip(pkgZip, "upload", "", "", "test")
	require.NoError(t, err)
	require.NoError(t, DecidePackage(pkg.Short, pkg.Digest, "", "activate", "test", func(PackageReview) error { return nil }))
	t.Cleanup(func() { _ = SetEnabled(pkg.Short, false, false) })
	inst := global.instanceFor(pkg.Short)

	// admin:getSettings surfaces the active plugin route channel so plugins checking
	// notification_method do not report "未选择通知渠道" when using notification_routes.
	settingsAny, rpcErr := global.callPluginHost(context.Background(), inst, "admin:getSettings", nil)
	require.Nil(t, rpcErr)
	settings := settingsAny.(map[string]any)
	require.Equal(t, channelID, settings[config.NotificationMethodKey])

	// Komari DDNS exact notification shape.
	_, rpcErr = global.callPluginHost(context.Background(), inst, "admin:sendNotification", map[string]any{
		"event": map[string]any{
			"event":   "DDNS",
			"emoji":   "🌐",
			"message": "DDNS 更新：home.example.com → 203.0.113.10（节点 Edge Node）",
			"time":    time.Now().UTC().Format(time.RFC3339),
			"clients": []map[string]any{{"uuid": "ddns-node"}},
		},
	})
	require.Nil(t, rpcErr)

	// Komari GFW exact test notification shape (empty clients slice).
	_, rpcErr = global.callPluginHost(context.Background(), inst, "admin:sendNotification", map[string]any{
		"event": map[string]any{
			"event":   "被墙检测测试通知",
			"emoji":   "",
			"message": "被墙检测通知通道测试。",
			"time":    time.Now().UTC().Format(time.RFC3339),
			"clients": []any{},
		},
	})
	require.Nil(t, rpcErr)

	ch.mu.Lock()
	defer ch.mu.Unlock()
	require.Len(t, ch.received, 2)
	require.Equal(t, "DDNS", ch.received[0].Event.Event)
	require.Equal(t, messageSender.KindPlugin, ch.received[0].Event.Kind)
	require.Equal(t, "被墙检测测试通知", ch.received[1].Event.Event)
	require.Equal(t, messageSender.KindPlugin, ch.received[1].Event.Kind)
}
