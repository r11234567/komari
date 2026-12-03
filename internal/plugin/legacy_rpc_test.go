package plugin

import (
	"context"
	"fmt"
	"image/jpeg"
	"io"
	"mime/multipart"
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
	"github.com/komari-monitor/komari/pkg/rpc"
	"github.com/komari-monitor/komari/web/api"
	"github.com/stretchr/testify/require"
)

func TestOriginalV1APIProjectsVisibleNodesAndExplicitTrafficRules(t *testing.T) {
	directory := os.Getenv("KOMARI_TEST_MARKET_DIR")
	if directory == "" {
		t.Skip("set KOMARI_TEST_MARKET_DIR to the audited market release fixtures")
	}
	withTempDataDir(t)
	engine := gin.New()
	engine.Use(api.APIAuthenticationMiddleware(OwnsLegacyOpenAPIRoute))
	engine.Use(api.IdentityMiddleware())
	MountLegacyOpenAPIRoutes(engine)
	Init(gin.New())
	db := dbcore.GetDBInstance()
	nodes := []models.Client{
		{UUID: "legacy-api-unset", Token: "fixture-no-quota-token", Name: "Unconfigured fixture", TrafficLimitType: "max"},
		{UUID: "legacy-api-configured", Token: "fixture-quota-token", Name: "Configured fixture", TrafficLimit: 1024, TrafficLimitType: "sum"},
		{UUID: "legacy-api-hidden", Token: "fixture-hidden-token", Name: "Hidden fixture", Hidden: true},
	}
	require.NoError(t, db.Create(&nodes).Error)
	t.Cleanup(func() {
		for _, node := range nodes {
			_ = db.Delete(&models.Client{}, "uuid = ?", node.UUID).Error
		}
	})
	require.NoError(t, rpc.Register("common:getNodesLatestStatus", func(ctx context.Context, _ *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
		meta := rpc.MetaFromContext(ctx)
		if meta == nil || meta.Principal == nil || meta.Principal.Type != rpc.PrincipalAnonymous {
			return nil, rpc.MakeError(rpc.PermissionDenied, "unexpected plugin identity", nil)
		}
		return map[string]any{}, nil
	}))
	t.Cleanup(func() { rpc.Unregister("common:getNodesLatestStatus") })
	staged, err := InstallOrStageZip(filepath.Join(directory, "api.zip"), "market fixture", "api", "1.0.3", "test")
	require.NoError(t, err)
	require.NoError(t, SaveConfiguration("api", map[string]any{"tokens": "fixture-open-api-key"}))
	t.Cleanup(func() { _ = db.Delete(&models.PluginConfiguration{}, "short = ?", "api").Error })
	require.NoError(t, DecidePackage("api", staged.Digest, "", "activate", "test", func(PackageReview) error { return nil }))
	inst := global.instanceFor("api")
	require.NotNil(t, inst)
	require.NotNil(t, inst.legacy)
	adapter, err := legacyCompatibility.match(models.Plugin{Short: "api"}, staged.Digest, receiptDigest("api"), []byte("modified entry"))
	require.NoError(t, err)
	require.Nil(t, adapter)

	response := httptest.NewRecorder()
	engine.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/nodes", nil))
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	require.Contains(t, response.Body.String(), `"traffic_limit_type":""`)
	require.Contains(t, response.Body.String(), `"traffic_limit_type":"sum"`)
	require.NotContains(t, response.Body.String(), `"traffic_limit_type":"max"`)
	require.NotContains(t, response.Body.String(), "legacy-api-hidden")
	require.NotContains(t, response.Body.String(), "fixture-quota-token")
	require.NotContains(t, response.Body.String(), `"agent_version"`)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/nodes", nil)
	request.Header.Set("Authorization", "Bearer fixture-open-api-key")
	response = httptest.NewRecorder()
	engine.ServeHTTP(response, request)
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	require.Contains(t, response.Body.String(), `"agent_version"`)

	_, denied := global.callPluginHost(context.Background(), inst, "admin:exec", map[string]any{})
	require.NotNil(t, denied)
	_, denied = global.callPluginHost(context.Background(), inst, "admin:sendNotification", map[string]any{"event": "Login"})
	require.NotNil(t, denied)
	require.NoError(t, SetEnabled("api", false, false))
	response = httptest.NewRecorder()
	engine.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/nodes", nil))
	require.Equal(t, http.StatusNotFound, response.Code)
}

func TestOriginalV1RestrictedPackagesAreRejectedAtAdmission(t *testing.T) {
	dir := os.Getenv("KOMARI_TEST_MARKET_DIR")
	if dir == "" {
		t.Skip("set KOMARI_TEST_MARKET_DIR to the audited market release fixtures")
	}
	withTempDataDir(t)
	Init(gin.New())
	for _, name := range []string{
		"admin-path", "cloudflare-tunnel", "github-proxy", "komari-gfw", "komari-otp-login",
		"komari-passkey", "onebox-bridge", "tailscale-status", "fix-1-5-0-theme-404",
	} {
		t.Run(name, func(t *testing.T) {
			archive := filepath.Join(dir, name+".zip")
			_, err := os.Stat(archive)
			require.NoError(t, err)
			for _, source := range []struct{ label, expected string }{{"market fixture", name}, {"upload", ""}} {
				result, err := InstallOrStageZip(archive, source.label, source.expected, "", "test")
				switch name {
				case "komari-passkey":
					require.ErrorContains(t, err, "retired")
				case "fix-1-5-0-theme-404":
					require.ErrorContains(t, err, "historical theme patch")
				default:
					require.ErrorContains(t, err, "protected host or control-plane")
				}
				if result.Digest != "" {
					require.Error(t, DecidePackage(name, result.Digest, "", "activate", "test", func(PackageReview) error { return nil }))
				}
				require.Nil(t, global.instanceFor(name))
			}
		})
	}
}

func TestOriginalV1MJPEGStreamsFromTheReservedRoute(t *testing.T) {
	dir := os.Getenv("KOMARI_TEST_MARKET_DIR")
	if dir == "" {
		t.Skip("set KOMARI_TEST_MARKET_DIR to the audited market release fixtures")
	}
	withTempDataDir(t)
	engine := gin.New()
	engine.GET(legacyMJPEGPath, func(c *gin.Context) {
		if !ServeLegacyMJPEG(c) {
			c.Status(http.StatusNotFound)
		}
	})
	Init(engine)
	for method, value := range map[string]any{
		"common:getPublicInfo":        map[string]any{"sitename": "测试站点", "private_site": false},
		"common:getNodes":             map[string]any{"test-node": map[string]any{"name": "测试节点"}},
		"common:getNodesLatestStatus": map[string]any{"test-node": map[string]any{"online": true}},
	} {
		require.NoError(t, rpc.Register(method, func(ctx context.Context, _ *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
			meta := rpc.MetaFromContext(ctx)
			if meta == nil || meta.Principal == nil || meta.Principal.Type != rpc.PrincipalAnonymous {
				return nil, rpc.MakeError(rpc.PermissionDenied, "unexpected plugin identity", nil)
			}
			return value, nil
		}))
		t.Cleanup(func() { rpc.Unregister(method) })
	}
	staged, err := InstallOrStageZip(filepath.Join(dir, "mjpeg.zip"), "market fixture", "mjpeg", "1.1.0", "test")
	require.NoError(t, err)
	require.NoError(t, DecidePackage("mjpeg", staged.Digest, "", "activate", "test", func(PackageReview) error { return nil }))
	require.NotNil(t, global.instanceFor("mjpeg").legacy)
	server := httptest.NewServer(engine)
	t.Cleanup(server.Close)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+legacyMJPEGPath+"?lang=zh&tz_offset=480", nil)
	require.NoError(t, err)
	response, err := server.Client().Do(request)
	require.NoError(t, err)
	defer response.Body.Close()
	require.Equal(t, http.StatusOK, response.StatusCode)
	require.Equal(t, "multipart/x-mixed-replace; boundary=frame", response.Header.Get("Content-Type"))
	part, err := multipart.NewReader(response.Body, "frame").NextPart()
	require.NoError(t, err)
	require.Equal(t, "image/jpeg", part.Header.Get("Content-Type"))
	var length int
	_, err = fmt.Sscan(part.Header.Get("Content-Length"), &length)
	require.NoError(t, err)
	require.Positive(t, length)
	require.LessOrEqual(t, length, 2<<20)
	image, err := jpeg.Decode(io.LimitReader(part, int64(length)))
	require.NoError(t, err)
	require.Equal(t, 1280, image.Bounds().Dx(), "must render the board, width 800 is the plugin's error frame")
	cancel()
	require.Eventually(t, func() bool {
		return strings.Contains(GetLogs("mjpeg"), "stream closed")
	}, 8*time.Second, 50*time.Millisecond)
}

func TestLegacyLoadRuleMigrationQueriesOnlyVisibleRules(t *testing.T) {
	db := dbcore.GetDBInstance()
	visible := models.Client{UUID: "legacy-load-visible", Token: "legacy-load-public-fixture"}
	hidden := models.Client{UUID: "legacy-load-hidden", Token: "legacy-load-hidden-fixture", Hidden: true}
	require.NoError(t, db.Create(&visible).Error)
	require.NoError(t, db.Create(&hidden).Error)
	t.Cleanup(func() { _ = db.Delete(&models.Client{}, "uuid IN ?", []string{visible.UUID, hidden.UUID}).Error })
	rows := []models.LoadNotification{
		{Name: "shareable", Clients: models.StringArray{visible.UUID, hidden.UUID}},
		{Name: "hidden-only", Clients: models.StringArray{hidden.UUID}},
	}
	require.NoError(t, db.Create(&rows).Error)
	t.Cleanup(func() { _ = db.Delete(&rows).Error })
	params := map[string]any{
		"database": "main",
		"sql":      "SELECT id, name, clients, metric, threshold, ratio, interval, last_notified\n FROM load_notifications ORDER BY id ASC",
		"limit":    10_000,
	}
	policy := legacyTestAdapter(t, "load-notification")
	inst := &Instance{info: models.Plugin{Short: "load-notification", Permissions: models.PluginPermissions{AllowSystemRPC: true}}}
	handled, result, rpcErr := policy.rpc.call(context.Background(), inst, "admin:dbQuery", params)
	require.True(t, handled)
	require.Nil(t, rpcErr)
	data := result.(map[string]any)["rows"].([][]any)
	require.Len(t, data, 1)
	require.Equal(t, "shareable", data[0][1])
	require.Equal(t, []string{visible.UUID}, data[0][2])
	params["sql"] = "SELECT token FROM clients"
	_, _, rpcErr = policy.rpc.call(context.Background(), inst, "admin:dbQuery", params)
	require.NotNil(t, rpcErr)
	require.Equal(t, rpc.PermissionDenied, rpcErr.Code)
}
