package plugin

import (
	"encoding/json"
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
	"github.com/komari-monitor/komari/database/trafficledger"
	"github.com/komari-monitor/komari/pkg/rpc"
	"github.com/stretchr/testify/require"
)

func TestOriginalV1ForecastRespectsVisibleNodesAndExplicitRules(t *testing.T) {
	dir := os.Getenv("KOMARI_TEST_MARKET_DIR")
	if dir == "" {
		t.Skip("set KOMARI_TEST_MARKET_DIR to the audited market release fixtures")
	}
	withTempDataDir(t)
	engine := gin.New()
	engine.GET("/api/plugin/:short/*filepath", func(c *gin.Context) {
		if !ServeLegacyForecast(c, c.Param("short"), strings.TrimPrefix(c.Param("filepath"), "/"), false) {
			c.Status(http.StatusNotFound)
		}
	})
	engine.GET("/api/admin/plugin/:short/*filepath", func(c *gin.Context) {
		if c.GetHeader("X-Test-Admin") == "yes" {
			c.Set(principalContextKey, rpc.NewUserPrincipal("fixture-admin"))
		}
		if !ServeLegacyForecast(c, c.Param("short"), strings.TrimPrefix(c.Param("filepath"), "/"), true) {
			c.Status(http.StatusNotFound)
		}
	})
	Init(engine)
	db := dbcore.GetDBInstance()
	nodes := []models.Client{
		{UUID: "forecast-configured", Name: "Configured", Token: "forecast-configured-secret", TrafficLimit: 1024, TrafficLimitType: "max"},
		{UUID: "forecast-no-limit", Token: "forecast-no-limit-secret", TrafficLimitType: "max"},
		{UUID: "forecast-no-rule", Token: "forecast-no-rule-secret", TrafficLimit: 1024},
		{UUID: "forecast-no-sample", Token: "forecast-no-sample-secret", TrafficLimit: 1024, TrafficLimitType: "up"},
		{UUID: "forecast-hidden", Token: "forecast-hidden-secret", Hidden: true, TrafficLimit: 1024, TrafficLimitType: "up"},
	}
	require.NoError(t, db.Create(&nodes).Error)
	today := trafficledger.BeijingDay(time.Now())
	for _, node := range nodes {
		if node.UUID == "forecast-no-sample" {
			continue
		}
		require.NoError(t, db.Create(&models.TrafficDailyLedger{
			Client: node.UUID, Day: today.Format(time.DateOnly), UpBytes: 30, DownBytes: 10,
		}).Error)
	}
	t.Cleanup(func() {
		for _, node := range nodes {
			_ = db.Delete(&models.TrafficDailyLedger{}, "client = ?", node.UUID).Error
			_ = db.Delete(&models.Client{}, "uuid = ?", node.UUID).Error
		}
	})
	archive, err := InstallOrStageZip(filepath.Join(dir, legacyForecastShort+".zip"), "market fixture", legacyForecastShort, "26.1126.1", "test")
	require.NoError(t, err)
	require.NoError(t, DecidePackage(legacyForecastShort, archive.Digest, "", "activate", "test", func(PackageReview) error { return nil }))
	request := func(method, path string, admin bool) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, path, nil)
		if admin {
			request.Header.Set("X-Test-Admin", "yes")
		}
		recorder := httptest.NewRecorder()
		engine.ServeHTTP(recorder, request)
		return recorder
	}
	overview := request(http.MethodGet, legacyForecastOverview, false)
	require.Equal(t, http.StatusOK, overview.Code, overview.Body.String())
	var results struct {
		OK    bool
		Nodes []struct {
			UUID       string `json:"node_id"`
			HasQuota   bool   `json:"has_quota"`
			Rule       string `json:"traffic_limit_type"`
			Status     string `json:"status"`
			Cumulative struct {
				Billable int64 `json:"billable_bytes"`
			}
		}
	}
	require.NoError(t, json.Unmarshal(overview.Body.Bytes(), &results))
	require.True(t, results.OK)
	require.Len(t, results.Nodes, 4)
	require.Equal(t, "forecast-configured", results.Nodes[0].UUID)
	require.True(t, results.Nodes[0].HasQuota)
	require.Equal(t, "max", results.Nodes[0].Rule)
	require.EqualValues(t, 30, results.Nodes[0].Cumulative.Billable)
	for _, node := range results.Nodes[1:3] {
		require.False(t, node.HasQuota)
		require.Empty(t, node.Rule)
		require.Zero(t, node.Cumulative.Billable)
	}
	require.Equal(t, "forecast-no-sample", results.Nodes[3].UUID)
	require.True(t, results.Nodes[3].HasQuota)
	require.Equal(t, "NO_DATA", results.Nodes[3].Status)
	require.NotContains(t, overview.Body.String(), "forecast-hidden")
	require.NotContains(t, overview.Body.String(), "-secret")
	require.Equal(t, http.StatusNotFound, request(http.MethodPost, legacyForecastOverview, false).Code)
	require.Equal(t, http.StatusNotFound, request(http.MethodPost, "/api/plugin/net-forecast/update-quota", true).Code)
	require.Equal(t, http.StatusNotFound, request(http.MethodGet, "/api/plugin/net-forecast/debug.json", false).Code)
	page := request(http.MethodGet, "/api/plugin/net-forecast/pages/public.html", false)
	require.Equal(t, http.StatusOK, page.Code)
	require.Contains(t, page.Body.String(), "forecast-configured")
	require.NotContains(t, page.Body.String(), "forecast-hidden")
	require.NotContains(t, page.Header().Get("Content-Security-Policy"), "allow-same-origin")
	const adminPage = "/api/admin/plugin/net-forecast/pages/admin.html"
	require.Equal(t, http.StatusForbidden, request(http.MethodGet, adminPage, false).Code)
	adminDocument := request(http.MethodGet, adminPage, true)
	require.Equal(t, http.StatusOK, adminDocument.Code)
	export := request(http.MethodGet, adminPage+"?format=json", true)
	require.Equal(t, http.StatusOK, export.Code)
	require.JSONEq(t, overview.Body.String(), export.Body.String())
	if output := os.Getenv("KOMARI_TEST_FORECAST_PAGES"); output != "" {
		require.NoError(t, os.WriteFile(filepath.Join(output, "public.html"), page.Body.Bytes(), 0600))
		require.NoError(t, os.WriteFile(filepath.Join(output, "admin.html"), adminDocument.Body.Bytes(), 0600))
	}
}
