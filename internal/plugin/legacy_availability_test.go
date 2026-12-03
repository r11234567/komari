package plugin

import (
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
	agentstate "github.com/komari-monitor/komari/web/agent"
	"github.com/komari-monitor/komari/web/connection"
	"github.com/stretchr/testify/require"
)

func TestOriginalV1AvailabilityUsesAggregatePresenceAndFiltersGuests(t *testing.T) {
	dir := os.Getenv("KOMARI_TEST_MARKET_DIR")
	if dir == "" {
		t.Skip("set KOMARI_TEST_MARKET_DIR to the audited market release fixtures")
	}
	withTempDataDir(t)
	engine := gin.New()
	engine.GET("/api/plugin/:short/*filepath", func(c *gin.Context) {
		if c.GetHeader("X-Test-Admin") == "yes" {
			c.Set(principalContextKey, rpc.NewUserPrincipal("availability-admin"))
		}
		if !ServeLegacyAvailabilityRead(c) {
			c.Status(http.StatusNotFound)
		}
	})
	Init(engine)
	const visible, hidden = "availability-visible", "availability-hidden"
	database := dbcore.GetDBInstance()
	rows := []models.Client{
		{UUID: visible, Token: "availability-fixture-one", Name: "Available node"},
		{UUID: hidden, Token: "availability-fixture-two", Name: "Hidden node", Hidden: true},
	}
	require.NoError(t, database.Create(&rows).Error)
	t.Cleanup(func() {
		for _, row := range rows {
			agentstate.DeleteConnectedClients(row.UUID)
			_ = database.Delete(&models.Client{}, "uuid = ?", row.UUID).Error
		}
		_ = database.Delete(&models.PluginConfiguration{}, "short = ?", legacyAvailabilityShort).Error
	})

	agentstate.KeepAlivePresence(visible, 1, time.Minute)
	agentstate.KeepAlivePresence(hidden, 1, time.Minute)
	archive, err := InstallOrStageZip(filepath.Join(dir, legacyAvailabilityShort+".zip"), "market fixture", legacyAvailabilityShort, "0.1.6", "test")
	require.NoError(t, err)
	require.NoError(t, SaveConfiguration(legacyAvailabilityShort, map[string]any{"offline_grace_seconds": 30}))
	require.NoError(t, DecidePackage(legacyAvailabilityShort, archive.Digest, "", "activate", "test", func(PackageReview) error { return nil }))
	get := func(path string, admin bool) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodGet, legacyAvailabilityPath+path, nil)
		if admin {
			request.Header.Set("X-Test-Admin", "yes")
		}
		recorder := httptest.NewRecorder()
		engine.ServeHTTP(recorder, request)
		return recorder
	}
	summary := get("summary?uuids="+visible+","+hidden, false)
	require.Equal(t, http.StatusOK, summary.Code, summary.Body.String())
	require.Contains(t, summary.Body.String(), `"uuid":"`+visible+`","currentState":"online"`)
	require.NotContains(t, summary.Body.String(), hidden)
	require.Contains(t, get("summary?uuids="+hidden, false).Body.String(), `"nodes":[]`)
	require.Equal(t, http.StatusForbidden, get("events", false).Code)
	require.Contains(t, get("events?uuid="+hidden, true).Body.String(), hidden)

	// A legacy connection overlaps with Connect presence and is superseded.
	oldSocket, newSocket := &connection.SafeConn{ID: 11}, &connection.SafeConn{ID: 12}
	agentstate.SetConnectedClients(visible, oldSocket)
	agentstate.SetConnectedClients(visible, newSocket)
	agentstate.DeleteClientConditionally(visible, oldSocket)
	agentstate.SetPresence(visible, 1, false)
	agentstate.DeleteClientConditionally(visible, newSocket)
	agentstate.KeepAlivePresence(visible, 2, time.Minute)
	require.Contains(t, get("events?uuid="+visible, true).Body.String(), `"count":1`)
	agentstate.SetPresence(visible, 2, false)
	require.Contains(t, get("summary?uuids="+visible, false).Body.String(), `"currentState":"online"`)
	require.Eventually(t, func() bool {
		return strings.Contains(get("summary?uuids="+visible, false).Body.String(), `"currentState":"offline"`)
	}, 34*time.Second, 250*time.Millisecond)
	events := get("events?uuid="+visible, true)
	require.Contains(t, events.Body.String(), `"count":2`)
	require.Contains(t, get("summary?uuids="+visible, false).Body.String(), `"outageCount":1`)

	require.NoError(t, SetEnabled(legacyAvailabilityShort, false, false))
	require.Equal(t, http.StatusNotFound, get("summary", false).Code)
	time.Sleep(20 * time.Millisecond)
	require.NoError(t, SetEnabled(legacyAvailabilityShort, true, false))
	require.Contains(t, get("events", true).Body.String(), `"type":"observer_gap"`)
	require.Contains(t, get("summary?uuids="+visible, false).Body.String(), `"currentState":"unknown"`)
}
