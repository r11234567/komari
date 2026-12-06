package plugin

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func TestServePublicRouteNormalizesSingleTrailingSlash(t *testing.T) {
	withTempDataDir(t)
	Init(gin.New())
	zipPath := writePluginZip(t, map[string]string{
		"komari-plugin.json": `{"name":"Public Route","short":"pub-route","version":"1.0.0","permissions":{"allowRoutes":true}}`,
		"script.js": `
			const server = require("server");
			function load() {
				server.route("GET", "/api/plugin/pub-route/status", (req, res) => res.end("ok"));
			}
		`,
	})
	_, err := InstallZip(zipPath)
	require.NoError(t, err)
	require.NoError(t, SetEnabled("pub-route", true, true))

	dispatch := func(path string) (bool, *httptest.ResponseRecorder) {
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Params = gin.Params{{Key: "short", Value: "pub-route"}}
		c.Request = httptest.NewRequest(http.MethodGet, path, nil)
		handled := ServePublicRoute(c)
		return handled, rec
	}

	handled, rec := dispatch("/api/plugin/pub-route/status")
	require.True(t, handled)
	require.Equal(t, "ok", rec.Body.String())

	handled, rec = dispatch("/api/plugin/pub-route/status/")
	require.True(t, handled)
	require.Equal(t, "ok", rec.Body.String())

	handled, _ = dispatch("/api/plugin/pub-route/status//")
	require.False(t, handled)

	handled, _ = dispatch("/api/plugin/pub-route/")
	require.False(t, handled)
}
