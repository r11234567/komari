package cmd

import (
	"archive/zip"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/komari-monitor/komari/internal/plugin"
	"github.com/komari-monitor/komari/pkg/config"
	"github.com/stretchr/testify/require"
)

func init() {
	if len(os.Args) == 2 && os.Args[1] == plugin.WorkerProcessArg {
		if err := plugin.RunWorker(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		os.Exit(0)
	}
}

func TestProductionRouterServesPublicPluginReadsInCombinedMode(t *testing.T) {
	// Bootstrap owns the process-wide database and Shutdown closes it.
	if os.Getenv("KOMARI_TEST_PLUGIN_PUBLIC_ROUTE_CHILD") != "1" {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestProductionRouterServesPublicPluginReadsInCombinedMode$", "-test.v")
		cmd.Env = append(os.Environ(), "KOMARI_TEST_PLUGIN_PUBLIC_ROUTE_CHILD=1")
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, "%s", out)
		t.Logf("%s", out)
		return
	}
	if os.Getenv("KOMARI_TEST_PLUGIN_SANDBOX") == "1" {
		plugin.RequireWorker()
	}
	t.Chdir(t.TempDir())
	t.Setenv("KOMARI_PANEL_LISTEN", "")
	t.Setenv("KOMARI_PANEL_ORIGIN", "")
	t.Setenv("KOMARI_PUBLIC_ORIGIN", "")

	app := NewApp()
	require.NoError(t, app.Bootstrap())
	t.Cleanup(func() { require.NoError(t, app.Shutdown()) })
	require.NoError(t, app.InitStores())
	require.NoError(t, app.BuildRouter())
	require.Nil(t, app.panelEngine)

	path := filepath.Join(t.TempDir(), "plugin.zip")
	archive, err := os.Create(path)
	require.NoError(t, err)
	bundle := zip.NewWriter(archive)
	for name, content := range map[string]string{
		"komari-plugin.json": `{"name":"Route fixture","short":"route-fixture","version":"1.0.0","permissions":{"allowRoutes":true},"pages":[{"title":"Public","file":"pages/public.html","visibility":"public"},{"title":"Admin","file":"pages/admin.html","visibility":"admin"}]}`,
		"pages/public.html":  "<!doctype html><p>Public plugin page</p>",
		"pages/admin.html":   "<!doctype html><p>Admin plugin page</p>",
		"script.js": `
			const server = require("server");
			function load() {
				server.route("GET", "/api/plugin/route-fixture/v1/summary", (req, res) => {
					res.setHeader("Content-Type", "application/json");
					res.setHeader("Set-Cookie", "fixture=denied");
					res.setHeader("Content-Security-Policy", "script-src *");
					res.end(JSON.stringify({days: req.query.days}));
				});
				server.route("GET", "/api/plugin/route-fixture/v1/nodes/*action", (req, res) => res.end(req.params.action));
				server.route("GET", "/api/plugin/another-plugin/v1/summary", (req, res) => res.end("wrong namespace"));
				server.route("POST", "/api/plugin/route-fixture/v1/action", (req, res) => res.end("private action"));
			}
		`,
	} {
		entry, err := bundle.Create(name)
		require.NoError(t, err)
		_, err = entry.Write([]byte(content))
		require.NoError(t, err)
	}
	require.NoError(t, bundle.Close())
	require.NoError(t, archive.Close())
	_, err = plugin.InstallZip(path)
	require.NoError(t, err)
	require.NoError(t, plugin.SetEnabled("route-fixture", true, true))

	request := func(method, suffix string) *httptest.ResponseRecorder {
		t.Helper()
		response := httptest.NewRecorder()
		app.engine.ServeHTTP(response, httptest.NewRequest(method, "/api/plugin/route-fixture/"+suffix, nil))
		return response
	}
	summary := request(http.MethodGet, "v1/summary?days=7")
	require.Equal(t, http.StatusOK, summary.Code)
	require.JSONEq(t, `{"days":"7"}`, summary.Body.String())
	require.Equal(t, "application/json", summary.Header().Get("Content-Type"))
	require.Equal(t, "no-store", summary.Header().Get("Cache-Control"))
	require.Contains(t, summary.Header().Get("Content-Security-Policy"), "sandbox")
	require.Empty(t, summary.Header().Get("Set-Cookie"))

	wildcard := request(http.MethodGet, "v1/nodes/test/history")
	require.Equal(t, http.StatusOK, wildcard.Code)
	require.Equal(t, "/test/history", wildcard.Body.String())

	page := request(http.MethodGet, "pages/public.html")
	require.Equal(t, http.StatusOK, page.Code)
	require.Contains(t, page.Body.String(), "Public plugin page")
	require.Contains(t, page.Header().Get("Content-Security-Policy"), "sandbox")
	require.Equal(t, http.StatusNotFound, request(http.MethodGet, "pages/admin.html").Code)
	require.Equal(t, http.StatusNotFound, request(http.MethodPost, "v1/action").Code)
	foreign := httptest.NewRecorder()
	app.engine.ServeHTTP(foreign, httptest.NewRequest(http.MethodGet, "/api/plugin/another-plugin/v1/summary", nil))
	require.Equal(t, http.StatusNotFound, foreign.Code)

	require.NoError(t, config.Set(config.PrivateSiteKey, true))
	require.Equal(t, http.StatusUnauthorized, request(http.MethodGet, "v1/summary").Code)
	require.NoError(t, config.Set(config.PrivateSiteKey, false))
	require.NoError(t, plugin.SetEnabled("route-fixture", false, false))
	require.Equal(t, http.StatusNotFound, request(http.MethodGet, "v1/summary").Code)

	t.Run("original market packages", func(t *testing.T) {
		marketDir := os.Getenv("KOMARI_TEST_MARKET_DIR")
		if marketDir == "" {
			t.Skip("set KOMARI_TEST_MARKET_DIR to the audited market fixtures")
		}
		for _, fixture := range []struct {
			short string
			api   string
		}{
			{"availability-history", "v1/summary?days=7"},
			{"ipqa-alert-report", "v1/overview"},
			{"net-forecast", "overview"},
		} {
			t.Run(fixture.short, func(t *testing.T) {
				staged, err := plugin.InstallOrStageZip(filepath.Join(marketDir, fixture.short+".zip"), "market fixture", "", "", "test")
				require.NoError(t, err)
				require.NoError(t, plugin.DecidePackage(staged.Short, staged.Digest, "", "activate", "test", func(plugin.PackageReview) error { return nil }))
				t.Cleanup(func() { require.NoError(t, plugin.SetEnabled(fixture.short, false, false)) })

				get := func(path string) *httptest.ResponseRecorder {
					response := httptest.NewRecorder()
					app.engine.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/plugin/"+fixture.short+"/"+path, nil))
					return response
				}
				response := get(fixture.api)
				require.Equal(t, http.StatusOK, response.Code, response.Body.String())
				require.Contains(t, response.Header().Get("Content-Type"), "application/json")
				if fixture.short == "availability-history" {
					require.Equal(t, http.StatusForbidden, get("v1/health").Code)
				}
			})
		}
	})
}
