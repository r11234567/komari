package admin

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/internal/plugin"
	"github.com/komari-monitor/komari/pkg/rpc"
	"github.com/stretchr/testify/require"
)

func TestAdminServePluginFileEnforcesManifestSandboxAndEnableState(t *testing.T) {
	gin.SetMode(gin.TestMode)
	require.NoError(t, plugin.CloseAll())
	oldDir, oldStorage := plugin.DataDir, plugin.StorageDir
	plugin.DataDir = t.TempDir()
	plugin.StorageDir = t.TempDir()
	t.Cleanup(func() {
		_ = plugin.CloseAll()
		plugin.DataDir = oldDir
		plugin.StorageDir = oldStorage
	})

	zipPath := filepath.Join(t.TempDir(), "adm.zip")
	f, err := os.Create(zipPath)
	require.NoError(t, err)
	zw := zip.NewWriter(f)
	for name, body := range map[string]string{
		"komari-plugin.json": `{"name":"AdminPage","short":"adm-page","version":"1.0.0","pages":[{"file":"pages/admin.html","title":"Admin","visibility":"admin"}]}`,
		"script.js":          `function load(){}`,
		"pages/admin.html":   `<html><body>admin</body></html>`,
		"pages/admin.js":     `console.log("ok")`,
		"secret.env":         `SECRET=1`,
		".hidden":            `hidden`,
	} {
		entry, err := zw.Create(name)
		require.NoError(t, err)
		_, err = entry.Write([]byte(body))
		require.NoError(t, err)
	}
	require.NoError(t, zw.Close())
	require.NoError(t, f.Close())

	plugin.Init(gin.New())
	_, err = plugin.InstallZip(zipPath)
	require.NoError(t, err)

	r := gin.New()
	r.GET("/api/admin/plugin/:short/*filepath", ServePluginFile)

	// Disabled plugin must not serve static iframe pages.
	recDisabled := httptest.NewRecorder()
	r.ServeHTTP(recDisabled, httptest.NewRequest(http.MethodGet, "/api/admin/plugin/adm-page/pages/admin.html", nil))
	require.Equal(t, http.StatusNotFound, recDisabled.Code)

	require.NoError(t, plugin.SetEnabled("adm-page", true, true))

	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/admin/plugin/adm-page/pages/admin.html", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	require.Equal(t, "nosniff", rec.Header().Get("X-Content-Type-Options"))
	require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	csp := rec.Header().Get("Content-Security-Policy")
	require.Contains(t, csp, "sandbox")
	require.Contains(t, csp, "frame-ancestors 'self'")
	require.NotContains(t, csp, "allow-same-origin")

	// Sibling asset in the declared page directory is allowed.
	recAsset := httptest.NewRecorder()
	r.ServeHTTP(recAsset, httptest.NewRequest(http.MethodGet, "/api/admin/plugin/adm-page/pages/admin.js", nil))
	require.Equal(t, http.StatusOK, recAsset.Code)

	// Undeclared files, entrypoint, manifest, hidden files, and blocked extensions return 404.
	for _, blocked := range []string{"/script.js", "/komari-plugin.json", "/secret.env", "/.hidden"} {
		bRec := httptest.NewRecorder()
		r.ServeHTTP(bRec, httptest.NewRequest(http.MethodGet, "/api/admin/plugin/adm-page"+blocked, nil))
		require.Equalf(t, http.StatusNotFound, bRec.Code, "expected 404 for %s, got %d (%s)", blocked, bRec.Code, strings.TrimSpace(bRec.Body.String()))
	}
}

func TestOriginalV1HTTPAdminPages(t *testing.T) {
	directory := os.Getenv("KOMARI_TEST_MARKET_DIR")
	if directory == "" {
		t.Skip("set KOMARI_TEST_MARKET_DIR to the audited market release fixtures")
	}
	require.NoError(t, plugin.CloseAll())
	oldDir, oldStorage := plugin.DataDir, plugin.StorageDir
	plugin.DataDir, plugin.StorageDir = t.TempDir(), t.TempDir()
	t.Cleanup(func() {
		_ = plugin.CloseAll()
		plugin.DataDir, plugin.StorageDir = oldDir, oldStorage
	})
	engine := gin.New()
	engine.Use(func(c *gin.Context) {
		if c.GetHeader("X-Test-Admin") == "yes" {
			c.Set("principal", rpc.NewUserPrincipal("synthetic-admin"))
		}
	})
	engine.GET("/api/admin/plugin/:short/*filepath", ServePluginFile)
	engine.POST("/api/admin/plugin-page/bridge", CallPluginPageBridge)
	plugin.Init(engine)

	database := dbcore.GetDBInstance()
	nodes := []models.Client{
		{UUID: "ddns-visible", Token: "ddns-visible-fixture", Name: "DNS source", IPv4: "1.1.1.1"},
		{UUID: "ddns-hidden", Token: "ddns-hidden-fixture", Hidden: true, Name: "Hidden DNS source", IPv4: "1.0.0.1"},
	}
	require.NoError(t, database.Create(&nodes).Error)
	t.Cleanup(func() {
		for _, node := range nodes {
			_ = database.Delete(&models.Client{}, "uuid = ?", node.UUID).Error
		}
	})

	const origin = "http://example.com"
	sessionPattern := regexp.MustCompile(`data-generation="([0-9]+)" data-session="([A-Z2-7]+)"`)
	t.Setenv("KOMARI_SECRET_KEY", "synthetic-scoped-dns-configuration-test")
	for _, fixture := range []struct{ short, version, file string }{
		{"domain-watch", "1.0.2", "admin.html"}, {"cf-ddns", "0.3.0", "admin.html"}, {"cloudflare-ddns", "1.0.1", "web/index.html"},
		{"komari-daily-weekly-reports", "0.1.0", "reports.html"},
	} {
		t.Run(fixture.short, func(t *testing.T) {
			staged, err := plugin.InstallOrStageZip(filepath.Join(directory, fixture.short+".zip"), "market fixture", fixture.short, fixture.version, "test")
			require.NoError(t, err)
			require.NoError(t, plugin.DecidePackage(fixture.short, staged.Digest, "", "activate", "test", func(plugin.PackageReview) error { return nil }))
			pageRequest := httptest.NewRequest(http.MethodGet, origin+"/api/admin/plugin/"+fixture.short+"/"+fixture.file, nil)
			pageRequest.Header.Set("X-Test-Admin", "yes")
			page := httptest.NewRecorder()
			engine.ServeHTTP(page, pageRequest)
			require.Equal(t, http.StatusOK, page.Code)
			require.Contains(t, page.Header().Get("Content-Security-Policy"), "connect-src 'none'")
			session := sessionPattern.FindStringSubmatch(page.Body.String())
			require.Len(t, session, 3)
			call := func(method, target, body, requestOrigin, token string, signedIn bool) *httptest.ResponseRecorder {
				encoded, err := json.Marshal(map[string]any{
					"short": fixture.short, "file": fixture.file, "generation": session[1], "token": token,
					"http": map[string]string{"method": method, "target": target, "body": body},
				})
				require.NoError(t, err)
				request := httptest.NewRequest(http.MethodPost, origin+"/api/admin/plugin-page/bridge", bytes.NewReader(encoded))
				request.Header.Set("Content-Type", "application/json")
				request.Header.Set("Origin", requestOrigin)
				if signedIn {
					request.Header.Set("X-Test-Admin", "yes")
				}
				response := httptest.NewRecorder()
				engine.ServeHTTP(response, request)
				return response
			}
			request := func(method, target, body string) *httptest.ResponseRecorder {
				return call(method, target, body, origin, session[2], true)
			}
			allowed := "/api/plugin/whois?domain=not_a_domain"
			switch fixture.short {
			case "komari-daily-weekly-reports":
				const base = "/api/plugins/komari-daily-weekly-reports"
				allowed = base + "/status"
				require.Contains(t, page.Body.String(), `id="sendToday"`)
				status := request(http.MethodGet, allowed, "")
				require.Equal(t, http.StatusOK, status.Code, status.Body.String())
				job := request(http.MethodPost, base+"/action", `{"action":"preview","kind":"daily","date":"2026-10-25"}`)
				require.Equal(t, http.StatusOK, job.Code, job.Body.String())
				require.Contains(t, job.Body.String(), `"id":`)
				require.Equal(t, http.StatusForbidden, request(http.MethodGet, base+"/export", "").Code)
			case "domain-watch":
				response := request(http.MethodGet, allowed, "")
				require.Equal(t, http.StatusBadRequest, response.Code, response.Body.String())
				require.Contains(t, response.Body.String(), `"code":"invalid_domain"`)
				injected := plugin.InjectPublicThemeHTML(httptest.NewRequest(http.MethodGet, "/", nil), []byte("<html><body></body></html>"))
				require.NotContains(t, string(injected), "test-notify")
			case "cf-ddns":
				allowed = "/cf-ddns/nodes"
				response := request(http.MethodGet, allowed, "")
				require.Equal(t, http.StatusOK, response.Code, response.Body.String())
				require.Contains(t, response.Body.String(), `"uuid":"ddns-visible"`)
				require.NotContains(t, response.Body.String(), "ddns-hidden")
				require.NotContains(t, response.Body.String(), "1.1.1.1")
				require.Equal(t, http.StatusBadRequest, request(http.MethodPut, "/cf-ddns/records", "{}").Code)
				require.Equal(t, http.StatusOK, request(http.MethodPut, "/cf-ddns/records", "[]").Code)
				require.JSONEq(t, "[]", request(http.MethodGet, "/cf-ddns/records", "").Body.String())
				require.Equal(t, http.StatusOK, request(http.MethodGet, "/cf-ddns/logs?limit=1", "").Code)
				require.Equal(t, http.StatusOK, request(http.MethodDelete, "/cf-ddns/logs", "").Code)
				require.Equal(t, http.StatusOK, request(http.MethodPost, "/cf-ddns/sync", "").Code)
			case "cloudflare-ddns":
				const base = "/api/plugins/cloudflare-ddns"
				const zone = "0123456789abcdef0123456789abcdef"
				const token = "synthetic-cloudflare-zone-token"
				allowed = base + "/state"
				require.Contains(t, page.Body.String(), "Cloudflare Zone ID")
				require.NotContains(t, page.Body.String(), "Global API Key")
				asset := httptest.NewRecorder()
				engine.ServeHTTP(asset, httptest.NewRequest(http.MethodGet, origin+"/api/admin/plugin/cloudflare-ddns/web/app.js", nil))
				require.Equal(t, http.StatusOK, asset.Code)
				require.NotContains(t, asset.Body.String(), "X-Komari-DDNS-CSRF")
				clients := request(http.MethodGet, base+"/clients", "")
				require.Equal(t, http.StatusOK, clients.Code, clients.Body.String())
				require.Contains(t, clients.Body.String(), "ddns-visible")
				require.NotContains(t, clients.Body.String(), "ddns-hidden")
				old := request(http.MethodPost, base+"/config", `{"email":"old@example.com","key":"`+token+`","rules":[]}`)
				require.Equal(t, http.StatusBadRequest, old.Code, old.Body.String())
				saved := request(http.MethodPost, base+"/config", `{"email":"`+zone+`","key":"`+token+`","rules":[]}`)
				require.Equal(t, http.StatusOK, saved.Code, saved.Body.String())
				require.Contains(t, saved.Body.String(), `"hasKey":true`)
				require.NotContains(t, saved.Body.String(), token)
				sealed, err := os.ReadFile(filepath.Join(plugin.StorageDir, fixture.short, "scoped-config.sealed"))
				require.NoError(t, err)
				require.NotContains(t, string(sealed), token)
				require.NoFileExists(t, filepath.Join(plugin.StorageDir, fixture.short, "config.json"))
			}
			require.Equal(t, http.StatusUnauthorized, call(http.MethodGet, allowed, "", origin, session[2], false).Code)
			require.Equal(t, http.StatusForbidden, call(http.MethodGet, allowed, "", "null", session[2], true).Code)
			require.Equal(t, http.StatusForbidden, call(http.MethodGet, allowed, "", origin, "wrong", true).Code)
			require.Equal(t, http.StatusForbidden, request(http.MethodPatch, allowed, "").Code)
			require.Equal(t, http.StatusForbidden, request(http.MethodGet, "/api/admin/settings", "").Code)
			require.Equal(t, http.StatusBadRequest, request(http.MethodGet, "//example.com"+allowed, "").Code)
			direct := httptest.NewRecorder()
			engine.ServeHTTP(direct, httptest.NewRequest(http.MethodGet, origin+allowed, nil))
			require.Equal(t, http.StatusNotFound, direct.Code)
			require.NoError(t, plugin.Reload(fixture.short))
			require.Equal(t, http.StatusForbidden, request(http.MethodGet, allowed, "").Code)
			if fixture.short == "cloudflare-ddns" {
				page = httptest.NewRecorder()
				engine.ServeHTTP(page, pageRequest)
				session = sessionPattern.FindStringSubmatch(page.Body.String())
				require.Len(t, session, 3)
				state := request(http.MethodGet, allowed, "")
				require.Equal(t, http.StatusOK, state.Code, state.Body.String())
				require.Contains(t, state.Body.String(), `"hasKey":true`)
				require.Contains(t, state.Body.String(), "0123456789abcdef0123456789abcdef")
				require.NotContains(t, state.Body.String(), "synthetic-cloudflare-zone-token")
			}
		})
	}
	if script := os.Getenv("KOMARI_TEST_V1_BROWSER"); script != "" {
		t.Run("browser", func(t *testing.T) {
			for method, data := range map[string]any{
				"common:getNodes":              map[string]any{"ddns-visible": map[string]string{"uuid": "ddns-visible", "name": "DNS source"}},
				"public:listMetricDefinitions": []map[string]string{{"name": "cpu.usage", "type": "gauge", "unit": "%"}},
				"public:queryMetrics":          map[string]any{"series": []any{}},
			} {
				require.NoError(t, rpc.Register(method, func(context.Context, *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) { return data, nil }))
				rpc.Allow(method, rpc.RoleGuest)
				t.Cleanup(func() { rpc.Unregister(method) })
			}
			for _, pkg := range []struct{ short, version string }{{"load-notification", "0.2.1"},
				{"komari-traffic-pool", "1.0.0"}, {"unlock-test", "26.1024.1"}} {
				staged, err := plugin.InstallOrStageZip(filepath.Join(directory, pkg.short+".zip"), "market fixture", pkg.short, pkg.version, "test")
				require.NoError(t, err)
				if pkg.short == "unlock-test" {
					require.NoError(t, plugin.SaveConfiguration(pkg.short, map[string]any{"auto_probe_on_save": false}))
				}
				require.NoError(t, plugin.DecidePackage(pkg.short, staged.Digest, "", "activate", "test", func(plugin.PackageReview) error { return nil }))
				if pkg.short == "unlock-test" {
					require.NoError(t, plugin.SetPluginJobTargets(pkg.short, staged.Digest, []string{"ddns-visible"}, 0, func() error { return nil }))
					t.Cleanup(func() { _ = database.Delete(&models.PluginConfiguration{}, "short = ?", pkg.short).Error })
				}
			}
			server := httptest.NewServer(engine)
			t.Cleanup(server.Close)
			ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
			defer cancel()
			output, err := exec.CommandContext(ctx, "node", script, server.URL).CombinedOutput()
			t.Log(string(output))
			require.NoError(t, err)
		})
	}
}

func TestOriginalV1AdminPagesUseOnlyTheirApprovedBridgeMethods(t *testing.T) {
	directory := os.Getenv("KOMARI_TEST_MARKET_DIR")
	if directory == "" {
		t.Skip("set KOMARI_TEST_MARKET_DIR to the audited market release fixtures")
	}
	require.NoError(t, plugin.CloseAll())
	oldDir, oldStorage := plugin.DataDir, plugin.StorageDir
	plugin.DataDir, plugin.StorageDir = t.TempDir(), t.TempDir()
	t.Cleanup(func() {
		_ = plugin.CloseAll()
		plugin.DataDir, plugin.StorageDir = oldDir, oldStorage
	})
	plugin.Init(gin.New())
	engine := gin.New()
	engine.Use(func(c *gin.Context) {
		if c.GetHeader("X-Test-Admin") == "yes" {
			c.Set("principal", rpc.NewUserPrincipal("synthetic-admin"))
		}
	})
	engine.GET("/api/admin/plugin/:short/*filepath", ServePluginFile)
	engine.POST("/api/admin/plugin-page/bridge", CallPluginPageBridge)
	const host = "http://example.com"
	session := regexp.MustCompile(`data-generation="([0-9]+)" data-session="([A-Z2-7]+)"`)
	for _, pkg := range []struct{ short, version string }{
		{"load-notification", "0.2.1"}, {"komari-traffic-pool", "1.0.0"},
	} {
		t.Run(pkg.short, func(t *testing.T) {
			staged, err := plugin.InstallOrStageZip(filepath.Join(directory, pkg.short+".zip"), "market fixture", pkg.short, pkg.version, "test")
			require.NoError(t, err)
			require.NoError(t, plugin.DecidePackage(pkg.short, staged.Digest, "", "activate", "test", func(plugin.PackageReview) error { return nil }))
			pageRequest := httptest.NewRequest(http.MethodGet, host+"/api/admin/plugin/"+pkg.short+"/admin.html", nil)
			pageRequest.Header.Set("X-Test-Admin", "yes")
			page := httptest.NewRecorder()
			engine.ServeHTTP(page, pageRequest)
			require.Equal(t, http.StatusOK, page.Code)
			require.NotContains(t, page.Header().Get("Content-Security-Policy"), "allow-same-origin")
			matches := session.FindStringSubmatch(page.Body.String())
			require.Len(t, matches, 3)
			call := func(admin bool, origin, file, token, method string) (int, *rpc.JsonRpcError) {
				body, err := json.Marshal(map[string]any{
					"short": pkg.short, "file": file, "generation": matches[1], "token": token,
					"request": rpc.NewRequest(42, method, nil),
				})
				require.NoError(t, err)
				request := httptest.NewRequest(http.MethodPost, host+"/api/admin/plugin-page/bridge", bytes.NewReader(body))
				request.Header.Set("Origin", origin)
				request.Header.Set("Content-Type", "application/json")
				if admin {
					request.Header.Set("X-Test-Admin", "yes")
				}
				result := httptest.NewRecorder()
				engine.ServeHTTP(result, request)
				if result.Code != http.StatusOK {
					return result.Code, nil
				}
				var response rpc.JsonRpcResponse
				require.NoError(t, json.Unmarshal(result.Body.Bytes(), &response))
				require.Equal(t, float64(42), response.ID)
				return result.Code, response.Error
			}
			const file = "admin.html"
			getState := "plugin:" + pkg.short + ":getState"
			status, failure := call(true, host, file, matches[2], getState)
			require.Equal(t, http.StatusOK, status)
			require.Nil(t, failure)
			status, _ = call(false, host, file, matches[2], getState)
			require.Equal(t, http.StatusUnauthorized, status)
			status, _ = call(true, "null", file, matches[2], getState)
			require.Equal(t, http.StatusForbidden, status)
			_, failure = call(true, host, file, "bad-token", getState)
			require.Equal(t, rpc.PermissionDenied, failure.Code)
			_, failure = call(true, host, file, matches[2], "admin:exec")
			require.Equal(t, rpc.PermissionDenied, failure.Code)
			require.NoError(t, plugin.Reload(pkg.short))
			_, failure = call(true, host, file, matches[2], getState)
			require.Equal(t, rpc.Unavailable, failure.Code)
		})
	}
}
