package admin

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/internal/plugin"
	"github.com/komari-monitor/komari/pkg/rpc"
	"github.com/komari-monitor/komari/web/security"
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

func TestV1PageHTTPBridgeUsesOnlyOwnedRoutes(t *testing.T) {
	require.NoError(t, plugin.CloseAll())
	oldDir, oldStorage := plugin.DataDir, plugin.StorageDir
	plugin.DataDir, plugin.StorageDir = t.TempDir(), t.TempDir()
	t.Cleanup(func() {
		_ = plugin.CloseAll()
		plugin.DataDir, plugin.StorageDir = oldDir, oldStorage
	})
	const document = "<!doctype html><html><body>Original content</body></html>"
	zipPath := filepath.Join(t.TempDir(), "route-page.zip")
	file, err := os.Create(zipPath)
	require.NoError(t, err)
	archive := zip.NewWriter(file)
	for name, content := range map[string]string{
		"komari-plugin.json": `{"name":"Route fixture","short":"route-fixture","version":"1","permissions":{"allowRoutes":true},"pages":[{"file":"admin.html","title":"Fixture"}]}`,
		"admin.html":         document,
		"script.js": `
			const server = require("server");
			function load() {
				server.registerRPC("plugin:route-fixture:echo", params => params);
				server.route("GET", "/bridge-item/:id", (req, res) => res.end(req.params.id));
				server.route("GET", "/bridge-files/*path", (req, res) => res.end(req.params.path));
				server.route("GET", "/bridge-overlap/:kind/list", (req, res) => res.end("kind:" + req.params.kind));
				server.route("GET", "/bridge-overlap/nodes/:id", (req, res) => res.end("id:" + req.params.id));
				server.route("GET", "/original-route", (req, res) => {
					const p = req.context.principal;
					if (req.context.role !== "admin" || p.type !== "user" || !p.roles.includes("admin")) {
						res.statusCode = 403;
						res.end("administrator required");
						return;
					}
					res.setHeader("Content-Type", "text/plain");
					res.setHeader("Content-Disposition", "attachment; filename=report.txt");
					res.setHeader("ETag", "\"fixture-etag\"");
					res.setHeader("X-Total-Count", "7");
					res.setHeader("Set-Cookie", "plugin-only=value");
					res.end(req.headers.cookie || req.headers.authorization || req.context.user_uuid || p.user_uuid || p.client_uuid || p.is_api_key
						? "credential reached the plugin" : "fixture response");
				});
				server.route("POST", "/original-route", (req, res) => {
					if (req.headers["authorization"] || req.headers["cookie"] || req.headers["x-extra"]) {
						res.statusCode = 400;
						res.end("unexpected forwarded header");
						return;
					}
					res.setHeader("Content-Type", req.headers["content-type"]);
					if (req.bodyBytes) {
						res.write(new Uint8Array(req.bodyBytes));
						res.end();
					} else {
						res.end(req.body);
					}
				});
			}`,
	} {
		entry, err := archive.Create(name)
		require.NoError(t, err)
		_, err = entry.Write([]byte(content))
		require.NoError(t, err)
	}
	require.NoError(t, archive.Close())
	require.NoError(t, file.Close())
	plugin.Init(gin.New())
	_, err = plugin.InstallZip(zipPath)
	require.NoError(t, err)
	require.NoError(t, plugin.SetEnabled("route-fixture", true, true))

	engine := gin.New()
	engine.Use(func(c *gin.Context) {
		c.Set("principal", rpc.NewUserPrincipal("fixture-admin"))
		c.Set("uuid", "fixture-admin")
	})
	engine.GET("/api/admin/plugin/:short/*filepath", ServePluginFile)
	engine.POST("/api/admin/plugin-page/bridge", CallPluginPageBridge)
	const origin = "http://example.com"
	const session = "page-test-session"
	cookie := &http.Cookie{Name: security.SessionCookieName, Value: session}
	page := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, origin+"/api/admin/plugin/route-fixture/admin.html", nil)
	request.AddCookie(cookie)
	engine.ServeHTTP(page, request)
	require.Equal(t, http.StatusOK, page.Code)
	start, remainder, found := strings.Cut(page.Body.String(), "<script data-generation=")
	require.True(t, found)
	scriptBody, remainder, found := strings.Cut(remainder, "</script>")
	require.True(t, found)
	require.Equal(t, document, start+remainder)
	require.Contains(t, scriptBody, "BridgedXMLHttpRequest")

	generation, token, routes := plugin.LegacyAdminPageSession("route-fixture", "admin.html", session)
	require.Equal(t, []string{"GET /bridge-files/*path", "GET /bridge-item/:id", "GET /bridge-overlap/:kind/list", "GET /bridge-overlap/nodes/:id", "GET /original-route", "POST /original-route"}, routes)
	renewed, ok := plugin.RenewLegacyPageSession("route-fixture", "admin.html", session, generation, token)
	require.True(t, ok)
	require.NotEqual(t, token, renewed)
	_, ok = plugin.RenewLegacyPageSession("route-fixture", "admin.html", "another-session", generation, token)
	require.False(t, ok)
	_, ok = plugin.RenewLegacyPageSession("route-fixture", "admin.html", session, generation+1, token)
	require.False(t, ok)
	token = renewed
	call := func(method, target string, fields map[string]string) *httptest.ResponseRecorder {
		httpRequest := map[string]string{"method": method, "target": target}
		for key, value := range fields {
			httpRequest[key] = value
		}
		body, err := json.Marshal(map[string]any{
			"short": "route-fixture", "file": "admin.html", "generation": strconv.FormatUint(generation, 10), "token": token,
			"http": httpRequest,
		})
		require.NoError(t, err)
		request := httptest.NewRequest(http.MethodPost, origin+"/api/admin/plugin-page/bridge", bytes.NewReader(body))
		request.Header.Set("Origin", origin)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Authorization", "Bearer fixture")
		request.AddCookie(cookie)
		result := httptest.NewRecorder()
		engine.ServeHTTP(result, request)
		return result
	}
	result := call(http.MethodGet, "/original-route?param=value", nil)
	require.Equal(t, http.StatusOK, result.Code)
	require.Empty(t, result.Header().Get("Set-Cookie"))
	require.Contains(t, result.Body.String(), base64.StdEncoding.EncodeToString([]byte("fixture response")))
	for target, expected := range map[string]string{
		"/bridge-item/node-17": "node-17", "/bridge-files/a/b": "/a/b",
		"/bridge-item/%E6%96%B0%20node": "新 node", "/bridge-item/%6Eode": "node",
		"/bridge-overlap/nodes/list": "id:list", "/bridge-overlap/groups/list": "kind:groups",
	} {
		result = call(http.MethodGet, target, nil)
		require.Equal(t, http.StatusOK, result.Code)
		require.Contains(t, result.Body.String(), base64.StdEncoding.EncodeToString([]byte(expected)))
	}
	binary := base64.StdEncoding.EncodeToString([]byte{0, 255, 254, 128, 65})
	getResult := call(http.MethodGet, "/original-route", nil)
	require.Equal(t, http.StatusOK, getResult.Code)
	require.Contains(t, getResult.Body.String(), `"Content-Disposition":"attachment; filename=report.txt"`)
	require.Contains(t, getResult.Body.String(), `"ETag":"\"fixture-etag\""`)
	require.Contains(t, getResult.Body.String(), `"X-Total-Count":"7"`)
	require.NotContains(t, getResult.Body.String(), "plugin-only")
	require.NotContains(t, getResult.Body.String(), "Set-Cookie")

	result = call(http.MethodPost, "/original-route", map[string]string{"bodyBase64": binary, "contentType": "application/octet-stream"})
	require.Equal(t, http.StatusOK, result.Code)
	require.JSONEq(t, `{"status":200,"bodyBase64":"`+binary+`","contentType":"application/octet-stream","headers":{"Content-Type":"application/octet-stream"}}`, result.Body.String())
	result = call(http.MethodPost, "/original-route", map[string]string{"body": "legacy text"})
	require.Equal(t, http.StatusOK, result.Code)
	require.JSONEq(t, `{"status":200,"bodyBase64":"bGVnYWN5IHRleHQ=","contentType":"application/json","headers":{"Content-Type":"application/json"}}`, result.Body.String())
	for _, fields := range []map[string]string{
		{"bodyBase64": "!"},
		{"bodyBase64": binary, "body": ""},
		{"contentType": "text/plain\r\nCookie: secret"},
	} {
		require.Equal(t, http.StatusBadRequest, call(http.MethodPost, "/original-route", fields).Code)
	}
	require.Equal(t, http.StatusRequestEntityTooLarge, call(http.MethodPost, "/original-route", map[string]string{"bodyBase64": base64.StdEncoding.EncodeToString(make([]byte, (80<<10)+1))}).Code)
	require.Equal(t, http.StatusForbidden, call(http.MethodPut, "/original-route", nil).Code)
	require.Equal(t, http.StatusForbidden, call(http.MethodGet, "/unowned-route", nil).Code)
	require.Equal(t, http.StatusBadRequest, call(http.MethodGet, "/bridge-files/", nil).Code)
	require.Equal(t, http.StatusBadRequest, call(http.MethodGet, "/api/admin/system", nil).Code)
	for _, target := range []string{
		"/bridge-files/a%2Fb", "/bridge-item/%252e", "/bridge-item/%FF", "/bridge-item/%00",
		"/bridge-item/%5C", "/bridge-item/%2e", "/%61pi/admin/system",
	} {
		require.Equal(t, http.StatusBadRequest, call(http.MethodGet, target, nil).Code, target)
	}
	if script := os.Getenv("KOMARI_TEST_V1_BROWSER"); script != "" {
		server := httptest.NewServer(engine)
		defer server.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "node", script, server.URL)
		cmd.Env = append(os.Environ(), "KOMARI_TEST_V1_BRIDGE_MODE=binary")
		output, err := cmd.CombinedOutput()
		t.Log(string(output))
		require.NoError(t, err)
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
	for method, data := range map[string]any{
		"common:getNodes":              map[string]models.Client{"ddns-visible": {UUID: "ddns-visible", Name: "DNS source"}},
		"public:listMetricDefinitions": []map[string]string{{"name": "cpu.usage", "type": "gauge", "unit": "%"}},
		"public:queryMetrics":          map[string]any{"series": []any{}},
	} {
		require.NoError(t, rpc.Register(method, func(context.Context, *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) { return data, nil }))
		rpc.Allow(method, rpc.RoleGuest)
		t.Cleanup(func() { rpc.Unregister(method) })
	}
	engine := gin.New()
	engine.Use(func(c *gin.Context) {
		if c.GetHeader("X-Test-Admin") == "yes" {
			c.Set("principal", rpc.NewUserPrincipal("synthetic-admin"))
		}
	})
	engine.GET("/api/admin/plugin/:short/*filepath", ServePluginFile)
	engine.POST("/api/admin/plugin-page/bridge", CallPluginPageBridge)
	const host = "http://example.com"
	session := regexp.MustCompile(`data-generation="([0-9]+)" data-session="([A-Za-z0-9_.-]+)"`)
	for _, pkg := range []struct{ short, version string }{
		{"load-notification", "0.2.1"}, {"komari-traffic-pool", "1.0.0"},
	} {
		t.Run(pkg.short, func(t *testing.T) {
			staged, err := plugin.InstallOrStageZip(filepath.Join(directory, pkg.short+".zip"), "market fixture", pkg.short, pkg.version, "test")
			require.NoError(t, err)
			require.NoError(t, plugin.DecidePackage(pkg.short, staged.Digest, "", "activate", "test", func(plugin.PackageReview) error { return nil }))
			pageRequest := httptest.NewRequest(http.MethodGet, host+"/api/admin/plugin/"+pkg.short+"/admin.html", nil)
			pageRequest.Header.Set("X-Test-Admin", "yes")
			pageRequest.AddCookie(&http.Cookie{Name: security.SessionCookieName, Value: "page-test-session"})
			page := httptest.NewRecorder()
			engine.ServeHTTP(page, pageRequest)
			require.Equal(t, http.StatusOK, page.Code)
			require.NotContains(t, page.Header().Get("Content-Security-Policy"), "allow-same-origin")
			matches := session.FindStringSubmatch(page.Body.String())
			require.Len(t, matches, 3)
			call := func(admin bool, session, origin, file, token, method string) (int, *rpc.JsonRpcError) {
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
					request.AddCookie(&http.Cookie{Name: security.SessionCookieName, Value: session})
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
			status, failure := call(true, "page-test-session", host, file, matches[2], getState)
			require.Equal(t, http.StatusOK, status)
			require.Nil(t, failure)
			status, _ = call(false, "", host, file, matches[2], getState)
			require.Equal(t, http.StatusUnauthorized, status)
			status, _ = call(true, "page-test-session", "null", file, matches[2], getState)
			require.Equal(t, http.StatusForbidden, status)
			_, failure = call(true, "page-test-session", host, file, "bad-token", getState)
			require.Equal(t, rpc.PermissionDenied, failure.Code)
			_, failure = call(true, "different-session", host, file, matches[2], getState)
			require.Equal(t, rpc.PermissionDenied, failure.Code)
			_, failure = call(true, "page-test-session", host, file, matches[2], "admin:exec")
			require.Equal(t, rpc.PermissionDenied, failure.Code)
			require.NoError(t, plugin.Reload(pkg.short))
			_, failure = call(true, "page-test-session", host, file, matches[2], getState)
			require.Equal(t, rpc.Unavailable, failure.Code)
		})
	}

	if script := os.Getenv("KOMARI_TEST_V1_BROWSER"); script != "" {
		server := httptest.NewServer(engine)
		defer server.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		output, err := exec.CommandContext(ctx, "node", script, server.URL).CombinedOutput()
		t.Log(string(output))
		require.NoError(t, err)
	}
}

func TestServePluginPageInlinesSiblingAssetsSafely(t *testing.T) {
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

	zipPath := filepath.Join(t.TempDir(), "gfw-assets.zip")
	f, err := os.Create(zipPath)
	require.NoError(t, err)
	zw := zip.NewWriter(f)
	for name, body := range map[string]string{
		"komari-plugin.json": `{"name":"GFW Assets","short":"gfw-assets","version":"1.0.0","pages":[{"file":"pages/overview.html","title":"Overview","visibility":"admin"}]}`,
		"script.js":          `function load(){}`,
		"pages/overview.html": `<!doctype html><html><head>` +
			`<!-- <script src="./debug.js"></script> -->` +
			`<link rel="stylesheet" href="./style.css">` +
			`<script>window.__FAKE_BODY = "</body>"; window.__FAKE_TAG = '<script src="./fake.js"></script>';</script>` +
			`<script src="./app.js"></script>` +
			`<script defer src="./later.js"></script>` +
			`<script src="../script.js"></script>` +
			`<script src="https://cdn.example.com/external.js"></script>` +
			`</head><body><h1>GFW</h1></body></html>`,
		"pages/style.css": `@import "./base.css"; body { color: rgb(1, 2, 3); } /* </style> */`,
		"pages/base.css":  `h1 { font-weight: 700; }`,
		"pages/app.js":    `window.__APP_READY = "</script><!--ok-->"; window.__ANNEX_B = (1 <!-- 0 ? 1 : 0);`,
		"pages/later.js":  `window.__DEFERRED_READY = true;`,
		"pages/debug.js":  `window.__SHOULD_NOT_INLINE = true;`,
		"pages/fake.js":   `window.__SHOULD_NOT_INLINE_FAKE = true;`,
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
	require.NoError(t, plugin.SetEnabled("gfw-assets", true, true))

	r := gin.New()
	r.GET("/api/admin/plugin/:short/*filepath", ServePluginFile)

	// Without an admin cookie, ServePluginFile falls back to ServeSandboxedPluginPage.
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/admin/plugin/gfw-assets/pages/overview.html", nil))
	require.Equal(t, http.StatusOK, rec.Code)
	require.Contains(t, rec.Header().Get("Content-Security-Policy"), "sandbox")
	require.NotContains(t, rec.Header().Get("Content-Security-Policy"), "allow-same-origin")
	htmlBody := rec.Body.String()
	require.Contains(t, htmlBody, "<style>\nh1 { font-weight: 700; } body { color: rgb(1, 2, 3); }")
	require.Contains(t, htmlBody, `<\/style>`)
	require.Contains(t, htmlBody, `window.__APP_READY = "<\/script><!--ok-->";`)
	require.Contains(t, htmlBody, `window.__ANNEX_B = (1 <!-- 0 ? 1 : 0);`)
	require.Contains(t, htmlBody, `<!-- <script src="./debug.js"></script> -->`)
	require.Contains(t, htmlBody, `window.__FAKE_BODY = "</body>"; window.__FAKE_TAG = '<script src="./fake.js"></script>';`)
	require.NotContains(t, htmlBody, `window.__SHOULD_NOT_INLINE`)
	require.NotContains(t, htmlBody, `href="./style.css"`)
	require.NotContains(t, htmlBody, `src="./app.js"`)
	require.Contains(t, htmlBody, `<script src="../script.js"></script>`)
	require.NotContains(t, htmlBody, `function load(){}`)
	require.Contains(t, htmlBody, `<script src="https://cdn.example.com/external.js"></script>`)
	// Deferred script must land before the real </body>, never inside window.__FAKE_BODY.
	deferIdx := strings.Index(htmlBody, "window.__DEFERRED_READY = true;")
	fakeBodyIdx := strings.Index(htmlBody, "window.__FAKE_BODY")
	realBodyCloseIdx := strings.LastIndex(htmlBody, "</body>")
	require.Greater(t, deferIdx, fakeBodyIdx)
	require.Less(t, deferIdx, realBodyCloseIdx)
}

func TestPluginPageBridgeAbortAndInvalidURLHandling(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not available")
	}
	bridgePath, err := filepath.Abs("plugin_page_bridge.js")
	require.NoError(t, err)
	scriptPath := filepath.Join(t.TempDir(), "test_plugin_page_bridge.mjs")
	harness := `
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

const bridgeSource = fs.readFileSync(process.argv[2], "utf8");

const posted = [];
const originalFetchCalls = [];
let messageListener = null;
const port = {
  onmessage: null,
  postMessage: (msg) => posted.push(msg),
};
const win = {
  parent: {},
  fetch: async (url, init) => {
    originalFetchCalls.push({ url, init });
    return new Response("fallback", { status: 200 });
  },
  addEventListener: (type, fn) => { if (type === "message") messageListener = fn; },
  removeEventListener: () => {},
  XMLHttpRequest: function NativeXHR() {},
};
win.parent.postMessage = () => {};
const ctx = vm.createContext({
  window: win,
  location: { href: "https://panel.example/api/admin/plugin/demo/admin.html#komariBridge=n1", hash: "#komariBridge=n1" },
  document: { currentScript: { dataset: { short: "demo", generation: "1", session: "s1", routes: "GET /demo-item" } } },
  URL,
  URLSearchParams,
  Request,
  Response,
  Headers,
  Blob,
  AbortController,
  DOMException,
  TextDecoder,
  Event: class { constructor(type) { this.type = type; } },
  atob: (s) => Buffer.from(s, "base64").toString("binary"),
  btoa: (s) => Buffer.from(s, "binary").toString("base64"),
  setTimeout,
  clearTimeout,
  console,
});
vm.runInContext(bridgeSource, ctx);

// 1. Invalid URL falls back to originalFetch without throwing synchronously.
await win.fetch("http://[invalid-url");
assert.equal(originalFetchCalls.length, 1);

// 2. Request aborted BEFORE port connects must never postMessage once connected.
const acPre = new AbortController();
const prePromise = win.fetch("/demo-item", { signal: acPre.signal });
acPre.abort();
await assert.rejects(prePromise, (err) => err?.name === "AbortError");
// Now connect port and flush microtasks.
assert.ok(messageListener);
messageListener({ source: win.parent, origin: "https://panel.example", data: { type: "komari:v1-page-port", nonce: "n1" }, ports: [port] });
await new Promise((r) => setTimeout(r, 20));
assert.equal(posted.length, 0, "aborted pre-connect request must never postMessage");

// 3. In-flight XHR abort() fires abort + loadend immediately.
{
  const xhr = new win.XMLHttpRequest();
  const events = [];
  xhr.addEventListener("abort", () => events.push("abort"));
  xhr.addEventListener("loadend", () => events.push("loadend"));
  xhr.open("GET", "/demo-item");
  xhr.send();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(posted.length, 1);
  xhr.abort();
  assert.deepEqual(events, ["abort", "loadend"]);
  assert.equal(xhr.readyState, 4);
  assert.equal(xhr.status, 0);
}

// 4. Re-opening an XHR cancels previous request without polluting the new open().
{
  const xhr = new win.XMLHttpRequest();
  const events = [];
  xhr.addEventListener("abort", () => events.push("abort"));
  xhr.addEventListener("load", () => events.push("load"));
  xhr.open("GET", "/demo-item");
  xhr.send();
  await new Promise((r) => setTimeout(r, 10));
  const firstId = posted[posted.length - 1].id;
  xhr.open("GET", "/demo-item");
  assert.equal(xhr.readyState, 1);
  xhr.send();
  await new Promise((r) => setTimeout(r, 10));
  const secondId = posted[posted.length - 1].id;
  assert.notEqual(firstId, secondId);
  // Stale response for firstId must be ignored; secondId resolves normally.
  port.onmessage({ data: { id: firstId, response: { status: 500, bodyBase64: "", contentType: "text/plain" } } });
  port.onmessage({ data: { id: secondId, response: { status: 200, bodyBase64: Buffer.from("ok").toString("base64"), contentType: "text/plain" } } });
  await new Promise((r) => setTimeout(r, 20));
  assert.deepEqual(events, ["load"]);
  assert.equal(xhr.status, 200);
  assert.equal(xhr.responseText, "ok");
}

console.log("PLUGIN_PAGE_BRIDGE_TESTS_OK");
`
	require.NoError(t, os.WriteFile(scriptPath, []byte(harness), 0o600))
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "node", scriptPath, bridgePath).CombinedOutput()
	require.NoError(t, err, string(out))
	require.Contains(t, string(out), "PLUGIN_PAGE_BRIDGE_TESTS_OK")
}
