package plugin

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/pkg/rpc"
)

type legacyPagePolicy struct {
	file, digest string
	methods      []string
	httpRoutes   []string
}

type legacyPageAsset struct {
	digest string
	mime   string
}

var legacyRadixAssets = map[string]legacyPageAsset{
	"assets/radix-theme.css": {"ff4cf04404aadce800903ac68b95304012e0300c13d71c671f571cb67d2d35e4", "text/css; charset=utf-8"},
	"assets/radix-theme.js":  {"9f848a945560c7afea2ab452590b798b8c904d2cfc95820d128fd3c512884739", "text/javascript; charset=utf-8"},
}

func LegacyAdminPageAsset(short, file string) ([]byte, string, bool) {
	var asset legacyPageAsset
	switch short {
	case "load-notification", legacyTrafficPoolShort:
		asset = legacyRadixAssets[file]
	case legacyCloudflareShort:
		if file == "icon.svg" {
			asset = legacyPageAsset{"9e0f11b450fe88cad38e388df4a5256e532ce40dfcd0f35bdeaf45abfdaea1a3", "image/svg+xml"}
		}
	}
	if asset.digest == "" {
		return nil, "", false
	}
	if inst, _ := legacyAdminPage(short, legacyAdminPages[short].file); inst == nil {
		return nil, "", true
	}
	f, err := OpenFile(short, file)
	if err != nil {
		return nil, "", true
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 1<<20))
	if err != nil || scriptSHA256(data) != asset.digest {
		return nil, "", true
	}
	if file == "assets/radix-theme.js" {
		start := bytes.Index(data, []byte("  function syncParentTheme() {"))
		end := bytes.Index(data, []byte("  window.installRadixTheme = installRadixTheme;"))
		if start < 0 || end <= start {
			return nil, "", true
		}
		data = bytes.Join([][]byte{data[:start], []byte(`  function installRadixTheme() {
    installRadixControls();
    const root = document.documentElement;
    const dark = window.matchMedia("(prefers-color-scheme: dark)").matches;
    root.classList.add("radix-themes", dark ? "dark" : "light", dark ? "dark-theme" : "light-theme");
    root.setAttribute("data-is-root-theme", "true");
    root.style.colorScheme = dark ? "dark" : "light";
  }

`), data[end:]}, nil)
	}
	return data, asset.mime, true
}

var legacyAdminPages = map[string]legacyPagePolicy{
	legacyUsageReportsShort: {
		file: legacyUsageReportsPage, digest: "37717c28c9b6a470d19c14a8f33c5353ac6dd97c072ae035cd7f595306c94ba6",
		httpRoutes: []string{
			"GET " + legacyUsageReportsPath + "/status", "GET " + legacyUsageReportsPath + "/jobs",
			"POST " + legacyUsageReportsPath + "/action",
		},
	},
	"load-notification": {
		file: "admin.html", digest: "afecccb9d930786408cdf8a023f29d634f55052fbb0f3063bc65c1c0330ce9f8",
		methods: []string{"getState", "saveRule", "deleteRule", "importLegacy", "testRule", "getTestResult"},
	},
	legacyTrafficPoolShort: {
		file: "admin.html", digest: "02c356499f915763b440fe5d48e5b49ed85f38b9e2199abe8340a0184cc522b9",
		methods: []string{"getState", "saveGroups", "tickNow", "sendTest"},
	},
	"domain-watch": {
		file: "admin.html", digest: "ed105db7edb6757a949194451375c5d998604b284360d08cbf9f5423d5143b8b",
		httpRoutes: []string{"GET /api/plugin/whois", "POST /api/plugin/domainwatch/test-notify", "POST /api/plugin/domainwatch/check"},
	},
	"cf-ddns": {
		file: "admin.html", digest: "74537a26a9b816eb104e3bb04f3fab08637e65970df112d1a6dbff7e5b8c0e77",
		httpRoutes: []string{"GET /cf-ddns/status", "GET /cf-ddns/nodes", "GET /cf-ddns/dnspod-lines", "GET /cf-ddns/huaweicloud-lines",
			"GET /cf-ddns/records", "PUT /cf-ddns/records", "GET /cf-ddns/logs", "DELETE /cf-ddns/logs", "POST /cf-ddns/sync"},
	},
	legacyCloudflareShort: {
		file: "web/index.html", digest: "8a16308fc4abe8ac81ecfd09c9104039be9a09f8d649db0ec59a8136c1c9ecf7",
		httpRoutes: []string{
			"GET " + legacyCloudflarePath + "/state", "GET " + legacyCloudflarePath + "/clients",
			"POST " + legacyCloudflarePath + "/config", "POST " + legacyCloudflarePath + "/test", "POST " + legacyCloudflarePath + "/sync",
		},
	},
	legacyUnlockShort: {
		file: legacyUnlockPage, digest: legacyUnlockPageDigest,
		httpRoutes: []string{"GET " + legacyUnlockPath + "/snapshot", "POST " + legacyUnlockPath + "/probe"},
	},
}

func HasLegacyAdminPage(short, file string) bool {
	inst, _ := legacyAdminPage(short, file)
	return inst != nil
}

func legacyAdminPage(short, file string) (*Instance, legacyPagePolicy) {
	policy, ok := legacyAdminPages[short]
	if !ok || file != policy.file || !global.stateStore().get(short).Enabled {
		return nil, legacyPagePolicy{}
	}
	inst := global.instanceFor(short)
	if inst == nil || inst.legacyRPC == nil || inst.ctx.Err() != nil {
		return nil, legacyPagePolicy{}
	}
	return inst, policy
}

func (inst *Instance) prepareLegacyAdminPage() {
	if _, exists := legacyAdminPages[inst.info.Short]; exists && inst.legacyRPC != nil {
		inst.legacyPageToken = rand.Text()
	}
}

// LegacyAdminPageSession identifies an active, approved compatibility page.
func LegacyAdminPageSession(short, file string, document []byte) (uint64, string, []string, []byte) {
	inst, policy := legacyAdminPage(short, file)
	if inst == nil || scriptSHA256(document) != policy.digest {
		return 0, "", nil, document
	}
	switch short {
	case legacyUsageReportsShort:
		document = []byte(legacyUsageReportsPageEdits.Replace(string(document)))
	case legacyTrafficPoolShort:
		document = []byte(legacyTrafficPoolLabels.Replace(string(document)))
	case legacyCloudflareShort:
		document = []byte(legacyCloudflarePageEdits.Replace(string(document)))
	case "domain-watch":
		document = []byte(legacyDomainWatchPageEdits.Replace(string(document)))
	}
	return inst.generation, inst.legacyPageToken, slices.Clone(policy.httpRoutes), document
}

func verifiedLegacyPageSession(short, file string, generation uint64, token string) (*Instance, legacyPagePolicy, *rpc.JsonRpcError) {
	inst, policy := legacyAdminPage(short, file)
	if inst == nil || inst.generation != generation {
		return nil, policy, rpc.MakeError(rpc.Unavailable, "plugin page changed or is disabled", nil)
	}
	if token == "" || subtle.ConstantTimeCompare([]byte(token), []byte(inst.legacyPageToken)) != 1 {
		return nil, policy, rpc.MakeError(rpc.PermissionDenied, "invalid plugin page session", nil)
	}
	return inst, policy, nil
}

// CallLegacyAdminPage accepts only this page's approved methods and generation.
// The transport verifies the interactive administrator before calling it.
func CallLegacyAdminPage(ctx context.Context, short, file string, generation uint64, token string, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	_, policy, err := verifiedLegacyPageSession(short, file, generation, token)
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(policy.methods, func(method string) bool { return req.Method == "plugin:"+short+":"+method }) {
		return nil, rpc.MakeError(rpc.PermissionDenied, "operation unavailable on this plugin page", nil)
	}
	return global.rpcHandler(short, req.Method, generation)(ctx, req)
}

// ServeLegacyAdminPageHTTP projects a checked iframe operation directly into
// its plugin handler. The original panel request and credentials stay outside
// the plugin, except for the compatibility principal and the bounded payload.
func ServeLegacyAdminPageHTTP(c *gin.Context, short, file string, generation uint64, token, method, target, body string) {
	inst, policy, err := verifiedLegacyPageSession(short, file, generation, token)
	if err != nil {
		c.Status(http.StatusForbidden)
		return
	}
	if len(target) == 0 || len(target) > 8192 || !strings.HasPrefix(target, "/") || strings.HasPrefix(target, "//") {
		c.Status(http.StatusBadRequest)
		return
	}
	parsed, parseErr := url.ParseRequestURI(target)
	if parseErr != nil || parsed.RawPath != "" || parsed.Host != "" || parsed.Scheme != "" {
		c.Status(http.StatusBadRequest)
		return
	}
	key := method + " " + parsed.Path
	if !slices.Contains(policy.httpRoutes, key) {
		c.Status(http.StatusForbidden)
		return
	}
	recorder := httptest.NewRecorder()
	request, _ := gin.CreateTestContext(recorder)
	request.Set(principalContextKey, rpcPrincipalFromGin(c))
	request.Request = (&http.Request{
		Method: method, URL: parsed, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body)), RemoteAddr: c.Request.RemoteAddr,
	}).WithContext(c.Request.Context())
	global.routeHandler(short, key, func(current *Instance) bool { return current == inst })(request)
	status := request.Writer.Status()
	if status < 200 || (status >= 300 && status < 400) || status > 599 {
		status = http.StatusBadGateway
	}
	if status == http.StatusNoContent || status == http.StatusResetContent {
		c.Status(status)
		return
	}
	response := recorder.Body.Bytes()
	if len(response) <= 4<<20 && json.Valid(response) {
		c.Data(status, "application/json; charset=utf-8", response)
		return
	}
	if status < 400 {
		status = http.StatusBadGateway
	}
	c.JSON(status, gin.H{"error": http.StatusText(status)})
}
