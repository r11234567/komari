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
	transform    func(string) string
	embedded     func(*Instance) []byte
}

func legacyPageSet(pages ...legacyPagePolicy) map[string]legacyPagePolicy {
	result := make(map[string]legacyPagePolicy, len(pages))
	for _, page := range pages {
		result[page.file] = page
	}
	return result
}

type legacyPageAsset struct {
	digest    string
	mime      string
	transform func([]byte) []byte
	public    bool
}

var legacyRadixAssets = map[string]legacyPageAsset{
	"assets/radix-theme.css": {digest: "ff4cf04404aadce800903ac68b95304012e0300c13d71c671f571cb67d2d35e4", mime: "text/css; charset=utf-8"},
	"assets/radix-theme.js":  {digest: "9f848a945560c7afea2ab452590b798b8c904d2cfc95820d128fd3c512884739", mime: "text/javascript; charset=utf-8", transform: legacyRadixThemeScript},
}

func legacyRadixThemeScript(data []byte) []byte {
	start := bytes.Index(data, []byte("  function syncParentTheme() {"))
	end := bytes.Index(data, []byte("  window.installRadixTheme = installRadixTheme;"))
	if start < 0 || end <= start {
		return nil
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
	return data
}

func activeLegacyPageInstance(short string) *Instance {
	if !global.stateStore().get(short).Enabled {
		return nil
	}
	inst := global.instanceFor(short)
	if inst == nil || inst.legacy == nil || inst.ctx.Err() != nil {
		return nil
	}
	return inst
}

func LegacyAdminPageAsset(short, file string) (data []byte, mime string, public, handled bool) {
	inst := activeLegacyPageInstance(short)
	if inst == nil {
		return nil, "", false, false
	}
	asset, known := inst.legacy.assets[file]
	if !known {
		return nil, "", false, false
	}
	f, err := OpenFile(short, file)
	if err != nil {
		return nil, "", false, true
	}
	defer f.Close()
	const limit = 1 << 20
	data, err = io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(data) > limit || scriptSHA256(data) != asset.digest {
		return nil, "", false, true
	}
	if asset.transform != nil {
		data = asset.transform(data)
	}
	return data, asset.mime, asset.public, true
}

func HasLegacyAdminPage(short, file string) bool {
	inst, _ := legacyAdminPage(short, file)
	return inst != nil
}

func legacyAdminPage(short, file string) (*Instance, legacyPagePolicy) {
	inst := activeLegacyPageInstance(short)
	if inst == nil {
		return nil, legacyPagePolicy{}
	}
	policy, ok := inst.legacy.pages[file]
	if !ok {
		return nil, legacyPagePolicy{}
	}
	return inst, policy
}

func (inst *Instance) prepareLegacyAdminPage() {
	if inst.legacy != nil && len(inst.legacy.pages) > 0 {
		inst.legacyPageToken = rand.Text()
	}
}

func LegacyEmbeddedAdminPage(short, file string) []byte {
	inst, policy := legacyAdminPage(short, file)
	if inst == nil || policy.embedded == nil {
		return nil
	}
	return policy.embedded(inst)
}

// LegacyAdminPageSession identifies an active, approved compatibility page.
func LegacyAdminPageSession(short, file string, document []byte) (uint64, string, []string, []byte) {
	inst, policy := legacyAdminPage(short, file)
	if inst == nil || scriptSHA256(document) != policy.digest {
		return 0, "", nil, document
	}
	if policy.transform != nil {
		document = []byte(policy.transform(string(document)))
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
