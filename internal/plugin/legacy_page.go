package plugin

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/pkg/rpc"
)

var legacyPageKey = []byte(rand.Text())

func legacyPageInstance(short, file string) *Instance {
	inst := global.instanceFor(short)
	if inst == nil || inst.info.APIVersion >= 2 || inst.ctx.Err() != nil || !global.stateStore().get(short).Enabled {
		return nil
	}
	for _, page := range inst.info.Pages {
		if page.Type == models.PageTypeIframe && page.Visibility == models.PageVisibilityAdmin && page.File == file {
			return inst
		}
	}
	return nil
}

// LegacyAdminPageSession issues a token for a single rendering of a declared
// admin iframe, bound to the interactive panel session and live runtime.
func LegacyAdminPageSession(short, file, session string) (uint64, string, []string) {
	inst := legacyPageInstance(short, file)
	if inst == nil || session == "" {
		return 0, "", nil
	}
	stamp := strconv.FormatInt(time.Now().Add(30*time.Minute).Unix(), 10) + "." + rand.Text()
	token := stamp + "." + legacyPageMAC(inst, file, session, stamp)
	inst.mu.RLock()
	defer inst.mu.RUnlock()
	routes := make([]string, 0, len(inst.handlers))
	for key := range inst.handlers {
		_, route, _ := strings.Cut(key, " ")
		if bridgeRoutePath(route) {
			routes = append(routes, key)
		}
	}
	slices.Sort(routes)
	return inst.generation, token, routes
}

func legacyPageMAC(inst *Instance, file, session, stamp string) string {
	fields, _ := json.Marshal([]string{inst.info.Short, file, session, stamp, strconv.FormatUint(inst.generation, 10)})
	mac := hmac.New(sha256.New, legacyPageKey)
	_, _ = mac.Write(fields)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func verifiedLegacyPageSession(short, file, session string, generation uint64, token string) (*Instance, *rpc.JsonRpcError) {
	inst := legacyPageInstance(short, file)
	if inst == nil || inst.generation != generation {
		return nil, rpc.MakeError(rpc.Unavailable, "plugin page changed or is disabled", nil)
	}
	parts := strings.SplitN(token, ".", 4)
	if session != "" && len(parts) == 3 && len(parts[1]) == 26 {
		expires, err := strconv.ParseInt(parts[0], 10, 64)
		if err == nil && time.Now().Unix() < expires &&
			hmac.Equal([]byte(parts[2]), []byte(legacyPageMAC(inst, file, session, parts[0]+"."+parts[1]))) {
			return inst, nil
		}
	}
	return nil, rpc.MakeError(rpc.PermissionDenied, "invalid or expired plugin page session", nil)
}

// CallLegacyAdminPage dispatches only methods registered by this runtime.
// Incoming credentials and the administrator principal stay in the transport.
func CallLegacyAdminPage(ctx context.Context, short, file, session string, generation uint64, token string, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	inst, err := verifiedLegacyPageSession(short, file, session, generation, token)
	if err != nil {
		return nil, err
	}
	inst.mu.RLock()
	_, registered := inst.rpcMethods[req.Method]
	inst.mu.RUnlock()
	if !registered {
		return nil, rpc.MakeError(rpc.PermissionDenied, "operation unavailable on this plugin page", nil)
	}
	return global.rpcHandler(short, req.Method, generation)(ctx, req)
}

func bridgeRoutePath(target string) bool {
	return strings.HasPrefix(target, "/") && !strings.HasPrefix(target, "//") &&
		!strings.ContainsAny(target, "\\:*%?#") && path.Clean(target) == target &&
		!protectedWorkspacePath(target)
}

type legacyPageResponse struct {
	header   http.Header
	status   int
	body     bytes.Buffer
	tooLarge bool
}

func (w *legacyPageResponse) Header() http.Header    { return w.header }
func (w *legacyPageResponse) WriteHeader(status int) { w.status = status }
func (w *legacyPageResponse) Flush()                 {}

func (w *legacyPageResponse) Write(data []byte) (int, error) {
	if len(data) > (1<<20)-w.body.Len() {
		w.tooLarge = true
		return 0, io.ErrShortBuffer
	}
	return w.body.Write(data)
}

// ServeLegacyAdminPageHTTP projects an exact plugin-owned route into an
// inert response envelope with a role-only identity for legacy route checks.
func ServeLegacyAdminPageHTTP(c *gin.Context, short, file, session string, generation uint64, token, method, target, body string) {
	inst, err := verifiedLegacyPageSession(short, file, session, generation, token)
	if err != nil {
		c.Status(http.StatusForbidden)
		return
	}
	if len(target) == 0 || len(target) > 8192 {
		c.Status(http.StatusBadRequest)
		return
	}
	parsed, parseErr := url.ParseRequestURI(target)
	if parseErr != nil || parsed.RawPath != "" || parsed.Host != "" || parsed.Scheme != "" || !bridgeRoutePath(parsed.Path) {
		c.Status(http.StatusBadRequest)
		return
	}
	key := method + " " + parsed.Path
	inst.mu.RLock()
	_, owned := inst.handlers[key]
	inst.mu.RUnlock()
	if !owned {
		c.Status(http.StatusForbidden)
		return
	}
	response := &legacyPageResponse{header: make(http.Header), status: http.StatusOK}
	request, _ := gin.CreateTestContext(response)
	request.Request = (&http.Request{
		Method: method, URL: parsed, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body)),
	}).WithContext(c.Request.Context())
	request.Set(principalContextKey, rpc.PrincipalFromRole(rpc.RoleAdmin))
	request.Set("role", rpc.RoleAdmin)
	global.routeHandler(short, key, func(current *Instance) bool { return current == inst })(request)
	status := request.Writer.Status()
	if response.tooLarge || status < 200 || status > 599 || status >= 300 && status < 400 {
		c.Status(http.StatusBadGateway)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"status": status, "bodyBase64": base64.StdEncoding.EncodeToString(response.body.Bytes()),
		"contentType": response.header.Get("Content-Type"),
	})
}
