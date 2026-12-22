package plugin

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/pkg/rpc"
)

var legacyPageKey = []byte(rand.Text())

const (
	maxLegacyPageRequestBody  = 80 << 10
	legacyPageBinaryBodyKey   = "plugin.legacy-page-binary-body"
	LegacyPageSessionLifetime = 30 * time.Minute
	legacyPageRenewalGrace    = 10 * time.Minute
)

type LegacyPageHTTPRequest struct {
	Method      string            `json:"method"`
	Target      string            `json:"target"`
	Body        *string           `json:"body"`
	BodyBase64  *string           `json:"bodyBase64"`
	ContentType string            `json:"contentType"`
	Headers     map[string]string `json:"headers,omitempty"`
}

var legacyConfigIframeSrcPattern = regexp.MustCompile(`(?i)\bsrc\s*=\s*(?:"(/api/admin/plugin/[^"<>?#]+)"|'(/api/admin/plugin/[^'<>?#]+)')`)

func parseConfigTextboxAdminPageFile(short string, rawName any) (string, bool) {
	prefix := "/api/admin/plugin/" + short + "/"
	extract := func(text string) (string, bool) {
		matches := legacyConfigIframeSrcPattern.FindStringSubmatch(strings.TrimSpace(text))
		if len(matches) == 0 {
			return "", false
		}
		src := matches[1]
		if src == "" {
			src = matches[2]
		}
		if !strings.HasPrefix(src, prefix) {
			return "", false
		}
		rel := strings.TrimPrefix(src, prefix)
		cleaned := path.Clean("/" + rel)
		if cleaned == "/" || strings.HasPrefix(cleaned, "/..") || strings.Contains(rel, "..") {
			return "", false
		}
		return strings.TrimPrefix(cleaned, "/"), true
	}
	switch v := rawName.(type) {
	case string:
		return extract(v)
	case map[string]any:
		for _, val := range v {
			if s, ok := val.(string); ok {
				if file, matched := extract(s); matched {
					return file, true
				}
			}
		}
	}
	return "", false
}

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
	if items, ok := inst.info.Configuration.Data.([]any); ok {
		for _, raw := range items {
			item, ok := raw.(map[string]any)
			if !ok || !strings.EqualFold(strings.TrimSpace(asString(item["type"])), "textbox") {
				continue
			}
			if declaredFile, ok := parseConfigTextboxAdminPageFile(short, item["name"]); ok && declaredFile == file {
				return inst
			}
		}
	}
	return nil
}

func asString(v any) string {
	s, _ := v.(string)
	return s
}

// LegacyAdminPageSession issues a token for a single rendering of a declared
// admin iframe, bound to the interactive panel session and live runtime.
func LegacyAdminPageSession(short, file, session string) (uint64, string, []string) {
	inst := legacyPageInstance(short, file)
	if inst == nil || session == "" {
		return 0, "", nil
	}
	token := mintLegacyPageToken(inst, file, session)
	inst.mu.RLock()
	defer inst.mu.RUnlock()
	routes := make([]string, 0, len(inst.handlers))
	for key := range inst.handlers {
		_, route, _ := strings.Cut(key, " ")
		if bridgeRoutePatternForPlugin(short, route) {
			routes = append(routes, key)
		}
	}
	slices.Sort(routes)
	return inst.generation, token, routes
}

func mintLegacyPageToken(inst *Instance, file, session string) string {
	stamp := strconv.FormatInt(time.Now().Add(LegacyPageSessionLifetime).Unix(), 10) + "." + rand.Text()
	return stamp + "." + legacyPageMAC(inst, file, session, stamp)
}

// RenewLegacyPageSession refreshes a token for the same live page and login.
// A recently expired token can only renew, using the same authenticated login.
func RenewLegacyPageSession(short, file, session string, generation uint64, token string) (string, bool) {
	inst, err := verifiedLegacyPageSession(short, file, session, generation, token, legacyPageRenewalGrace)
	if err != nil {
		return "", false
	}
	return mintLegacyPageToken(inst, file, session), true
}

func legacyPageMAC(inst *Instance, file, session, stamp string) string {
	fields, _ := json.Marshal([]string{inst.info.Short, file, session, stamp, strconv.FormatUint(inst.generation, 10)})
	mac := hmac.New(sha256.New, legacyPageKey)
	_, _ = mac.Write(fields)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func verifiedLegacyPageSession(short, file, session string, generation uint64, token string, grace time.Duration) (*Instance, *rpc.JsonRpcError) {
	inst := legacyPageInstance(short, file)
	if inst == nil || inst.generation != generation {
		return nil, rpc.MakeError(rpc.Unavailable, "plugin page changed or is disabled", nil)
	}
	parts := strings.SplitN(token, ".", 4)
	if session != "" && len(parts) == 3 && len(parts[1]) == 26 {
		expires, err := strconv.ParseInt(parts[0], 10, 64)
		if err == nil && time.Now().Add(-grace).Unix() < expires &&
			hmac.Equal([]byte(parts[2]), []byte(legacyPageMAC(inst, file, session, parts[0]+"."+parts[1]))) {
			return inst, nil
		}
	}
	return nil, rpc.MakeError(rpc.PermissionDenied, "invalid or expired plugin page session", nil)
}

// CallLegacyAdminPage dispatches only methods registered by this runtime.
// Incoming credentials and the administrator principal stay in the transport.
func CallLegacyAdminPage(c *gin.Context, short, file, session string, generation uint64, token string, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	inst, err := verifiedLegacyPageSession(short, file, session, generation, token, 0)
	if err != nil {
		c.Header("X-Komari-Plugin-Session", "invalid")
		return nil, err
	}
	inst.mu.RLock()
	_, registered := inst.rpcMethods[req.Method]
	inst.mu.RUnlock()
	if !registered {
		return nil, rpc.MakeError(rpc.PermissionDenied, "operation unavailable on this plugin page", nil)
	}
	return global.rpcHandler(short, req.Method, generation)(c.Request.Context(), req)
}

func bridgeRoutePath(target string) bool {
	return bridgeRoutePathForPlugin("", target)
}

func bridgeRoutePathForPlugin(short, target string) bool {
	if !(strings.HasPrefix(target, "/") && !strings.HasPrefix(target, "//") &&
		!strings.ContainsAny(target, "\\:*%?#") && path.Clean(target) == target &&
		utf8.ValidString(target) && strings.IndexFunc(target, unicode.IsControl) == -1) {
		return false
	}
	if short != "" && isScopedAdminPluginRoute(short, target) {
		return true
	}
	return !protectedWorkspacePath(target)
}

func bridgeRoutePattern(pattern string) bool {
	return bridgeRoutePatternForPlugin("", pattern)
}

func bridgeRoutePatternForPlugin(short, pattern string) bool {
	parts := strings.Split(pattern, "/")
	for i, part := range parts {
		if strings.HasPrefix(part, ":") && len(part) > 1 && !strings.ContainsAny(part[1:], ":*") {
			parts[i] = "parameter"
		} else if strings.HasPrefix(part, "*") && len(part) > 1 && i == len(parts)-1 && !strings.ContainsAny(part[1:], ":*") {
			parts[i] = "parameter"
		}
	}
	return bridgeRoutePathForPlugin(short, strings.Join(parts, "/"))
}

func isOwnPluginKomariHeader(key, short string) bool {
	normalizedShort := strings.ToLower(strings.TrimSpace(short))
	if normalizedShort == "" {
		return false
	}
	prefix := "x-" + normalizedShort
	return key == prefix || strings.HasPrefix(key, prefix+"-")
}

func isSafeLegacyBridgeRequestHeader(short, name string) bool {
	key := strings.ToLower(strings.TrimSpace(name))
	if !strings.HasPrefix(key, "x-") || len(key) <= 2 || len(key) > 64 {
		return false
	}
	for i := 2; i < len(key); i++ {
		c := key[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
			return false
		}
	}
	if strings.HasPrefix(key, "x-forwarded-") || key == "x-real-ip" ||
		strings.HasPrefix(key, "x-original-") || isReservedKomariHeader(key) ||
		strings.HasPrefix(key, "x-auth-") || strings.HasPrefix(key, "x-api-key") ||
		strings.HasPrefix(key, "x-2fa-") || strings.HasPrefix(key, "x-two-factor-") ||
		strings.HasPrefix(key, "x-otp") || strings.HasPrefix(key, "x-csrf-") ||
		strings.HasPrefix(key, "x-xsrf-") || key == "x-bind-ticket" ||
		key == "x-install-token" {
		return false
	}
	if strings.HasPrefix(key, "x-komari-") && !isOwnPluginKomariHeader(key, short) {
		return false
	}
	return true
}

func matchLegacyPageRoute(pattern, target string) (gin.Params, bool) {
	var params gin.Params
	for pattern != "" {
		part, rest, more := strings.Cut(pattern, "/")
		if strings.HasPrefix(part, "*") {
			return append(params, gin.Param{Key: part[1:], Value: "/" + target}), target != ""
		}
		value, next, found := strings.Cut(target, "/")
		if strings.HasPrefix(part, ":") && value != "" {
			params = append(params, gin.Param{Key: part[1:], Value: value})
		} else if part != value {
			return nil, false
		}
		if more != found {
			return nil, false
		}
		pattern, target = rest, next
	}
	return params, target == ""
}

func legacyRouteMoreSpecific(candidate, current string) bool {
	priority := func(segment string) int {
		switch {
		case strings.HasPrefix(segment, "*"):
			return 0
		case strings.HasPrefix(segment, ":"):
			return 1
		default:
			return 2
		}
	}
	for left, right := candidate, current; left != "" && right != ""; {
		var a, b string
		a, left, _ = strings.Cut(left, "/")
		b, right, _ = strings.Cut(right, "/")
		if pa, pb := priority(a), priority(b); pa != pb {
			return pa > pb
		}
	}
	return candidate < current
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

// ServeLegacyAdminPageHTTP projects a plugin-owned route into an
// inert response envelope with a role-only identity for legacy route checks.
func ServeLegacyAdminPageHTTP(c *gin.Context, short, file, session string, generation uint64, token string, input LegacyPageHTTPRequest) {
	inst, err := verifiedLegacyPageSession(short, file, session, generation, token, 0)
	if err != nil {
		c.Header("X-Komari-Plugin-Session", "invalid")
		c.Status(http.StatusForbidden)
		return
	}
	if len(input.Target) == 0 || len(input.Target) > 8192 {
		c.Status(http.StatusBadRequest)
		return
	}
	parsed, parseErr := url.ParseRequestURI(input.Target)
	if parseErr != nil || parsed.Host != "" || parsed.Scheme != "" ||
		strings.Contains(strings.ToLower(parsed.EscapedPath()), "%2f") || !bridgeRoutePathForPlugin(short, parsed.Path) {
		c.Status(http.StatusBadRequest)
		return
	}
	key, params, owned := matchInstanceRouteForPlugin(short, inst, input.Method, parsed.Path)
	if !owned {
		c.Status(http.StatusForbidden)
		return
	}
	var body []byte
	switch {
	case input.Body != nil && input.BodyBase64 != nil:
		c.Status(http.StatusBadRequest)
		return
	case input.BodyBase64 != nil:
		if len(*input.BodyBase64) > base64.StdEncoding.EncodedLen(maxLegacyPageRequestBody) {
			c.Status(http.StatusRequestEntityTooLarge)
			return
		}
		body, parseErr = base64.StdEncoding.Strict().DecodeString(*input.BodyBase64)
		if parseErr != nil {
			c.Status(http.StatusBadRequest)
			return
		}
	case input.Body != nil:
		body = []byte(*input.Body)
	}
	if len(body) > maxLegacyPageRequestBody {
		c.Status(http.StatusRequestEntityTooLarge)
		return
	}
	headers := make(http.Header)
	contentType := input.ContentType
	if contentType == "" && input.BodyBase64 == nil {
		contentType = "application/json" // Legacy text bridge default.
	}
	if contentType != "" {
		if len(contentType) > 512 || strings.ContainsAny(contentType, "\r\n\x00") {
			c.Status(http.StatusBadRequest)
			return
		}
		if _, _, err := mime.ParseMediaType(contentType); err != nil {
			c.Status(http.StatusBadRequest)
			return
		}
		headers.Set("Content-Type", contentType)
	}
	if len(input.Headers) > 16 {
		c.Status(http.StatusBadRequest)
		return
	}
	for rawKey, rawVal := range input.Headers {
		if !isSafeLegacyBridgeRequestHeader(short, rawKey) || len(rawVal) > 256 || strings.ContainsAny(rawVal, "\r\n\x00") {
			c.Status(http.StatusBadRequest)
			return
		}
		headers.Set(rawKey, rawVal)
	}
	response := &legacyPageResponse{header: make(http.Header), status: http.StatusOK}
	request, _ := gin.CreateTestContext(response)
	request.Params = params
	request.Request = (&http.Request{
		Method: input.Method, URL: parsed, Header: headers,
		Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body)),
	}).WithContext(c.Request.Context())
	request.Set(legacyPageBinaryBodyKey, input.BodyBase64 != nil)
	request.Set(principalContextKey, rpc.PrincipalFromRole(rpc.RoleAdmin))
	request.Set("role", rpc.RoleAdmin)
	global.routeHandler(short, key, func(current *Instance) bool { return current == inst })(request)
	status := request.Writer.Status()
	if response.tooLarge || status < 200 || status > 599 || status >= 300 && status < 400 {
		c.Status(http.StatusBadGateway)
		return
	}
	safeHeaders := legacyPageSafeResponseHeaders(response.header)
	payload := gin.H{
		"status":      status,
		"bodyBase64":  base64.StdEncoding.EncodeToString(response.body.Bytes()),
		"contentType": response.header.Get("Content-Type"),
	}
	if len(safeHeaders) > 0 {
		payload["headers"] = safeHeaders
	}
	c.JSON(http.StatusOK, payload)
}

var legacyPageAllowedResponseHeaders = []string{
	"Content-Type",
	"Content-Disposition",
	"Cache-Control",
	"ETag",
	"Last-Modified",
	"X-Total-Count",
}

func legacyPageSafeResponseHeaders(src http.Header) map[string]string {
	if len(src) == 0 {
		return nil
	}
	out := make(map[string]string)
	for _, name := range legacyPageAllowedResponseHeaders {
		if val := strings.TrimSpace(src.Get(name)); val != "" {
			out[name] = val
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
