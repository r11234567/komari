package plugin

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

const (
	publicPluginRoutePrefix = "/api/plugin/"
	publicPluginRouteKey    = "publicPluginRoute"
)

func isPublicPluginRoute(method, path string) bool {
	return (method == http.MethodGet || method == http.MethodHead) && strings.HasPrefix(path, publicPluginRoutePrefix)
}

// ServePublicRoute dispatches a registered read route in the plugin's own
// namespace. The caller has already applied the listener's access checks.
func ServePublicRoute(c *gin.Context) bool {
	short := c.Param("short")
	target := c.Request.URL.Path
	method := c.Request.Method
	prefix := publicPluginRoutePrefix + short + "/"
	if !validShort(short) || !isPublicPluginRoute(method, target) || !strings.HasPrefix(target, prefix) {
		return false
	}
	if len(target) > len(prefix) && strings.HasSuffix(target, "/") && !strings.HasSuffix(target, "//") {
		target = strings.TrimSuffix(target, "/")
	}
	if !bridgeRoutePath(target) {
		return false
	}
	inst := global.instanceFor(short)
	if inst == nil {
		return false
	}
	key, params, found := matchInstanceRoute(inst, method, target)
	if !found {
		return false
	}
	c.Set(publicPluginRouteKey, true)
	c.Params = params
	c.Header("Content-Security-Policy", "sandbox; default-src 'none'; frame-ancestors 'none'")
	c.Header("X-Content-Type-Options", "nosniff")
	c.Header("Cross-Origin-Resource-Policy", "same-origin")
	c.Header("Cache-Control", "no-store")
	global.routeHandler(short, key, func(current *Instance) bool { return current == inst })(c)
	return true
}

func matchInstanceRoute(inst *Instance, method, target string) (string, gin.Params, bool) {
	return matchInstanceRouteForPlugin("", inst, method, target)
}

func matchInstanceRouteForPlugin(short string, inst *Instance, method, target string) (string, gin.Params, bool) {
	key := method + " " + target
	inst.mu.RLock()
	defer inst.mu.RUnlock()
	if _, found := inst.handlers[key]; found {
		return key, nil, true
	}
	var bestPattern string
	var params gin.Params
	for candidate := range inst.handlers {
		verb, pattern, _ := strings.Cut(candidate, " ")
		allowedPattern := bridgeRoutePattern(pattern)
		if short != "" {
			allowedPattern = bridgeRoutePatternForPlugin(short, pattern)
		}
		if verb != method || !allowedPattern {
			continue
		}
		if match, ok := matchLegacyPageRoute(pattern, target); ok && (bestPattern == "" || legacyRouteMoreSpecific(pattern, bestPattern)) {
			key, params, bestPattern = candidate, match, pattern
		}
	}
	return key, params, bestPattern != ""
}
