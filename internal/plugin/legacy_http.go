package plugin

import (
	"net/http"
	"slices"
	"strings"

	"github.com/gin-gonic/gin"
)

var legacyOpenAPIPaths = []string{
	"/api/v1", "/api/v1/overview", "/api/v1/nodes", "/api/v1/nodes/:uuid",
	"/api/v1/nodes/:uuid/records", "/api/v1/ping/tasks", "/api/v1/ping/records",
}

func isLegacyOpenAPIPath(method, pattern string) bool {
	return (method == http.MethodGet || method == http.MethodOptions) && slices.Contains(legacyOpenAPIPaths, pattern)
}

// OwnsLegacyOpenAPIRoute lets the production authentication middleware pass a
// foreign credential to the active audited package's own Bearer validator.
func OwnsLegacyOpenAPIRoute(method, pattern string) bool {
	if !isLegacyOpenAPIPath(method, pattern) {
		return false
	}
	inst := global.instanceFor("api")
	return inst != nil && inst.legacyRPC != nil && inst.ctx.Err() == nil
}

// MountLegacyOpenAPIRoutes reserves immutable slots. Activating a plugin only
// replaces its instance handlers, so it never mutates the live Gin router.
func MountLegacyOpenAPIRoutes(engine *gin.Engine) {
	for _, pattern := range legacyOpenAPIPaths {
		for _, method := range []string{http.MethodGet, http.MethodOptions} {
			engine.Handle(method, pattern, func(c *gin.Context) {
				if !OwnsLegacyOpenAPIRoute(method, pattern) {
					c.Status(http.StatusNotFound)
					return
				}
				global.routeHandler("api", method+" "+pattern, legacyOpenAPIInstance)(c)
			})
		}
	}
}

func legacyOpenAPIInstance(inst *Instance) bool { return inst.legacyRPC != nil }

const legacyIPQAPath = "/api/plugin/ipqa-alert-report"

func legacyIPQAInstance(inst *Instance) bool {
	return inst.agentAdapter != nil && inst.agentAdapter.digest == legacyIPQAZIP
}

func isLegacyIPQARoute(method, pattern string) bool {
	switch method {
	case http.MethodPost:
		switch pattern {
		case legacyIPQAPath + "/test", legacyIPQAPath + "/sync", "/api/ipqa-alert-report/test", "/api/ipqa-alert-report/sync":
			return true
		}
	case http.MethodGet:
		switch pattern {
		case legacyIPQAPath + "/v1/capabilities", legacyIPQAPath + "/v1/overview", legacyIPQAPath + "/v1/nodes", legacyIPQAPath + "/v1/nodes/*action":
			return true
		}
	}
	return false
}

func reservedLegacyHTTPRoute(inst *Instance, method, pattern string) bool {
	if inst.legacyRPC != nil && slices.Contains(legacyAdminPages[inst.info.Short].httpRoutes, method+" "+pattern) {
		return true
	}
	switch inst.info.Short {
	case "api":
		return legacyOpenAPIInstance(inst) && isLegacyOpenAPIPath(method, pattern)
	case legacyAvailabilityShort:
		return legacyAvailabilityInstance(inst) && isLegacyAvailabilityRoute(method, pattern)
	case legacyForecastShort:
		return inst.legacyRPC != nil && method == http.MethodGet && pattern == legacyForecastOverview
	case legacyUsageReportsShort:
		return inst.legacyRPC != nil && (method == http.MethodGet && pattern == legacyUsageReportsPath+"/export" ||
			method == http.MethodPost && pattern == legacyUsageReportsPath+"/events")
	case "ipqa-alert-report":
		return legacyIPQAInstance(inst) && isLegacyIPQARoute(method, pattern)
	case "mjpeg":
		return legacyMJPEGInstance(inst) && method == http.MethodGet && pattern == legacyMJPEGPath
	}
	return false
}

const legacyMJPEGPath = "/api/mjpeg_live"

func legacyMJPEGInstance(inst *Instance) bool { return inst.legacyRPC != nil }

// ServeLegacyMJPEG uses the audited renderer when enabled. The native handler
// owns the route and its stream concurrency limit in both listener modes.
func ServeLegacyMJPEG(c *gin.Context) bool {
	inst := global.instanceFor("mjpeg")
	if inst == nil || !legacyMJPEGInstance(inst) || inst.ctx.Err() != nil {
		return false
	}
	global.routeHandler("mjpeg", http.MethodGet+" "+legacyMJPEGPath, legacyMJPEGInstance)(c)
	return true
}

// ServeLegacyIPQARead dispatches the fixed read endpoints behind the existing
// plugin file route. All other paths continue through the file sandbox.
func ServeLegacyIPQARead(c *gin.Context) bool {
	if c.Param("short") != "ipqa-alert-report" || c.Request.Method != http.MethodGet {
		return false
	}
	pattern := legacyIPQAPath + c.Param("filepath")
	if strings.HasPrefix(pattern, legacyIPQAPath+"/v1/nodes/") {
		pattern = legacyIPQAPath + "/v1/nodes/*action"
	}
	if !isLegacyIPQARoute(http.MethodGet, pattern) {
		return false
	}
	global.routeHandler("ipqa-alert-report", http.MethodGet+" "+pattern, legacyIPQAInstance)(c)
	return true
}

// MountLegacyIPQAAdminRoutes gives the original package only its fixed manual
// endpoints. The caller supplies the panel's interactive identity guard.
func MountLegacyIPQAAdminRoutes(engine *gin.Engine, guard gin.HandlerFunc) {
	for _, pattern := range []string{legacyIPQAPath + "/test", legacyIPQAPath + "/sync", "/api/ipqa-alert-report/test", "/api/ipqa-alert-report/sync"} {
		engine.POST(pattern, guard, func(c *gin.Context) {
			global.routeHandler("ipqa-alert-report", http.MethodPost+" "+pattern, legacyIPQAInstance)(c)
		})
	}
}
