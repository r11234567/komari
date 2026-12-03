package plugin

import (
	"net/http"

	"github.com/Calcium-Ion/moejs"
	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/pkg/jsruntime"
	"github.com/komari-monitor/komari/pkg/jsruntime/native"
	"github.com/komari-monitor/komari/pkg/rpc"
	agentstate "github.com/komari-monitor/komari/web/agent"
)

const legacyAvailabilityShort = "availability-history"
const legacyAvailabilityPath = "/api/plugin/availability-history/v1/"

func legacyAvailabilityInstance(inst *Instance) bool {
	return inst.legacyRPC != nil && inst.legacyRPC.presence
}

func isLegacyAvailabilityRoute(method, pattern string) bool {
	return method == http.MethodGet && (pattern == legacyAvailabilityPath+"summary" ||
		pattern == legacyAvailabilityPath+"events" || pattern == legacyAvailabilityPath+"health")
}

// ServeLegacyAvailabilityRead occupies only the original read endpoints.
func ServeLegacyAvailabilityRead(c *gin.Context) bool {
	if c.Param("short") != legacyAvailabilityShort || !isLegacyAvailabilityRoute(c.Request.Method, c.Request.URL.Path) {
		return false
	}
	serveLegacyAvailability(c)
	return true
}

// MountLegacyAvailabilityAdminRoutes gives the split panel listener access
// to the two interactive admin reads without mounting public plugin files.
func MountLegacyAvailabilityAdminRoutes(r *gin.Engine) {
	for _, operation := range []string{"events", "health"} {
		r.GET(legacyAvailabilityPath+operation, serveLegacyAvailability)
	}
}

func serveLegacyAvailability(c *gin.Context) {
	path := c.Request.URL.Path
	if path != legacyAvailabilityPath+"summary" {
		principal := rpcPrincipalFromGin(c)
		if principal == nil || principal.Type != rpc.PrincipalUser || principal.UserUUID == "" || principal.IsAPIKey || !principal.HasRole(rpc.RoleAdmin) {
			c.Status(http.StatusForbidden)
			return
		}
	}
	global.routeHandler(legacyAvailabilityShort, http.MethodGet+" "+path, legacyAvailabilityInstance)(c)
}

// The old tracker consumes a single synthetic connection per node. The core
// accounts for overlapping transports and keeps report frames out of the VM.
func observeLegacyAvailability(host *jsruntime.Host, online, offline moejs.Value) {
	stop := agentstate.ObservePresence(func(event agentstate.PresenceEvent) {
		host.RunOnLoop(func(vm *moejs.Runtime) {
			callback := offline
			if event.Online {
				callback = online
			}
			_ = host.RunJob(vm, "availability history presence", func() error {
				ctx := native.From(vm, map[string]any{"clientUuid": event.UUID, "connId": 1})
				_, err := vm.CallFunction(callback, moejs.Undefined(), ctx)
				return err
			})
		})
	})
	host.AddResource(stop)
}
