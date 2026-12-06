package public

import (
	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/internal/plugin"
	"github.com/komari-monitor/komari/web/security"
)

// ServePluginFile handles the public plugin namespace, including registered
// read APIs and sandboxed files belonging to manifest-declared public pages.
func ServePluginFile(c *gin.Context) {
	if plugin.ServePublicRoute(c) {
		return
	}
	security.ServeSandboxedPluginPage(c, plugin.OpenPublicFile, false)
}
