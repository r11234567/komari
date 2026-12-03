package public

import (
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/internal/plugin"
	"github.com/komari-monitor/komari/web/security"
)

// ServePluginFile serves a public iframe page declared in a plugin manifest
// (visibility=public). It is reachable without authentication; the plugin
// must be enabled and the requested file must be listed as a public page.
func ServePluginFile(c *gin.Context) {
	if plugin.ServeLegacyIPQARead(c) || plugin.ServeLegacyAvailabilityRead(c) || plugin.ServeLegacyUnlockRead(c) ||
		plugin.ServeLegacyForecast(c, c.Param("short"), strings.TrimPrefix(c.Param("filepath"), "/"), false) {
		return
	}
	security.ServeSandboxedPluginPage(c, plugin.OpenPublicFile, false)
}
