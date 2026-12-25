// Package migration exposes the current startup phase to the migration guide.
package migration

import (
	"crypto/rand"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/cmd/flags"
	"github.com/komari-monitor/komari/internal/datadir"
	"github.com/komari-monitor/komari/web/api"
)

const PagePath = "/admin/database-migration"
const ModePath = "/api/admin/database-migration/mode"

// A restart can finish between two browser reads. A per-process identifier
// distinguishes the new listener even if both report the same mode.
var instance = rand.Text()

type Mode string

const (
	Import           Mode = "import"
	LegacyHistory    Mode = "legacy_history"
	TelemetryStorage Mode = "telemetry_storage"
	Ready            Mode = "ready"
)

// RegisterMode exposes only the phase name before login. Each migration
// controller still owns authorization and its own actions.
func RegisterMode(r *gin.Engine, mode Mode) {
	// The active generation only changes when a staged restore is published.
	// A restart by itself does not prove that the archive was accepted.
	layout, err := datadir.Open(flags.EffectiveDataDir())
	generation := ""
	if err == nil {
		generation = layout.Pointer.Generation
	}
	r.GET(ModePath, func(c *gin.Context) {
		c.Header("Cache-Control", "no-store")
		api.RespondSuccess(c, gin.H{"mode": mode, "instance": instance, "generation": generation})
	})
}

func RedirectOldPages(r *gin.Engine) {
	for _, path := range []string{"/admin/update/1.2.7", "/admin/update/storage-v4"} {
		r.GET(path, func(c *gin.Context) {
			c.Redirect(http.StatusTemporaryRedirect, PagePath)
		})
	}
}
