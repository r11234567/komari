package admin

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/internal/qgaalerts"
	"github.com/komari-monitor/komari/pkg/rpc"
	"github.com/komari-monitor/komari/web/api"
)

func ListQGAOperations(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	p := api.GetPrincipal(c)
	isToken := p != nil && p.APIToken != nil && p.HasAPIScope(rpc.ScopeQGARead)
	if c.GetString("session") == "" && !isToken {
		api.RespondError(c, http.StatusForbidden, "An administrator browser session or qga:read API token is required")
		return
	}
	rows, err := qgaalerts.Recent(c.Request.Context(), dbcore.GetDBInstance())
	if err != nil {
		api.RespondError(c, http.StatusInternalServerError, "Could not load QGA operations")
		return
	}
	if isToken {
		filtered := make([]qgaalerts.Observation, 0, len(rows))
		for _, row := range rows {
			if p.AllowsAgent(row.Node) {
				filtered = append(filtered, row)
			}
		}
		rows = filtered
	}
	api.RespondSuccess(c, rows)
}
