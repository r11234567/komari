package admin

import (
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/internal/qgaalerts"
	"github.com/komari-monitor/komari/web/api"
)

func ListQGAOperations(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	if c.GetString("session") == "" {
		api.RespondError(c, http.StatusForbidden, "An administrator browser session is required")
		return
	}
	rows, err := qgaalerts.Recent(c.Request.Context(), dbcore.GetDBInstance())
	if err != nil {
		api.RespondError(c, http.StatusInternalServerError, "Could not load QGA operations")
		return
	}
	api.RespondSuccess(c, rows)
}
