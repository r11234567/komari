package admin

import (
	"github.com/komari-monitor/komari/pkg/requestmeta"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/database/auditlog"
	"github.com/komari-monitor/komari/database/clients"
	"github.com/komari-monitor/komari/internal/agentupgrade"
	"github.com/komari-monitor/komari/web/api"
)

func ListAgentUpgrades(c *gin.Context) {
	allClients, _ := clients.GetAllClientBasicInfo()
	versions := make(map[string]string, len(allClients))
	for _, client := range allClients {
		versions[client.UUID] = client.Version
	}
	intents, err := agentupgrade.ListActive(versions)
	if err != nil {
		api.RespondError(c, http.StatusInternalServerError, err.Error())
		return
	}
	latest, checkedAt := agentupgrade.LatestAgentRelease(c.Request.Context())
	resp := gin.H{
		"intents":        intents,
		"latest_version": latest,
	}
	if !checkedAt.IsZero() {
		resp["latest_checked_at"] = checkedAt.Format(time.RFC3339)
	}
	api.RespondSuccess(c, resp)
}

func ScheduleAgentUpgrades(c *gin.Context) {
	var req struct {
		AgentIDs      []string `json:"agent_ids"`
		TargetVersion string   `json:"target_version"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		api.RespondError(c, http.StatusBadRequest, err.Error())
		return
	}
	created, err := agentupgrade.Schedule(req.AgentIDs, req.TargetVersion)
	if err != nil {
		api.RespondError(c, http.StatusBadRequest, err.Error())
		return
	}
	actor, _ := c.Get("uuid")
	actorStr, _ := actor.(string)
	auditlog.Log(requestmeta.ClientIP(c.Request), actorStr, "schedule agent upgrade to "+strings.TrimSpace(req.TargetVersion)+" for "+strings.Join(req.AgentIDs, ","), "warn")
	api.RespondSuccess(c, gin.H{"intents": created})
}

func CancelAgentUpgrade(c *gin.Context) {
	agentID := strings.TrimSpace(c.Param("agent_id"))
	if err := agentupgrade.Cancel(agentID); err != nil {
		api.RespondError(c, http.StatusBadRequest, err.Error())
		return
	}
	actor, _ := c.Get("uuid")
	actorStr, _ := actor.(string)
	auditlog.Log(requestmeta.ClientIP(c.Request), actorStr, "cancel agent upgrade for "+agentID, "info")
	api.RespondSuccess(c, gin.H{"cancelled": true})
}

// GetAgentUpgradeIntent serves signed non-secret upgrade metadata to komari-host.
func GetAgentUpgradeIntent(c *gin.Context) {
	agentID := strings.TrimSpace(c.Query("agent_id"))
	if agentID == "" {
		c.Status(http.StatusNoContent)
		return
	}
	intent, err := agentupgrade.Get(agentID)
	if err != nil {
		api.RespondError(c, http.StatusInternalServerError, err.Error())
		return
	}
	if intent == nil {
		c.Status(http.StatusNoContent)
		return
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, intent)
}
