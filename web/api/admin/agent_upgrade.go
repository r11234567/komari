package admin

import (
	"encoding/json"
	"github.com/komari-monitor/komari/pkg/requestmeta"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/database/auditlog"
	"github.com/komari-monitor/komari/database/clients"
	"github.com/komari-monitor/komari/database/enrollment"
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
	latest, source, fallback, checkedAt := agentupgrade.LatestReleaseInfo(c.Request.Context(), versions)
	resp := gin.H{
		"intents":          intents,
		"statuses":         agentupgrade.ListStatuses(),
		"latest_version":   latest,
		"latest_source":    source,
		"fallback_version": fallback,
	}
	if !checkedAt.IsZero() {
		resp["latest_checked_at"] = checkedAt.Format(time.RFC3339)
	}
	api.RespondSuccess(c, resp)
}

func ScheduleAgentUpgrades(c *gin.Context) {
	var req struct {
		AgentIDs       []string `json:"agent_ids"`
		TargetVersion  string   `json:"target_version"`
		AllowDowngrade bool     `json:"allow_downgrade"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		api.RespondError(c, http.StatusBadRequest, err.Error())
		return
	}
	if req.AllowDowngrade {
		api.RespondError(c, http.StatusBadRequest, "panel-managed upgrades do not support allow_downgrade; run sudo komari-host sync-panel-upgrade --allow-downgrade on the host instead")
		return
	}
	targetVersion := strings.TrimSpace(req.TargetVersion)
	if err := agentupgrade.ValidateTargetTagFormat(targetVersion); err != nil {
		api.RespondError(c, http.StatusBadRequest, err.Error())
		return
	}
	if len(req.AgentIDs) == 0 {
		api.RespondError(c, http.StatusBadRequest, "at least one agent_id is required")
		return
	}
	seen := make(map[string]struct{}, len(req.AgentIDs))
	deduped := make([]string, 0, len(req.AgentIDs))
	for _, rawID := range req.AgentIDs {
		id := strings.TrimSpace(rawID)
		if id == "" {
			api.RespondError(c, http.StatusBadRequest, "agent_id must not be empty")
			return
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		deduped = append(deduped, id)
	}
	for _, id := range deduped {
		client, err := clients.GetClientByUUID(id)
		if err != nil || strings.TrimSpace(client.UUID) == "" {
			api.RespondError(c, http.StatusBadRequest, "agent "+id+" does not exist")
			return
		}
		cred, err := enrollment.GetCredential(id)
		if err != nil {
			api.RespondError(c, http.StatusBadRequest, "agent "+id+" has no active enrollment credential")
			return
		}
		if cred.RevokedAt != nil {
			api.RespondError(c, http.StatusBadRequest, "agent "+id+" credentials are revoked")
			return
		}
		if err := agentupgrade.ValidateTargetForNode(agentupgrade.NodeInfo{
			UUID:           client.UUID,
			OS:             client.OS,
			Virtualization: client.Virtualization,
			Version:        client.Version,
		}, targetVersion); err != nil {
			api.RespondError(c, http.StatusBadRequest, err.Error())
			return
		}
	}
	created, err := agentupgrade.Schedule(deduped, targetVersion)
	if err != nil {
		api.RespondError(c, http.StatusBadRequest, err.Error())
		return
	}
	actor, _ := c.Get("uuid")
	actorStr, _ := actor.(string)
	auditlog.Log(requestmeta.ClientIP(c.Request), actorStr, "schedule agent upgrade to "+targetVersion+" for "+strings.Join(deduped, ","), "warn")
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

const maxUpgradeStatusBodyBytes = 16 << 10

// ReportAgentUpgradeStatus accepts signed progress and failure reports from komari-host.
func ReportAgentUpgradeStatus(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	body, err := io.ReadAll(io.LimitReader(c.Request.Body, maxUpgradeStatusBodyBytes+1))
	if err != nil || len(body) > maxUpgradeStatusBodyBytes {
		api.RespondError(c, http.StatusBadRequest, "invalid upgrade status payload")
		return
	}
	var report agentupgrade.UpgradeStatusReport
	if err := json.Unmarshal(body, &report); err != nil {
		api.RespondError(c, http.StatusBadRequest, "invalid upgrade status JSON")
		return
	}
	if err := agentupgrade.RecordStatus(report); err != nil {
		api.RespondError(c, http.StatusUnauthorized, err.Error())
		return
	}
	c.JSON(http.StatusOK, gin.H{"status": "ok"})
}
