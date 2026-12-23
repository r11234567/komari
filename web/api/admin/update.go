package admin

import (
	"github.com/komari-monitor/komari/pkg/requestmeta"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/database/accounts"
	"github.com/komari-monitor/komari/database/auditlog"
	"github.com/komari-monitor/komari/internal/credentialaction"
	"github.com/komari-monitor/komari/internal/datadir"
	"github.com/komari-monitor/komari/utils/geoip"
	"github.com/komari-monitor/komari/web/api"
)

// update.go
// 文件/二进制/敏感操作类的更新接口，保留为 REST handler（不走 RPC 桥）。
// 由原 web/api/admin/update/ 子包合并而来。

func UpdateUser(c *gin.Context) {
	var req struct {
		Uuid     string  `json:"uuid" binding:"required"`
		Name     *string `json:"username"`
		Password *string `json:"password"`
		SsoType  *string `json:"sso_type"`
		TwoFa    string  `json:"2fa_code"`
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		api.RespondError(c, 400, "Invalid or missing request body: "+err.Error())
		return
	}
	if req.Password == nil && req.Name == nil {
		api.RespondError(c, 400, "At least one field (username or password) must be provided")
		return
	}
	if req.Name != nil && len(*req.Name) < 3 {
		api.RespondError(c, 400, "Username must be at least 3 characters long")
		return
	}
	if req.Password != nil {
		if err := accounts.ValidatePasswordStrength(*req.Password); err != nil {
			api.RespondError(c, http.StatusBadRequest, err.Error())
			return
		}
	}
	callerUUID, _ := c.Get("uuid")
	actorUUID, _ := callerUUID.(string)
	if actorUUID == "" || req.Uuid != actorUUID {
		api.RespondError(c, http.StatusForbidden, "Cannot modify another user's account")
		return
	}
	if req.Password != nil {
		c.Set("credential_action_resource", credentialaction.PasswordResource(req.Uuid))
	}
	c.Set("2fa_code", req.TwoFa)
	if err := api.VerifySensitive2FA(c); err != nil {
		api.RespondError(c, http.StatusUnauthorized, err.Error())
		return
	}
	if err := accounts.UpdateUser(req.Uuid, req.Name, req.Password, req.SsoType); err != nil {
		api.RespondError(c, 500, "Failed to update user: "+err.Error())
		return
	}
	auditlog.Log(requestmeta.ClientIP(c.Request), actorUUID, "User updated", "warn")
	api.RespondSuccess(c, gin.H{"uuid": req.Uuid})
}

func UpdateMmdbGeoIP(c *gin.Context) {
	if err := geoip.UpdateDatabase(); err != nil {
		api.RespondError(c, 500, "Failed to update GeoIP database "+err.Error())
		return
	}
	uuid, _ := c.Get("uuid")
	auditlog.Log(requestmeta.ClientIP(c.Request), uuid.(string), "GeoIP database updated", "info")
	api.RespondSuccess(c, nil)
}

func isAllowedFaviconData(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	if len(data) >= 4 && data[0] == 0x00 && data[1] == 0x00 && data[2] == 0x01 && data[3] == 0x00 {
		return true
	}
	detected := http.DetectContentType(data)
	switch detected {
	case "image/x-icon", "image/vnd.microsoft.icon", "image/png", "image/jpeg", "image/gif", "image/webp":
		return true
	default:
		return false
	}
}

func UploadFavicon(c *gin.Context) {
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 5<<20) // 5MB
	data, err := io.ReadAll(c.Request.Body)
	if err != nil {
		if strings.Contains(err.Error(), "request body too large") {
			api.RespondError(c, http.StatusRequestEntityTooLarge, "File too large. Maximum size is 5MB")
		} else {
			api.RespondError(c, http.StatusBadRequest, err.Error())
		}
		return
	}
	if !isAllowedFaviconData(data) {
		api.RespondError(c, http.StatusBadRequest, "Invalid favicon image format")
		return
	}
	if err := os.WriteFile(datadir.Resolve("./data/favicon.ico"), data, 0644); err != nil {
		api.RespondError(c, http.StatusInternalServerError, "Failed to save favicon: "+err.Error())
		return
	}
	uuid, _ := c.Get("uuid")
	auditlog.Log(requestmeta.ClientIP(c.Request), uuid.(string), "Favicon uploaded", "info")
	api.RespondSuccess(c, nil)
}

func DeleteFavicon(c *gin.Context) {
	if err := os.Remove(datadir.Resolve("./data/favicon.ico")); err != nil {
		if !os.IsNotExist(err) {
			api.RespondError(c, http.StatusInternalServerError, "Failed to delete favicon: "+err.Error())
			return
		}
	}
	uuid, _ := c.Get("uuid")
	auditlog.Log(requestmeta.ClientIP(c.Request), uuid.(string), "Favicon restored to default", "info")
	api.RespondSuccess(c, nil)
}
