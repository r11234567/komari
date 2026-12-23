package admin

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/cmd/flags"
	"github.com/komari-monitor/komari/database/accounts"
	"github.com/komari-monitor/komari/database/auditlog"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/enrollment"
	"github.com/komari-monitor/komari/internal/agentsetup"
	"github.com/komari-monitor/komari/pkg/bindticket"
	"github.com/komari-monitor/komari/pkg/requestmeta"
	"github.com/komari-monitor/komari/web/api"
	"github.com/komari-monitor/komari/web/security"
	"github.com/r11234567/komari-proto/signatures"
)

func verifyAdminSession(c *gin.Context) (string, error) {
	p := api.GetPrincipal(c)
	if p == nil || p.UserUUID == "" || !p.HasRole(api.RoleAdmin) {
		return "", errors.New("administrator authentication is required")
	}
	return p.UserUUID, nil
}

func verifyBindTicketForAdmin(c *gin.Context) (string, error) {
	adminUUID, err := verifyAdminSession(c)
	if err != nil {
		return "", err
	}
	session, err := c.Cookie(security.SessionCookieName)
	if err != nil || session == "" {
		return "", errors.New("console session is required")
	}
	ticket, err := c.Cookie(security.BindTicketCookieName)
	if err != nil || ticket == "" {
		return "", errors.New("bind ticket is required; complete login on /bind-login first")
	}
	key := bindticket.SessionKey(accounts.SessionDigestKey(), session)
	claims, err := bindticket.VerifyWithEpoch(ticket, key, dbcore.CurrentSecurityEpoch())
	if err != nil {
		return "", err
	}
	if claims.Sub != adminUUID {
		return "", errors.New("bind ticket does not belong to the authenticated administrator")
	}
	return claims.Sub, nil
}

func activePanelPQFingerprint() (string, error) {
	key, err := enrollment.ActiveSigningKeyFor(signatures.MLDSA65)
	if err != nil {
		return "", err
	}
	if len(key.PublicKey) == 0 {
		return "", errors.New("no active ML-DSA-65 panel signing key is available")
	}
	sum := sha256.Sum256(key.PublicKey)
	return hex.EncodeToString(sum[:]), nil
}

func CreateBindPreauth(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	adminUUID, err := verifyBindTicketForAdmin(c)
	if err != nil {
		api.RespondError(c, http.StatusUnauthorized, err.Error())
		return
	}
	fingerprint, err := activePanelPQFingerprint()
	if err != nil {
		api.RespondError(c, http.StatusServiceUnavailable, err.Error())
		return
	}
	endpoint := strings.TrimSpace(agentsetup.HTTPSOrigin())
	if endpoint == "" {
		if origin, originErr := requestmeta.Origin(c.Request); originErr == nil && strings.HasPrefix(origin, "https://") {
			endpoint = origin
		}
	}
	if endpoint == "" {
		if origin := flags.EffectivePanelOrigin(); strings.HasPrefix(origin, "https://") {
			endpoint = origin
		}
	}
	if endpoint == "" {
		api.RespondError(c, http.StatusPreconditionFailed, "configure an HTTPS panel origin before generating a pre-authorized install command")
		return
	}
	token, expiresAt, err := enrollment.IssuePreauth(adminUUID, dbcore.CurrentSecurityEpoch())
	if err != nil {
		api.RespondError(c, http.StatusInternalServerError, err.Error())
		return
	}
	auditlog.Log(requestmeta.ClientIP(c.Request), adminUUID, "issued 15-minute enrollment pre-authorization token", "warn")
	api.RespondSuccess(c, gin.H{
		"token":          token,
		"fingerprint":    fingerprint,
		"endpoint":       endpoint,
		"expires_at":     expiresAt.UTC().Format(time.RFC3339),
		"expires_in":     int(enrollment.PreauthTTL.Seconds()),
		"used_count":     0,
		"remaining_uses": enrollment.MaxPreauthUses,
		"max_uses":       enrollment.MaxPreauthUses,
		"enrolled_nodes": []enrollment.PreauthEnrolledNode{},
	})
}

func GetBindPreauthStatus(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	adminUUID, err := verifyAdminSession(c)
	if err != nil {
		api.RespondError(c, http.StatusUnauthorized, err.Error())
		return
	}
	status, ok := enrollment.GetActivePreauthStatus(adminUUID, dbcore.CurrentSecurityEpoch())
	if !ok {
		api.RespondSuccess(c, gin.H{
			"active":         false,
			"used_count":     0,
			"remaining_uses": 0,
			"max_uses":       enrollment.MaxPreauthUses,
			"enrolled_nodes": []enrollment.PreauthEnrolledNode{},
		})
		return
	}
	api.RespondSuccess(c, gin.H{
		"active":         true,
		"expires_at":     status.ExpiresAt.UTC().Format(time.RFC3339),
		"used_count":     status.UsedCount,
		"remaining_uses": status.RemainingUses,
		"max_uses":       status.MaxUses,
		"enrolled_nodes": status.EnrolledNodes,
	})
}

func RevokeBindPreauth(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	// Revoking only requires an authenticated administrator session so an operator
	// can still cancel a 15-minute preauth token after the 2-minute Bind Ticket expires.
	adminUUID, err := verifyAdminSession(c)
	if err != nil {
		api.RespondError(c, http.StatusUnauthorized, err.Error())
		return
	}
	enrollment.RevokePreauthByAdmin(adminUUID)
	auditlog.Log(requestmeta.ClientIP(c.Request), adminUUID, "revoked enrollment pre-authorization tokens", "info")
	api.RespondSuccess(c, gin.H{"revoked": true})
}
