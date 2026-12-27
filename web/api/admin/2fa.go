package admin

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"image/png"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/database/accounts"
	"github.com/komari-monitor/komari/internal/credentialaction"
	"github.com/komari-monitor/komari/web/api"
	"github.com/komari-monitor/komari/web/security"
	"github.com/komari-monitor/komari/web/signonauth"
	"github.com/pquerna/otp/totp"
)

const (
	pending2FATTL         = 10 * time.Minute
	maxPending2FAEntries  = 512
	maxPending2FAAttempts = 5
)

type pending2FAChallenge struct {
	userUUID       string
	secret         string
	expiresAt      time.Time
	failedAttempts int
}

var (
	pending2FAMu sync.Mutex
	pending2FA   = make(map[string]pending2FAChallenge)
)

func storePending2FAChallenge(userUUID, secret string) (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	id := hex.EncodeToString(raw[:])
	now := time.Now()
	pending2FAMu.Lock()
	defer pending2FAMu.Unlock()
	for k, v := range pending2FA {
		if !now.Before(v.expiresAt) {
			delete(pending2FA, k)
		}
	}
	for len(pending2FA) >= maxPending2FAEntries {
		var oldestKey string
		var oldestTime time.Time
		for k, v := range pending2FA {
			if oldestKey == "" || v.expiresAt.Before(oldestTime) {
				oldestKey = k
				oldestTime = v.expiresAt
			}
		}
		if oldestKey == "" {
			break
		}
		delete(pending2FA, oldestKey)
	}
	pending2FA[id] = pending2FAChallenge{userUUID: userUUID, secret: secret, expiresAt: now.Add(pending2FATTL)}
	return id, nil
}

func lookupPending2FAChallenge(id, userUUID string) (string, bool) {
	if id == "" || userUUID == "" {
		return "", false
	}
	now := time.Now()
	pending2FAMu.Lock()
	defer pending2FAMu.Unlock()
	entry, ok := pending2FA[id]
	if !ok {
		return "", false
	}
	if !now.Before(entry.expiresAt) {
		delete(pending2FA, id)
		return "", false
	}
	if entry.userUUID != userUUID {
		return "", false
	}
	return entry.secret, true
}

func recordPending2FAFailure(id, userUUID string) bool {
	if id == "" || userUUID == "" {
		return false
	}
	now := time.Now()
	pending2FAMu.Lock()
	defer pending2FAMu.Unlock()
	entry, ok := pending2FA[id]
	if !ok {
		return false
	}
	if !now.Before(entry.expiresAt) {
		delete(pending2FA, id)
		return false
	}
	if entry.userUUID != userUUID {
		return false
	}
	entry.failedAttempts++
	if entry.failedAttempts >= maxPending2FAAttempts {
		delete(pending2FA, id)
		return true
	}
	pending2FA[id] = entry
	return false
}

func deletePending2FAChallenge(id string) {
	if id == "" {
		return
	}
	pending2FAMu.Lock()
	delete(pending2FA, id)
	pending2FAMu.Unlock()
}

func readEnable2FACode(c *gin.Context) string {
	if c.Request.Body != nil {
		origBody := c.Request.Body
		bodyBytes, err := io.ReadAll(io.LimitReader(origBody, 4096+1))
		c.Request.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(bodyBytes), origBody), origBody}
		if err == nil && len(bodyBytes) > 0 && len(bodyBytes) <= 4096 {
			var body struct {
				Code          string `json:"code"`
				TwoFACode     string `json:"2fa_code"`
				TwoFactorCode string `json:"two_factor_code"`
			}
			if err := json.Unmarshal(bodyBytes, &body); err == nil {
				if code := strings.TrimSpace(body.Code); code != "" {
					return code
				}
				if code := strings.TrimSpace(body.TwoFACode); code != "" {
					return code
				}
				if code := strings.TrimSpace(body.TwoFactorCode); code != "" {
					return code
				}
			}
		}
	}
	if code := strings.TrimSpace(c.GetHeader("X-2FA-Code")); code != "" {
		return code
	}
	return strings.TrimSpace(c.GetHeader("X-Two-Factor-Code"))
}

func Generate2FA(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	userUUID := c.GetString("uuid")
	if userUUID == "" {
		api.RespondError(c, http.StatusUnauthorized, "Invalid user")
		return
	}
	user, err := accounts.GetUserByUUID(userUUID)
	if err != nil {
		api.RespondError(c, http.StatusUnauthorized, "Invalid user")
		return
	}
	if user.TwoFactor != "" {
		if err := api.VerifySensitive2FA(c); err != nil {
			api.RespondError(c, http.StatusUnauthorized, err.Error())
			return
		}
	}
	secret, img, err := accounts.Generate2Fa()
	if err != nil {
		api.RespondError(c, 500, "Failed to generate TOTP: "+err.Error())
		return
	}
	challengeID, err := storePending2FAChallenge(userUUID, secret)
	if err != nil {
		api.RespondError(c, 500, "Failed to create TOTP challenge")
		return
	}
	security.SetStrictSensitiveCookie(c, security.TwoFactorSecretCookieName, challengeID, int(pending2FATTL.Seconds()))
	c.Header("Content-Type", "image/png")
	c.Writer.WriteHeader(200)
	png.Encode(c.Writer, img)
}

func Enable2FA(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	userUUID := c.GetString("uuid")
	challengeID, _ := c.Cookie(security.TwoFactorSecretCookieName)
	secret, ok := lookupPending2FAChallenge(challengeID, userUUID)
	code := readEnable2FACode(c)
	if !ok || userUUID == "" || code == "" {
		api.RespondError(c, 400, "TOTP secret or code not provided")
		return
	}
	user, err := accounts.GetUserByUUID(userUUID)
	if err != nil {
		api.RespondError(c, http.StatusUnauthorized, "Invalid user")
		return
	}
	if !totp.Validate(code, secret) {
		if recordPending2FAFailure(challengeID, userUUID) {
			security.ClearCookie(c, security.TwoFactorSecretCookieName, security.LegacyTwoFactorSecretCookieName)
		}
		api.RespondError(c, 400, "Invalid TOTP code")
		return
	}
	hasFactor, err := credentialaction.HasSecondFactor(c.Request.Context(), userUUID)
	if err != nil {
		api.RespondError(c, http.StatusServiceUnavailable, "Failed to verify second factor state")
		return
	}
	if user.TwoFactor != "" || hasFactor {
		if err := api.VerifySensitive2FA(c); err != nil {
			api.RespondError(c, http.StatusUnauthorized, err.Error())
			return
		}
	}
	err = accounts.Enable2Fa(userUUID, secret)
	if err != nil {
		api.RespondError(c, 500, "Failed to enable TOTP: "+err.Error())
		return
	}
	deletePending2FAChallenge(challengeID)
	security.ClearCookie(c, security.TwoFactorSecretCookieName, security.LegacyTwoFactorSecretCookieName)

	api.RespondSuccess(c, "TOTP enabled successfully")
}

func Disable2FA(c *gin.Context) {
	uuid, _ := c.Get("uuid")
	err := accounts.Disable2Fa(uuid.(string))
	if err != nil {
		api.RespondError(c, 500, "Failed to disable TOTP: "+err.Error())
		return
	}
	api.RespondSuccess(c, "")
}

func Verify2FA(c *gin.Context) {
	api.RespondSuccess(c, "2FA verified successfully")
}

// UnlockSignOn is separate from account-page verification and workspace unlocks.
func UnlockSignOn(c *gin.Context) {
	session, _ := c.Cookie(security.SessionCookieName)
	var token string
	var err error
	if c.GetBool("trusted_credential_verified") {
		token, err = signonauth.CreateVerified(api.GetPrincipal(c), session, c.GetString("trusted_credential_state"))
	} else {
		token, err = signonauth.Create(api.GetPrincipal(c), session)
	}
	if err != nil {
		api.RespondError(c, http.StatusUnauthorized, err.Error())
		return
	}
	http.SetCookie(c.Writer, &http.Cookie{Name: signonauth.CookieName, Value: token,
		Path: "/", MaxAge: int(signonauth.Lifetime.Seconds()),
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	http.SetCookie(c.Writer, &http.Cookie{Name: signonauth.LegacyCookieName,
		Path: "/api/admin/settings", MaxAge: -1,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	c.Header("Cache-Control", "no-store")
	api.RespondSuccess(c, gin.H{"expires_in": int(signonauth.Lifetime.Seconds())})
}
