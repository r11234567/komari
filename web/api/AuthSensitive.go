package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/database/accounts"
	"github.com/komari-monitor/komari/internal/credentialaction"
	credential "github.com/komari-monitor/komari/internal/trustedcredential"
	"github.com/komari-monitor/komari/pkg/rpc"
	"github.com/komari-monitor/komari/web/security"
)

const (
	max2FABodyBytes              = 64 << 10
	maxSensitive2FAReplayEntries = 4096
)

var sensitive2FAReplayCache = struct {
	sync.Mutex
	used map[string]time.Time
}{used: make(map[string]time.Time)}

func RequireSensitive2FA() gin.HandlerFunc {
	return func(c *gin.Context) {
		if err := VerifySensitive2FA(c); err != nil {
			RespondError(c, http.StatusUnauthorized, err.Error())
			c.Abort()
			return
		}
		// 标记本请求已通过敏感操作校验，避免下游（RPC 边界）重复校验。
		c.Set("sensitive_2fa_verified", true)
		c.Next()
	}
}

// VerifySensitive2FACore 传输无关的 2FA 校验核心。
// 输入原始值:userUUID、2FA code、是否为 API Key。
// API keys never satisfy fresh 2FA. Users without configured 2FA are rejected.
func VerifySensitive2FACore(userUUID, code string, isAPIKey bool) error {
	if isAPIKey {
		return err2FARequired()
	}
	if userUUID == "" {
		return err2FARequired()
	}
	user, err := accounts.GetUserByUUID(userUUID)
	if err != nil {
		return err
	}
	if user.TwoFactor == "" {
		return err2FARequired()
	}
	if code == "" {
		return err2FARequired()
	}
	valid, err := accounts.Verify2Fa(userUUID, code)
	if err != nil {
		return err
	}
	if !valid {
		return err2FAInvalid()
	}
	if !claimSensitive2FACode(userUUID, code, time.Now()) {
		return err2FAInvalid()
	}
	return nil
}

func claimSensitive2FACode(userUUID, code string, now time.Time) bool {
	key := userUUID + "\x00" + code
	sensitive2FAReplayCache.Lock()
	defer sensitive2FAReplayCache.Unlock()
	for cached, expiresAt := range sensitive2FAReplayCache.used {
		if !expiresAt.After(now) {
			delete(sensitive2FAReplayCache.used, cached)
		}
	}
	if sensitive2FAReplayCache.used[key].After(now) {
		return false
	}
	for len(sensitive2FAReplayCache.used) >= maxSensitive2FAReplayEntries {
		var oldestKey string
		var oldestExp time.Time
		for cached, expiresAt := range sensitive2FAReplayCache.used {
			if oldestKey == "" || expiresAt.Before(oldestExp) {
				oldestKey = cached
				oldestExp = expiresAt
			}
		}
		if oldestKey == "" {
			break
		}
		delete(sensitive2FAReplayCache.used, oldestKey)
	}
	sensitive2FAReplayCache.used[key] = now.Add(90 * time.Second)
	return true
}

// VerifySensitive2FA gin 适配层:从 gin.Context 提取参数后委托核心校验。
func VerifySensitive2FA(c *gin.Context) error {
	if token := c.GetHeader(credentialaction.Header); token != "" {
		p := GetPrincipal(c)
		if p == nil || p.Type != rpc.PrincipalUser || p.IsAPIKey {
			return err2FARequired()
		}
		session, _ := c.Cookie(security.SessionCookieName)
		ctx := rpc.NewContextWithMeta(c.Request.Context(), &rpc.ContextMeta{Principal: p, UserUUID: p.UserUUID, SessionToken: session})
		purpose := credential.SensitiveOperation
		resource := credentialaction.RESTResource(c.Request.Method, c.Request.URL.Path)
		if target := c.GetString("credential_action_resource"); target != "" {
			resource = target
		}
		switch c.Request.URL.Path {
		case "/api/admin/2fa/verify":
			resource = credentialaction.AccountEntry
		case "/api/admin/2fa/sign-on":
			purpose, resource = credential.LoginSettings, credentialaction.LoginSettings
		}
		if purpose == credential.LoginSettings {
			state, err := credentialaction.SessionState(ctx, p.UserUUID, session)
			if err != nil {
				return err
			}
			c.Set("trusted_credential_state", state)
		}
		if _, err := credentialaction.Consume(ctx, token, purpose, resource); err != nil {
			return err
		}
		c.Set("trusted_credential_verified", true)
		return nil
	}
	principal := GetPrincipal(c)
	isAPIKey := principal != nil && principal.IsAPIKey
	uuidRaw, _ := c.Get("uuid")
	uuid, _ := uuidRaw.(string)
	code := get2FACode(c)
	var sudoCtx context.Context
	if principal != nil && principal.Type == rpc.PrincipalUser && !principal.IsAPIKey {
		session, _ := c.Cookie(security.SessionCookieName)
		if session != "" {
			sudoCtx = rpc.NewContextWithMeta(c.Request.Context(), &rpc.ContextMeta{Principal: principal, UserUUID: principal.UserUUID, SessionToken: session})
		}
	}
	if code == "" && sudoCtx != nil {
		resource := credentialaction.RESTResource(c.Request.Method, c.Request.URL.Path)
		if target := c.GetString("credential_action_resource"); target != "" {
			resource = target
		}
		if c.Request.URL.Path == "/api/admin/2fa/sign-on" {
			resource = credentialaction.LoginSettings
		}
		if _, ok := credentialaction.SudoActive(sudoCtx); ok {
			if !credentialaction.IsStrictFreshResource(resource) {
				if c.Request.URL.Path == "/api/admin/2fa/sign-on" {
					session, _ := c.Cookie(security.SessionCookieName)
					state, err := credentialaction.SessionState(sudoCtx, principal.UserUUID, session)
					if err != nil {
						return err
					}
					if state != "" {
						c.Set("trusted_credential_state", state)
						c.Set("trusted_credential_verified", true)
					}
				}
				c.Set("sensitive_sudo_verified", true)
				return nil
			}
			return &sensitive2FAError{"fresh 2FA verification is required"}
		}
	}
	if err := VerifySensitive2FACore(uuid, code, isAPIKey); err != nil {
		return err
	}
	if sudoCtx != nil {
		credentialaction.GrantSudo(sudoCtx)
	}
	return nil
}

func get2FACode(c *gin.Context) string {
	if code, ok := c.Get("2fa_code"); ok {
		if codeString, ok := code.(string); ok && codeString != "" {
			return codeString
		}
	}
	if code := c.GetHeader("X-2FA-Code"); code != "" {
		return code
	}
	if code := c.GetHeader("X-Two-Factor-Code"); code != "" {
		return code
	}
	if c.Request.Body == nil || c.Request.Method == http.MethodGet {
		return ""
	}
	mediaType, _, err := mime.ParseMediaType(c.GetHeader("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return ""
	}
	origBody := c.Request.Body
	bodyBytes, err := io.ReadAll(io.LimitReader(origBody, max2FABodyBytes+1))
	c.Request.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(bodyBytes), origBody), origBody}
	if err != nil || len(bodyBytes) == 0 || len(bodyBytes) > max2FABodyBytes {
		return ""
	}
	var body map[string]interface{}
	if err := json.Unmarshal(bodyBytes, &body); err != nil {
		return ""
	}
	for _, key := range []string{"2fa_code", "two_factor_code", "otp"} {
		if value, ok := body[key].(string); ok && value != "" {
			return value
		}
	}
	return ""
}

func err2FARequired() error {
	return &sensitive2FAError{"2FA code is required"}
}

func err2FAInvalid() error {
	return &sensitive2FAError{"Invalid 2FA code"}
}

type sensitive2FAError struct {
	message string
}

func (e *sensitive2FAError) Error() string {
	return e.message
}
