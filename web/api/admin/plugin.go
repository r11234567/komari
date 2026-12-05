package admin

import (
	"bytes"
	_ "embed"
	"html"
	"io"
	"net/http"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/cmd/flags"
	"github.com/komari-monitor/komari/database/auditlog"
	"github.com/komari-monitor/komari/internal/credentialaction"
	"github.com/komari-monitor/komari/internal/plugin"
	"github.com/komari-monitor/komari/pkg/rpc"
	"github.com/komari-monitor/komari/web/api"
	"github.com/komari-monitor/komari/web/security"
)

// UploadPlugin installs a plugin ZIP package. The request body is the raw
// ZIP, mirroring UploadTheme.
func UploadPlugin(c *gin.Context) {
	if !requirePluginAdministrator(c) {
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, pluginMarketPackageMaxSize)

	tempFile, err := os.CreateTemp("", "komari-plugin-*.zip")
	if err != nil {
		api.RespondError(c, http.StatusInternalServerError, "保存文件失败: "+err.Error())
		return
	}
	tempPath := tempFile.Name()
	defer func() { _ = os.Remove(tempPath) }()
	if written, err := io.Copy(tempFile, c.Request.Body); err != nil || written == 0 {
		_ = tempFile.Close()
		api.RespondError(c, http.StatusBadRequest, "invalid or oversized plugin archive")
		return
	}
	if err := tempFile.Close(); err != nil {
		api.RespondError(c, http.StatusInternalServerError, "保存文件失败: "+err.Error())
		return
	}

	info, err := plugin.InstallOrStageZip(tempPath, "Direct upload", "", "", api.GetPrincipal(c).UserUUID)
	if err != nil {
		api.RespondError(c, http.StatusBadRequest, err.Error())
		return
	}
	auditPluginInstall(c.ClientIP(), api.GetPrincipal(c).UserUUID, info)
	api.RespondSuccessMessage(c, pluginInstallMessage(info), info)
}

func pluginInstallMessage(info plugin.PackageInstallResult) string {
	if info.RequiresApproval {
		return "Plugin staged; review and 2FA approval required"
	}
	return "Plugin updated with existing permissions"
}

func auditPluginInstall(ip, actor string, info plugin.PackageInstallResult) {
	action := "update plugin with existing grant:"
	if info.RequiresApproval {
		action = "stage plugin for approval:"
	}
	auditlog.Log(ip, actor, action+info.Short+":"+info.Digest, "info")
}

func requirePluginAdministrator(c *gin.Context) bool {
	p := api.GetPrincipal(c)
	if p == nil || p.Type != rpc.PrincipalUser || p.UserUUID == "" || p.IsAPIKey || !p.HasRole(rpc.RoleAdmin) {
		api.RespondError(c, http.StatusUnauthorized, "interactive administrator required")
		return false
	}
	return true
}

var pluginSandboxCheck = struct {
	sync.Mutex
	checkedAt time.Time
	detail    string
}{}

// CheckPluginSandbox probes the same Worker used to start installed plugins.
func CheckPluginSandbox(c *gin.Context) {
	if !requirePluginAdministrator(c) {
		return
	}
	pluginSandboxCheck.Lock()
	maxAge := 30 * time.Second
	if c.Query("refresh") == "1" {
		maxAge = 3 * time.Second
	}
	if time.Since(pluginSandboxCheck.checkedAt) >= maxAge {
		pluginSandboxCheck.detail = ""
		if err := plugin.CheckWorkerSandbox(); err != nil {
			detail := []rune(err.Error())
			pluginSandboxCheck.detail = string(detail[:min(len(detail), 768)])
		}
		pluginSandboxCheck.checkedAt = time.Now()
	}
	detail := pluginSandboxCheck.detail
	checkedAt := pluginSandboxCheck.checkedAt
	pluginSandboxCheck.Unlock()
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{"ready": detail == "", "detail": detail, "checkedAt": checkedAt,
		"docker":       strings.EqualFold(strings.TrimSpace(os.Getenv("KOMARI_DEPLOYMENT")), "docker"),
		"legacyEgress": strings.EqualFold(strings.TrimSpace(os.Getenv("KOMARI_PLUGIN_ALLOW_PRIVATE_NET")), "true")})
}

func GetPluginEgress(c *gin.Context) {
	if !requirePluginAdministrator(c) {
		return
	}
	digest, grants, draft, revision, err := plugin.PluginEgress(c.Param("short"))
	if err != nil {
		api.RespondError(c, http.StatusConflict, err.Error())
		return
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{"digest": digest, "grants": grants, "draft": draft, "revision": strconv.FormatUint(revision, 10)})
}

func ListPluginsAwaitingLegacyReview(c *gin.Context) {
	if !requirePluginAdministrator(c) {
		return
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{"plugins": plugin.LegacyReviewRequiredPlugins()})
}

func GetPluginJobTargetDraft(c *gin.Context) {
	if !requirePluginAdministrator(c) {
		return
	}
	c.Header("Cache-Control", "no-store")
	nodes := plugin.PluginJobTargetDraft(c.Param("short"), c.Query("digest"))
	c.JSON(http.StatusOK, gin.H{"agentIds": nodes})
}

func SetPluginEgress(c *gin.Context) {
	RequireLegacyPluginOrigin(c)
	if c.IsAborted() {
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 16<<10)
	var request struct {
		Digest   string               `json:"digest"`
		Revision string               `json:"revision"`
		Grant    *plugin.EgressGrant  `json:"grant"`
		Grants   []plugin.EgressGrant `json:"grants"`
		Remove   bool                 `json:"remove"`
		Preview  bool                 `json:"preview"`
	}
	if err := c.ShouldBindJSON(&request); err != nil {
		c.Status(http.StatusBadRequest)
		return
	}
	revision, err := strconv.ParseUint(request.Revision, 10, 64)
	if err != nil || strconv.FormatUint(revision, 10) != request.Revision {
		c.Status(http.StatusBadRequest)
		return
	}
	short := c.Param("short")
	grants := request.Grants
	if request.Grant != nil {
		if grants != nil {
			c.Status(http.StatusBadRequest)
			return
		}
		grants = []plugin.EgressGrant{*request.Grant}
	}
	if request.Remove && (request.Preview || len(grants) != 1) {
		c.Status(http.StatusBadRequest)
		return
	}
	if !request.Remove {
		grants, err = plugin.ValidateEgressGrants(grants)
		if err != nil {
			api.RespondError(c, http.StatusBadRequest, err.Error())
			return
		}
	}
	if request.Preview {
		digest, _, _, current, err := plugin.PluginEgress(short)
		if err != nil || digest != request.Digest || current != revision {
			api.RespondError(c, http.StatusConflict, plugin.ErrEgressConflict.Error())
			return
		}
		c.Header("Cache-Control", "no-store")
		c.JSON(http.StatusOK, grants)
		return
	}
	session, _ := c.Cookie(security.SessionCookieName)
	if session == "" {
		c.Status(http.StatusUnauthorized)
		return
	}
	principal := api.GetPrincipal(c)
	ctx := rpc.NewContextWithMeta(c.Request.Context(), &rpc.ContextMeta{
		Principal: principal, UserUUID: principal.UserUUID, SessionToken: session,
	})
	targets := []string{short, request.Digest, request.Revision}
	for _, grant := range grants {
		targets = append(targets, grant.Endpoint, grant.Destination())
	}
	err = plugin.SetPluginEgress(short, request.Digest, revision, grants, request.Remove, func() error {
		return credentialaction.RequireAction(credentialaction.WithToken(ctx, c.GetHeader(credentialaction.Header)),
			"plugin-egress:add", targets...)
	})
	if err != nil {
		status := http.StatusForbidden
		if err == plugin.ErrEgressConflict {
			status = http.StatusConflict
		}
		api.RespondError(c, status, err.Error())
		return
	}
	for _, grant := range grants {
		auditlog.Log(c.ClientIP(), principal.UserUUID, "update plugin egress:"+short+":"+grant.Endpoint+":"+grant.Destination()+
			":remove="+strconv.FormatBool(request.Remove), "info")
	}
	c.Status(http.StatusNoContent)
}

// ServePluginFile serves a declared iframe page asset from an installed plugin
// directory inside a sandboxed origin without session cookie access.
func ServePluginFile(c *gin.Context) {
	name := strings.TrimPrefix(c.Param("filepath"), "/")
	short := c.Param("short")
	principal := api.GetPrincipal(c)
	session, _ := c.Cookie(security.SessionCookieName)
	if session != "" && principal != nil && principal.Type == rpc.PrincipalUser && !principal.IsAPIKey && principal.HasRole(rpc.RoleAdmin) {
		if serveLegacyBridgedPage(c, short, name, session) {
			return
		}
	}
	security.ServeSandboxedPluginPage(c, plugin.OpenAdminPageFile, true)
}

//go:embed plugin_page_bridge.js
var legacyPageBootstrap string

func serveLegacyBridgedPage(c *gin.Context, short, name, session string) bool {
	generation, token, routes := plugin.LegacyAdminPageSession(short, name, session)
	if generation == 0 {
		return false
	}
	file, err := plugin.OpenAdminPageFile(short, name)
	if err != nil {
		c.Status(http.StatusNotFound)
		return true
	}
	defer file.Close()
	const maxPage = 512 << 10
	document, err := io.ReadAll(io.LimitReader(file, maxPage+1))
	if err != nil || len(document) > maxPage || plugin.RuntimeGeneration(short) != generation {
		c.Status(http.StatusBadRequest)
		return true
	}
	// Keep the original doctype ahead of the compatibility script.
	index := 0
	if first := bytes.IndexByte(document, '>'); first >= 0 && strings.EqualFold(strings.TrimSpace(string(document[:first])), "<!doctype html") {
		index = first + 1
	}
	bootstrap := `<script data-generation="` + strconv.FormatUint(generation, 10) + `" data-session="` + token +
		`" data-routes="` + html.EscapeString(strings.Join(routes, "\n")) + `">` + legacyPageBootstrap + `</script>`
	page := bytes.Join([][]byte{document[:index], []byte(bootstrap), document[index:]}, nil)
	c.Header("X-Content-Type-Options", "nosniff")
	c.Header("Content-Security-Policy", "sandbox allow-scripts allow-modals allow-forms; default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; frame-ancestors 'self'; form-action 'none'; base-uri 'none'")
	c.Header("Cache-Control", "no-store")
	c.Data(http.StatusOK, "text/html; charset=utf-8", page)
	return true
}

// RequireLegacyPluginOrigin checks interactive panel identity and same origin
// before a request can invoke a legacy plugin action.
func RequireLegacyPluginOrigin(c *gin.Context) {
	if !requirePluginAdministrator(c) {
		c.Abort()
		return
	}
	origin := c.GetHeader("Origin")
	if origin == "" || !security.OriginMatchesRequest(origin, c.Request) ||
		(flags.EffectivePanelOrigin() != "" && origin != flags.EffectivePanelOrigin()) {
		c.AbortWithStatus(http.StatusForbidden)
		return
	}
}

func CallPluginPageBridge(c *gin.Context) {
	RequireLegacyPluginOrigin(c)
	if c.IsAborted() {
		return
	}
	c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, 128<<10)
	var payload struct {
		Short      string                        `json:"short"`
		File       string                        `json:"file"`
		Generation string                        `json:"generation"`
		Token      string                        `json:"token"`
		Renew      bool                          `json:"renew"`
		Request    *rpc.JsonRpcRequest           `json:"request"`
		HTTP       *plugin.LegacyPageHTTPRequest `json:"http"`
	}
	if err := c.ShouldBindJSON(&payload); err != nil {
		c.AbortWithStatus(http.StatusBadRequest)
		return
	}
	generation, err := strconv.ParseUint(payload.Generation, 10, 64)
	if err != nil || generation == 0 || (payload.Renew && (payload.Request != nil || payload.HTTP != nil)) ||
		(!payload.Renew && (payload.Request == nil) == (payload.HTTP == nil)) {
		c.AbortWithStatus(http.StatusBadRequest)
		return
	}
	session, err := c.Cookie(security.SessionCookieName)
	if err != nil || session == "" {
		c.AbortWithStatus(http.StatusUnauthorized)
		return
	}
	c.Header("Cache-Control", "no-store")
	if payload.Renew {
		token, ok := plugin.RenewLegacyPageSession(payload.Short, payload.File, session, generation, payload.Token)
		if !ok {
			c.AbortWithStatus(http.StatusForbidden)
			return
		}
		c.JSON(http.StatusOK, gin.H{"token": token, "expiresInSeconds": int(plugin.LegacyPageSessionLifetime / time.Second)})
		return
	}
	if payload.HTTP != nil {
		plugin.ServeLegacyAdminPageHTTP(c, payload.Short, payload.File, session, generation, payload.Token, *payload.HTTP)
		return
	}
	if payload.Request.Validate() != nil {
		c.AbortWithStatus(http.StatusBadRequest)
		return
	}
	result, rpcErr := plugin.CallLegacyAdminPage(c, payload.Short, payload.File, session, generation, payload.Token, payload.Request)
	if rpcErr != nil {
		c.JSON(http.StatusOK, rpc.ErrorResponse(payload.Request.ID, rpcErr.Code, rpcErr.Message, rpcErr.Data))
		return
	}
	c.JSON(http.StatusOK, rpc.SuccessResponse(payload.Request.ID, result))
}

// ServePluginIcon serves only a declared image using an image MIME type and
// a sandbox that also applies if the image URL is opened as a document.
func ServePluginIcon(c *gin.Context) {
	if !requirePluginAdministrator(c) {
		return
	}
	name := strings.TrimPrefix(c.Param("filepath"), "/")
	file, mediaType, err := plugin.OpenIcon(c.Param("short"), name)
	if err != nil {
		c.Status(http.StatusNotFound)
		return
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		c.Status(http.StatusNotFound)
		return
	}
	c.Header("Content-Type", mediaType)
	c.Header("Content-Security-Policy", "default-src 'none'; sandbox")
	c.Header("X-Content-Type-Options", "nosniff")
	c.Header("Cross-Origin-Resource-Policy", "same-origin")
	c.Header("Cache-Control", "private, no-store")
	http.ServeContent(c.Writer, c.Request, path.Base(name), info.ModTime(), file)
}
