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

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/cmd/flags"
	"github.com/komari-monitor/komari/database/auditlog"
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

// ServePluginFile serves a declared iframe page asset from an installed plugin
// directory inside a sandboxed origin without session cookie access.
func ServePluginFile(c *gin.Context) {
	name := strings.TrimPrefix(c.Param("filepath"), "/")
	short := c.Param("short")
	if plugin.ServeLegacyForecast(c, short, name, true) {
		return
	}
	if plugin.HasLegacyAdminPage(short, name) && serveLegacyBridgedPage(c, short, name) {
		return
	}
	if asset, mime, handled := plugin.LegacyAdminPageAsset(short, name); handled {
		if asset == nil {
			c.Status(http.StatusNotFound)
			return
		}
		if !requirePluginAdministrator(c) {
			return
		}
		c.Header("X-Content-Type-Options", "nosniff")
		c.Header("Content-Security-Policy", "sandbox; default-src 'none'")
		c.Header("Cache-Control", "no-store")
		c.Data(http.StatusOK, mime, asset)
		return
	}
	if script, handled := plugin.LegacyCloudflarePageScript(short, name); handled {
		if script == nil {
			c.Status(http.StatusNotFound)
			return
		}
		c.Header("X-Content-Type-Options", "nosniff")
		c.Header("Cache-Control", "no-store")
		c.Data(http.StatusOK, "text/javascript; charset=utf-8", script)
		return
	}
	security.ServeSandboxedPluginPage(c, plugin.OpenAdminPageFile, true)
}

//go:embed plugin_page_bridge.js
var legacyPageBootstrap string

func serveLegacyBridgedPage(c *gin.Context, short, name string) bool {
	document := plugin.LegacyEmbeddedAdminPage(short, name)
	if document == nil {
		file, err := plugin.OpenAdminPageFile(short, name)
		if err != nil {
			return false
		}
		defer file.Close()
		const maxPage = 512 << 10
		document, err = io.ReadAll(io.LimitReader(file, maxPage+1))
		if err != nil || len(document) > maxPage {
			return false
		}
	}
	generation, token, routes, document := plugin.LegacyAdminPageSession(short, name, document)
	if generation == 0 {
		return false
	}
	if !requirePluginAdministrator(c) {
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
	c.Header("Content-Security-Policy", "sandbox allow-scripts allow-forms allow-popups allow-modals; frame-ancestors 'self'; connect-src 'none'")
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
		Short      string              `json:"short"`
		File       string              `json:"file"`
		Generation string              `json:"generation"`
		Token      string              `json:"token"`
		Request    *rpc.JsonRpcRequest `json:"request"`
		HTTP       *struct {
			Method string `json:"method"`
			Target string `json:"target"`
			Body   string `json:"body"`
		} `json:"http"`
	}
	if err := c.ShouldBindJSON(&payload); err != nil {
		c.AbortWithStatus(http.StatusBadRequest)
		return
	}
	generation, err := strconv.ParseUint(payload.Generation, 10, 64)
	if err != nil || generation == 0 || (payload.Request == nil) == (payload.HTTP == nil) {
		c.AbortWithStatus(http.StatusBadRequest)
		return
	}
	c.Header("Cache-Control", "no-store")
	if payload.HTTP != nil {
		request := payload.HTTP
		plugin.ServeLegacyAdminPageHTTP(c, payload.Short, payload.File, generation, payload.Token, request.Method, request.Target, request.Body)
		return
	}
	if payload.Request.Validate() != nil {
		c.AbortWithStatus(http.StatusBadRequest)
		return
	}
	result, rpcErr := plugin.CallLegacyAdminPage(c.Request.Context(), payload.Short, payload.File, generation, payload.Token, payload.Request)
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
