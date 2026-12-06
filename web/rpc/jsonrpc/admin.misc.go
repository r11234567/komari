package jsonrpc

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/komari-monitor/komari/cmd/flags"
	"github.com/komari-monitor/komari/database/accounts"
	"github.com/komari-monitor/komari/database/auditlog"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/metricstore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/database/records"
	"github.com/komari-monitor/komari/database/tasks"
	"github.com/komari-monitor/komari/internal/agentsetup"
	"github.com/komari-monitor/komari/internal/credentialaction"
	"github.com/komari-monitor/komari/internal/credentialgateway"
	"github.com/komari-monitor/komari/internal/passkeycredential"
	"github.com/komari-monitor/komari/internal/plugin"
	"github.com/komari-monitor/komari/pkg/config"
	netmodule "github.com/komari-monitor/komari/pkg/jsruntime/net"
	"github.com/komari-monitor/komari/pkg/requestmeta"
	"github.com/komari-monitor/komari/pkg/rpc"
	"github.com/komari-monitor/komari/utils/messageSender"
	publicweb "github.com/komari-monitor/komari/web/public"
	"github.com/komari-monitor/komari/web/security"
	"github.com/komari-monitor/komari/web/signonauth"
	"gorm.io/gorm"
)

const passkeyHTTPSOriginSetting = "passkey_https_origin"

// admin.misc.go
// 杂项 admin RPC2 方法：会话管理、设置、客户端排序。

func parseUintKey(s string) (uint, error) {
	v, err := strconv.ParseUint(s, 10, strconv.IntSize)
	return uint(v), err
}

func init() {
	RegisterWithGroupAndMeta("getSessions", rpc.RoleAdmin, adminGetSessions, &rpc.MethodMeta{
		Name:    "admin:getSessions",
		Summary: "List all login sessions",
		Returns: "{ current: string, data: Session[] }",
	})
	RegisterWithGroupAndMeta("deleteSession", rpc.RoleAdmin, adminDeleteSession, &rpc.MethodMeta{
		Name:    "admin:deleteSession",
		Summary: "Delete a session by token",
		Returns: "null",
	})
	RegisterWithGroupAndMeta("deleteAllSessions", rpc.RoleAdmin, adminDeleteAllSessions, &rpc.MethodMeta{
		Name:    "admin:deleteAllSessions",
		Summary: "Delete all sessions",
		Returns: "null",
	})
	RegisterWithGroupAndMeta("getSettings", rpc.RoleAdmin, adminGetSettings, &rpc.MethodMeta{
		Name:    "admin:getSettings",
		Summary: "Get all settings",
		Returns: "object",
	})
	RegisterWithGroupAndMeta("editSettings", rpc.RoleAdmin, adminEditSettings, &rpc.MethodMeta{
		Name:    "admin:editSettings",
		Summary: "Update settings (partial)",
		Returns: "null",
	})
	RegisterWithGroupAndMeta("clearAllRecords", rpc.RoleAdmin, adminClearAllRecords, &rpc.MethodMeta{
		Name:    "admin:clearAllRecords",
		Summary: "Delete all load and ping records",
		Returns: "null",
	})
	RegisterWithGroupAndMeta("orderClients", rpc.RoleAdmin, adminOrderClients, &rpc.MethodMeta{
		Name:    "admin:orderClients",
		Summary: "Reorder clients (map of uuid->weight)",
		Returns: "null",
	})
}

func adminGetSessions(ctx context.Context, _ *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	ss, err := accounts.GetAllSessions()
	if err != nil {
		return nil, rpc.MakeError(rpc.InternalError, "Failed to retrieve sessions: "+err.Error(), nil)
	}
	current := ""
	if meta := rpc.MetaFromContext(ctx); meta != nil {
		// Match the stored form the list carries; a raw cookie never equals a
		// digest, and the client uses this to mark its own row.
		current = accounts.SessionIDForCookie(meta.SessionToken)
	}
	return map[string]any{"current": current, "data": ss}, nil
}

func adminDeleteSession(ctx context.Context, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	var params struct {
		Session string `json:"session"`
	}
	req.BindParams(&params)
	params.Session = strings.TrimSpace(params.Session)
	if params.Session == "" {
		return nil, rpc.MakeError(rpc.InvalidParams, "session is required", nil)
	}
	if err := accounts.DeleteSessionByID(params.Session); err != nil {
		if errors.Is(err, accounts.ErrInvalidSessionID) {
			return nil, rpc.MakeError(rpc.InvalidParams, err.Error(), nil)
		}
		return nil, rpc.MakeError(rpc.InternalError, "Failed to delete session: "+err.Error(), nil)
	}
	actor, ip := auditActor(ctx)
	auditlog.Log(ip, actor, "delete session", "info")
	return nil, nil
}

func adminDeleteAllSessions(ctx context.Context, _ *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	if err := accounts.DeleteAllSessions(); err != nil {
		return nil, rpc.MakeError(rpc.InternalError, "Failed to delete all sessions: "+err.Error(), nil)
	}
	actor, ip := auditActor(ctx)
	auditlog.Log(ip, actor, "delete all sessions", "warn")
	return nil, nil
}

func adminGetSettings(ctx context.Context, _ *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	if err := messageSender.EnsureRoutes(); err != nil {
		return nil, rpc.MakeError(rpc.InternalError, err.Error(), nil)
	}

	cst, err := config.GetAll()
	if err != nil {
		return nil, rpc.MakeError(rpc.InternalError, "Failed to get settings: "+err.Error(), nil)
	}
	if signonauth.Require(ctx) != nil {
		for _, key := range loginSettingKeys {
			delete(cst, key)
		}
	}
	delete(cst, config.CloudflareTunnelTokenKey)
	delete(cst, config.LowResourceModeKey)
	delete(cst, config.PasskeySetupKey)
	delete(cst, security.TempShareConfigKey)
	delete(cst, security.LegacyTempShareTokenKey)
	delete(cst, security.LegacyTempShareExpiryKey)
	delete(cst, metricstore.MetricDownsamplingEnabledKey)
	if flags.SplitPanelEnabled() {
		cst["panel_isolation_mode"] = "split"
		cst["panel_listen_enabled"] = true
	} else {
		cst["panel_isolation_mode"] = "single_origin"
		cst["panel_listen_enabled"] = false
	}
	cst["public_origin"] = flags.EffectivePublicOrigin()
	cst["panel_origin"] = flags.EffectivePanelOrigin()
	startup := flags.StartupDashboardIsolation()
	cst["dashboard_isolation_locked"] = startup.PanelListen != ""
	cst["dashboard_panel_origin_locked"] = startup.PanelOrigin != ""
	cst["dashboard_public_origin_locked"] = startup.PublicOrigin != ""
	cst["dashboard_panel_listen"] = flags.EffectivePanelListen()
	cst["dashboard_public_listen"] = flags.Listen
	cst[config.AgentLegacyTransportKey] = agentsetup.AllowsLegacy()
	cst[config.AgentHTTPSOriginKey] = agentsetup.HTTPSOrigin()
	cst["agent_https_origin_locked"] = agentsetup.ConfiguredHTTPSOrigin() != ""
	cst[passkeyHTTPSOriginSetting] = passkeycredential.HTTPSOrigin()
	cst["passkey_https_origin_locked"] = flags.NativePasskeyConfigured()
	cst["untrusted_https_proxy"] = requestmeta.UntrustedHTTPSProxy(ctx)
	_, _, passkeyAvailable := passkeycredential.ActivePolicy()
	allowSynced, _ := passkeycredential.SyncedCredentialsAllowed()
	cst[config.PasskeyAllowSyncedKey] = allowSynced
	cst["passkey_native_available"] = passkeyAvailable
	if count, err := agentsetup.LegacyNodeCount(); err == nil {
		cst["agent_legacy_count"] = count
	}
	cst[config.SharedOriginThemesKey] = publicweb.SharedOriginThemesEnabled()
	trustedProxies, _ := requestmeta.TrustedProxies(requestmeta.ConfiguredTrustedProxies())
	cst["trusted_proxy_addresses"] = trustedProxies
	cst["trusted_proxy_locked"] = requestmeta.TrustedProxiesOverridden()
	storedProxies, _ := cst[config.TrustedProxyPeersKey].(string)
	cst["trusted_proxy_restart_required"] = !requestmeta.TrustedProxiesOverridden() && storedProxies != requestmeta.StoredTrustedProxies
	cst["legacy_remote_compat"] = flags.LegacyRemoteEnabled()
	configuredTheme, _ := cst[config.ThemeKey].(string)
	cst[config.ThemeKey] = publicweb.EffectiveThemeID(configuredTheme)
	return cst, nil
}

// metricStoreConfigKeys 是与 metrics 独立数据库相关、需要触发连接测试 + 热重载的配置键。
//
// 注意：metric_store_enabled 已废弃（metric store 始终启用），不再纳入此集合。
var metricStoreConfigKeys = map[string]struct{}{
	"metric_archive_directory":        {},
	"metric_archive_retention_days":   {},
	"metric_hot_window_minutes":       {},
	"metric_hot_retention_minutes":    {},
	"metric_archive_segment_minutes":  {},
	"metric_hot_budget_mib":           {},
	metricstore.MetricDBDriverKey:     {},
	metricstore.MetricDBDSNKey:        {},
	metricstore.MetricTablePrefixKey:  {},
	metricstore.MetricMaxOpenConnsKey: {},
	metricstore.MetricMaxIdleConnsKey: {},
}

// metricKeysTouched 判断本次设置变更是否涉及 metrics 数据库相关键。
func metricKeysTouched(cfg map[string]interface{}) bool {
	for key := range cfg {
		if _, ok := metricStoreConfigKeys[key]; ok {
			return true
		}
	}
	return false
}

var sensitiveSettingKeys = []string{
	config.PrivateSiteKey,
	config.CorsOriginCheckEnabledKey, config.CorsAllowedOriginsKey, config.WsOriginCheckEnabledKey,
	config.WsAllowedOriginsKey, config.SSRFProtectionEnabledKey, config.ScriptDomainKey,
	config.CustomHeadKey, config.CustomBodyKey, config.HTTPSEnabledKey, config.HTTPSListenKey,
	config.HTTPSRedirectHTTPKey, config.HTTPSCertificatePathKey, config.HTTPSPrivateKeyPathKey,
	config.AgentLegacyTransportKey, config.PasskeyAllowSyncedKey,
	config.AgentHTTPSOriginKey, passkeyHTTPSOriginSetting, config.TrustedProxyPeersKey,
	config.PluginPrivateTargetsKey, config.JSSenderPrivateTargetsKey,
	config.SharedOriginThemesKey, config.DashboardIsolationKey,
}

func sensitiveSettingTargets(cfg map[string]any) ([]string, error) {
	keys := make([]string, 0, len(sensitiveSettingKeys))
	for _, key := range sensitiveSettingKeys {
		if _, ok := cfg[key]; ok {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	targets := make([]string, 0, 2*len(keys))
	for _, key := range keys {
		if key == config.DashboardIsolationKey {
			isolation, err := parseDashboardIsolation(cfg[key])
			if err != nil {
				return nil, err
			}
			targets = append(targets, key, isolation.PanelListen, isolation.PanelOrigin, isolation.PublicOrigin)
			continue
		}
		switch value := cfg[key].(type) {
		case string:
			targets = append(targets, key, "string:"+value)
		case bool:
			targets = append(targets, key, "bool:"+strconv.FormatBool(value))
		default:
			return nil, errors.New("invalid value for " + key)
		}
	}
	return targets, nil
}

func adminEditSettings(ctx context.Context, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	cfg := make(map[string]interface{})
	if err := req.BindParams(&cfg); err != nil {
		return nil, rpc.MakeError(rpc.InvalidParams, "Invalid or missing request body: "+err.Error(), nil)
	}
	password, passwordProvided := cfg["passkey_setup_password"]
	delete(cfg, "passkey_setup_password")
	targets, err := sensitiveSettingTargets(cfg)
	if err != nil {
		return nil, rpc.MakeError(rpc.InvalidParams, err.Error(), nil)
	}
	if passwordProvided {
		value, isString := password.(string)
		_, isSyncedSetting := cfg[config.PasskeyAllowSyncedKey].(bool)
		sameOrigin, _ := ctx.Value(settingsSameOriginKey{}).(bool)
		if !sameOrigin || len(cfg) != 1 || !isSyncedSetting || !isString || value == "" {
			return nil, rpc.MakeError(rpc.PermissionDenied, "Password confirmation is only available for first Passkey setup", nil)
		}
		if err := credentialgateway.Default.VerifyPasskeySetupPassword(ctx, value); err != nil {
			return nil, rpc.MakeError(rpc.PermissionDenied, err.Error(), nil)
		}
	} else if len(targets) != 0 {
		if err := credentialaction.RequireAction(ctx, "settings:edit", targets...); err != nil {
			return nil, rpc.MakeError(rpc.PermissionDenied, err.Error(), nil)
		}
	}
	if value, found := cfg[config.DashboardIsolationKey]; found {
		if len(cfg) != 1 {
			return nil, rpc.MakeError(rpc.InvalidParams, "save dashboard isolation separately", nil)
		}
		return saveDashboardIsolation(ctx, value)
	}
	for _, key := range []string{config.AgentHTTPSOriginKey, passkeyHTTPSOriginSetting, config.TrustedProxyPeersKey} {
		if value, found := cfg[key]; found {
			text, ok := value.(string)
			if !ok || len(cfg) != 1 || len(text) > 4096 {
				return nil, rpc.MakeError(rpc.InvalidParams, "save each network setting separately", nil)
			}
			return saveNetworkSetting(ctx, key, strings.TrimSpace(text))
		}
	}
	var pluginID, pluginTargets string
	for _, setting := range []string{config.PluginPrivateTargetsKey, config.JSSenderPrivateTargetsKey} {
		if value, ok := cfg[setting]; ok {
			// Bind verification to the exact submitted string. Store a map so
			// each plugin can be changed without broadening any other grant.
			value, _ := value.(string)
			id, raw, ok := strings.Cut(value, "\n")
			if !ok || id == "" || (setting == config.JSSenderPrivateTargetsKey && id != "javascript") {
				return nil, rpc.MakeError(rpc.InvalidParams, "select a script and enter its permitted private destinations", nil)
			}
			if _, err := netmodule.ParsePrivateTargets(raw); err != nil {
				return nil, rpc.MakeError(rpc.InvalidParams, err.Error(), nil)
			}
			if setting == config.PluginPrivateTargetsKey {
				pluginID, pluginTargets = id, strings.TrimSpace(raw)
				continue
			}
			cfg[setting] = map[string]string{id: strings.TrimSpace(raw)}
		}
	}
	if _, found := cfg[config.RetiredAdminKey]; found {
		return nil, rpc.MakeError(rpc.InvalidParams, "legacy administrator key is retired", nil)
	}
	if _, found := cfg[config.XtermjsSettingsKey]; found {
		return nil, rpc.MakeError(rpc.InvalidParams, "use the terminal settings endpoint", nil)
	}
	if _, found := cfg[config.ThemeKey]; found {
		return nil, rpc.MakeError(rpc.InvalidParams, "use the theme selection endpoint", nil)
	}
	for _, key := range []string{security.TempShareConfigKey, security.LegacyTempShareTokenKey, security.LegacyTempShareExpiryKey} {
		if _, found := cfg[key]; found {
			return nil, rpc.MakeError(rpc.InvalidParams, "use the temporary share settings endpoint", nil)
		}
	}
	if raw, found := cfg[config.AgentCloudflareProxyKey]; found {
		if _, ok := raw.(bool); !ok {
			return nil, rpc.MakeError(rpc.InvalidParams, "agent_cloudflare_proxy must be a boolean", nil)
		}
	}
	if loginSettingsTouched(cfg) {
		if err := signonauth.Require(ctx); err != nil {
			return nil, rpc.MakeError(rpc.PermissionDenied, err.Error(), nil)
		}
	}
	// The migration marker is internal; explicit route saves mark it in this transaction.
	delete(cfg, config.NotificationRoutesMigratedKey)
	if raw, ok := cfg[config.NotificationRoutesKey]; ok {
		normalized, err := messageSender.NormalizeRoutes(raw)
		if err != nil {
			return nil, rpc.MakeError(rpc.InvalidParams, err.Error(), nil)
		}
		cfg[config.NotificationRoutesKey] = normalized
		cfg[config.NotificationRoutesMigratedKey] = true
	}
	if raw, ok := cfg[config.NotificationDigestSecondsKey]; ok {
		seconds, err := messageSender.NormalizeDigestSeconds(raw)
		if err != nil {
			return nil, rpc.MakeError(rpc.InvalidParams, err.Error(), nil)
		}
		cfg[config.NotificationDigestSecondsKey] = seconds
	}
	if raw, ok := cfg[config.NotificationDigestEnabledKey]; ok {
		if _, ok := raw.(bool); !ok {
			return nil, rpc.MakeError(rpc.InvalidParams, "digest enabled must be boolean", nil)
		}
	}
	if rawTime, ok := cfg[config.TrafficReportTimeKey]; ok {
		reportTime, ok := rawTime.(string)
		if !ok {
			return nil, rpc.MakeError(rpc.InvalidParams, "Traffic report time must be a string", nil)
		}
		normalized, err := config.NormalizeTrafficReportTime(reportTime)
		if err != nil {
			return nil, rpc.MakeError(rpc.InvalidParams, err.Error(), nil)
		}
		cfg[config.TrafficReportTimeKey] = normalized
	}
	if rawPageSize, ok := cfg[config.AdminDefaultPageSizeKey]; ok {
		pageSize, ok := normalizeAdminDefaultPageSize(rawPageSize)
		if !ok {
			return nil, rpc.MakeError(
				rpc.InvalidParams,
				"Admin default page size must be an integer between "+
					strconv.Itoa(config.AdminDefaultPageSizeMin)+" and "+
					strconv.Itoa(config.AdminDefaultPageSizeMax),
				nil,
			)
		}
		cfg[config.AdminDefaultPageSizeKey] = pageSize
	}
	for _, key := range []string{config.CorsAllowedOriginsKey, config.WsAllowedOriginsKey} {
		if raw, ok := cfg[key]; ok {
			text, ok := raw.(string)
			if !ok {
				return nil, rpc.MakeError(rpc.InvalidParams, key+" must be a string", nil)
			}
			normalized, err := requestmeta.NormalizeAllowlist(text, false)
			if err != nil {
				return nil, rpc.MakeError(rpc.InvalidParams, err.Error(), nil)
			}
			cfg[key] = normalized
		}
	}
	// Ignore retired controls submitted by an older cached frontend. The
	// startup normalizer keeps their persisted compatibility values fixed.
	delete(cfg, config.LowResourceModeKey)
	delete(cfg, metricstore.MetricDownsamplingEnabledKey)
	delete(cfg, "panel_isolation_mode")
	delete(cfg, "panel_listen_enabled")
	delete(cfg, "dashboard_isolation_locked")
	delete(cfg, "dashboard_panel_origin_locked")
	delete(cfg, "dashboard_public_origin_locked")
	delete(cfg, "dashboard_panel_listen")
	delete(cfg, "dashboard_public_listen")
	delete(cfg, "public_origin")
	delete(cfg, "panel_origin")
	delete(cfg, "agent_legacy_count")
	delete(cfg, "passkey_native_available")
	delete(cfg, config.PasskeySetupKey)
	delete(cfg, "agent_https_origin_locked")
	delete(cfg, "passkey_https_origin_locked")
	delete(cfg, "untrusted_https_proxy")
	delete(cfg, "trusted_proxy_locked")
	delete(cfg, "trusted_proxy_restart_required")
	delete(cfg, "trusted_proxy_addresses")
	delete(cfg, "legacy_remote_compat")
	for _, key := range []string{config.AgentLegacyTransportKey, config.PasskeyAllowSyncedKey, config.SharedOriginThemesKey} {
		if value, found := cfg[key]; found {
			if _, ok := value.(bool); !ok {
				return nil, rpc.MakeError(rpc.InvalidParams, key+" must be a boolean", nil)
			}
		}
	}

	// 若本次修改涉及 metrics 数据库配置，则在落库前先用「当前配置 + 本次改动」
	// 合并出的目标配置做一次连接测试。metric store 始终启用，只要触及 metrics
	// 相关键就做连接测试，避免把明显无效的连接串保存给用户。
	touchedMetric := metricKeysTouched(cfg)
	if touchedMetric {
		// 数据库类型不再由前端显式选择，而是根据 DSN 自动推断后写回配置，
		// 使后续连接测试、热重载和初始化都使用一致的 driver。
		if v, ok := cfg[metricstore.MetricDBDSNKey]; ok {
			if dsn, ok := v.(string); ok {
				dsn = strings.TrimSpace(dsn)
				cfg[metricstore.MetricDBDSNKey] = dsn
				if driver, inferred := metricstore.InferDriverFromDSN(dsn); inferred {
					cfg[metricstore.MetricDBDriverKey] = string(driver)
				}
			}
		}

		merged, err := mergedMetricConfig(cfg)
		if err != nil {
			return nil, rpc.MakeError(rpc.InternalError, "Failed to resolve metric store config: "+err.Error(), nil)
		}
		testCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		if err := metricstore.TestConnection(testCtx, merged); err != nil {
			cancel()
			return nil, rpc.MakeError(rpc.InvalidParams,
				"Metrics database connection test failed: "+err.Error(), nil)
		}
		cancel()
	}

	save := func() error { return messageSender.SaveSettings(cfg) }
	if pluginID != "" {
		save = func() error {
			return plugin.WithDisabled(pluginID, func() error {
				entries, err := config.GetAs[map[string]string](config.PluginPrivateTargetsKey)
				if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
					return err
				}
				if entries == nil {
					entries = make(map[string]string)
				}
				entries[pluginID] = pluginTargets
				cfg[config.PluginPrivateTargetsKey] = entries
				return messageSender.SaveSettings(cfg)
			})
		}
	}
	if err := save(); err != nil {
		return nil, rpc.MakeError(rpc.InternalError, "Failed to update settings: "+err.Error(), nil)
	}
	if _, ok := cfg[config.AgentLegacyTransportKey]; ok {
		if err := agentsetup.Load(); err != nil {
			return nil, rpc.MakeError(rpc.InternalError, "Failed to load Agent transport settings: "+err.Error(), nil)
		}
	}
	// 配置已落库，热重载 metric store（无需重启）。连接已在上面验证过，
	// 这里再次失败属异常情况，回报给用户。
	if touchedMetric {
		reloadCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		if err := metricstore.Reload(reloadCtx); err != nil {
			cancel()
			return nil, rpc.MakeError(rpc.InternalError,
				"Settings saved but metrics database hot reload failed: "+err.Error(), nil)
		}
		cancel()
	}

	message := "update settings: "
	for key := range cfg {
		message += key + ", "
	}
	if len(message) > 2 {
		message = message[:len(message)-2]
	}
	actor, ip := auditActor(ctx)
	auditlog.Log(ip, actor, message, "info")
	return nil, nil
}

func saveNetworkSetting(ctx context.Context, key, value string) (any, *rpc.JsonRpcError) {
	var err error
	if key == config.TrustedProxyPeersKey {
		if requestmeta.TrustedProxiesOverridden() {
			return nil, rpc.MakeError(rpc.InvalidParams, "trusted proxies are configured by server startup settings", nil)
		}
		proxies, parseErr := requestmeta.TrustedProxies(value)
		if parseErr != nil {
			return nil, rpc.MakeError(rpc.InvalidParams, parseErr.Error(), nil)
		}
		switch {
		case value == "":
			// Empty restores the default loopback policy.
		case len(proxies) == 0:
			value = "none"
		default:
			value = strings.Join(proxies, ",")
		}
		err = config.Set(key, value)
	} else {
		if value != "" {
			normalized, parseErr := agentsetup.NormalizeHTTPSOrigin(value)
			if parseErr != nil {
				return nil, rpc.MakeError(rpc.InvalidParams, parseErr.Error(), nil)
			}
			value = normalized
		}
		if key == config.AgentHTTPSOriginKey {
			if agentsetup.ConfiguredHTTPSOrigin() != "" {
				return nil, rpc.MakeError(rpc.InvalidParams, "Agent HTTPS origin is configured by server startup settings", nil)
			}
			err = agentsetup.SetHTTPSOrigin(value)
		} else {
			if flags.NativePasskeyConfigured() {
				return nil, rpc.MakeError(rpc.InvalidParams, "Passkey policy is configured by server startup settings", nil)
			}
			err = passkeycredential.SetHTTPSOrigin(value)
		}
	}
	if err != nil {
		return nil, rpc.MakeError(rpc.InternalError, "Failed to update network settings: "+err.Error(), nil)
	}
	actor, ip := auditActor(ctx)
	auditlog.Log(ip, actor, "update network setting: "+key, "warn")
	return nil, nil
}

func normalizeAdminDefaultPageSize(raw any) (int, bool) {
	value, ok := raw.(float64)
	if !ok || math.IsNaN(value) || math.IsInf(value, 0) || math.Trunc(value) != value ||
		value < config.AdminDefaultPageSizeMin || value > config.AdminDefaultPageSizeMax {
		return 0, false
	}
	return int(value), true
}

// mergedMetricConfig 读取当前持久化的 metric store 配置，并把本次请求中涉及的
// metrics 相关键覆盖上去，得到「即将生效」的目标配置，用于落库前的连接测试。
func mergedMetricConfig(cfg map[string]interface{}) (*metricstore.MetricStoreConfig, error) {
	merged, err := config.GetManyAs[metricstore.MetricStoreConfig]()
	if err != nil {
		return nil, err
	}

	if v, ok := cfg[metricstore.MetricDBDriverKey]; ok {
		if s, ok := v.(string); ok {
			merged.Driver = s
		}
	}

	if v, ok := cfg[metricstore.MetricDBDSNKey]; ok {
		if s, ok := v.(string); ok {
			merged.DSN = s
		}
	}
	if v, ok := cfg[metricstore.MetricTablePrefixKey]; ok {
		if s, ok := v.(string); ok {
			merged.TablePrefix = s
		}
	}
	if v, ok := cfg[metricstore.MetricMaxOpenConnsKey]; ok {
		merged.MaxOpenConns = toInt(v, merged.MaxOpenConns)
	}
	if v, ok := cfg[metricstore.MetricMaxIdleConnsKey]; ok {
		merged.MaxIdleConns = toInt(v, merged.MaxIdleConns)
	}
	telemetry := map[string]any{}
	for _, key := range []string{"metric_archive_directory", "metric_archive_retention_days", "metric_hot_window_minutes", "metric_hot_retention_minutes", "metric_archive_segment_minutes", "metric_hot_budget_mib"} {
		if value, ok := cfg[key]; ok {
			telemetry[key] = value
		}
	}
	data, err := json.Marshal(telemetry)
	if err != nil {
		return nil, err
	}
	if err = json.Unmarshal(data, merged); err != nil {
		return nil, err
	}

	return merged, nil
}

func toBool(v any, fallback bool) bool {
	switch val := v.(type) {
	case bool:
		return val
	case string:
		if parsed, err := strconv.ParseBool(val); err == nil {
			return parsed
		}
	}
	return fallback
}

// toInt 将 JSON 解码得到的任意值（通常是 float64 或 string）转换为 int，失败时返回 fallback。
func toInt(v any, fallback int) int {

	switch val := v.(type) {
	case float64:
		return int(val)
	case int:
		return val
	case int64:
		return int(val)
	case string:
		if n, err := strconv.Atoi(val); err == nil {
			return n
		}
	}
	return fallback
}

func adminClearAllRecords(ctx context.Context, _ *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {

	records.DeleteAll()
	tasks.DeleteAllPingRecords()
	actor, ip := auditActor(ctx)
	auditlog.Log(ip, actor, "clear all records", "info")
	return nil, nil
}

func adminOrderClients(ctx context.Context, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	var order map[string]int
	if err := req.BindParams(&order); err != nil {
		return nil, rpc.MakeError(rpc.InvalidParams, "Invalid or missing request body: "+err.Error(), nil)
	}
	db := dbcore.GetDBInstance()
	for uuid, weight := range order {
		if err := db.Model(&models.Client{}).Where("uuid = ?", uuid).Update("weight", weight).Error; err != nil {
			return nil, rpc.MakeError(rpc.InternalError, "Failed to update client weight: "+err.Error(), nil)
		}
	}
	actor, ip := auditActor(ctx)
	auditlog.Log(ip, actor, "order clients", "info")
	return nil, nil
}

var loginSettingKeys = []string{config.OAuthEnabledKey, config.OAuthProviderKey, config.DisablePasswordLoginKey}

func loginSettingsTouched(cfg map[string]any) bool {
	for _, key := range loginSettingKeys {
		if _, ok := cfg[key]; ok {
			return true
		}
	}
	return false
}
