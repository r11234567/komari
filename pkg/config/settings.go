package config

import "time"

const (
	AdminDefaultPageSize    = 10
	AdminDefaultPageSizeMin = 5
	AdminDefaultPageSizeMax = 100
)

type Settings struct {
	ID                     uint   `json:"id,omitempty"`                                        // 1
	Sitename               string `json:"sitename" default:"Komari Monitor"`                   // 站点名称，默认 "Komari Monitor"
	Description            string `json:"description" default:"A simple server monitor tool."` // 站点描述
	AdminDefaultPageSize   int    `json:"admin_default_page_size" default:"10"`                // 后台列表默认每页条数
	ReduceMotion           bool   `json:"reduce_motion" default:"false"`                       // 减少后台界面动态效果
	CorsOriginCheckEnabled bool   `json:"cors_origin_check_enabled" default:"true"`            // 是否启用 API CORS 跨域请求校验，默认 true
	CorsAllowedOrigins     string `json:"cors_allowed_origins" default:""`                     // API 跨域允许列表
	WsOriginCheckEnabled   bool   `json:"ws_origin_check_enabled" default:"true"`              // 是否校验 WebSocket Origin
	WsAllowedOrigins       string `json:"ws_allowed_origins" default:""`                       // WebSocket Origin 允许列表
	Theme                  string `json:"theme" default:"default"`                             // 新安装默认使用官方公共主题
	PrivateSite            bool   `json:"private_site" default:"false"`                        // 是否为私有站点，默认 false

	ScriptDomain          string `json:"script_domain" default:""`               // 自定义脚本域名
	SendIpAddrToGuest     bool   `json:"send_ip_addr_to_guest" default:"false"`  // 是否向访客页面发送 IP 地址，默认 false
	VisitorAuditEnabled   bool   `json:"visitor_audit_enabled" default:"false"`  // 是否允许公开访客事件写入审计日志，默认 false
	RateLimitEnabled      bool   `json:"rate_limit_enabled" default:"false"`     // 是否启用客户端与历史读取限流
	SSRFProtectionEnabled bool   `json:"ssrf_protection_enabled" default:"true"` // 市场及主题远程下载的公网地址检查
	EulaAccepted          bool   `json:"eula_accepted" default:"false"`
	BaseScriptsURLKey     string `json:"base_scripts_url" default:""`
	// GeoIP 配置
	GeoIpEnabled  bool   `json:"geo_ip_enabled" default:"true"`
	GeoIpProvider string `json:"geo_ip_provider" default:"ipinfo"` // empty, mmdb, ip-api, geojs
	// OAuth 配置
	OAuthEnabled          bool   `json:"o_auth_enabled" default:"false"`
	OAuthProvider         string `json:"o_auth_provider" default:"github"`
	DisablePasswordLogin  bool   `json:"disable_password_login" default:"false"`
	CloudflareTunnelToken string `json:"cloudflare_tunnel_token" default:""`
	AgentCloudflareProxy  bool   `json:"agent_cloudflare_proxy" default:"false"`
	AgentHTTPSOrigin      string `json:"agent_https_origin"`
	AgentLegacyTransport  bool   `json:"agent_legacy_transport"`
	PasskeyAllowSynced    bool   `json:"passkey_allow_synced"`
	HTTPSEnabled          bool   `json:"https_enabled" default:"false"`
	HTTPSListen           string `json:"https_listen" default:":35938"`
	HTTPSRedirectHTTP     bool   `json:"https_redirect_http" default:"false"`
	HTTPSCertificatePath  string `json:"https_certificate_path" default:"./data/tls/server.crt"`
	HTTPSPrivateKeyPath   string `json:"https_private_key_path" default:"./data/tls/server.key"`
	// 自定义美化
	CustomHead string `json:"custom_head" default:""`
	CustomBody string `json:"custom_body" default:""`

	// 通知
	NotificationRoutes         map[string][]string `json:"notification_routes" default:"{}"`
	NotificationRoutesMigrated bool                `json:"notification_routes_migrated" default:"false"`
	NotificationDigestEnabled  bool                `json:"notification_digest_enabled" default:"false"`
	NotificationDigestSeconds  int                 `json:"notification_digest_seconds" default:"5"`
	NotificationEnabled        bool                `json:"notification_enabled" default:"true"` // 通知总开关
	NotificationMethod         string              `json:"notification_method" default:"none"`
	NotificationTemplate       string              `json:"notification_template" default:"{{emoji}}{{emoji}}{{emoji}}\nEvent: {{event}}\nClients: {{client}}\nMessage: {{message}}\nTime: {{time}}"`
	ExpireNotificationEnabled  bool                `json:"expire_notification_enabled" default:"true"` // 是否启用过期通知
	ExpireNotificationLeadDays int                 `json:"expire_notification_lead_days" default:"7"`  // 过期前多少天通知，默认7天
	LoginNotification          bool                `json:"login_notification" default:"true"`          // 登录通知
	TrafficLimitPercentage     float64             `json:"traffic_limit_percentage" default:"80.00"`   // 流量限制百分比，默认80.00%
	TrafficReportTime          string              `json:"traffic_report_time" default:"00:00"`        // 流量日报/周报/月报发送时间（北京时间）
	UpdatedAt                  time.Time
}

const (
	SitenameKey               = "sitename"
	DescriptionKey            = "description"
	AdminDefaultPageSizeKey   = "admin_default_page_size"
	ReduceMotionKey           = "reduce_motion"
	CorsOriginCheckEnabledKey = "cors_origin_check_enabled"
	CorsAllowedOriginsKey     = "cors_allowed_origins"
	WsOriginCheckEnabledKey   = "ws_origin_check_enabled"
	WsAllowedOriginsKey       = "ws_allowed_origins"
	ThemeKey                  = "theme"
	PrivateSiteKey            = "private_site"
	RetiredAdminKey           = "api_key"
	ScriptDomainKey           = "script_domain"
	SendIpAddrToGuestKey      = "send_ip_addr_to_guest"
	VisitorAuditEnabledKey    = "visitor_audit_enabled"
	RateLimitEnabledKey       = "rate_limit_enabled"
	SSRFProtectionEnabledKey  = "ssrf_protection_enabled"
	// LowResourceModeKey is retained only to normalize databases created by
	// releases that exposed the removed low-resource mode.
	LowResourceModeKey        = "low_resource_mode"
	EulaAcceptedKey           = "eula_accepted"
	BaseScriptsURLKey         = "base_scripts_url"
	GeoIpEnabledKey           = "geo_ip_enabled"
	GeoIpProviderKey          = "geo_ip_provider"
	OAuthEnabledKey           = "o_auth_enabled"
	OAuthProviderKey          = "o_auth_provider"
	DisablePasswordLoginKey   = "disable_password_login"
	CloudflareTunnelTokenKey  = "cloudflare_tunnel_token"
	AgentCloudflareProxyKey   = "agent_cloudflare_proxy"
	PluginPrivateTargetsKey   = "plugin_private_targets"
	SharedOriginThemesKey     = "shared_origin_themes_enabled"
	JSSenderPrivateTargetsKey = "js_sender_private_targets"
	AgentHTTPSOriginKey       = "agent_https_origin"
	TrustedProxyPeersKey      = "trusted_proxy_peers"
	DashboardIsolationKey     = "dashboard_isolation"
	AgentLegacyTransportKey   = "agent_legacy_transport"
	PasskeyAllowSyncedKey     = "passkey_allow_synced"
	PasskeySetupKey           = "passkey_setup"
	HTTPSEnabledKey           = "https_enabled"
	HTTPSListenKey            = "https_listen"
	HTTPSRedirectHTTPKey      = "https_redirect_http"
	HTTPSCertificatePathKey   = "https_certificate_path"
	HTTPSPrivateKeyPathKey    = "https_private_key_path"
	CustomHeadKey             = "custom_head"
	CustomBodyKey             = "custom_body"

	NotificationRoutesKey         = "notification_routes"
	NotificationRoutesMigratedKey = "notification_routes_migrated"
	NotificationDigestEnabledKey  = "notification_digest_enabled"
	NotificationDigestSecondsKey  = "notification_digest_seconds"
	NotificationEnabledKey        = "notification_enabled"
	NotificationMethodKey         = "notification_method"
	NotificationTemplateKey       = "notification_template"
	ExpireNotificationEnabledKey  = "expire_notification_enabled"
	ExpireNotificationLeadDaysKey = "expire_notification_lead_days"
	LoginNotificationKey          = "login_notification"
	TrafficLimitPercentageKey     = "traffic_limit_percentage"
	TrafficReportTimeKey          = "traffic_report_time"
	UpdatedAtKey                  = "updated_at"
	XtermjsSettingsKey            = "xtermjs_settings"
	DashboardSettingsKey          = "dashboard_settings"
	ThemeMarketSourcesKey         = "theme_market_sources"
	PluginMarketSourcesKey        = "plugin_market_sources"
)
