package cmd

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/internal/datadir"

	"github.com/komari-monitor/komari/cmd/flags"
	"github.com/komari-monitor/komari/database"
	"github.com/komari-monitor/komari/database/accounts"
	"github.com/komari-monitor/komari/database/auditlog"
	"github.com/komari-monitor/komari/database/billing"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/enrollment"
	"github.com/komari-monitor/komari/database/metricstore"
	"github.com/komari-monitor/komari/database/models"
	d_notification "github.com/komari-monitor/komari/database/notification"
	"github.com/komari-monitor/komari/database/tasks"
	"github.com/komari-monitor/komari/database/trafficevidence"
	"github.com/komari-monitor/komari/database/trafficledger"
	"github.com/komari-monitor/komari/internal/agentsetup"
	"github.com/komari-monitor/komari/internal/diagnostics"
	"github.com/komari-monitor/komari/internal/notifications"
	"github.com/komari-monitor/komari/internal/plugin"
	"github.com/komari-monitor/komari/pkg/config"
	"github.com/komari-monitor/komari/pkg/corn"
	"github.com/komari-monitor/komari/pkg/expiry"
	"github.com/komari-monitor/komari/pkg/historyexport"
	"github.com/komari-monitor/komari/pkg/metric"
	"github.com/komari-monitor/komari/pkg/migrations"
	"github.com/komari-monitor/komari/pkg/requestmeta"
	"github.com/komari-monitor/komari/utils"
	"github.com/komari-monitor/komari/utils/cloudflared"
	"github.com/komari-monitor/komari/utils/geoip"
	"github.com/komari-monitor/komari/utils/httpsserver"
	logger "github.com/komari-monitor/komari/utils/log"
	"github.com/komari-monitor/komari/utils/messageSender"
	"github.com/komari-monitor/komari/utils/notifier"
	"github.com/komari-monitor/komari/utils/tcplisten"
	"github.com/komari-monitor/komari/web/api"
	"github.com/komari-monitor/komari/web/backup"
	connectapi "github.com/komari-monitor/komari/web/connect"
	"github.com/komari-monitor/komari/web/connection"
	installweb "github.com/komari-monitor/komari/web/install"
	migrationweb "github.com/komari-monitor/komari/web/migration"
	"github.com/komari-monitor/komari/web/oauth"
	frontendpublic "github.com/komari-monitor/komari/web/public"
	"github.com/komari-monitor/komari/web/rescueapp"
	"github.com/komari-monitor/komari/web/router"
	"github.com/komari-monitor/komari/web/security"
	storageupdateweb "github.com/komari-monitor/komari/web/storageupdate"
	upgradeweb "github.com/komari-monitor/komari/web/update"
	"gorm.io/gorm"
)

// cleanupFunc 是一个关闭阶段执行的清理函数。
type cleanupFunc struct {
	name string
	fn   func(ctx context.Context) error
}

// App 显式建模服务端的启动生命周期。
//
// 过去 RunServer 把目录创建、数据库、metric store、GeoIP、定时任务、通知、OAuth、
// Gin 中间件、路由、HTTP 启动与 shutdown 全部混在一个函数里，
// 启动顺序只能靠通读整段代码推断，异步初始化过早且吞掉错误，关闭也不完整。
//
// App 把这些拆成有序阶段：
//
//	Bootstrap    基础设施：目录、数据库、配置快照
//	InitStores   存储：metric store
//	InitProviders 外部 provider：OAuth（同步，路由依赖）、GeoIP、消息发送
//	StartBackground 后台：定时任务
//	BuildRouter  构建 Gin 引擎与路由
//	Run          启动 HTTP 服务并阻塞直到收到信号
//	Shutdown     反序执行已登记的清理函数
//
// 每个阶段返回错误即可让上层决定是否中止启动；各资源在创建时把对应清理登记到
// cleanup 栈，关闭时按后进先出（LIFO）顺序释放。
type App struct {
	settings     *config.Settings
	engine       *gin.Engine
	panelEngine  *gin.Engine
	server       *http.Server
	panelServer  *http.Server
	agentServer  *http.Server
	serverCtx    context.Context
	serverCancel context.CancelFunc
	addrMu       sync.RWMutex
	publicAddr   string
	panelAddr    string
	reload       *ReloadManager
	dbReady      bool
	oauthReady   bool
	stopOnce     sync.Once
	stopCh       chan struct{}
	sigCh        chan os.Signal
	shutdownOnce sync.Once
	shutdownDone chan struct{}
	shutdownErr  error
	expiryOnce   sync.Once
	bgMu         sync.Mutex
	bgClosed     bool
	bgWg         sync.WaitGroup

	cleanups []cleanupFunc
}

var (
	totalShutdownCleanupBudget = 25 * time.Second
	reservedDatabaseBudget     = 5 * time.Second
	perCleanupBudgetCap        = 10 * time.Second
)

func (a *App) startBackgroundGeoIP() {
	a.bgMu.Lock()
	if a.bgClosed || a.serverCtx.Err() != nil {
		a.bgMu.Unlock()
		return
	}
	a.bgWg.Add(1)
	a.bgMu.Unlock()
	go func() {
		defer a.bgWg.Done()
		runRecovered("geoip", func() { geoip.InitGeoIpContext(a.serverCtx) })
	}()
}

// PublicAddr returns the bound public listener address once Run has bound its socket.
func (a *App) PublicAddr() string {
	a.addrMu.RLock()
	defer a.addrMu.RUnlock()
	return a.publicAddr
}

// PanelAddr returns the bound panel listener address once Run has bound its socket.
func (a *App) PanelAddr() string {
	a.addrMu.RLock()
	defer a.addrMu.RUnlock()
	return a.panelAddr
}

// NewApp 构造一个空的 App。真正的初始化在各阶段方法中完成。
func NewApp() *App {
	serverCtx, serverCancel := context.WithCancel(context.Background())
	return &App{
		reload:       NewReloadManager(),
		serverCtx:    serverCtx,
		serverCancel: serverCancel,
		stopCh:       make(chan struct{}),
		sigCh:        make(chan os.Signal, 1),
		shutdownDone: make(chan struct{}),
	}
}

// addCleanup 登记一个关闭阶段的清理函数（后进先出执行）。
func (a *App) addCleanup(name string, fn func(ctx context.Context) error) {
	a.cleanups = append(a.cleanups, cleanupFunc{name: name, fn: fn})
}

// Bootstrap 初始化基础设施：数据目录、数据库、配置快照。
func (a *App) Bootstrap() error {
	flags.StoredDashboardIsolation = flags.DashboardIsolation{}
	if err := flags.ValidateListenerConfig(); err != nil {
		return err
	}
	backup.RegisterRestartHandler(func(reason string) {
		logger.Infof("server", "Graceful shutdown requested (%s)", reason)
		go func() {
			_ = a.Shutdown()
		}()
	})

	// 注入版本标识，供 dbcore 在检测到版本升级时自动备份 ./data。
	// 必须在 Initialize() 之前设置。
	dbcore.SetVersionID(utils.CurrentVersion + "-" + utils.VersionHash)

	// 显式初始化数据库（返回错误而非在 getter 里 log.Fatal）。
	if err := dbcore.Initialize(); err != nil {
		return fmt.Errorf("failed to initialize database: %w", err)
	}
	if err := tasks.ReconcileInterruptedTasks(time.Now().UTC()); err != nil {
		logger.Warnf("execution", "failed to reconcile interrupted task results: %v", err)
	}
	a.dbReady = true
	a.addCleanup("database", dbcore.CloseContext)
	a.addCleanup("config-subscribers", config.ShutdownSubscribers)
	if flags.StartupDashboardIsolation().PanelListen == "" {
		saved, err := config.GetAs[flags.DashboardIsolation](config.DashboardIsolationKey)
		if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			return fmt.Errorf("load dashboard isolation settings: %w", err)
		}
		flags.StoredDashboardIsolation, err = flags.NormalizeStoredDashboardIsolation(saved)
		if err != nil {
			return fmt.Errorf("invalid saved dashboard isolation settings: %w", err)
		}
	}
	if proxies, err := config.GetAs[string](config.TrustedProxyPeersKey, ""); err != nil {
		return fmt.Errorf("load trusted proxy settings: %w", err)
	} else {
		requestmeta.SetStoredTrustedProxies(proxies)
		if strings.TrimSpace(requestmeta.ConfiguredTrustedProxies()) == "" {
			logger.Warnf("security", "trusted proxies are unset and default to loopback (%s) for same-host reverse proxies; set --trusted-proxies=none (or %s=none) if running without a reverse proxy, and ensure any reverse proxy overwrites rather than appends X-Forwarded-For", requestmeta.LoopbackProxies, requestmeta.TrustedProxyEnv)
		}
	}
	if err := os.MkdirAll(datadir.Resolve("./data/theme"), os.ModePerm); err != nil {
		return fmt.Errorf("failed to create theme directory: %w", err)
	}
	if err := os.MkdirAll(datadir.Resolve(plugin.DataDir), os.ModePerm); err != nil {
		return fmt.Errorf("failed to create plugin directory: %w", err)
	}
	if err := os.MkdirAll(datadir.Resolve(plugin.StorageDir), os.ModePerm); err != nil {
		return fmt.Errorf("failed to create plugin storage directory: %w", err)
	}

	if err := enrollment.InitializeLifecycle(context.Background()); err != nil {
		return fmt.Errorf("initialize credential lifecycle: %w", err)
	}
	if err := agentsetup.Load(); err != nil {
		return fmt.Errorf("load Agent transport settings: %w", err)
	}
	if err := frontendpublic.EnsureBundledThemes(); err != nil {
		return fmt.Errorf("failed to initialize public themes: %w", err)
	}

	gin.SetMode(gin.ReleaseMode)

	if err := normalizeMetricStorageSettings(); err != nil {
		return fmt.Errorf("failed to normalize metric storage settings: %w", err)
	}

	conf, err := config.GetManyAs[config.Settings]()
	if err != nil {
		return fmt.Errorf("failed to load settings: %w", err)
	}
	a.settings = conf
	return nil
}

// normalizeMetricStorageSettings makes the active storage policy independent
// of settings saved by older upstream, stable, fix, or snapshot releases.
// Per-metric retention values are deliberately left untouched.
func normalizeMetricStorageSettings() error {
	if err := config.Set(config.LowResourceModeKey, false); err != nil {
		return err
	}
	if _, err := config.GetAs[bool](metricstore.MetricDownsamplingEnabledKey, false); err != nil {
		return err
	}
	// Retention is owned by metric_definitions, which is edited by the admin
	// frontend. Remove legacy aggregate maps so they cannot diverge from the
	// values used by cleanup and rollup policy evaluation.
	for _, key := range []string{"metric_retention_days_by_name", "metric_downsampling_policy"} {
		if err := config.Delete(key); err != nil {
			return err
		}
	}
	return nil
}

// InitStores 初始化独立存储组件（metric store）并执行 metrics 迁移。
//
// metric store 现在始终启用（旧的 metric_store_enabled 开关已废弃）：
// 未显式配置时使用 SQLite（./data/metrics.db），否则使用配置的 MySQL/PostgreSQL。
// 初始化失败即启动失败，不再静默 fallback 到旧 records 表。
//
// 激活 Telemetry 后才允许任何迁移写入。跨后端的旧 raw-only 自动复制不适用于
// SQL + 冷档存储集合，必须在删除旧来源之前明确拒绝。
func (a *App) InitStores() error {
	metricstore.ConfigurePanelMemoryLimit()
	if err := metricstore.InitializeStore(); err != nil {
		auditlog.EventLog("error", fmt.Sprintf("Failed to initialize metric store: %v", err))
		return fmt.Errorf("failed to initialize metric store: %w", err)
	}
	a.addCleanup("metric-store", func(ctx context.Context) error {
		return metricstore.CloseStoreContext(ctx)
	})
	// Every writer below, including recovery migrations, must target the
	// active engine. Cutover validation runs before any legacy source changes.
	trafficledger.ConfigureTelemetry(dbcore.GetDBInstance())
	metricstore.ConfigureTelemetryConsumer(trafficledger.ConsumeTelemetry)
	metricstore.ConfigureTelemetryLedgerGC(trafficledger.PruneTelemetrySlices)
	if err := metricstore.ActivateTelemetry(context.Background()); err != nil {
		return fmt.Errorf("activate telemetry: %w", err)
	}

	// Refuse unsupported backend changes before any source import/drop.
	if err := metricstore.RunStartupMigration(); err != nil {
		return fmt.Errorf("metrics startup migration failed: %w", err)
	}
	if err := migrations.RunMetricStoreMigrations(migrations.MetricContext{
		DB:    dbcore.GetDBInstance(),
		Store: metricstore.GetStore(),
	}); err != nil {
		auditlog.EventLog("error", fmt.Sprintf("Metric store one-shot migrations failed: %v", err))
		return fmt.Errorf("metric store one-shot migrations failed: %w", err)
	}

	// Route all store operations through telemetry before cleanup. Offline
	// compaction may already have retired the legacy tables; orphan cleanup
	// must enumerate and erase the active engine, never the retired schema.
	var registeredClients []models.Client
	if err := dbcore.GetDBInstance().Select("uuid").Find(&registeredClients).Error; err != nil {
		return fmt.Errorf("failed to list clients for metrics orphan cleanup: %w", err)
	}
	validEntities := make(map[string]struct{}, len(registeredClients))
	for _, client := range registeredClients {
		validEntities[client.UUID] = struct{}{}
	}
	var pingTasks []models.PingTask
	if err := dbcore.GetDBInstance().Select("id").Find(&pingTasks).Error; err != nil {
		return fmt.Errorf("failed to list ping tasks for metrics orphan cleanup: %w", err)
	}
	validPingTasks := make(map[uint]struct{}, len(pingTasks))
	for _, task := range pingTasks {
		validPingTasks[task.Id] = struct{}{}
	}
	orphanResult, err := metricstore.CleanupOrphanedData(context.Background(), validEntities, validPingTasks)
	if err != nil {
		return fmt.Errorf("failed to clean orphaned metrics: %w", err)
	}
	if orphanResult.Entities > 0 || orphanResult.PingTasks > 0 {
		logger.Infof("metricstore", "Removed orphaned metric data (entities=%d ping_tasks=%d)", orphanResult.Entities, orphanResult.PingTasks)
	}
	metricstore.StartReportBatcher()
	a.addCleanup("metric-report-batcher", func(ctx context.Context) error {
		return metricstore.StopReportBatcher(ctx)
	})
	metricstore.StartTelemetryScheduler()
	a.addCleanup("telemetry-scheduler", metricstore.StopTelemetryScheduler)
	a.startExportPolicy()
	a.startInProcessExportWorker()
	stopEvidence, err := trafficevidence.Start(datadir.Resolve("./data/traffic-evidence/store.db"))
	if err != nil {
		logger.Infof("traffic-evidence", "Traffic evidence storage unavailable: %v", err)
	} else {
		a.addCleanup("traffic-evidence", stopEvidence)
	}
	return nil
}

func runRecovered(component string, fn func()) {
	defer func() {
		if r := recover(); r != nil {
			logger.Errorf(component, "panic recovered in background task: %v", r)
		}
	}()
	fn()
}

// InitProviders 初始化外部 provider。
//
// OAuth 必须在 HTTP 服务开始接收请求之前同步完成，否则 oauth.CurrentProvider()
// 存在空指针风险；GeoIP 与消息发送允许后台初始化。
func (a *App) InitProviders() error {
	a.initOAuth()

	// GeoIP：可能涉及下载/加载 mmdb，放后台执行避免拖慢启动。
	a.startBackgroundGeoIP()
	a.addCleanup("geoip", func(ctx context.Context) error {
		a.bgMu.Lock()
		a.bgClosed = true
		a.bgMu.Unlock()
		done := make(chan struct{})
		go func() {
			a.bgWg.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-ctx.Done():
			return errors.Join(ctx.Err(), geoip.Shutdown())
		}
		return geoip.Shutdown()
	})

	// 消息发送 provider 与 notification channels。
	if err := notifications.Initialize(); err != nil {
		logger.Errorf("notifications", "Failed to initialize notification channels: %v", err)
	}
	a.addCleanup("notifications", func(context.Context) error {
		return notifications.Shutdown()
	})
	messageSender.Initialize()
	a.addCleanup("message-sender", messageSender.ShutdownContext)

	return nil
}

// initOAuth initializes the provider once. The restricted upgrade server also
// needs OAuth login, so provider setup may happen before the normal provider
// stage without registering duplicate cleanup work.
func (a *App) initOAuth() {
	if a.oauthReady {
		return
	}
	if err := oauth.Initialize(); err != nil {
		// Keep password login available when an OAuth provider is misconfigured.
		logger.Errorf("server", "Failed to initialize OAuth provider: %v", err)
		auditlog.EventLog("error", fmt.Sprintf("Failed to initialize OAuth provider: %v", err))
	}
	a.oauthReady = true
	a.addCleanup("oauth", func(context.Context) error {
		return oauth.Shutdown()
	})
}

func (a *App) LegacyUpgradeRequired() (bool, migrations.LegacyMonitoringSummary, error) {
	return migrations.LegacyMonitoringMigrationRequired(dbcore.GetDBInstance())
}

func (a *App) MetricStorageUpgradeRequired() (bool, metric.SQLiteMigrationSummary, error) {
	summary, err := metricstore.InspectSQLiteStorageMigration(context.Background())
	return summary.Required, summary, err
}

// InstallRequired reports whether the instance still needs the first-run guide.
// A zero-user database is deliberately treated as incomplete so an interrupted
// guide can be resumed after a restart.
func (a *App) InstallRequired() (bool, error) {
	var count int64
	if err := dbcore.GetDBInstance().Model(&models.User{}).Count(&count).Error; err != nil {
		return false, err
	}
	return count == 0, nil
}

func firstRunInstallRedirect() gin.HandlerFunc {
	return func(c *gin.Context) {
		requestPath := c.Request.URL.Path
		if c.Request.Method == http.MethodGet &&
			!strings.HasPrefix(requestPath, "/api") &&
			requestPath != installweb.PagePath &&
			requestPath != migrationweb.PagePath &&
			requestPath != migrationweb.PagePath+"/" &&
			filepath.Ext(requestPath) == "" {
			c.Redirect(http.StatusTemporaryRedirect, installweb.PagePath)
			c.Abort()
			return
		}
		c.Next()
	}
}

func mountRestrictedStatic(r *gin.Engine, noRoute func(handlers ...gin.HandlerFunc)) {
	if flags.SplitPanelEnabled() {
		frontendpublic.StaticPanel(r.Group("/"), noRoute)
		return
	}
	frontendpublic.Static(r.Group("/"), noRoute, false)
}

// RunInstallGuide starts the restricted first-run HTTP server.
func (a *App) RunInstallGuide() (bool, error) {
	controller := installweb.NewController(dbcore.GetDBInstance())
	controller.Activate()
	defer controller.Deactivate()

	r := gin.New()
	if err := security.ConfigureRequestMetadataForOrigin(r, flags.EffectivePanelOrigin()); err != nil {
		return false, fmt.Errorf("invalid request metadata policy: %w", err)
	}
	r.Use(logger.GinLogger())
	r.Use(logger.GinRecovery())
	r.Use(security.SecurityHeadersMiddleware())
	r.Use(backup.RejectMutationsWhileRestarting())
	r.Use(func(c *gin.Context) {
		if strings.HasPrefix(c.Request.URL.Path, "/api") {
			c.Header("Cache-Control", "no-store")
		}
		c.Next()
	})
	r.Use(firstRunInstallRedirect())
	controller.Register(r)
	migrationweb.RegisterMode(r, migrationweb.Import)
	mountRestrictedStatic(r, func(handlers ...gin.HandlerFunc) {
		r.NoRoute(func(c *gin.Context) {
			requestPath := c.Request.URL.Path
			if strings.HasPrefix(requestPath, "/api") {
				api.RespondError(c, http.StatusNotFound, "Not found in install mode")
				return
			}
			for _, handler := range handlers {
				handler(c)
				if c.IsAborted() {
					return
				}
			}
		})
	})

	listenAddr := flags.ControlListenAddr()
	a.engine = r
	a.server = newH2CServer(listenAddr, r)
	serverErr := make(chan error, 1)
	logger.Infof("server", "First-run installation guide is available on %s", listenAddr)
	if tok := controller.Token(); tok != "" {
		logger.Infof("install", "First-run installation token (%s): %s", installweb.TokenHeader, tok)
	} else {
		logger.Warnf("install", "%s is not set; first-run installation endpoints (/api/install/complete, /api/install/restore) are open without a token. Set %s before exposing an uninitialized instance to untrusted networks.", installweb.TokenEnvKey, installweb.TokenEnvKey)
	}
	go func() {
		if err := serveHTTP(a.server); err != nil && err != http.ErrServerClosed {
			serverErr <- err
		}
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(quit)
	select {
	case err := <-serverErr:
		return false, fmt.Errorf("listen in install mode: %w", err)
	case <-quit:
		return false, a.Shutdown()
	case <-a.stopCh:
		if a.shutdownDone != nil {
			<-a.shutdownDone
		}
		return false, a.shutdownErr
	case <-controller.Done():
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := a.server.Shutdown(ctx); err != nil {
			return false, fmt.Errorf("stop install server: %w", err)
		}
		a.server = nil
		a.engine = nil
		return true, nil
	}
}

// RunLegacyUpgrade starts a restricted HTTP server on the control listen
// address. It returns only after the migration finishes and the restricted
// listener has released the port, or after shutdown/interruption.
func (a *App) RunLegacyUpgrade(summary migrations.LegacyMonitoringSummary) (bool, error) {
	a.initOAuth()
	controller := upgradeweb.NewController(dbcore.GetDBInstance(), summary)
	controller.Activate()
	defer controller.Deactivate()

	r := gin.New()
	if err := security.ConfigureRequestMetadataForOrigin(r, flags.EffectivePanelOrigin()); err != nil {
		return false, fmt.Errorf("invalid request metadata policy: %w", err)
	}
	r.Use(logger.GinLogger())
	r.Use(logger.GinRecovery())
	cors := a.newUpgradeCorsController()
	r.Use(cors.Middleware())
	r.Use(backup.RejectMutationsWhileRestarting())
	r.Use(api.APIAuthenticationMiddleware(plugin.OwnsHTTPRoute))
	r.Use(api.IdentityMiddleware())
	r.Use(func(c *gin.Context) {
		if strings.HasPrefix(c.Request.URL.Path, "/api") {
			c.Header("Cache-Control", "no-store")
		}
		c.Next()
	})

	controller.Register(r)
	migrationweb.RegisterMode(r, migrationweb.LegacyHistory)
	migrationweb.RedirectOldPages(r)
	mountRestrictedStatic(r, func(handlers ...gin.HandlerFunc) {
		r.NoRoute(func(c *gin.Context) {
			requestPath := c.Request.URL.Path
			if strings.HasPrefix(requestPath, "/api") {
				api.RespondError(c, http.StatusNotFound, "Not found in upgrade mode")
				return
			}
			if c.Request.Method == http.MethodGet && requestPath != migrationweb.PagePath && filepath.Ext(requestPath) == "" {
				c.Redirect(http.StatusTemporaryRedirect, migrationweb.PagePath)
				return
			}
			for _, handler := range handlers {
				handler(c)
				if c.IsAborted() {
					return
				}
			}
		})
	})

	listenAddr := flags.ControlListenAddr()
	a.engine = r
	a.server = newH2CServer(listenAddr, r)
	serverErr := make(chan error, 1)
	logger.Infof("server", "Legacy monitoring data requires the 1.2.7 upgrade wizard on %s", listenAddr)
	go func() {
		if err := serveHTTP(a.server); err != nil && err != http.ErrServerClosed {
			serverErr <- err
		}
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(quit)

	select {
	case err := <-serverErr:
		return false, fmt.Errorf("listen in upgrade mode: %w", err)
	case <-a.stopCh:
		return false, a.Shutdown()
	case <-quit:
		return false, a.Shutdown()
	case <-controller.Done():
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := a.server.Shutdown(ctx); err != nil {
			return false, fmt.Errorf("stop upgrade server: %w", err)
		}
		a.server = nil
		a.engine = nil
		return true, nil
	}
}

// RunMetricStorageUpgrade exposes only authentication and SQLite migration
// progress. Normal application routes remain unavailable until validation
// succeeds and the restricted listener releases the port.
func (a *App) RunMetricStorageUpgrade(summary metric.SQLiteMigrationSummary) (bool, error) {
	a.initOAuth()
	controller := storageupdateweb.NewController(summary)
	controller.Activate()
	defer controller.Deactivate()

	r := gin.New()
	if err := security.ConfigureRequestMetadataForOrigin(r, flags.EffectivePanelOrigin()); err != nil {
		return false, fmt.Errorf("invalid request metadata policy: %w", err)
	}
	r.Use(logger.GinLogger())
	r.Use(logger.GinRecovery())
	cors := a.newUpgradeCorsController()
	r.Use(cors.Middleware())
	r.Use(backup.RejectMutationsWhileRestarting())
	r.Use(api.IdentityMiddleware())
	r.Use(func(c *gin.Context) {
		if strings.HasPrefix(c.Request.URL.Path, "/api") {
			c.Header("Cache-Control", "no-store")
		}
		c.Next()
	})

	controller.Register(r)
	migrationweb.RegisterMode(r, migrationweb.TelemetryStorage)
	migrationweb.RedirectOldPages(r)
	mountRestrictedStatic(r, func(handlers ...gin.HandlerFunc) {
		r.NoRoute(func(c *gin.Context) {
			requestPath := c.Request.URL.Path
			if strings.HasPrefix(requestPath, "/api") || strings.HasPrefix(requestPath, "/komari.") {
				c.Header("Retry-After", "5")
				c.Header("Cache-Control", "no-store")
				api.RespondError(c, http.StatusServiceUnavailable, "Telemetry storage migration in progress; retry after completion")
				return
			}
			if c.Request.Method == http.MethodGet && requestPath != migrationweb.PagePath && filepath.Ext(requestPath) == "" {
				c.Redirect(http.StatusTemporaryRedirect, migrationweb.PagePath)
				return
			}
			for _, handler := range handlers {
				handler(c)
				if c.IsAborted() {
					return
				}
			}
		})
	})

	listenAddr := flags.ControlListenAddr()
	a.engine = r
	a.server = newH2CServer(listenAddr, r)
	serverErr := make(chan error, 1)
	logger.Infof("server", "Metric storage upgrade progress is available on %s", listenAddr)
	go func() {
		if err := serveHTTP(a.server); err != nil && err != http.ErrServerClosed {
			serverErr <- err
		}
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(quit)

	select {
	case err := <-serverErr:
		return false, fmt.Errorf("listen in metric storage upgrade mode: %w", err)
	case <-a.stopCh:
		controller.Deactivate()
		return false, a.Shutdown()
	case <-quit:
		controller.Deactivate()
		return false, a.Shutdown()
	case <-controller.Done():
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := a.server.Shutdown(ctx); err != nil {
			return false, fmt.Errorf("stop metric storage upgrade server: %w", err)
		}
		a.server = nil
		a.engine = nil
		return true, nil
	}
}

func serveHTTP(server *http.Server) error {
	addr := server.Addr
	if addr == "" {
		addr = ":http"
	}
	listener, err := tcplisten.Listen("tcp", addr)
	if err != nil {
		return err
	}
	return server.Serve(listener)
}

// StartBackground 启动后台工作：定时任务。
func (a *App) StartBackground() error {
	if err := notifier.RestoreTrafficAlerts(); err != nil {
		logger.Errorf("notifier", "restore traffic alerts: %v", err)
	}
	notifier.InitOfflineNotifier()
	a.addCleanup("notifier-offline", notifier.ShutdownOfflineNotifier)
	a.expiryOnce.Do(a.startExpiryWorkers)

	stopReturnRouteRules := tasks.StartReturnRouteRuleWatcher()
	a.addCleanup("return-route-rules", func(context.Context) error {
		stopReturnRouteRules()
		return nil
	})

	stopRescueReaper := rescueapp.StartReaper(a.serverCtx)
	a.addCleanup("rescue-reaper", func(context.Context) error {
		stopRescueReaper()
		return nil
	})

	registerScheduledWork()
	a.addCleanup("scheduler", corn.StopAllContext)

	if err := cloudflared.AutoStart(GetEnv("KOMARI_CLOUDFLARED_TOKEN", "")); err != nil {
		logger.Errorf("cloudflared", "failed to auto start: %v", err)
	}
	a.addCleanup("cloudflared", func(context.Context) error {
		cloudflared.Shutdown()
		return nil
	})
	return nil
}

// registerReloadHandlers 把此前散落各处的 config.Subscribe 统一登记到 reload 管理器。
func (a *App) registerReloadHandlers(corsControllers ...*security.CorsController) {
	// OAuth provider 切换。
	a.reload.Register("oauth-provider", func(event config.ConfigEvent) {
		if ok, t := config.IsChangedT[string](event, config.OAuthProviderKey); ok {
			if t == "" || t == "none" {
				t = "github"
			}
			oidcProvider, err := database.GetOidcConfigByName(t)
			if err != nil {
				logger.Errorf("server", "Failed to get OIDC provider config: %v", err)
				return
			}
			logger.Infof("server", "Using %s as OIDC provider", oidcProvider.Name)
			if err := oauth.LoadProvider(oidcProvider.Name, oidcProvider.Addition); err != nil {
				auditlog.EventLog("error", fmt.Sprintf("Failed to load OIDC provider: %v", err))
			}
		}
	})

	// GeoIP provider 切换。
	a.reload.Register("geoip-provider", func(event config.ConfigEvent) {
		if event.IsChanged(config.GeoIpProviderKey) {
			a.startBackgroundGeoIP()
		}
	})

	// 消息发送方式切换。
	a.reload.Register("message-sender", func(event config.ConfigEvent) {
		if event.IsChanged(config.NotificationMethodKey) || event.IsChanged(config.NotificationRoutesKey) {
			go runRecovered("message-sender", messageSender.Initialize)
		}
	})

	// 流量报告发送时间切换（固定按北京时间解释）。
	a.reload.Register("traffic-report-schedule", func(event config.ConfigEvent) {
		if event.IsChanged(config.TrafficReportTimeKey) {
			if err := notifier.ReloadTrafficReportSchedule(); err != nil {
				logger.Errorf("server", "Failed to reload traffic report schedule: %v", err)
			}
		}
	})

	// CORS 配置热更新。
	a.reload.Register("cors", func(event config.ConfigEvent) {
		for _, cors := range corsControllers {
			if cors != nil {
				cors.Update(event)
			}
		}
	})
}

func configureBaseEngine(r *gin.Engine, canonicalOrigin string) error {
	r.Use(diagnostics.Default.Middleware())
	r.Use(logger.GinLogger())
	r.Use(logger.GinRecovery())
	if err := security.ConfigureRequestMetadataForOrigin(r, canonicalOrigin); err != nil {
		return fmt.Errorf("invalid request metadata policy: %w", err)
	}
	r.Use(security.SecurityHeadersMiddleware())
	return nil
}

func foregroundHistoryObserverMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		path := c.Request.URL.Path
		observe := strings.HasSuffix(path, "/QueryMetrics") || strings.HasSuffix(path, "/GetTrafficTrend") || strings.HasSuffix(path, "/GetDashboardCharts") || strings.HasPrefix(path, "/api/records/")
		if !observe {
			c.Next()
			return
		}
		started := time.Now()
		c.Next()
		historyexport.ObserveForeground(time.Since(started))
	}
}

func apiNoStoreMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		if len(c.Request.URL.Path) >= 4 && c.Request.URL.Path[:4] == "/api" {
			c.Header("Cache-Control", "no-store")
		}
		c.Next()
	}
}

func (a *App) newUpgradeCorsController() *security.CorsController {
	if flags.SplitPanelEnabled() {
		return security.NewCorsController(true, "").
			WithTrustedOrigins(flags.EffectivePanelOrigin())
	}
	return security.NewCorsController(a.settings.CorsOriginCheckEnabled, a.settings.CorsAllowedOrigins).
		WithTrustedOrigins(flags.EffectivePublicOrigin(), flags.EffectivePanelOrigin())
}

// BuildRouter 构建 Gin 引擎、中间件与全部路由，并登记热重载处理器。
// 当设置 KOMARI_PANEL_LISTEN 时，构建两个物理隔离的 Gin 引擎：
//   - a.engine:      Public Listener（仅挂载公开主题与强制 PublicViewer 只读路由）
//   - a.panelEngine: Panel Listener（仅挂载内置管理 UI、认证/Step-Up 与 Agent 控制面）
func (a *App) BuildRouter() error {
	if err := flags.ValidateListenerConfig(); err != nil {
		return err
	}

	if !flags.SplitPanelEnabled() {
		r := gin.New()
		origin := flags.EffectivePublicOrigin()
		if origin == "" {
			origin = flags.EffectivePanelOrigin()
		}
		if err := configureBaseEngine(r, origin); err != nil {
			return err
		}
		if origin != "" {
			r.Use(func(c *gin.Context) {
				if c.Request.URL.Path != "/ping" {
					pub := flags.EffectivePublicOrigin()
					pan := flags.EffectivePanelOrigin()
					matched := (pub != "" && security.OriginMatchesRequest(pub, c.Request)) ||
						(pan != "" && security.OriginMatchesRequest(pan, c.Request))
					if !matched {
						c.AbortWithStatus(http.StatusNotFound)
						return
					}
				}
				c.Next()
			})
		}
		// Privileged admin, auth, bootstrap, and Connect RPC paths must not be
		// governed by the mutable DB CORS allowlist even in single-listener mode.
		panelCors := security.NewCorsController(true, "").
			WithTrustedOrigins(flags.EffectivePublicOrigin(), flags.EffectivePanelOrigin())
		publicCors := security.NewCorsController(a.settings.CorsOriginCheckEnabled, a.settings.CorsAllowedOrigins).
			WithTrustedOrigins(flags.EffectivePublicOrigin(), flags.EffectivePanelOrigin())
		r.Use(panelCors.MiddlewareFor(security.IsPrivilegedAPIPath))
		r.Use(publicCors.MiddlewareFor(func(path string) bool {
			return security.IsAPIPath(path) && !security.IsPrivilegedAPIPath(path)
		}))
		r.Use(backup.RejectMutationsWhileRestarting())
		r.Use(api.APIAuthenticationMiddleware())
		r.Use(api.IdentityMiddleware())
		r.Use(connectapi.RequireAgentPlane)
		rateLimiter := security.NewRateLimitController(a.settings.RateLimitEnabled)
		r.Use(rateLimiter.Middleware())
		r.Use(foregroundHistoryObserverMiddleware())
		r.Use(api.PrivateSiteMiddleware())
		r.Use(apiNoStoreMiddleware())

		closeExports := router.Register(r)
		a.addCleanup("history-export-queue", func(context.Context) error { return closeExports() })
		// The public plugin namespace is dispatched by router.Register.
		plugin.Init(nil)
		if err := plugin.LoadAll(); err != nil {
			logger.ErrorArgs("server", "Failed to load some plugins:", err)
		}
		a.addCleanup("plugins", func(context.Context) error { return plugin.CloseAll() })

		a.registerReloadHandlers(publicCors)
		a.reload.Register("rate-limit", func(event config.ConfigEvent) {
			rateLimiter.Update(event)
		})
		a.reload.Start()

		a.engine = r
		a.panelEngine = nil
		return nil
	}

	publicEngine := gin.New()
	publicOrigin := flags.EffectivePublicOrigin()
	if err := configureBaseEngine(publicEngine, publicOrigin); err != nil {
		return err
	}
	publicEngine.Use(func(c *gin.Context) {
		if c.Request.URL.Path != "/ping" && !security.OriginMatchesRequest(publicOrigin, c.Request) {
			c.AbortWithStatus(http.StatusNotFound)
			return
		}
		c.Next()
	})
	publicCors := security.NewCorsController(a.settings.CorsOriginCheckEnabled, a.settings.CorsAllowedOrigins).
		WithTrustedOrigins(flags.EffectivePublicOrigin())
	publicEngine.Use(publicCors.Middleware())
	publicEngine.Use(backup.RejectMutationsWhileRestarting())
	publicEngine.Use(api.PublicViewerMiddleware())
	publicRateLimiter := security.NewRateLimitController(a.settings.RateLimitEnabled)
	publicEngine.Use(publicRateLimiter.Middleware())
	publicEngine.Use(foregroundHistoryObserverMiddleware())
	publicEngine.Use(api.PublicPrivateSiteMiddleware())
	publicEngine.Use(apiNoStoreMiddleware())
	router.MountPublicRoutes(publicEngine, plugin.InjectPublicThemeHTML)
	plugin.Init(publicEngine)
	if err := plugin.LoadAll(); err != nil {
		logger.ErrorArgs("server", "Failed to load some plugins:", err)
	}
	a.addCleanup("plugins", func(context.Context) error { return plugin.CloseAll() })

	panelEngine := gin.New()
	if err := configureBaseEngine(panelEngine, flags.EffectivePanelOrigin()); err != nil {
		return err
	}
	panelEngine.Use(func(c *gin.Context) {
		c.Set("panel_listener", true)
		c.Next()
	})
	// The public site's mutable CORS allowlist must not govern the Panel.
	panelCors := security.NewCorsController(true, "").
		WithTrustedOrigins(flags.EffectivePanelOrigin())
	panelEngine.Use(panelCors.Middleware())
	panelEngine.Use(backup.RejectMutationsWhileRestarting())
	panelEngine.Use(api.APIAuthenticationMiddleware())
	panelEngine.Use(api.IdentityMiddleware())
	panelEngine.Use(connectapi.RequireAgentPlane)
	panelRateLimiter := security.NewRateLimitController(a.settings.RateLimitEnabled)
	panelEngine.Use(panelRateLimiter.Middleware())
	panelEngine.Use(foregroundHistoryObserverMiddleware())
	panelEngine.Use(api.PrivateSiteMiddleware())
	panelEngine.Use(apiNoStoreMiddleware())
	closeExports := router.MountPanelRoutes(panelEngine)
	a.addCleanup("history-export-queue", func(context.Context) error { return closeExports() })

	a.registerReloadHandlers(publicCors)
	a.reload.Register("rate-limit", func(event config.ConfigEvent) {
		publicRateLimiter.Update(event)
		panelRateLimiter.Update(event)
	})
	a.reload.Start()

	a.engine = publicEngine
	a.panelEngine = panelEngine
	return nil
}

// Run 启动 HTTP 服务并阻塞直到收到中断信号或服务异常退出。
func (a *App) Run() error {
	var publicHandler http.Handler = a.engine
	var panelHandler http.Handler = a.panelEngine
	agentAddr := agentsetup.DedicatedAddress()
	if !enrollment.AllowsLegacyAgentPlane() {
		remaining, err := agentsetup.LegacyNodeCount()
		if err != nil {
			logger.Warnf("agent-transport", "Could not count unmigrated Agent credentials: %v", err)
		} else if remaining > 0 {
			logger.Warnf("agent-transport", "Legacy Agent transport is disabled with %d unrevoked classic Agent credentials still registered. Check the migration before cutting off legacy traffic.", remaining)
		}
	}
	var agentLn net.Listener
	if agentAddr != "" {
		if flags.EffectivePanelOrigin() == "" {
			return errors.New("set KOMARI_PANEL_ORIGIN for Agent enrollment approval")
		}
		cfg, err := loadAgentTLSConfig()
		if err != nil {
			return fmt.Errorf("Agent TLS: %w", err)
		}
		agentLn, err = tcplisten.Listen("tcp", agentAddr)
		if err != nil {
			return fmt.Errorf("listen Agent TLS (%s): %w", agentAddr, err)
		}
		defer agentLn.Close()
		var agentHandler http.Handler = a.engine
		if a.panelEngine != nil {
			agentHandler = a.panelEngine
		}
		// Serve the same handlers so session leases, replay state and
		// one-shot transfers are shared with the management panel.
		a.agentServer = newAgentTLSServer(agentAddr, connectapi.AgentPlane(agentHandler), cfg)
	}
	if a.panelEngine != nil {
		hooks := plugin.WrapHandler(publicHandler)
		origin := flags.EffectivePublicOrigin()
		publicHandler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/ping" || !security.OriginMatchesRequest(origin, r) {
				a.engine.ServeHTTP(w, r)
				return
			}
			hooks.ServeHTTP(w, r)
		})
	}
	var agentPlaneErr error
	if a.panelEngine != nil {
		panelHandler, agentPlaneErr = connectapi.ConfiguredAgentPlane(a.serverCtx, panelHandler)
	} else {
		publicHandler, agentPlaneErr = connectapi.ConfiguredAgentPlane(a.serverCtx, publicHandler)
	}
	if agentPlaneErr != nil {
		return fmt.Errorf("post-quantum Agent transport: %w", agentPlaneErr)
	}
	httpsSettings, err := httpsserver.LoadSettings()
	if err != nil {
		logger.Errorf("https", "Failed to load built-in HTTPS settings: %v", err)
	} else if err := httpsserver.Default.Start(publicHandler, httpsSettings, flags.Listen); err != nil {
		// Keep HTTP available so an invalid certificate or occupied HTTPS port
		// can still be corrected from the admin page.
		logger.Errorf("https", "Built-in HTTPS did not start: %v", err)
	}
	a.addCleanup("https-server", func(ctx context.Context) error {
		return httpsserver.Default.Shutdown(ctx)
	})

	publicLn, err := tcplisten.Listen("tcp", flags.Listen)
	if err != nil {
		a.onFatal(err)
		return fmt.Errorf("listen public (%s): %w", flags.Listen, err)
	}

	var panelLn net.Listener
	if a.panelEngine != nil {
		panelAddr := flags.EffectivePanelListen()
		panelLn, err = tcplisten.Listen("tcp", panelAddr)
		if err != nil {
			_ = publicLn.Close()
			a.onFatal(err)
			return fmt.Errorf("listen panel (%s): %w", panelAddr, err)
		}
	}

	a.addrMu.Lock()
	a.publicAddr = publicLn.Addr().String()
	if panelLn != nil {
		a.panelAddr = panelLn.Addr().String()
	} else {
		a.panelAddr = ""
	}
	a.addrMu.Unlock()

	baseCtx := a.serverCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	baseContextFn := func(net.Listener) context.Context { return baseCtx }

	rootHandler := httpsserver.Default.HTTPRedirectHandler(publicHandler)
	a.server = newH2CServer(a.PublicAddr(), rootHandler)
	a.server.BaseContext = baseContextFn

	serverErr := make(chan error, 3)
	if panelLn != nil {
		a.panelServer = newH2CServer(a.PanelAddr(), panelHandler)
		a.panelServer.BaseContext = baseContextFn
		logger.Infof("server", "Starting split listeners: public=%s panel=%s ...", a.PublicAddr(), a.PanelAddr())
		go func() {
			if err := a.panelServer.Serve(panelLn); err != nil && err != http.ErrServerClosed {
				serverErr <- fmt.Errorf("panel listener: %w", err)
			}
		}()
	} else {
		a.panelServer = nil
		logger.Infof("server", "Starting server on %s ...", a.PublicAddr())
	}
	if agentLn != nil {
		a.agentServer.BaseContext = baseContextFn
		logger.Infof("server", "Starting Agent TLS listener on %s", agentLn.Addr())
		go func() {
			if err := a.agentServer.ServeTLS(agentLn, "", ""); err != nil && err != http.ErrServerClosed {
				serverErr <- fmt.Errorf("Agent TLS listener: %w", err)
			}
		}()
	}

	go func() {
		if err := a.server.Serve(publicLn); err != nil && err != http.ErrServerClosed {
			serverErr <- fmt.Errorf("public listener: %w", err)
		}
	}()

	quit := a.sigCh
	if quit == nil {
		quit = make(chan os.Signal, 1)
	}
	signal.Notify(quit, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(quit)

	select {
	case err := <-serverErr:
		a.onFatal(err)
		return fmt.Errorf("listen: %w", err)
	case <-quit:
		return a.Shutdown()
	case <-a.stopCh:
		if a.shutdownDone != nil {
			<-a.shutdownDone
		}
		return a.shutdownErr
	}
}

// Shutdown 优雅关闭：先停止接收新请求，主动关闭已升级的 WebSocket 连接与流上下文，再反序执行已登记的清理函数。
func (a *App) Shutdown() error {
	if a.stopCh != nil {
		a.stopOnce.Do(func() {
			close(a.stopCh)
		})
	}
	a.shutdownOnce.Do(func() {
		defer func() {
			if a.shutdownDone != nil {
				close(a.shutdownDone)
			}
		}()
		if a.dbReady {
			auditlog.Log("", "", "server is shutting down", "info")
		}
		if a.serverCancel != nil {
			a.serverCancel()
		}
		connection.CloseAll()

		a.shutdownErr = a.stopHTTPServers()
		// 再次排空可能正处于升级临界区的 WebSocket 连接。
		connection.CloseAll()

		// 反序释放资源（后进先出），共享总预算并为 database 预留最小 WAL checkpoint 时间。
		deadline := time.Now().Add(totalShutdownCleanupBudget)
		for i := len(a.cleanups) - 1; i >= 0; i-- {
			c := a.cleanups[i]
			budget := perCleanupBudgetCap
			if c.name == "database" {
				remaining := time.Until(deadline)
				if remaining < reservedDatabaseBudget {
					budget = reservedDatabaseBudget
				} else if remaining < budget {
					budget = remaining
				}
			} else {
				remaining := time.Until(deadline) - reservedDatabaseBudget
				if remaining <= 0 {
					logger.Warnf("server", "cleanup %q skipped budget wait: reserved database shutdown window reached", c.name)
					err := context.DeadlineExceeded
					a.shutdownErr = errors.Join(a.shutdownErr, fmt.Errorf("cleanup %q: %w", c.name, err))
					continue
				}
				if remaining < budget {
					budget = remaining
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), budget)
			err := c.fn(ctx)
			cancel()
			if err != nil {
				logger.Errorf("server", "cleanup %q failed: %v", c.name, err)
				a.shutdownErr = errors.Join(a.shutdownErr, fmt.Errorf("cleanup %q: %w", c.name, err))
			}
		}
	})
	if a.shutdownDone != nil {
		<-a.shutdownDone
	}
	return a.shutdownErr
}

func (a *App) stopHTTPServers() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	servers := []struct {
		name string
		http *http.Server
	}{{"panel", a.panelServer}, {"public", a.server}, {"agent TLS", a.agentServer}}
	results := make(chan error, len(servers))
	for _, server := range servers {
		if server.http == nil {
			results <- nil
			continue
		}
		go func() {
			err := server.http.Shutdown(ctx)
			if err != nil {
				logger.Infof("server", "%s HTTP server forced to shut down: %v", server.name, err)
				err = errors.Join(fmt.Errorf("shut down %s HTTP server: %w", server.name, err), server.http.Close())
			}
			results <- err
		}()
	}
	var err error
	for range len(servers) {
		err = errors.Join(err, <-results)
	}
	return err
}

// onFatal 处理 HTTP 服务致命错误：尽力释放已登记资源。
func (a *App) onFatal(err error) {
	if a.dbReady {
		auditlog.Log("", "", "server encountered a fatal error: "+err.Error(), "error")
	}
	_ = a.Shutdown()
}

// registerScheduledWork 注册所有定时任务与首启动同步逻辑。
func registerScheduledWork() {
	if err := tasks.ReloadPingSchedule(); err != nil {
		logger.ErrorArgs("server", "Failed to reload ping schedule:", err)
	}
	if err := tasks.ReloadReturnRouteSchedule(); err != nil {
		logger.ErrorArgs("server", "Failed to reload return route schedule:", err)
	}
	if err := d_notification.ReloadLoadNotificationSchedule(); err != nil {
		logger.ErrorArgs("server", "Failed to reload load notification schedule:", err)
	}
	// Finish the one-time traffic-ledger backfill before compaction starts so a
	// low-resource server never performs both history scans concurrently.
	if err := d_notification.EnsureTrafficReportMetricRetention(context.Background()); err != nil {
		logger.Errorf("server", "Failed to ensure traffic report metric retention: %v", err)
	}

	if err := corn.AddFunc("records:cleanup", "@every 30m", cleanupScheduledData); err != nil {
		logger.ErrorArgs("server", "Failed to add cleanup scheduled task:", err)
	}
	if err := corn.AddFunc("notifier:traffic", "@every 1m", notifier.CheckTraffic); err != nil {
		logger.ErrorArgs("server", "Failed to add traffic notification task:", err)
	}
	if err := corn.AddFuncInLocation("notifier:expire", "0 0 9 * * *", expiry.Location(expiry.DefaultTimezone), notifier.CheckExpireScheduledWork); err != nil {
		logger.ErrorArgs("server", "Failed to add expire notification scheduled task:", err)
	}
	if err := corn.AddContextFunc("billing:fx-refresh", "@every 6h", true, func(ctx context.Context) {
		if _, refreshErr := billing.RefreshFX(ctx, dbcore.GetDBInstance(), nil, ""); refreshErr != nil {
			logger.Errorf("billing", "Failed to refresh reference rates: %v", refreshErr)
		}
	}); err != nil {
		logger.ErrorArgs("billing", "Failed to add reference-rate task:", err)
	}
	if err := corn.AddFuncInLocation("billing:accrue", "0 10 0 * * *", billing.BeijingLocation, func() {
		now := time.Now().UTC()
		if accrueErr := billing.EnsureAccruedThrough(context.Background(), dbcore.GetDBInstance(), billing.BeijingDay(now).AddDate(0, 0, -1)); accrueErr != nil {
			logger.Errorf("billing", "Failed to accrue the previous billing day: %v", accrueErr)
		}
	}); err != nil {
		logger.ErrorArgs("billing", "Failed to add daily accrual task:", err)
	}

	notifier.InitTrafficReportSchedule()
	notifier.InitPingLossNotificationSchedule()
	notifier.InitPingLatencyNotificationSchedule()
}

const taskResultRetentionDays = 30

func cleanupScheduledData() {
	before := time.Now().UTC().Add(-24 * time.Hour * taskResultRetentionDays)
	if err := tasks.ClearTaskResultsByTimeBefore(before); err != nil {
		logger.Errorf("server", "Failed to clean expired task results: %v", err)
	}

	auditlog.RemoveOldLogs()
	accounts.RemoveExpiredSessions()
	if err := accounts.RemoveExpiredTOTPCounters(); err != nil {
		logger.Errorf("server", "Failed to clean spent 2FA counters: %v", err)
	}
}

// metricCompactCycleState is retained for compatibility with callers and
// tests that aggregate the legacy one-step API. Production scheduling uses the
// deduplicating queue in database/metricstore instead.
type metricCompactCycleState struct {
	sync.Mutex
	written int
	errors  []error
}

func (s *metricCompactCycleState) add(written int, err error) {
	s.Lock()
	defer s.Unlock()
	s.written += written
	if err != nil {
		s.errors = append(s.errors, err)
	}
}

func (s *metricCompactCycleState) finish() (int, error) {
	s.Lock()
	defer s.Unlock()
	written := s.written
	err := errors.Join(s.errors...)
	s.written = 0
	s.errors = nil
	return written, err
}
