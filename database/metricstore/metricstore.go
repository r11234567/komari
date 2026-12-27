package metricstore

import (
	"context"
	"errors"
	"fmt"
	logger "github.com/komari-monitor/komari/utils/log"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/internal/datadir"
	"github.com/komari-monitor/komari/pkg/config"
	"github.com/komari-monitor/komari/pkg/metric"
)

var (
	store             *metric.Store
	storeFingerprint  string
	storeMu           sync.RWMutex
	storeInitMu       sync.Mutex
	storeOperations   = newStoreOperationGate()
	compactOperations = newStoreOperationGate()
	compactAt         int
	cleanupAt         int
)

var ErrCompactInProgress = errors.New("metric store compact already in progress")

const (
	// DefaultRollupRawRetention keeps a short hot raw window; older samples are
	// served from rollups after compaction.
	DefaultRollupRawRetention               = 15 * time.Minute
	DefaultRollupMaterializationDelay       = 2 * time.Hour
	DefaultRollupFinestTier                 = time.Minute
	DefaultRollupMinuteRetentionMinutes     = 600
	DefaultRollupFiveMinuteRetentionMinutes = 3000
	DefaultRollupHourRetentionHours         = 600
	DefaultRollupFifteenMinuteRetention     = 7 * 24 * time.Hour
	DefaultRollupThirtyMinuteRetention      = 15 * 24 * time.Hour
	defaultRollupTerminalRetention          = 100 * 365 * 24 * time.Hour
	// Preserve-raw rollups mirror the dashboard windows. They are query
	// accelerators only; raw samples remain authoritative until metric expiry.
	PreserveRawMinuteRetention          = 6 * time.Hour
	PreserveRawFiveMinuteRetention      = 24 * time.Hour
	PreserveRawFifteenMinuteRetention   = 7 * 24 * time.Hour
	PreserveRawThirtyMinuteRetention    = 15 * 24 * time.Hour
	PreserveRawFortyFiveMinuteRetention = 30 * 24 * time.Hour
	externalStoreInitTimeout            = 30 * time.Second
	checkpointRetryTimeout              = time.Second
	backgroundCheckpointTimeout         = 10 * time.Second
	metricWALCheckpointLimit            = 64 * 1024 * 1024
)

// MetricStoreConfig 保存 metric store 配置。
//
// 注意：metric store 现在始终启用（旧的 metric_store_enabled 开关已废弃）。
// 未显式配置时默认使用 SQLite（./data/metrics.db）。
type MetricStoreConfig struct {
	ArchiveDirectory                 string `json:"metric_archive_directory" default:"./data/telemetry"`
	ArchiveRetentionDays             int    `json:"metric_archive_retention_days" default:"30"`
	ArchiveMaxMiB                    int    `json:"metric_archive_max_mib" default:"512"`
	HotWindowMinutes                 int    `json:"metric_hot_window_minutes" default:"15"`
	HotRetentionMinutes              int    `json:"metric_hot_retention_minutes" default:"0"` // retired: raw is removed after durable handoff
	ArchiveSegmentMinutes            int    `json:"metric_archive_segment_minutes" default:"1440"`
	HotBudgetMiB                     int    `json:"metric_hot_budget_mib" default:"16"`
	Driver                           string `json:"metric_db_driver" default:"sqlite"`                          // 数据库类型: sqlite, mysql, postgresql
	DSN                              string `json:"metric_db_dsn" default:"./data/metrics.db"`                  // 数据库连接串
	DownsamplingEnabled              bool   `json:"metric_downsampling_enabled" default:"false"`                // true=降采样并删除已汇总原始点；false=保留原始点并仅生成查询加速 rollup
	RollupMinuteRetentionMinutes     int    `json:"metric_rollup_minute_retention_minutes" default:"600"`       // 1 分钟桶保留分钟数
	RollupFiveMinuteRetentionMinutes int    `json:"metric_rollup_five_minute_retention_minutes" default:"3000"` // 5 分钟桶保留分钟数
	RollupHourRetentionHours         int    `json:"metric_rollup_hour_retention_hours" default:"600"`           // 1 小时桶保留小时数
	TablePrefix                      string `json:"metric_table_prefix" default:"metric_"`                      // 表名前缀
	MaxOpenConns                     int    `json:"metric_max_open_conns" default:"25"`                         // 最大连接数
	MaxIdleConns                     int    `json:"metric_max_idle_conns" default:"5"`                          // 最大空闲连接数
}

// MetricStoreConfigKeys 配置键
//
// MetricStoreEnabledKey 已废弃：metric store 始终启用，保留常量仅用于清理旧配置。
const (
	MetricStoreEnabledKey = "metric_store_enabled" // Deprecated: metric store 始终启用
	MetricDBDriverKey     = "metric_db_driver"
	MetricDBDSNKey        = "metric_db_dsn"
	// MetricDownsamplingEnabledKey selects the storage architecture: true uses
	// destructive downsampling; false keeps raw points and uses rollups only as
	// query accelerators.
	MetricDownsamplingEnabledKey              = "metric_downsampling_enabled"
	MetricRollupMinuteRetentionMinutesKey     = "metric_rollup_minute_retention_minutes"
	MetricRollupFiveMinuteRetentionMinutesKey = "metric_rollup_five_minute_retention_minutes"
	MetricRollupHourRetentionHoursKey         = "metric_rollup_hour_retention_hours"
	MetricTablePrefixKey                      = "metric_table_prefix"
	MetricMaxOpenConnsKey                     = "metric_max_open_conns"
	MetricMaxIdleConnsKey                     = "metric_max_idle_conns"
	// MigrationTargetKey 记录上一次成功完成启动迁移的目标指纹（driver+dsn）。
	// 当目标发生变化（例如从 SQLite 切换到 MySQL/PostgreSQL）时，启动迁移会
	// 重新执行，把上一个目标库的数据搬运到新的目标 metrics 库。
	MigrationTargetKey = "metric_migration_target"
)

// buildMetricConfig 根据 MetricStoreConfig 构造底层 metric.Config。
// autoMigrate 控制是否在 Open 时自动建表：正式初始化/热加载时为 true，
// 仅做连接测试时为 false（不写入 schema，避免对目标库产生副作用）。
func buildMetricConfig(cfg *MetricStoreConfig, autoMigrate bool) (metric.Config, error) {
	driver := ResolveDriverFromConfig(cfg.Driver, cfg.DSN)

	tablePrefix := cfg.TablePrefix
	if tablePrefix == "" {
		tablePrefix = "metric_"
	}
	opts := []metric.Option{
		metric.WithTablePrefix(tablePrefix),
		metric.WithAutoMigrate(autoMigrate),
		metric.WithRetiredLegacyStorage(),
	}
	resources := detectSQLiteResourceProfile()
	opts = append(opts, metric.WithHeavyReadConcurrency(resources.HeavyReadConcurrent))
	policy, err := rollupPolicyFromConfig(cfg)
	if err != nil {
		return metric.Config{}, err
	}
	opts = append(opts, metric.WithRollupPolicy(policy))

	switch driver {
	case metric.DriverSQLite:
		dsn := cfg.DSN
		if dsn == "" || dsn == "./data/metrics.db" {
			// 注意：刻意不使用 cache=shared。SQLite 共享缓存模式使用表级锁，
			// 当一个连接持有读锁、另一个连接尝试写入时会立即返回
			// SQLITE_LOCKED（"database table is locked"），且 busy_timeout
			// 对共享缓存的表级锁无效，迁移期间与前台查询/实时写入并发时必然报错。
			// _txlock=immediate 让写事务开始即获取写锁，避免锁升级死锁。
			dsn = "file:./data/metrics.db?mode=rwc&_txlock=immediate"
		} else {
			// 用户自定义 DSN 时，剥离 cache=shared，避免上述表级锁问题。
			dsn = stripSharedCache(dsn)
		}
		// SQLite 串行化写入：固定单写连接以避免 "database is locked" 竞争，
		// 同时启用独立的 WAL 只读连接池提升前台查询并发（写仍走单主连接）。
		// 这里刻意忽略 cfg.MaxOpenConns/MaxIdleConns —— 对 SQLite 而言多写连接
		// 只会引入锁竞争而非提升吞吐。
		opts = append(opts,
			metric.WithSQLiteProfile(metric.SQLiteProfileDurable),
			metric.WithSQLiteWALAutoCheckpoint(1000),
			metric.WithSQLiteJournalSizeLimit(16<<20),
			metric.WithMaxOpenConns(1),
			metric.WithMaxIdleConns(1),
			metric.WithConnMaxLifetime(0),
			metric.WithSQLiteCacheSizeKB(resources.WriterCacheKB),
			metric.WithSQLiteReadCacheSizeKB(resources.ReaderCacheKB),
			metric.WithSQLiteMMapSize(resources.MMapBytes),
			metric.WithSQLiteReadPool(resources.ReadPoolSize),
			metric.WithSQLiteHeavyReadConcurrency(resources.HeavyReadConcurrent),
		)
		return metric.SQLite(datadir.ResolveSQLite(dsn), opts...), nil
	case metric.DriverMySQL:
		opts = append(opts,
			metric.WithMaxOpenConns(cfg.MaxOpenConns),
			metric.WithMaxIdleConns(cfg.MaxIdleConns),
		)
		return metric.MySQL(cfg.DSN, opts...), nil
	case metric.DriverPostgreSQL:
		opts = append(opts,
			metric.WithMaxOpenConns(cfg.MaxOpenConns),
			metric.WithMaxIdleConns(cfg.MaxIdleConns),
		)
		return metric.PostgreSQL(cfg.DSN, opts...), nil
	default:
		return metric.Config{}, fmt.Errorf("unsupported metric database driver: %s", cfg.Driver)
	}
}

func defaultRollupPolicy() metric.RollupPolicy {
	policy, _ := rollupPolicyFromConfig(&MetricStoreConfig{DownsamplingEnabled: true})
	return policy
}

func rollupPolicy(downsamplingEnabled bool) metric.RollupPolicy {
	policy, _ := rollupPolicyFromConfig(&MetricStoreConfig{DownsamplingEnabled: downsamplingEnabled})
	return policy
}

func rollupPolicyFromConfig(cfg *MetricStoreConfig) (metric.RollupPolicy, error) {
	if cfg == nil {
		return metric.RollupPolicy{}, fmt.Errorf("metric store config is nil")
	}
	if !cfg.DownsamplingEnabled {
		return metric.RollupPolicy{
			Mode:         metric.RollupModePreserveRaw,
			RawRetention: DefaultRollupMaterializationDelay,
			PreserveRaw:  true,
			Tiers: []metric.RollupTier{
				{Interval: time.Minute, Retention: PreserveRawMinuteRetention},
				{Interval: 5 * time.Minute, Retention: PreserveRawFiveMinuteRetention},
				{Interval: 15 * time.Minute, Retention: PreserveRawFifteenMinuteRetention},
				{Interval: 30 * time.Minute, Retention: PreserveRawThirtyMinuteRetention},
				{Interval: 45 * time.Minute, Retention: PreserveRawFortyFiveMinuteRetention},
				{Interval: time.Hour, Retention: defaultRollupTerminalRetention},
			},
		}, nil
	}

	minuteRetention := cfg.RollupMinuteRetentionMinutes
	fiveMinuteRetention := cfg.RollupFiveMinuteRetentionMinutes
	hourRetention := cfg.RollupHourRetentionHours
	if minuteRetention == 0 {
		minuteRetention = DefaultRollupMinuteRetentionMinutes
	}
	if fiveMinuteRetention == 0 {
		fiveMinuteRetention = DefaultRollupFiveMinuteRetentionMinutes
	}
	if hourRetention == 0 {
		hourRetention = DefaultRollupHourRetentionHours
	}
	if minuteRetention <= 0 || fiveMinuteRetention <= 0 || hourRetention <= 0 {
		return metric.RollupPolicy{}, fmt.Errorf("metric rollup retention values must be positive integers")
	}

	minuteDuration, err := checkedRollupDuration(minuteRetention, time.Minute)
	if err != nil {
		return metric.RollupPolicy{}, err
	}
	fiveMinuteDuration, err := checkedRollupDuration(fiveMinuteRetention, time.Minute)
	if err != nil {
		return metric.RollupPolicy{}, err
	}
	hourDuration, err := checkedRollupDuration(hourRetention, time.Hour)
	if err != nil {
		return metric.RollupPolicy{}, err
	}

	// Destructive handoff is a linear chain, so every interval must be a
	// multiple of its predecessor. 45m remains preserve-raw-only because it is
	// not divisible by 30m; inserting it here would assign boundary-crossing
	// 30m buckets to the wrong 45m bucket.
	detailedTiers := []metric.RollupTier{
		{Interval: DefaultRollupFinestTier, Retention: minuteDuration},
		{Interval: 5 * time.Minute, Retention: fiveMinuteDuration},
	}
	appendTier := func(interval time.Duration, retention time.Duration) {
		if retention > detailedTiers[len(detailedTiers)-1].Retention && retention < hourDuration {
			detailedTiers = append(detailedTiers, metric.RollupTier{Interval: interval, Retention: retention})
		}
	}
	appendTier(15*time.Minute, DefaultRollupFifteenMinuteRetention)
	appendTier(30*time.Minute, DefaultRollupThirtyMinuteRetention)
	detailedTiers = append(detailedTiers, metric.RollupTier{Interval: time.Hour, Retention: hourDuration})
	rawRetention := DefaultRollupRawRetention
	policy := metric.RollupPolicy{
		Mode:         metric.RollupModeDownsample,
		RawRetention: rawRetention,
		PreserveRaw:  false,
		Tiers:        detailedTiers,
	}
	if err := policy.Validate(); err != nil {
		return metric.RollupPolicy{}, fmt.Errorf("invalid metric rollup retention policy: %w", err)
	}
	return policy, nil
}

// ValidateDownsamplingPolicy validates the configured retention policy without
// opening or changing the active metric store.
func ValidateDownsamplingPolicy(cfg *MetricStoreConfig) error {
	_, err := rollupPolicyFromConfig(cfg)
	return err
}

// RollupPolicyForConfig returns the effective policy, including the fixed
// preserve-raw tier ladder used when downsampling is disabled.
func RollupPolicyForConfig(cfg *MetricStoreConfig) (metric.RollupPolicy, error) {
	return rollupPolicyFromConfig(cfg)
}

func checkedRollupDuration(value int, unit time.Duration) (time.Duration, error) {
	if value <= 0 || int64(value) > int64((time.Duration(1<<63-1))/unit) {
		return 0, fmt.Errorf("metric rollup retention value is outside the supported range")
	}
	return time.Duration(value) * unit, nil
}

// ResolveDriverFromConfig 根据 DSN 自动推断 metrics 数据库类型；当 DSN 不能可靠
// 识别时回退到旧配置中的 driver，以兼容已有配置和非常规 DSN。
func ResolveDriverFromConfig(configuredDriver, dsn string) metric.Driver {
	if driver, ok := InferDriverFromDSN(dsn); ok {
		return driver
	}

	switch driver := metric.Driver(strings.ToLower(strings.TrimSpace(configuredDriver))); driver {
	case metric.DriverSQLite, metric.DriverMySQL, metric.DriverPostgreSQL:
		return driver
	default:
		return metric.DriverSQLite
	}
}

// InferDriverFromDSN 尽量根据常见 DSN 格式推断数据库类型。
// 返回 ok=false 表示格式不够明确，调用方应使用已有配置作为兜底。
func InferDriverFromDSN(dsn string) (metric.Driver, bool) {
	raw := strings.TrimSpace(dsn)
	if raw == "" {
		return metric.DriverSQLite, true
	}
	lower := strings.ToLower(raw)

	// PostgreSQL URL DSN: postgres://... 或 postgresql://...
	if strings.HasPrefix(lower, "postgres://") || strings.HasPrefix(lower, "postgresql://") {
		return metric.DriverPostgreSQL, true
	}

	// SQLite 常见文件/内存 DSN。
	if raw == ":memory:" || strings.HasPrefix(lower, "file:") || strings.HasPrefix(lower, "sqlite://") || strings.HasPrefix(lower, "sqlite3://") {
		return metric.DriverSQLite, true
	}

	// MySQL URL（虽然 go-sql-driver/mysql 原生 DSN 通常不是 URL，但这里用于给出
	// 类型推断；连接测试仍会校验 DSN 是否可被驱动接受）。
	if strings.HasPrefix(lower, "mysql://") {
		return metric.DriverMySQL, true
	}

	// PostgreSQL 关键字/值 DSN: host=... user=... dbname=...
	if looksLikePostgreSQLKeyValueDSN(lower) {
		return metric.DriverPostgreSQL, true
	}

	// go-sql-driver/mysql DSN: user:pass@tcp(host:3306)/db、user@unix(...)/db、user:pass@/db 等。
	if looksLikeMySQLDSN(lower) {
		return metric.DriverMySQL, true
	}

	// SQLite 路径：./data/metrics.db、/var/lib/metrics.sqlite3、metrics.sqlite 等。
	if looksLikeSQLitePath(lower) {
		return metric.DriverSQLite, true
	}

	return "", false
}

func looksLikePostgreSQLKeyValueDSN(lower string) bool {
	if !strings.Contains(lower, "=") || strings.Contains(lower, "://") {
		return false
	}
	keys := []string{"host=", "user=", "password=", "dbname=", "port=", "sslmode="}
	matched := 0
	for _, key := range keys {
		if strings.Contains(lower, key) {
			matched++
		}
	}
	// dbname= 基本是 PostgreSQL libpq DSN 的强特征；否则至少匹配两个常见键。
	return strings.Contains(lower, "dbname=") || matched >= 2
}

func looksLikeMySQLDSN(lower string) bool {
	if strings.Contains(lower, "://") || strings.Contains(lower, " ") {
		return false
	}
	if strings.Contains(lower, "@tcp(") || strings.Contains(lower, "@unix(") || strings.Contains(lower, "@/") {
		return true
	}
	// user:pass@host/db、user@host/db 这类虽然不是推荐格式，但也明显偏 MySQL。
	return strings.Contains(lower, "@") && strings.Contains(lower, "/")
}

func looksLikeSQLitePath(lower string) bool {
	path := lower
	if idx := strings.IndexAny(path, "?"); idx >= 0 {
		path = path[:idx]
	}
	return strings.HasSuffix(path, ".db") || strings.HasSuffix(path, ".sqlite") || strings.HasSuffix(path, ".sqlite3")
}

// stripSharedCache 从 SQLite DSN 中移除 cache=shared 参数，避免共享缓存模式下的
// 表级锁（SQLITE_LOCKED "database table is locked"）。其它参数保持不变。
func stripSharedCache(dsn string) string {
	if !strings.Contains(dsn, "cache=shared") {
		return dsn
	}
	idx := strings.Index(dsn, "?")
	if idx < 0 {
		return dsn
	}
	base := dsn[:idx]
	query := dsn[idx+1:]
	parts := strings.Split(query, "&")
	kept := parts[:0]
	for _, p := range parts {
		if p == "cache=shared" {
			continue
		}
		kept = append(kept, p)
	}
	if len(kept) == 0 {
		return base
	}
	return base + "?" + strings.Join(kept, "&")
}

// openStore 按配置打开 metric store 并创建指标定义。
func openStore(ctx context.Context, cfg *MetricStoreConfig) (*metric.Store, error) {
	return openStoreWithDefaultRetention(ctx, cfg, defaultBuiltinMetricRetentionDays)
}

func openStoreWithDefaultRetention(ctx context.Context, cfg *MetricStoreConfig, defaultRetentionDays int) (*metric.Store, error) {
	return openStoreWithDefaultRetentionAndProgress(ctx, cfg, defaultRetentionDays, nil)
}

func openStoreWithDefaultRetentionAndProgress(ctx context.Context, cfg *MetricStoreConfig, defaultRetentionDays int, progress metric.MigrationProgressFunc) (*metric.Store, error) {
	metricCfg, err := buildMetricConfig(cfg, true)
	if err != nil {
		return nil, err
	}
	metricCfg.MigrationProgress = progress

	s, err := metric.Open(ctx, metricCfg)
	if err != nil {
		return nil, fmt.Errorf("failed to open metric store: %w", err)
	}

	if err := createMetricDefinitionsWithDefaultRetention(ctx, s, defaultRetentionDays); err != nil {
		s.Close()
		return nil, fmt.Errorf("failed to create metric definitions: %w", err)
	}
	if metricCfg.Driver == metric.DriverSQLite {
		datadir.TightenSQLitePermissions(metricCfg.DSN)
	}

	return s, nil
}

// OpenStore opens an isolated metric store using the supplied configuration.
// It is used by the pre-start upgrade flow before the process-wide store is
// initialized. The caller owns the returned store and must close it.
func OpenStore(ctx context.Context, cfg *MetricStoreConfig) (*metric.Store, error) {
	return openStore(ctx, cfg)
}

// OpenStoreForMigration opens an isolated target and uses the legacy data span
// as the initial retention for definitions that do not exist yet. Existing
// definitions keep their configured retention, including an explicit zero.
func OpenStoreForMigration(ctx context.Context, cfg *MetricStoreConfig, legacyRetentionDays int) (*metric.Store, error) {
	return OpenStoreForMigrationWithProgress(ctx, cfg, legacyRetentionDays, nil)
}

// OpenStoreForMigrationWithProgress is OpenStoreForMigration with observable
// SQLite schema migration progress.
func OpenStoreForMigrationWithProgress(ctx context.Context, cfg *MetricStoreConfig, legacyRetentionDays int, progress metric.MigrationProgressFunc) (*metric.Store, error) {
	if legacyRetentionDays < defaultBuiltinMetricRetentionDays {
		legacyRetentionDays = defaultBuiltinMetricRetentionDays
	}
	s, err := openStoreWithDefaultRetentionAndProgress(ctx, cfg, legacyRetentionDays, progress)
	if err != nil {
		return nil, err
	}
	// Import into the active format. An existing unmigrated target must first
	// pass the explicit cutover (including its business-ledger bridge).
	if err = s.RequireTelemetryMigration(ctx); err == nil {
		var c metric.TelemetryConfig
		c, err = telemetryConfig(cfg)
		if err == nil {
			var state metric.LegacyMigrationState
			state, err = s.PrepareLegacyMigration(ctx, c)
			// The guard above proved an incomplete target has no legacy input.
			// Its empty old-metrics ledger phase needs no replay. Monitoring
			// source settlement remains explicit before that source is dropped.
			if err == nil && !state.Complete {
				err = s.CompleteLegacyLedgerMigration(ctx, c)
			}
		}
		if err == nil {
			err = MigrateTelemetryOffline(ctx, s, cfg, nil)
		}
		if err == nil {
			err = enableTelemetryStore(ctx, s, cfg)
		}
	}
	if err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

// InspectSQLiteStorageMigration checks whether the configured metric store
// needs a potentially long local SQLite schema migration. It is read-only.
func InspectSQLiteStorageMigration(ctx context.Context) (metric.SQLiteMigrationSummary, error) {
	cfg, err := config.GetManyAs[MetricStoreConfig]()
	if err != nil {
		return metric.SQLiteMigrationSummary{}, fmt.Errorf("failed to load metric store config: %w", err)
	}
	metricCfg, err := buildMetricConfig(cfg, false)
	if err != nil {
		return metric.SQLiteMigrationSummary{}, err
	}
	return metric.InspectSQLiteMigration(ctx, metricCfg)
}

// OpenConfiguredStoreForMigration runs the configured store's automatic
// schema migration without activating it as the process-wide store.
func OpenConfiguredStoreForMigration(ctx context.Context, progress metric.MigrationProgressFunc) (*metric.Store, error) {
	cfg, err := config.GetManyAs[MetricStoreConfig]()
	if err != nil {
		return nil, fmt.Errorf("failed to load metric store config: %w", err)
	}
	return openStoreWithDefaultRetentionAndProgress(ctx, cfg, defaultBuiltinMetricRetentionDays, progress)
}

// TestConnection 使用给定配置尝试连接 metrics 数据库（不影响当前运行的 store）。
// 仅打开连接并 Ping，不执行自动建表，连接成功后立即关闭。失败时返回可读错误。
func TestConnection(ctx context.Context, cfg *MetricStoreConfig) error {
	if err := ValidateTelemetrySettings(cfg); err != nil {
		return err
	}
	metricCfg, err := buildMetricConfig(cfg, false)
	if err != nil {
		return err
	}

	s, err := metric.Open(ctx, metricCfg)
	if err != nil {
		return err
	}
	defer s.Close()

	return s.Ping(ctx)
}

// InitializeStore 初始化 metric store（启动时调用，可在失败或关闭后重试）。
func InitializeStore() error {
	return InitializeStoreContext(context.Background())
}

// InitializeStoreContext lets the restricted startup controller cancel the
// open/schema work as well as the subsequent history conversion.
func InitializeStoreContext(parent context.Context) error {
	storeInitMu.Lock()
	defer storeInitMu.Unlock()

	storeMu.RLock()
	initialized := store != nil
	storeMu.RUnlock()
	if initialized {
		return nil
	}

	cfg, err := config.GetManyAs[MetricStoreConfig]()
	if err != nil {
		return fmt.Errorf("failed to load metric store config: %w", err)
	}

	// SQLite V3/V4 migration can legitimately take longer than a connection
	// timeout. Remote stores retain a bounded startup deadline.
	ctx, cancel := startupStoreContext(cfg)
	defer cancel()
	stop := context.AfterFunc(parent, cancel)
	defer stop()
	if err := parent.Err(); err != nil {
		return err
	}

	s, err := openStore(ctx, cfg)
	if err != nil {
		return err
	}
	logSQLiteWALSettings(ctx, s)

	storeMu.Lock()
	store = s
	storeFingerprint = targetFingerprint(cfg)
	storeMu.Unlock()
	resetRuntimeStatus(s.Driver())
	resetMaintenanceScheduler()
	clearStoreClosing()

	logger.Infof("metricstore", "Metric store initialized successfully (driver=%s)", ResolveDriverFromConfig(cfg.Driver, cfg.DSN))
	return nil
}

func startupStoreContext(cfg *MetricStoreConfig) (context.Context, context.CancelFunc) {
	if ResolveDriverFromConfig(cfg.Driver, cfg.DSN) == metric.DriverSQLite {
		return context.WithCancel(context.Background())
	}
	return context.WithTimeout(context.Background(), externalStoreInitTimeout)
}

// Reload 根据最新配置热重载 metric store，无需重启进程。
// metric store 始终启用：用新配置打开并建表（内部已 Ping 校验连接），
// 成功后再替换运行中的 store，最后关闭旧实例。任何失败都会保留旧 store 不变。
//
// 注意：Reload 只切换运行中的连接，不会把旧目标（如 SQLite）中的历史数据
// 搬运到新目标（如 MySQL/PostgreSQL）。跨库数据迁移由启动迁移
// （RunStartupMigration）在下次启动时按目标指纹自动完成。
func Reload(ctx context.Context) error {
	resume, err := pauseAndDrainPingWrites(ctx)
	if err != nil {
		return fmt.Errorf("drain ping writes before reload: %w", err)
	}
	defer resume()
	if err := storeOperations.Acquire(ctx); err != nil {
		return fmt.Errorf("wait for metric store operations before reload: %w", err)
	}
	defer storeOperations.Release()
	if isStoreClosing() {
		return ErrStoreBusy
	}

	cfg, err := config.GetManyAs[MetricStoreConfig]()
	if err != nil {
		return fmt.Errorf("failed to load metric store config: %w", err)
	}

	// 用新配置打开并建表（内部已 Ping 校验连接）。
	if err := ValidateTelemetrySettings(cfg); err != nil {
		return err
	}
	s, err := openStore(ctx, cfg)
	if err != nil {
		return err
	}
	if telemetryRuntime.Load() {
		if err := s.RequireTelemetryMigration(ctx); err != nil {
			s.Close()
			return err
		}
		if err := enableTelemetryStore(ctx, s, cfg); err != nil {
			s.Close()
			return err
		}
		copy := *cfg
		activeTelemetrySettings.Store(&copy)
	}
	logSQLiteWALSettings(ctx, s)

	storeMu.Lock()
	old := store
	store = s
	storeFingerprint = targetFingerprint(cfg)
	storeMu.Unlock()
	resetRuntimeStatus(s.Driver())
	resetMaintenanceScheduler()

	if old != nil {
		if cerr := old.Close(); cerr != nil {
			logger.Errorf("metricstore", "Failed to close previous metric store on reload: %v", cerr)
		}
	}

	logger.Infof("metricstore", "Metric store reloaded successfully (driver=%s)", ResolveDriverFromConfig(cfg.Driver, cfg.DSN))
	return nil
}

func logSQLiteWALSettings(ctx context.Context, s *metric.Store) {
	if s.Driver() != metric.DriverSQLite {
		return
	}
	settings, err := s.SQLiteWALSettings(ctx)
	if err != nil {
		logger.Warnf("metricstore", "Failed to read SQLite WAL settings: %v", err)
		return
	}
	logger.Info("metricstore", "SQLite WAL settings",
		"journal_mode", settings.JournalMode,
		"wal_autocheckpoint_pages", settings.AutoCheckpointPages,
		"journal_size_limit_bytes", settings.JournalSizeLimitBytes)
}

// AcquireStore pins the active instance until release is called. Acquire before
// reading the pointer so Reload/Close cannot retire it between queries. Release
// after closing any rows/streams. Do not acquire a second lease while holding
// one: an exclusive operation may be queued between the two acquisitions.
func AcquireStore(ctx context.Context) (*metric.Store, func(), error) {
	if err := storeOperations.AcquireShared(ctx); err != nil {
		return nil, nil, fmt.Errorf("wait for metric store lease: %w", err)
	}
	storeMu.RLock()
	active := store
	storeMu.RUnlock()
	if active == nil {
		storeOperations.ReleaseShared()
		return nil, nil, ErrStoreNotInitialized
	}
	return active, sync.OnceFunc(storeOperations.ReleaseShared), nil
}

// GetStore returns an unleased pointer. Only use during single-threaded startup
// or while already holding storeOperations. Runtime callers use AcquireStore.
func GetStore() *metric.Store {
	storeMu.RLock()
	defer storeMu.RUnlock()
	return store
}

// RetentionSummary is the compatibility view of all persisted metric policies.
type RetentionSummary struct {
	AllPositive bool
	MaxDays     int
}

// GetRetentionSummary aggregates the active store's metric definitions. An
// empty definition set is not considered record-enabled.
func GetRetentionSummary(ctx context.Context) (RetentionSummary, error) {
	s, release, err := AcquireStore(ctx)
	if err != nil {
		return RetentionSummary{}, err
	}
	defer release()
	defs, err := s.ListMetrics(ctx)
	if err != nil {
		return RetentionSummary{}, err
	}
	return summarizeRetentionDefinitions(defs), nil
}

func summarizeRetentionDefinitions(defs []metric.Definition) RetentionSummary {
	if len(defs) == 0 {
		return RetentionSummary{}
	}
	summary := RetentionSummary{AllPositive: true}
	for _, def := range defs {
		if def.RetentionDays <= 0 {
			summary.AllPositive = false
		}
		if def.RetentionDays > summary.MaxDays {
			summary.MaxDays = def.RetentionDays
		}
	}
	return summary
}

func Compact(ctx context.Context, now time.Time) (int, error) {
	if !compactOperations.TryAcquire() {
		return 0, ErrCompactInProgress
	}
	defer compactOperations.Release()
	if err := storeOperations.AcquireShared(ctx); err != nil {
		return 0, fmt.Errorf("wait for metric store operation before compaction: %w", err)
	}
	defer storeOperations.ReleaseShared()

	storeMu.RLock()
	defer storeMu.RUnlock()
	activeStore := store
	if activeStore == nil {
		return 0, fmt.Errorf("metric store not initialized")
	}

	defs, err := activeStore.ListMetrics(ctx)
	if err != nil {
		return 0, err
	}
	defs = compactableMetricDefinitions(activeStore, defs)
	if len(defs) == 0 {
		compactAt = 0
		return 0, nil
	}
	if compactAt >= len(defs) {
		compactAt = 0
	}

	total := 0
	start := compactAt
	failedAt := -1
	var compactErrors []error
	for i := 0; i < len(defs); i++ {
		idx := (start + i) % len(defs)
		metricName := defs[idx].Name
		n, err := activeStore.CompactMetric(ctx, metricName, now)
		if metric.IsDigestHandoffDeferred(err) {
			handleDigestHandoffDeferred(metricName, err, time.Now().UTC())
			continue
		}
		if err != nil {
			if failedAt < 0 {
				failedAt = idx
			}
			compactErrors = append(compactErrors, fmt.Errorf("compact metric %q: %w", metricName, err))
			continue
		}
		clearDigestHandoffDeferred(metricName)
		total += n
	}
	if err := finishCompactCycle(ctx, activeStore, now, true); err != nil {
		compactErrors = append(compactErrors, err)
	}
	if failedAt >= 0 {
		compactAt = failedAt
	} else {
		compactAt = start
	}
	return total, errors.Join(compactErrors...)
}

func handleDigestHandoffDeferred(metricName string, err error, at time.Time) {
	reason := digestHandoffDeferredReason(err)
	recordDigestHandoffDeferred(metricName, reason, at)
	logger.Infof("metricstore", "摘要接力暂缓，原数据已保留，将在后续压缩周期自动重试: metric=%q; reason=%s; detail=%v", metricName, reason, err)
}

func digestHandoffDeferredReason(err error) string {
	detail := err.Error()
	coordinate := ""
	if index := strings.Index(detail, "series="); index >= 0 {
		coordinate = detail[index:]
	} else if index := strings.Index(detail, "bucket="); index >= 0 {
		coordinate = detail[index:]
	}
	if index := strings.IndexAny(coordinate, "\r\n"); index >= 0 {
		coordinate = coordinate[:index]
	}

	reason := "细粒度与粗粒度摘要校验暂未通过"
	if strings.Contains(detail, "finer digest missing") {
		reason = "细粒度摘要尚未完整"
	}
	if coordinate != "" {
		reason += "（" + coordinate + "）"
	}
	return reason + "，原数据已保留，将在后续压缩周期自动重试"
}

// CompactStep compacts one metric and advances the rotating cursor. Cleanup
// and the SQLite WAL checkpoint run only after the cursor completes a cycle,
// keeping scheduled maintenance work short on low-performance single-core
// servers. A failed metric still advances so it cannot block the other metrics.
func CompactStep(ctx context.Context, now time.Time) (written int, cycleCompleted bool, err error) {
	return compactStep(ctx, now, true)
}

// CompactStepForScheduler performs one compaction task without running
// cleanup or WAL maintenance inline. The maintenance scheduler owns those
// lower-priority events so they cannot extend a compaction writer hold.
func CompactStepForScheduler(ctx context.Context, now time.Time) (written int, cycleCompleted bool, err error) {
	return compactStep(ctx, now, false)
}

func compactStep(ctx context.Context, now time.Time, runMaintenance bool) (written int, cycleCompleted bool, err error) {
	if !compactOperations.TryAcquire() {
		return 0, false, ErrCompactInProgress
	}
	defer compactOperations.Release()
	if err := storeOperations.AcquireShared(ctx); err != nil {
		return 0, false, fmt.Errorf("wait for metric store operation before compaction: %w", err)
	}
	defer storeOperations.ReleaseShared()

	storeMu.RLock()
	defer storeMu.RUnlock()
	activeStore := store
	if activeStore == nil {
		return 0, false, fmt.Errorf("metric store not initialized")
	}
	defs, err := activeStore.ListMetrics(ctx)
	if err != nil {
		return 0, false, err
	}
	defs = compactableMetricDefinitions(activeStore, defs)
	if len(defs) == 0 {
		compactAt = 0
		var cycleErr error
		if runMaintenance {
			cycleErr = finishCompactCycle(ctx, activeStore, now, true)
		}
		finishEmptyCompactCycle(activeStore.Driver(), cycleErr, time.Now().UTC())
		return 0, true, cycleErr
	}
	if compactAt < 0 || compactAt >= len(defs) {
		compactAt = 0
	}

	idx := compactAt
	compactAt = (compactAt + 1) % len(defs)
	cycleCompleted = compactAt == 0
	beginCompactStep(activeStore.Driver(), defs[idx].Name, idx, len(defs), time.Now().UTC())
	metricName := defs[idx].Name
	written, compactErr := activeStore.CompactMetricStep(ctx, metricName, now)
	if metric.IsDigestHandoffDeferred(compactErr) {
		handleDigestHandoffDeferred(metricName, compactErr, time.Now().UTC())
		compactErr = nil
	} else if compactErr == nil {
		clearDigestHandoffDeferred(metricName)
	} else {
		compactErr = fmt.Errorf("compact metric %q: %w", metricName, compactErr)
	}
	if !cycleCompleted {
		if runMaintenance {
			serviceWALCheckpointEvent(ctx, activeStore, time.Now().UTC())
		}
		finishCompactStep(written, false, compactErr, time.Now().UTC())
		return written, false, compactErr
	}
	var cycleErr error
	if runMaintenance {
		serviceWALCheckpointEvent(ctx, activeStore, time.Now().UTC())
		cycleErr = finishCompactCycle(ctx, activeStore, now, true)
	}
	cycleErr = errors.Join(compactErr, cycleErr)
	finishCompactStep(written, true, cycleErr, time.Now().UTC())
	return written, true, cycleErr
}

func compactableMetricDefinitions(activeStore *metric.Store, definitions []metric.Definition) []metric.Definition {
	filtered := definitions[:0]
	for _, definition := range definitions {
		if activeStore.IsVirtualMetric(definition.Name) {
			continue
		}
		filtered = append(filtered, definition)
	}
	return filtered
}

func checkpointLargeMetricWAL(ctx context.Context, activeStore *metric.Store) {
	if checkpointIsPending() {
		return
	}
	checkpointed, err := checkpointMetricWALAbove(ctx, activeStore, metricWALCheckpointLimit)
	if err != nil && !checkpointed {
		logger.Warnf("metricstore", "Failed to inspect metric WAL before threshold checkpoint: %v", err)
		return
	}
	if !checkpointed {
		return
	}
	recordCheckpointResult(activeStore.Driver(), err, time.Now().UTC())
	if err != nil {
		logger.Warnf("metricstore", "Failed to truncate oversized metric WAL: %v", err)
	}
}

// serviceWALCheckpointEvent handles only WAL-driven maintenance. A checkpoint
// is never scheduled merely because a compaction cycle completed; it is
// triggered by WAL size or a previously recorded retry deadline.
func serviceWALCheckpointEvent(ctx context.Context, activeStore *metric.Store, at time.Time) {
	pending, quickDue, _ := checkpointRetryState(at)
	if pending {
		if quickDue {
			_ = retryMetricWALCheckpoint(ctx, activeStore, at)
		}
		return
	}
	checkpointLargeMetricWAL(ctx, activeStore)
}

func checkpointMetricWALAbove(ctx context.Context, activeStore *metric.Store, limit int64) (bool, error) {
	if activeStore.Driver() != metric.DriverSQLite || limit <= 0 {
		return false, nil
	}
	files, err := activeStore.SQLiteFiles(ctx)
	if err != nil || files.WAL < limit {
		return false, err
	}
	checkpointCtx, cancel := context.WithTimeout(ctx, backgroundCheckpointTimeout)
	defer cancel()
	return true, activeStore.CheckpointWAL(checkpointCtx)
}

func metricWALCheckpointTimeout(size int64) time.Duration {
	if size >= metricWALCheckpointLimit {
		return backgroundCheckpointTimeout
	}
	return checkpointRetryTimeout
}

func finishCompactCycle(ctx context.Context, activeStore *metric.Store, now time.Time, allowCheckpoint bool) error {
	var compactErrors []error
	if _, err := activeStore.CleanupExpired(ctx, now); err != nil {
		compactErrors = append(compactErrors, fmt.Errorf("clean up expired metric data and rollups: %w", err))
	}
	if activeStore.Driver() == metric.DriverSQLite && allowCheckpoint && !checkpointIsPending() {
		files, err := activeStore.SQLiteFiles(ctx)
		if err != nil {
			logger.Warnf("metricstore", "Failed to inspect metric WAL after compaction: %v", err)
			return errors.Join(compactErrors...)
		}
		if files.WAL == 0 {
			return errors.Join(compactErrors...)
		}
		checkpointTimeout := metricWALCheckpointTimeout(files.WAL)
		checkpointCtx, cancel := context.WithTimeout(ctx, checkpointTimeout)
		checkpointErr := activeStore.CheckpointWAL(checkpointCtx)
		cancel()
		recordCheckpointResult(activeStore.Driver(), checkpointErr, time.Now().UTC())
		if checkpointErr != nil {
			logger.Warnf("metricstore", "Failed to truncate metric WAL after compaction; deferred retry will keep the WAL intact: %v", checkpointErr)
		}
	}
	return errors.Join(compactErrors...)
}

func walCheckpointEventPending(ctx context.Context, activeStore *metric.Store) bool {
	if activeStore.Driver() != metric.DriverSQLite {
		return false
	}
	files, err := activeStore.SQLiteFiles(ctx)
	return err == nil && files.WAL >= metricWALCheckpointLimit
}

func runCleanupMaintenanceStep(ctx context.Context, activeStore *metric.Store, now time.Time) (int64, error) {
	defs, err := activeStore.ListMetrics(ctx)
	if err != nil {
		return 0, err
	}
	defs = compactableMetricDefinitions(activeStore, defs)
	if len(defs) == 0 {
		cleanupAt = 0
		return 0, nil
	}
	if cleanupAt < 0 || cleanupAt >= len(defs) {
		cleanupAt = 0
	}
	def := defs[cleanupAt]
	cleanupAt = (cleanupAt + 1) % len(defs)
	return activeStore.CleanupExpiredMetric(ctx, def.Name, now)
}

func retryMetricWALCheckpoint(ctx context.Context, activeStore *metric.Store, at time.Time) bool {
	pending, quickDue, fullDue := checkpointRetryState(at)
	if !pending {
		return false
	}
	if activeStore.Driver() != metric.DriverSQLite {
		clearCheckpointForExternal(activeStore.Driver())
		return true
	}
	if !quickDue {
		return false
	}

	retryTimeout := checkpointRetryTimeout
	fullRetry := false
	if fullDue {
		if files, err := activeStore.SQLiteFiles(ctx); err == nil && files.WAL >= metricWALCheckpointLimit {
			retryTimeout = backgroundCheckpointTimeout
			fullRetry = true
		}
	}
	retryCtx, cancel := context.WithTimeout(ctx, retryTimeout)
	err := activeStore.CheckpointWAL(retryCtx)
	cancel()
	recordCheckpointResult(activeStore.Driver(), err, at)
	if err != nil && fullRetry {
		deferFullCheckpointRetry(at)
	}
	return true
}

// CloseStoreContext stops the asynchronous store migration before taking the
// store write lock, so shutdown cannot wait forever on the migration's lease.
func CloseStoreContext(ctx context.Context) error {
	if err := stopStoreMigrationForClose(ctx); err != nil {
		clearStoreClosing()
		return err
	}
	resume, err := pauseAndDrainPingWrites(ctx)
	if err != nil {
		clearStoreClosing()
		return fmt.Errorf("drain ping writes before close: %w", err)
	}
	defer resume()
	if err := storeOperations.Acquire(ctx); err != nil {
		clearStoreClosing()
		return fmt.Errorf("wait for metric store operations before close: %w", err)
	}
	defer storeOperations.Release()

	storeMu.Lock()
	defer storeMu.Unlock()

	if store != nil {
		err := store.Close()
		store = nil
		storeFingerprint = ""
		resetRuntimeStatus("")
		resetMaintenanceScheduler()
		return err
	}
	storeFingerprint = ""
	resetRuntimeStatus("")
	resetMaintenanceScheduler()
	return nil
}

const defaultBuiltinMetricRetentionDays = 1

// createMetricDefinitions creates built-in definitions with explicit policies.
func createMetricDefinitions(ctx context.Context, s *metric.Store) error {
	return createMetricDefinitionsWithDefaultRetention(ctx, s, defaultBuiltinMetricRetentionDays)
}

// EnsureBuiltinMetricDefinitions registers definitions for the server's
// built-in report and ping writers before a standalone Store receives points.
func EnsureBuiltinMetricDefinitions(ctx context.Context, s *metric.Store) error {
	return createMetricDefinitions(ctx, s)
}

func createMetricDefinitionsWithDefaultRetention(ctx context.Context, s *metric.Store, defaultRetentionDays int) error {
	if defaultRetentionDays < defaultBuiltinMetricRetentionDays {
		defaultRetentionDays = defaultBuiltinMetricRetentionDays
	}
	definitions := []metric.Definition{
		{Name: MetricCPU, Type: metric.TypeGauge, Unit: "%", Description: "CPU usage percentage", RetentionDays: defaultRetentionDays},
		{Name: MetricGPU, Type: metric.TypeGauge, Unit: "%", Description: "GPU usage percentage", RetentionDays: defaultRetentionDays},
		{Name: MetricGPUDeviceUsage, Type: metric.TypeGauge, Unit: "%", Description: "Per-device GPU utilization", RetentionDays: defaultRetentionDays},
		{Name: MetricGPUMem, Type: metric.TypeGauge, Unit: "bytes", Description: "GPU memory used", RetentionDays: defaultRetentionDays},
		{Name: MetricGPUMemTotal, Type: metric.TypeGauge, Unit: "bytes", Description: "GPU memory total", RetentionDays: defaultRetentionDays},
		{Name: MetricGPUTemp, Type: metric.TypeGauge, Unit: "°C", Description: "GPU temperature", RetentionDays: defaultRetentionDays},
		{Name: MetricRAM, Type: metric.TypeGauge, Unit: "bytes", Description: "RAM used", RetentionDays: defaultRetentionDays},
		{Name: MetricSwap, Type: metric.TypeGauge, Unit: "bytes", Description: "Swap used", RetentionDays: defaultRetentionDays},
		{Name: MetricLoad, Type: metric.TypeGauge, Unit: "", Description: "System load average", RetentionDays: defaultRetentionDays},
		{Name: MetricDisk, Type: metric.TypeGauge, Unit: "bytes", Description: "Disk used", RetentionDays: defaultRetentionDays},
		{Name: MetricNetIn, Type: metric.TypeGauge, Unit: "bytes/s", Description: "Network in rate", RetentionDays: defaultRetentionDays},
		{Name: MetricNetOut, Type: metric.TypeGauge, Unit: "bytes/s", Description: "Network out rate", RetentionDays: defaultRetentionDays},
		{Name: MetricNetTotalUp, Type: metric.TypeCounter, Unit: "bytes", Description: "Network total upload", RetentionDays: defaultRetentionDays},
		{Name: MetricNetTotalDown, Type: metric.TypeCounter, Unit: "bytes", Description: "Network total download", RetentionDays: defaultRetentionDays},
		{Name: MetricTrafficUp, Type: metric.TypeGauge, Unit: "bytes", Description: "Traffic upload delta", RetentionDays: defaultRetentionDays},
		{Name: MetricTrafficDown, Type: metric.TypeGauge, Unit: "bytes", Description: "Traffic download delta", RetentionDays: defaultRetentionDays},
		{Name: MetricProcess, Type: metric.TypeGauge, Unit: "count", Description: "Process count", RetentionDays: defaultRetentionDays},
		{Name: MetricConnections, Type: metric.TypeGauge, Unit: "count", Description: "TCP connections", RetentionDays: defaultRetentionDays},
		{Name: MetricConnectionsUDP, Type: metric.TypeGauge, Unit: "count", Description: "UDP connections", RetentionDays: defaultRetentionDays},
		{Name: MetricPingLatency, Type: metric.TypeGauge, Unit: "ms", Description: "Ping latency", RetentionDays: defaultRetentionDays},
		{Name: MetricPingLoss, Type: metric.TypeGauge, Unit: "ratio", Description: "Ping packet loss indicator", RetentionDays: defaultRetentionDays},
	}

	for _, def := range definitions {
		existing, err := s.GetMetric(ctx, def.Name)
		if err != nil && !errors.Is(err, metric.ErrNotFound) {
			return fmt.Errorf("failed to get metric %s: %w", def.Name, err)
		}
		if err == nil {
			if existing.RetentionDays == 0 {
				if _, err := s.SetMetricRetention(ctx, def.Name, 0); err != nil {
					return fmt.Errorf("failed to preserve disabled metric %s: %w", def.Name, err)
				}
				continue
			}
			def.RetentionDays = existing.RetentionDays
		}
		if err := s.UpsertMetric(ctx, def); err != nil {
			return fmt.Errorf("failed to create metric %s: %w", def.Name, err)
		}
	}
	return nil
}

// WritePingRecord 将 ping 记录写入 metric store
func WritePingRecord(ctx context.Context, rec models.PingRecord) error {
	return WriteAssignedPingRecord(ctx, rec, "", nil)
}

func writePingRecord(ctx context.Context, rec models.PingRecord, assignmentID string, validate func(models.PingRecord) error) error {
	if err := storeOperations.AcquireShared(ctx); err != nil {
		return fmt.Errorf("wait for metric store operation before writing ping record: %w", err)
	}
	defer storeOperations.ReleaseShared()
	if err := validatePingWrite(rec, validate); err != nil {
		return err
	}
	s := GetStore()
	if s == nil {
		return fmt.Errorf("metric store not enabled")
	}

	latency := pingLatencyPoint(rec)
	if t := s.Telemetry(); t != nil && s.Driver() == metric.DriverSQLite {
		results, err := t.AcceptPingGroup(ctx, []metric.TelemetryPing{{Point: latency, AssignmentID: assignmentID}}, time.Now().UTC())
		if err != nil {
			return err
		}
		return results[0].Err
	}
	points := []metric.Point{latency}
	if s.Driver() != metric.DriverSQLite {
		loss := 0.0
		if rec.Value < 0 {
			loss = 1
		}
		points = append(points, metric.Point{
			MetricName: MetricPingLoss,
			EntityID:   latency.EntityID,
			Timestamp:  latency.Timestamp,
			Value:      loss,
			Tags:       latency.Tags,
		})
	}

	return s.WriteBatch(ctx, points)
}

// GetRecordsByClientAndTime 从 metric store 查询记录并重构为 models.Record
func GetRecordsByClientAndTime(ctx context.Context, clientUUID string, start, end time.Time) ([]models.Record, error) {
	return GetRecordsByClientAndTimeForLoadType(ctx, clientUUID, start, end, "all")
}

// GetRecordsByClientAndTimeForLoadType reads only the metric families needed
// by a projected legacy record response. Fields outside that family remain at
// their zero value, preserving the existing response shape.
func GetRecordsByClientAndTimeForLoadType(ctx context.Context, clientUUID string, start, end time.Time, loadType string) ([]models.Record, error) {
	return GetRecordsByClientAndTimeForLoadTypeMaxPoints(ctx, clientUUID, start, end, loadType, 500)
}

// GetRecordsByClientAndTimeForLoadTypeMaxPoints bounds the reconstructed
// timeline before legacy response objects are allocated. The storage query can
// therefore select a coarser materialized tier for large report windows.
func GetRecordsByClientAndTimeForLoadTypeMaxPoints(ctx context.Context, clientUUID string, start, end time.Time, loadType string, maxPoints int) ([]models.Record, error) {
	s, release, err := AcquireStore(ctx)
	if err != nil {
		return nil, err
	}
	defer release()

	return getRecordsByClientAndTimeFromSeries(ctx, s, clientUUID, start, end, recordMetricNamesForLoadType(loadType), recordClientMaxPoints(maxPoints))
}

// GetTrafficRecordsByClientAndTime reconstructs only the four traffic series
// needed by report accounting. Avoiding unrelated system metrics keeps ledger
// settlement inexpensive on low-resource servers.
func GetTrafficRecordsByClientAndTime(ctx context.Context, clientUUID string, start, end time.Time) ([]models.Record, error) {
	s, release, err := AcquireStore(ctx)
	if err != nil {
		return nil, err
	}
	defer release()

	return getRecordsByClientAndTimeFromSeries(ctx, s, clientUUID, start, end, []string{
		MetricNetTotalUp,
		MetricNetTotalDown,
		MetricTrafficUp,
		MetricTrafficDown,
	}, 500)
}

// GetTrafficRecordsByClientsAndTime reads the dashboard traffic window with a
// fixed number of metric scans while retaining the client dimension. It also
// returns the closest counter baseline before start for every requested client.
type DashboardTrafficRecord struct {
	Client         string
	Time           time.Time
	NetTotalUp     int64
	NetTotalDown   int64
	TrafficUp      int64
	TrafficDown    int64
	TrafficUpSet   bool
	TrafficDownSet bool
}

func GetTrafficRecordsByClientsAndTime(ctx context.Context, clientUUIDs []string, start, end time.Time) ([]DashboardTrafficRecord, map[string]DashboardTrafficRecord, error) {
	s, release, err := AcquireStore(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer release()
	if end.Before(start) {
		return nil, nil, fmt.Errorf("traffic metric range end precedes start")
	}

	requested := make(map[string]struct{}, len(clientUUIDs))
	for _, clientUUID := range clientUUIDs {
		if clientUUID != "" {
			requested[clientUUID] = struct{}{}
		}
	}
	if len(requested) == 0 {
		return []DashboardTrafficRecord{}, map[string]DashboardTrafficRecord{}, nil
	}

	now := time.Now().UTC()
	interval := recordSeriesInterval(s, start, end, now, 500)
	recordMap := make(map[recordSeriesKey]DashboardTrafficRecord, len(requested)*recordClientMaxPoints(500))
	trafficMetrics := []string{MetricNetTotalUp, MetricNetTotalDown, MetricTrafficUp, MetricTrafficDown}
	queries := make([]metric.AggregateQuery, 0, len(trafficMetrics))
	for _, metricName := range trafficMetrics {
		queries = append(queries, metric.AggregateQuery{
			Query: metric.Query{
				MetricName: metricName,
				Start:      start,
				End:        end,
				Order:      metric.OrderAsc,
			},
			Aggregation:    recordMetricAggregation(metricName),
			Interval:       interval,
			PreserveSeries: true,
			OmitTags:       true,
		})
	}
	series, err := s.DashboardSeriesBatch(ctx, queries, now)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to query dashboard traffic metrics: %w", err)
	}
	for index, points := range series {
		metricName := trafficMetrics[index]
		for _, point := range points {
			if _, ok := requested[point.EntityID]; !ok {
				continue
			}
			key := recordSeriesKey{client: point.EntityID, ts: point.Bucket.Unix()}
			record, exists := recordMap[key]
			if !exists {
				record = DashboardTrafficRecord{Client: point.EntityID, Time: point.Bucket.UTC()}
			}
			applyDashboardTrafficMetricValue(&record, metricName, point.Value)
			recordMap[key] = record
		}
	}

	baselines := make(map[string]DashboardTrafficRecord, len(requested))
	baselineStart := start.Add(-interval)
	baselineEnd := start.Add(-time.Nanosecond)
	baselineMetrics := []string{MetricNetTotalUp, MetricNetTotalDown}
	baselineQueries := make([]metric.AggregateQuery, 0, len(baselineMetrics))
	for _, metricName := range baselineMetrics {
		baselineQueries = append(baselineQueries, metric.AggregateQuery{
			Query: metric.Query{
				MetricName: metricName,
				Start:      baselineStart,
				End:        baselineEnd,
				Order:      metric.OrderAsc,
			},
			Aggregation:    metric.AggLast,
			Interval:       interval,
			PreserveSeries: true,
			OmitTags:       true,
		})
	}
	baselineSeries, err := s.DashboardSeriesBatch(ctx, baselineQueries, now)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to query dashboard traffic baselines: %w", err)
	}
	for index, points := range baselineSeries {
		metricName := baselineMetrics[index]
		for _, point := range points {
			if _, ok := requested[point.EntityID]; !ok {
				continue
			}
			baseline := baselines[point.EntityID]
			baseline.Client = point.EntityID
			if point.Bucket.After(baseline.Time) {
				baseline.Time = point.Bucket.UTC()
			}
			applyDashboardTrafficMetricValue(&baseline, metricName, point.Value)
			baselines[point.EntityID] = baseline
		}
	}

	missing := make([]string, 0)
	for clientUUID := range requested {
		if _, ok := baselines[clientUUID]; !ok {
			missing = append(missing, clientUUID)
		}
	}
	if len(missing) > 0 {
		fallback, err := getLatestTrafficBeforeWithStore(ctx, s, missing, start)
		if err != nil {
			return nil, nil, err
		}
		for clientUUID, baseline := range fallback {
			baselines[clientUUID] = DashboardTrafficRecord{
				Client: clientUUID, Time: baseline.Time,
				NetTotalUp: baseline.NetTotalUp, NetTotalDown: baseline.NetTotalDown,
			}
		}
	}

	records := make([]DashboardTrafficRecord, 0, len(recordMap))
	for _, record := range recordMap {
		records = append(records, record)
	}
	sort.Slice(records, func(i, j int) bool {
		if records[i].Client != records[j].Client {
			return records[i].Client < records[j].Client
		}
		return records[i].Time.Before(records[j].Time)
	})
	return records, baselines, nil
}

func applyDashboardTrafficMetricValue(record *DashboardTrafficRecord, metricName string, value float64) {
	switch metricName {
	case MetricNetTotalUp:
		record.NetTotalUp = int64(value)
	case MetricNetTotalDown:
		record.NetTotalDown = int64(value)
	case MetricTrafficUp:
		record.TrafficUp = int64(value)
		record.TrafficUpSet = true
	case MetricTrafficDown:
		record.TrafficDown = int64(value)
		record.TrafficDownSet = true
	}
}

// GetRecordsByTime 从 metric store 查询所有客户端在时间范围内的记录
func GetRecordsByTime(ctx context.Context, start, end time.Time) ([]models.Record, error) {
	return GetRecordsByTimeForLoadType(ctx, start, end, "all")
}

// GetRecordsByTimeForLoadType is the all-client counterpart of
// GetRecordsByClientAndTimeForLoadType.
func GetRecordsByTimeForLoadType(ctx context.Context, start, end time.Time, loadType string) ([]models.Record, error) {
	return GetRecordsByTimeForLoadTypeMaxPoints(ctx, start, end, loadType, -1)
}

// GetRecordsByTimeForLoadTypeMaxPoints applies a global response budget before
// reconstructing per-node records. A two-times oversampling margin preserves
// proportional sampling when nodes have uneven reporting cadence while still
// avoiding the old 500-points-per-node temporary result on large installations.
func GetRecordsByTimeForLoadTypeMaxPoints(ctx context.Context, start, end time.Time, loadType string, maxPoints int) ([]models.Record, error) {
	s, release, err := AcquireStore(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	metricNames := recordMetricNamesForLoadType(loadType)

	interval := recordSeriesInterval(s, start, end, time.Now().UTC(), 500)
	entityIDs, err := listRecordEntityIDs(ctx, s, start, end, interval, metricNames)
	if err != nil {
		return nil, err
	}
	perEntityMaxPoints := recordPerEntityMaxPoints(maxPoints, len(entityIDs))
	var records []models.Record
	for _, entityID := range entityIDs {
		items, err := getRecordsByClientAndTimeFromSeries(ctx, s, entityID, start, end, metricNames, perEntityMaxPoints)
		if err != nil {
			return nil, err
		}
		records = append(records, items...)
	}
	sortRecords(records)
	return records, nil
}

func recordMetricNamesForLoadType(loadType string) []string {
	switch strings.ToLower(strings.TrimSpace(loadType)) {
	case "cpu":
		return []string{MetricCPU}
	case "gpu":
		return []string{MetricGPU}
	case "ram":
		return []string{MetricRAM}
	case "swap":
		return []string{MetricSwap}
	case "load":
		return []string{MetricLoad}
	case "temp":
		// Temperature was never persisted as an entity-level metric. Retain the
		// old response cadence while avoiding a full 15-series scan.
		return []string{MetricCPU}
	case "disk":
		return []string{MetricDisk}
	case "net_in", "netin":
		return []string{MetricNetIn}
	case "net_out", "netout":
		return []string{MetricNetOut}
	case "network":
		return []string{MetricNetIn, MetricNetOut, MetricNetTotalUp, MetricNetTotalDown}
	case "process":
		return []string{MetricProcess}
	case "connections":
		return []string{MetricConnections, MetricConnectionsUDP}
	default:
		return loadRecordMetricNames
	}
}

type recordSeriesKey struct {
	client string
	ts     int64
}

func getRecordsByClientAndTimeFromSeries(ctx context.Context, s *metric.Store, clientUUID string, start, end time.Time, metricNames []string, maxPoints int) ([]models.Record, error) {
	now := time.Now().UTC()
	interval := recordSeriesInterval(s, start, end, now, maxPoints)
	recordMap := make(map[recordSeriesKey]*models.Record)
	queries := make([]metric.AggregateQuery, 0, len(metricNames))
	for _, metricName := range metricNames {
		queries = append(queries, metric.AggregateQuery{
			Query: metric.Query{
				MetricName: metricName,
				EntityID:   clientUUID,
				Start:      start,
				End:        end,
				Order:      metric.OrderAsc,
			},
			Aggregation: recordMetricAggregation(metricName),
			Interval:    interval,
		})
	}
	series, err := s.SeriesBatch(ctx, queries, now)
	if err != nil {
		return nil, fmt.Errorf("failed to query record metric batch: %w", err)
	}
	for index, points := range series {
		metricName := metricNames[index]
		for _, point := range points {
			entityID := point.EntityID
			if entityID == "" {
				entityID = clientUUID
			}
			key := recordSeriesKey{client: entityID, ts: point.Bucket.Unix()}
			if recordMap[key] == nil {
				recordMap[key] = &models.Record{
					Client: entityID,
					Time:   point.Bucket.UTC(),
				}
			}
			applyRecordMetricValue(recordMap[key], metricName, point.Value)
		}
	}

	records := make([]models.Record, 0, len(recordMap))
	for _, rec := range recordMap {
		records = append(records, *rec)
	}
	sortRecords(records)
	return records, nil
}

func recordMetricAggregation(metricName string) metric.Aggregation {
	switch metricName {
	case MetricTrafficUp, MetricTrafficDown:
		return metric.AggSum
	case MetricNetTotalUp, MetricNetTotalDown:
		return metric.AggLast
	default:
		return metric.AggAvg
	}
}

func recordSeriesInterval(s *metric.Store, start, end, now time.Time, maxPoints int) time.Duration {
	interval := recordDownsampleInterval(end.Sub(start), maxPoints)
	return s.CompatibleSeriesInterval(start, now, interval)
}

func recordDownsampleInterval(rangeDuration time.Duration, maxPoints int) time.Duration {
	if maxPoints <= 0 {
		maxPoints = 500
	}
	nanos := rangeDuration.Nanoseconds()
	if nanos <= 0 {
		return time.Second
	}
	interval := time.Duration((nanos + int64(maxPoints) - 1) / int64(maxPoints))
	if interval < time.Second {
		return time.Second
	}
	return metric.FloorStandardInterval(interval)
}

func recordPerEntityMaxPoints(maxPoints, entityCount int) int {
	if maxPoints <= 0 || entityCount <= 0 {
		return 500
	}
	quotient := maxPoints / entityCount
	if quotient >= 250 {
		return 500
	}
	points := quotient * 2
	remainder := maxPoints % entityCount
	if remainder > 0 {
		points++
		if remainder > entityCount-remainder {
			points++
		}
	}
	if points < 16 {
		return 16
	}
	if points > 500 {
		return 500
	}
	return points
}

func recordClientMaxPoints(maxPoints int) int {
	if maxPoints <= 0 || maxPoints > 500 {
		return 500
	}
	return maxPoints
}

func listRecordEntityIDs(ctx context.Context, s *metric.Store, start, end time.Time, interval time.Duration, metricNames []string) ([]string, error) {
	seen := make(map[string]struct{})
	for _, metricName := range metricNames {
		ids, err := s.EntityIDs(ctx, metric.Query{
			MetricName: metricName,
			Start:      start.Add(-interval),
			End:        end,
		})
		if err != nil {
			return nil, err
		}
		for _, id := range ids {
			seen[id] = struct{}{}
		}
	}
	out := make([]string, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	sort.Strings(out)
	return out, nil
}

func applyRecordMetricValue(rec *models.Record, metricName string, value float64) {
	switch metricName {
	case MetricCPU:
		rec.Cpu = float32(value)
	case MetricGPU:
		rec.Gpu = float32(value)
	case MetricRAM:
		rec.Ram = int64(value)
	case MetricSwap:
		rec.Swap = int64(value)
	case MetricLoad:
		rec.Load = float32(value)
	case MetricDisk:
		rec.Disk = int64(value)
	case MetricNetIn:
		rec.NetIn = int64(value)
	case MetricNetOut:
		rec.NetOut = int64(value)
	case MetricNetTotalUp:
		rec.NetTotalUp = int64(value)
	case MetricNetTotalDown:
		rec.NetTotalDown = int64(value)
	case MetricTrafficUp:
		rec.TrafficUp = int64(value)
		rec.TrafficUpSet = true
	case MetricTrafficDown:
		rec.TrafficDown = int64(value)
		rec.TrafficDownSet = true
	case MetricProcess:
		rec.Process = int(value)
	case MetricConnections:
		rec.Connections = int(value)
	case MetricConnectionsUDP:
		rec.ConnectionsUdp = int(value)
	}
}

func sortRecords(records []models.Record) {
	sort.Slice(records, func(i, j int) bool {
		if records[i].Client != records[j].Client {
			return records[i].Client < records[j].Client
		}
		return records[i].Time.Before(records[j].Time)
	})
}

const maxCompatibilityGPUPoints = 4000

// GetGPURecordsByClientAndTime 从 metric store 查询 GPU 记录
func GetGPURecordsByClientAndTime(ctx context.Context, clientUUID string, start, end time.Time) ([]models.GPURecord, error) {
	return GetGPURecordsByClientAndTimeMaxPoints(ctx, clientUUID, start, end, maxCompatibilityGPUPoints)
}

// GetGPURecordsByClientAndTimeMaxPoints shares the point budget across devices.
func GetGPURecordsByClientAndTimeMaxPoints(ctx context.Context, clientUUID string, start, end time.Time, maxPoints int) ([]models.GPURecord, error) {
	maxPoints = min(maxPoints, maxCompatibilityGPUPoints)
	if maxPoints <= 0 {
		return []models.GPURecord{}, ctx.Err()
	}
	s, release, err := AcquireStore(ctx)
	if err != nil {
		return nil, err
	}
	defer release()

	// 查询 GPU 相关指标（每设备利用率使用独立指标 gpu.device.usage）
	gpuMetrics := []string{MetricGPUDeviceUsage, MetricGPUMem, MetricGPUMemTotal, MetricGPUTemp}

	// 按设备索引和时间组织数据
	type gpuKey struct {
		entityID    string
		deviceIndex int
		timestamp   int64
	}
	recordMap := make(map[gpuKey]*models.GPURecord)
	now := time.Now().UTC()
	// The device index catalog is an upper estimate shared by nodes. Apply a
	// hard cap after merging, since partial or renamed series can differ.
	deviceIndices, err := s.MetricTagValues(ctx, MetricGPUDeviceUsage, "device_index")
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err != nil {
		return nil, err
	}
	perDeviceBudget := max(1, maxPoints/max(1, len(deviceIndices)))
	interval := pingQueryInterval(end.Sub(start), perDeviceBudget)
	interval = s.CompatibleSeriesIntervalForMetric(ctx, gpuMetrics[0], start, now, interval)

	for _, metricName := range gpuMetrics {
		points, err := s.Series(ctx, metric.AggregateQuery{
			Query: metric.Query{
				MetricName: metricName,
				EntityID:   clientUUID,
				Start:      start,
				End:        end,
				Order:      metric.OrderAsc,
			},
			Aggregation:    metric.AggAvg,
			Interval:       interval,
			PreserveSeries: true,
		}, now)
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return nil, err
			}
			continue // GPU 数据可能不存在
		}

		for _, p := range points {
			entityID := p.EntityID
			if entityID == "" {
				entityID = clientUUID
			}
			deviceIndex := 0
			deviceName := ""
			if idx, ok := p.Tags["device_index"]; ok {
				fmt.Sscanf(idx, "%d", &deviceIndex)
			}
			if name, ok := p.Tags["device_name"]; ok {
				deviceName = name
			}

			key := gpuKey{entityID: entityID, deviceIndex: deviceIndex, timestamp: p.Bucket.Unix()}
			if recordMap[key] == nil {
				recordMap[key] = &models.GPURecord{
					Client:      entityID,
					Time:        p.Bucket.UTC(),
					DeviceIndex: deviceIndex,
					DeviceName:  deviceName,
				}
			}
			rec := recordMap[key]
			if rec.DeviceName == "" && deviceName != "" {
				rec.DeviceName = deviceName
			}

			switch metricName {
			case MetricGPUDeviceUsage:
				rec.Utilization = float32(p.Value)
			case MetricGPUMem:
				rec.MemUsed = int64(p.Value)
			case MetricGPUMemTotal:
				rec.MemTotal = int64(p.Value)
			case MetricGPUTemp:
				temp := p.Value
				rec.Temperature = &temp
			}
		}
	}

	// 转换为切片
	records := make([]models.GPURecord, 0, len(recordMap))
	for _, rec := range recordMap {
		records = append(records, *rec)
	}
	sort.Slice(records, func(i, j int) bool {
		if !records[i].Time.Equal(records[j].Time) {
			return records[i].Time.Before(records[j].Time)
		}
		if records[i].Client != records[j].Client {
			return records[i].Client < records[j].Client
		}
		return records[i].DeviceIndex < records[j].DeviceIndex
	})

	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(records) <= maxPoints {
		return records, nil
	}
	type deviceKey struct {
		client string
		index  int
	}
	records = capGroupedHistoryPoints(records, maxPoints,
		func(r models.GPURecord) deviceKey { return deviceKey{r.Client, r.DeviceIndex} },
		func(a, b deviceKey) bool {
			if a.client != b.client {
				return a.client < b.client
			}
			return a.index < b.index
		},
	)
	// Sampling preserves each device's chronology. Restore global chronology.
	sort.SliceStable(records, func(i, j int) bool { return records[i].Time.Before(records[j].Time) })
	return records, nil
}

const maxCompatibilityPingPoints = 4000

// GetPingRecords 从 metric store 查询兼容旧接口的 ping 记录。
//
// 旧接口过去直接读取 ping_records 的原始点。启用 metric rollup 后，较旧
// 的 raw 点会被压入 rollup 并删除，因此这里使用 Series 走与 queryMetrics
// 相同的 raw/rollup 混合读取路径，并保留 task_id 标签。
func GetPingRecords(ctx context.Context, clientUUID string, taskID int, start, end time.Time) ([]models.PingRecord, error) {
	return GetPingRecordsMaxPoints(ctx, clientUUID, taskID, start, end, maxCompatibilityPingPoints)
}

// GetPingRecordsMaxPoints bounds both storage bucket resolution and the
// returned slice across all matched (client, task_id) series.
func GetPingRecordsMaxPoints(ctx context.Context, clientUUID string, taskID int, start, end time.Time, maxPoints int) ([]models.PingRecord, error) {
	if maxPoints <= 0 || maxPoints > maxCompatibilityPingPoints {
		maxPoints = maxCompatibilityPingPoints
	}
	s, release, err := AcquireStore(ctx)
	if err != nil {
		return nil, err
	}
	defer release()

	query := metric.Query{
		MetricName: MetricPingLatency,
		Start:      start,
		End:        end,
		Order:      metric.OrderAsc,
	}

	if clientUUID != "" {
		query.EntityID = clientUUID
	}

	if taskID >= 0 {
		query.Tags = map[string]string{"task_id": fmt.Sprintf("%d", taskID)}
	}

	seriesCount := estimatePingSeriesCount(ctx, s, clientUUID, taskID, start, end)
	perSeriesBudget := pingPerSeriesMaxPoints(maxPoints, seriesCount)
	now := time.Now().UTC()
	interval := pingQueryInterval(end.Sub(start), perSeriesBudget)
	interval = s.CompatibleSeriesIntervalForMetric(ctx, MetricPingLatency, start, now, interval)
	points, err := s.Series(ctx, metric.AggregateQuery{
		Query:          query,
		Aggregation:    metric.AggLast,
		Interval:       interval,
		PreserveSeries: true,
	}, now)
	if err != nil {
		return nil, err
	}

	if len(points) > maxPoints {
		points = capPingAggregatePoints(points, maxPoints)
	}

	records := make([]models.PingRecord, 0, len(points))
	for _, p := range points {
		taskIDVal := uint(0)
		if tid, ok := p.Tags["task_id"]; ok {
			var t uint64
			fmt.Sscanf(tid, "%d", &t)
			taskIDVal = uint(t)
		}

		records = append(records, models.PingRecord{
			Client: p.EntityID,
			TaskId: taskIDVal,
			Time:   p.Bucket.UTC(),
			Value:  int(p.Value),
		})
	}
	sort.Slice(records, func(i, j int) bool {
		return records[i].Time.After(records[j].Time)
	})

	return records, nil
}

var activePingTaskCount atomic.Int64

// SetActivePingTaskCount updates the known active ping task count used to scale
// multi-series ping history read budgets.
func SetActivePingTaskCount(n int) {
	if n < 0 {
		n = 0
	}
	activePingTaskCount.Store(int64(n))
}

func estimatePingSeriesCount(ctx context.Context, s *metric.Store, clientUUID string, taskID int, start, end time.Time) int {
	entityCount := 1
	if clientUUID == "" {
		if ids, err := s.EntityIDs(ctx, metric.Query{
			MetricName: MetricPingLatency,
			Start:      start,
			End:        end,
		}); err == nil && len(ids) > 1 {
			entityCount = len(ids)
		}
	}
	taskCount := 1
	if taskID < 0 {
		if n := int(activePingTaskCount.Load()); n > 1 {
			taskCount = n
		}
		if tags, err := s.MetricTagValues(ctx, MetricPingLatency, "task_id"); err == nil && len(tags) > taskCount {
			taskCount = len(tags)
		}
	}
	return max(entityCount*taskCount, 1)
}

func pingPerSeriesMaxPoints(maxPoints, seriesCount int) int {
	if maxPoints <= 0 {
		maxPoints = maxCompatibilityPingPoints
	}
	if seriesCount <= 1 {
		return maxPoints
	}
	budget := maxPoints / seriesCount
	if budget < 1 {
		return 1
	}
	return budget
}

func capPingAggregatePoints(points []metric.AggregatePoint, maxPoints int) []metric.AggregatePoint {
	type seriesKey struct {
		entity string
		taskID string
	}
	return capGroupedHistoryPoints(points, maxPoints,
		func(p metric.AggregatePoint) seriesKey { return seriesKey{p.EntityID, p.Tags["task_id"]} },
		func(a, b seriesKey) bool {
			if a.entity != b.entity {
				return a.entity < b.entity
			}
			return a.taskID < b.taskID
		},
	)
}

func capGroupedHistoryPoints[T any, K comparable](points []T, maxPoints int, key func(T) K, less func(K, K) bool) []T {
	if maxPoints <= 0 || len(points) <= maxPoints {
		return points
	}
	grouped := make(map[K][]T)
	keys := make([]K, 0)
	for _, p := range points {
		k := key(p)
		if _, exists := grouped[k]; !exists {
			keys = append(keys, k)
		}
		grouped[k] = append(grouped[k], p)
	}
	sort.Slice(keys, func(i, j int) bool { return less(keys[i], keys[j]) })
	targets := make(map[K]int, len(keys))
	allocated := min(maxPoints, len(keys))
	for _, k := range keys[:allocated] {
		targets[k] = 1
	}
	extraPoints := len(points) - len(keys)
	remaining := maxPoints - allocated
	if remaining > 0 && extraPoints > 0 {
		for _, k := range keys {
			extra := int(int64(len(grouped[k])-1) * int64(remaining) / int64(extraPoints))
			targets[k] += extra
			allocated += extra
		}
	}
	for allocated < maxPoints {
		progressed := false
		for _, k := range keys {
			if allocated >= maxPoints {
				break
			}
			if targets[k] < len(grouped[k]) {
				targets[k]++
				allocated++
				progressed = true
			}
		}
		if !progressed {
			break
		}
	}
	out := make([]T, 0, maxPoints)
	for _, k := range keys {
		in := grouped[k]
		target := targets[k]
		if target <= 0 || len(in) == 0 {
			continue
		}
		if target >= len(in) {
			out = append(out, in...)
			continue
		}
		if target == 1 {
			out = append(out, in[len(in)-1])
			continue
		}
		for i := 0; i < target; i++ {
			idx := (i * (len(in) - 1)) / (target - 1)
			out = append(out, in[idx])
		}
	}
	return out
}

func pingQueryInterval(rangeDuration time.Duration, maxPoints int) time.Duration {
	if maxPoints <= 0 {
		maxPoints = 4000
	}
	if rangeDuration <= 0 {
		return time.Second
	}
	if maxPoints == 1 {
		return metric.CeilStandardInterval(rangeDuration + time.Second)
	}
	denom := int64(maxPoints - 1)
	interval := time.Duration((rangeDuration.Nanoseconds() + denom - 1) / denom)
	if interval < time.Second {
		interval = time.Second
	}
	return metric.CeilStandardInterval(interval)
}

// farFuture 返回一个足够远的未来时间，用于以 DeleteBefore 语义清空某指标的全部数据。
func farFuture() time.Time {
	return time.Now().UTC().Add(24 * 365 * time.Hour)
}

// DeleteAllRecords 删除所有负载/系统类记录（保留指标定义，不含 ping）。
func DeleteAllRecords(ctx context.Context) error {
	s, release, err := AcquireStore(ctx)
	if err != nil {
		return err
	}
	defer release()

	var errs []error
	for _, metricName := range recordMetricNames {
		if _, err := s.DeleteBefore(ctx, metricName, farFuture()); err != nil {
			logger.Errorf("metricstore", "Failed to delete metric %s: %v", metricName, err)
			errs = append(errs, fmt.Errorf("delete metric %s: %w", metricName, err))
		}
	}
	clearReportTrafficStates()

	return errors.Join(errs...)
}

// DeleteAllPingRecords 删除全部 ping 记录（保留指标定义）。
func DeleteAllPingRecords(ctx context.Context) error {
	s, release, err := AcquireStore(ctx)
	if err != nil {
		return err
	}
	defer release()
	for _, metricName := range pingMetricNames {
		if _, err := s.DeleteBefore(ctx, metricName, farFuture()); err != nil {
			return fmt.Errorf("failed to delete ping records: %w", err)
		}
	}
	return nil
}

// DeletePingRecordsByTask 删除指定任务（task_id）的全部 ping 记录。
func DeletePingRecordsByTask(ctx context.Context, taskIDs []uint) error {
	if err := storeOperations.Acquire(ctx); err != nil {
		return fmt.Errorf("wait for metric store operations before deleting ping tasks: %w", err)
	}
	defer storeOperations.Release()
	storeMu.RLock()
	defer storeMu.RUnlock()
	s := store
	if s == nil {
		return fmt.Errorf("metric store not enabled")
	}
	for _, id := range taskIDs {
		for _, metricName := range pingMetricNames {
			if _, err := s.DeleteSeries(ctx, metric.Query{
				MetricName: metricName,
				Tags:       map[string]string{"task_id": fmt.Sprintf("%d", id)},
			}); err != nil {
				return fmt.Errorf("failed to delete ping records for task %d: %w", id, err)
			}
		}
	}
	return nil
}

// DeleteEntity 删除指定 agent 在所有指标下的历史数据。
func DeleteEntity(ctx context.Context, entityID string) error {
	if err := storeOperations.Acquire(ctx); err != nil {
		return fmt.Errorf("wait for metric store operations before deleting entity: %w", err)
	}
	defer storeOperations.Release()
	storeMu.RLock()
	defer storeMu.RUnlock()
	s := store
	if s == nil {
		return fmt.Errorf("metric store not enabled")
	}
	if _, err := s.DeleteEntity(ctx, entityID); err != nil {
		return fmt.Errorf("failed to delete metric records for entity %s: %w", entityID, err)
	}
	deleteReportTrafficState(entityID)
	return nil
}

// DeleteEntityAsync clears one agent's metric history without delaying the
// client deletion response.
func DeleteEntityAsync(entityID string) {
	go func() {
		if err := DeleteEntity(context.Background(), entityID); err != nil {
			logger.Errorf("metricstore", "Failed to delete metric records for entity %s: %v", entityID, err)
		}
	}()
}

// DeleteMetricDataAsync clears disabled metric history without delaying an
// admin retention-policy update response.
func DeleteMetricDataAsync(metricName string) {
	go func() {
		s, release, err := AcquireStore(context.Background())
		if err != nil {
			logger.Errorf("metricstore", "Failed to acquire store for disabled metric %s: %v", metricName, err)
			return
		}
		defer release()
		if _, err := s.DeleteMetricDataIfDisabled(context.Background(), metricName); err != nil {
			logger.Errorf("metricstore", "Failed to delete disabled metric %s: %v", metricName, err)
		}
	}()
}
