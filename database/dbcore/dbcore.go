package dbcore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"github.com/komari-monitor/komari/cmd/flags"
	"github.com/komari-monitor/komari/database/billing"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/internal/datadir"
	"github.com/komari-monitor/komari/internal/diagnostics"
	"github.com/komari-monitor/komari/pkg/config"
	"github.com/komari-monitor/komari/pkg/migrations"
	logger "github.com/komari-monitor/komari/utils/log"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	instance          *gorm.DB
	once              sync.Once
	initErr           error
	onInitHooksMu     sync.Mutex
	onInitializeHooks []func(*gorm.DB)
)

// RegisterOnInitialize registers a callback invoked once inside doInitialize
// while the primary *gorm.DB is still single-threaded before Initialize returns.
func RegisterOnInitialize(fn func(*gorm.DB)) {
	if fn == nil {
		return
	}
	onInitHooksMu.Lock()
	onInitializeHooks = append(onInitializeHooks, fn)
	onInitHooksMu.Unlock()
}

// SystemVersionKey 是记录“上次启动所用版本标识”的配置键（存于 configs 表）。
// 取代旧的 ./data/.komari-version 文件：版本标识随配置库一起备份/恢复，
// 也避免额外的裸文件依赖。
const SystemVersionKey = "system_version"

// versionID 是当前构建的版本标识，由 SetVersionID 在 Initialize 前注入。
var versionID string

// dbFileExistedAtStartup 记录本次进程启动、打开数据库之前 komari.db 是否已存在，
// 用于区分“全新安装”与“从旧版升级（无版本标记）”。在 doInitialize 打开数据库
// 之前采集。
var dbFileExistedAtStartup bool

// SetVersionID 设置当前构建的版本标识（通常为 CurrentVersion+"-"+VersionHash），
// 用于版本升级检测与自动备份。应在 Initialize() 之前调用；为空则跳过升级备份。
func SetVersionID(id string) {
	versionID = id
}

// SQLiteDatabaseFile returns the resolved SQLite database file path without
// acquiring a connection from the primary database pool.
func SQLiteDatabaseFile() string {
	return resolveDatabaseFile()
}

// resolveDatabaseFile 返回当前使用的 SQLite 数据库文件路径。
func resolveDatabaseFile() string {
	dbFile := flags.DatabaseFile
	if dbFile == "" {
		dbFile = "./data/komari.db"
	}
	return datadir.ResolveSQLite(dbFile)
}

// backupOnVersionUpgrade 在检测到版本升级时，把当前 ./data 打包到
// ./backup/upgrade-{time}.zip，便于升级（含 metrics 迁移）异常时回滚。
//
// 版本标识存放于配置库（configs 表，键 system_version），因此本函数必须在
// config.SetDb 之后、一次性 metrics 迁移（InitStores）之前调用。
//
// 触发规则：
//   - versionID 为空：跳过（未注入版本，如部分测试场景）。
//   - 配置中无版本且启动前无数据库文件：全新安装，仅写版本，不备份。
//   - 配置中无版本但启动前已有数据库文件：从无版本标记的旧稳定版升级，备份。
//   - 配置中版本与当前不同：版本升级，备份。
//   - 配置中版本与当前一致：无需备份。
//
// 备份失败不阻止启动，但打印明确错误；备份成功（或无需备份）后写入/更新版本。
func backupOnVersionUpgrade() {
	if versionID == "" {
		return
	}

	prevVersion, readErr := config.GetAs[string](SystemVersionKey)
	prevVersion = strings.TrimSpace(prevVersion)
	versionRecorded := readErr == nil && prevVersion != ""

	// 版本未变化，无需备份。
	if versionRecorded && prevVersion == versionID {
		return
	}

	// 全新安装：配置中无版本且启动前无数据库文件，直接写版本不备份。
	if !versionRecorded && !dbFileExistedAtStartup {
		writeVersionMarker()
		return
	}

	// 需要备份（升级或从旧稳定版首次带版本标记启动）。
	// 先做一次 WAL checkpoint，确保 komari.db 主文件包含最新数据，
	// 避免备份出的库缺少仍留在 -wal 中的写入。
	if instance != nil {
		instance.Exec("PRAGMA wal_checkpoint(TRUNCATE);")
	}

	backupDir := "./backup"
	if datadir.IsCustomPinned() {
		backupDir = filepath.Join(datadir.ActiveRoot(), upgradeBackupsDirName)
	}
	bakPath, zipErr := rotateUpgradeBackup(datadir.Resolve(datadir.Root), backupDir, time.Now())
	if zipErr != nil {
		logger.Errorf("dbcore", "[upgrade-backup] failed to backup ./data before upgrade (from %q to %q): %v", prevVersion, versionID, zipErr)
		return
	}
	logger.Infof("dbcore", "[upgrade-backup] ./data backed up to %s before upgrade (from %q to %q)", bakPath, prevVersion, versionID)

	writeVersionMarker()
}

// writeVersionMarker 将当前 versionID 写入配置库。
func writeVersionMarker() {
	if err := config.Set(SystemVersionKey, versionID); err != nil {
		logger.Errorf("dbcore", "[upgrade-backup] failed to persist version marker: %v", err)
	}
}

func buildSQLiteDSN(databaseFile string) string {
	if databaseFile == "" {
		databaseFile = "./data/komari.db"
	}

	params := "_busy_timeout=5000&_txlock=immediate&_journal_mode=WAL&_synchronous=NORMAL"
	separator := "?"
	if strings.Contains(databaseFile, "?") {
		separator = "&"
	}

	if strings.HasPrefix(databaseFile, "file:") {
		return databaseFile + separator + params
	}

	if databaseFile == ":memory:" {
		return "file::memory:?cache=shared&" + params
	}

	return "file:" + filepath.ToSlash(databaseFile) + separator + params
}

// Initialize 显式初始化数据库连接与表结构，仅执行一次。
// 与 GetDBInstance 不同，Initialize 返回错误而非直接退出进程，
// 便于启动生命周期统一处理错误、以及在测试/CLI 命令中做隔离。
func Initialize() error {
	once.Do(func() {
		initErr = doInitialize()
		if initErr != nil {
			closeDataOwner()
		} else {
			initializedInstance.Store(instance)
			if pool, err := instance.DB(); err == nil {
				diagnosticPool.Store(pool)
			}
		}
	})
	return initErr
}

var (
	diagnosticPool      atomic.Pointer[sql.DB]
	initializedInstance atomic.Pointer[gorm.DB]
)

// GetDBInstanceIfInitialized returns the primary database handle if it has
// already been initialized, without triggering lazy initialization or exiting.
func GetDBInstanceIfInitialized() *gorm.DB {
	return initializedInstance.Load()
}

// DiagnosticPool reads only database/sql's counters, without initializing or
// acquiring a database connection. It remains usable during pool contention.
func DiagnosticPool() *diagnostics.PoolSnapshot {
	if pool := diagnosticPool.Load(); pool != nil {
		s := diagnostics.PoolStats(pool)
		return &s
	}
	return nil
}

// GetDBInstance 返回全局数据库实例。
// 为兼容既有大量调用点，这里保留“出错即退出”的语义；
// 需要错误处理的启动流程应优先调用 Initialize()。
func GetDBInstance() *gorm.DB {
	if err := Initialize(); err != nil {
		logger.Fatalf("dbcore", "Failed to initialize database: %v", err)
	}
	return instance
}

// TryGetDBInstance 返回全局数据库实例；当数据库尚未就绪或初始化失败时返回 nil，
// 而不是终止进程。
//
// 适用于「有数据库更好、没有也必须能继续」的路径：这类调用点若用
// GetDBInstance，一次瞬时的数据库不可用就会让整个进程退出。
func TryGetDBInstance() *gorm.DB {
	if err := Initialize(); err != nil {
		return nil
	}
	return instance
}

// SetDBInstanceForTest swaps the global primary database handle for unit tests
// and returns a cleanup function that restores the previous state.
func SetDBInstanceForTest(db *gorm.DB) func() {
	once.Do(func() {})
	prev := instance
	prevInit := initializedInstance.Load()
	prevErr := initErr
	instance = db
	initializedInstance.Store(db)
	initErr = nil
	notifyAuthCacheInvalidators()
	return func() {
		instance = prev
		initializedInstance.Store(prevInit)
		initErr = prevErr
		notifyAuthCacheInvalidators()
	}
}

// Close 关闭底层数据库连接，供关闭流程调用。
func Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return CloseContext(ctx)
}

// CloseContext applies the shutdown budget to the WAL checkpoint and closes
// the pool even if the checkpoint fails. SQLite can recover the remaining WAL.
func CloseContext(ctx context.Context) error {
	defer closeDataOwner()
	if instance == nil {
		return nil
	}
	sqlDB, err := instance.DB()
	if err != nil {
		return err
	}
	diagnosticPool.Store(nil)
	initializedInstance.Store(nil)
	if flags.IsSQLite() {
		err = checkpointSQLiteWAL(ctx, sqlDB)
	}
	return errors.Join(err, sqlDB.Close())
}

func doInitialize() error {
	var err error

	// 在数据库连接创建前完整校验并原子恢复，失败时保留原 data/ 不动。
	if err := initializeDataLayout(); err != nil {
		return fmt.Errorf("restore staged backup: %w", err)
	}

	// 记录“打开数据库之前”komari.db 是否已存在，用于区分全新安装与旧版升级。
	// 必须在（可能的）恢复逻辑之后、gorm.Open 之前采集：恢复会解压出旧库，
	// gorm.Open 会创建空库。
	info, statErr := os.Stat(resolveDatabaseFile())
	if statErr == nil {
		dbFileExistedAtStartup = true
	}

	logConfig := &gorm.Config{
		Logger:  diagnostics.QueryLogger{Interface: logger.NewGormLogger(), Counters: &diagnostics.PrimaryQueries},
		NowFunc: func() time.Time { return time.Now().UTC() },
	}

	// 根据数据库类型选择不同的连接方式
	switch flags.ApplyDatabaseTypeNormalization() {
	case flags.DatabaseTypeSQLite:
		// SQLite 连接
		// 通过 DSN 传入 _busy_timeout / _txlock 等参数，确保连接池中的每一条连接
		// 都生效：
		//   - _busy_timeout=5000：遇到写锁时最多等待 5s 再返回，避免瞬时
		//     "database is locked" 直接失败（仅靠后续 PRAGMA Exec 只作用于
		//     当时执行该语句的单条连接，池内其它连接不生效）。
		//   - _txlock=immediate：事务一开始即获取写锁，避免「先 SELECT 后写」
		//     的锁升级在并发写入下产生死锁式的立即 SQLITE_BUSY。
		//   - _journal_mode=WAL / _synchronous=NORMAL：与下方 PRAGMA 保持一致，
		//     在 DSN 层为所有连接预设。
		dbFile := resolveDatabaseFile()
		if !strings.HasPrefix(dbFile, ":") && !strings.HasPrefix(strings.ToLower(dbFile), "file:") {
			if dbDir := filepath.Dir(dbFile); dbDir != "" && dbDir != "." {
				if mkErr := os.MkdirAll(dbDir, 0o700); mkErr != nil {
					return wrapSQLitePermissionError(dbFile, fmt.Errorf("failed to create SQLite database directory: %w", mkErr))
				}
			}
		}
		dsn := buildSQLiteDSN(dbFile)
		if errors.Is(statErr, os.ErrNotExist) || statErr == nil && info.Size() == 0 {
			dsn += "&_auto_vacuum=incremental"
		}
		instance, err = gorm.Open(sqlite.Open(dsn), logConfig)
		if err != nil {
			return wrapSQLitePermissionError(dbFile, fmt.Errorf("failed to connect to SQLite3 database: %w", err))
		}
		if sqlDB, dbErr := instance.DB(); dbErr == nil {
			// SQLite 同一时刻只允许一个写者；限制连接数可避免连接池层面的写写竞争。
			// 负载历史每分钟会执行包含读和写的事务，若连接池允许多个连接，容易与
			// ping 结果等短写入撞锁并导致整批负载记录回滚。
			sqlDB.SetMaxOpenConns(1)
			sqlDB.SetMaxIdleConns(1)
			sqlDB.SetConnMaxLifetime(0)
		} else {
			logger.Errorf("dbcore", "Failed to access underlying sql.DB for SQLite tuning: %v", dbErr)
		}
		instance.Exec("PRAGMA wal = ON;")
		if err := instance.Exec("PRAGMA journal_mode = WAL;").Error; err != nil {
			logger.Errorf("dbcore", "Failed to enable WAL mode for SQLite: %v", err)
		}
		instance.Exec("PRAGMA synchronous = NORMAL;")
		instance.Exec("PRAGMA busy_timeout = 5000;")
		instance.Exec("PRAGMA wal_autocheckpoint = 256;")
		instance.Exec("PRAGMA journal_size_limit = 1048576;")
		instance.Exec(fmt.Sprintf("PRAGMA cache_size = -%d;", mainDatabaseCacheSizeKB()))
		instance.Exec("PRAGMA temp_store = MEMORY;")
		instance.Exec("PRAGMA wal_checkpoint(TRUNCATE);")
		tightenSQLitePermissions(resolveDatabaseFile())
	default:
		return fmt.Errorf("unsupported database type: %s (supported: %s)", flags.DatabaseType, flags.SupportedDatabaseTypes())
	}
	onInitHooksMu.Lock()
	hooks := make([]func(*gorm.DB), len(onInitializeHooks))
	copy(hooks, onInitializeHooks)
	onInitHooksMu.Unlock()
	for _, hook := range hooks {
		hook(instance)
	}
	if err := migrations.Run(migrations.Context{DB: instance}); err != nil {
		return fmt.Errorf("failed to run startup migrations: %w", err)
	}
	config.SetDb(instance)

	// 配置库就绪后、执行后续 AutoMigrate 与一次性 metrics 迁移之前：
	// 基于配置中的版本标记检测升级并自动备份 ./data，便于回滚。
	backupOnVersionUpgrade()

	// 自动迁移模型
	//
	// 注意：负载/GPU/ping 历史监控数据运行期全部走 metric store（默认 SQLite
	// ./data/metrics.db，或配置的 MySQL/PostgreSQL）。旧的 records /
	// records_long_term / gpu_records / ping_records 表不再建表、不再写入。
	// 若升级时旧表仍存在，会在 pkg/migrations.RunMetricStoreMigrations 中先导入再清理。
	// models.Record / models.PingRecord / models.GPURecord 结构体仍作为
	// metric store 的读写 DTO 和旧表导入 DTO 保留在 models 包中。

	copyLegacyReturnRouteNotify := instance.Migrator().HasTable("return_route_tasks") &&
		!instance.Migrator().HasColumn("return_route_tasks", "notify_recovery")
	err = instance.AutoMigrate(
		&models.User{},
		&models.APIToken{},
		&models.CredentialContact{},
		&models.PasskeyCounter{},
		&models.UserPasskey{},
		&models.PasskeyImport{},
		&models.PasskeyRevocation{},
		&models.Client{},
		&models.ClientDeploymentProfile{},
		&models.Log{},
		&models.Clipboard{},
		&models.LoadNotification{},
		&models.OfflineNotification{},
		&models.TrafficReportNotification{},
		&models.TrafficDailyLedger{},
		&models.TrafficCalibrationAdjustment{},
		&models.TrafficCycleFirstDay{},
		&models.TelemetryTrafficStream{},
		&models.TelemetryTrafficState{},
		&models.TelemetryTrafficSlice{},
		&models.TelemetryTrafficCycle{},
		&models.TelemetryTrafficMinute{},
		&models.TelemetryTrafficTail{},
		&models.TelemetryTrafficGap{},
		&models.TrafficPolicyVersion{},
		&models.TrafficCalibrationCutoff{},
		&models.PingTask{},
		&models.PingLossNotification{},
		&models.PingLatencyNotification{},
		&models.ReturnRouteTask{},
		&models.ReturnRouteStatus{},
		&models.ReturnRouteEvent{},
		&models.OidcProvider{},
		&models.MessageSenderProvider{},
		&models.ThemeConfiguration{},
		&models.PluginConfiguration{},
		&models.ClientRescueHelper{},
		&models.RescueSession{},
		&models.RescueEvent{},
		&models.ClientPrivilegedRevision{},
		&models.ClientPrivilegedState{},
		&models.QGAOperation{},
		&models.ClientHostOperation{},
		&models.ClientPrivilegedReceipt{},
		&models.ClientConfigBaseline{},
		&models.AgentEnrollment{},
		&models.AgentCredential{},
		&models.AgentRefreshUse{},
		&models.AgentCredentialPolicy{},
		&models.ControlPlaneKey{},
		&models.ControlPlanePrivateKey{},
		&models.BillingPriceVersion{},
		&models.BillingFXSnapshot{},
		&models.BillingEntry{},
		&models.TwoFactorCounter{},
		&models.SecurityEpochState{},
	)
	if err != nil {
		return fmt.Errorf("failed to create tables: %w", err)
	}
	if err := billing.EnsureInitialPriceVersions(instance, time.Now().UTC()); err != nil {
		return fmt.Errorf("failed to initialize billing price versions: %w", err)
	}
	if err := billing.ReconcileStoredCurrencies(instance); err != nil {
		return fmt.Errorf("failed to reconcile billing currencies: %w", err)
	}
	if err := billing.ApplyUpgradeFX(context.Background(), instance, nil, ""); err != nil {
		return fmt.Errorf("failed to backfill billing FX snapshots: %w", err)
	}
	if copyLegacyReturnRouteNotify {
		if err := instance.Exec("UPDATE return_route_tasks SET notify_recovery = notify").Error; err != nil {
			return fmt.Errorf("failed to migrate return route notification settings: %w", err)
		}
	}
	if err := migrateLegacyReturnRouteLines(instance); err != nil {
		return fmt.Errorf("failed to migrate return route line names: %w", err)
	}
	if err := migrations.MigrateTrafficResetDayFromTags(instance); err != nil {
		return fmt.Errorf("failed to migrate traffic reset days: %w", err)
	}
	if err := instance.AutoMigrate(
		&models.Session{},
	); err != nil {
		return fmt.Errorf("migrate session table: %w", err)
	}
	// Only exact lowercase v1 HMAC rows survive upgrades and restores.
	if err := retireLegacySessionRows(instance); err != nil {
		return fmt.Errorf("retire legacy session rows: %w", err)
	}
	if _, err := reconcileStartupSecurityEpoch(flags.EffectiveDataDir(), instance); err != nil {
		return fmt.Errorf("reconcile security epoch: %w", err)
	}
	if err := instance.AutoMigrate(
		&models.Task{},
		&models.TaskResult{},
	); err != nil {
		logger.Errorf("dbcore", "Failed to create Task and TaskResult table, it may already exist: %v", err)
	}
	if err := cleanupOrphanedClientData(instance); err != nil {
		return fmt.Errorf("failed to clean orphaned client data: %w", err)
	}
	if flags.ApplyDatabaseTypeNormalization() == flags.DatabaseTypeSQLite {
		tightenSQLitePermissions(resolveDatabaseFile())
	}

	return nil
}

func wrapSQLitePermissionError(dbFile string, err error) error {
	if err == nil {
		return nil
	}
	lower := strings.ToLower(err.Error())
	isPerm := os.IsPermission(err) || strings.Contains(lower, "permission denied") || strings.Contains(lower, "readonly database")
	dbDir := filepath.Dir(dbFile)
	if !isPerm && strings.Contains(lower, "unable to open database file") && dbDir != "" && dbDir != "." {
		if f, probeErr := os.OpenFile(dbFile, os.O_RDWR, 0); probeErr != nil && os.IsPermission(probeErr) {
			isPerm = true
		} else if f != nil {
			_ = f.Close()
		}
		if !isPerm {
			if tmp, probeErr := os.CreateTemp(dbDir, ".komari-perm-*"); probeErr != nil && os.IsPermission(probeErr) {
				isPerm = true
			} else if tmp != nil {
				name := tmp.Name()
				_ = tmp.Close()
				_ = os.Remove(name)
			}
		}
	}
	if !isPerm {
		return err
	}
	uid, gid := os.Geteuid(), os.Getegid()
	if dbDir == "" {
		dbDir = "."
	}
	return fmt.Errorf("%w (current process uid:gid=%d:%d cannot write to %q; if upgrading from an older root container, run: chown -R %d:%d %s)", err, uid, gid, dbFile, uid, gid, dbDir)
}

func tightenSQLitePermissions(dbPath string) {
	datadir.TightenSQLitePermissions(dbPath)
}
