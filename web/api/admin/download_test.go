package admin

import (
	"archive/zip"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/internal/passkeycredential"
	"github.com/komari-monitor/komari/internal/plugin"
	"github.com/komari-monitor/komari/pkg/migrations"
	"github.com/komari-monitor/komari/web/backup"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func createConfigSnapshotFixture(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "komari.db")
	db, err := openSnapshotDatabase(path)
	if err != nil {
		t.Fatalf("open fixture: %v", err)
	}
	statements := []string{
		`CREATE TABLE configs (key TEXT PRIMARY KEY, value TEXT)`,
		`CREATE TABLE users (uuid TEXT PRIMARY KEY, username TEXT)`,
		`CREATE TABLE sessions (session TEXT PRIMARY KEY, uuid TEXT)`,
		`CREATE TABLE clients (uuid TEXT PRIMARY KEY, name TEXT)`,
		`CREATE TABLE ping_tasks (id INTEGER PRIMARY KEY, name TEXT)`,
		`CREATE TABLE return_route_tasks (id INTEGER PRIMARY KEY, name TEXT)`,
		`CREATE TABLE clipboards (id INTEGER PRIMARY KEY, text TEXT)`,
		`CREATE TABLE ping_loss_notifications (id INTEGER PRIMARY KEY, last_notified TEXT, alert_active INTEGER)`,
		`CREATE TABLE records (client TEXT, value REAL)`,
		`CREATE TABLE metric_points (metric_name TEXT, value REAL)`,
		`CREATE TABLE logs (id INTEGER PRIMARY KEY, message TEXT)`,
		`CREATE TABLE return_route_events (id INTEGER PRIMARY KEY, target TEXT)`,
		`CREATE TABLE traffic_calibration_adjustments (id INTEGER PRIMARY KEY, client TEXT, day TEXT)`,
		`CREATE TABLE telemetry_traffic_minutes (client TEXT, start INTEGER, up_bytes INTEGER)`,
		`CREATE TABLE telemetry_traffic_tails (client TEXT, observed INTEGER, up_bytes INTEGER)`,
		`INSERT INTO telemetry_traffic_minutes VALUES ('node-a', 1, 123)`,
		`INSERT INTO telemetry_traffic_tails VALUES ('node-a', 1, 123)`,
		`INSERT INTO clients VALUES ('node-a', 'Node A')`,
		`INSERT INTO users VALUES ('user-a', 'admin')`,
		`INSERT INTO sessions VALUES ('session-a', 'user-a')`,
		`INSERT INTO ping_tasks VALUES (1, 'Probe A')`,
		`INSERT INTO return_route_tasks VALUES (1, 'Route A')`,
		`INSERT INTO clipboards VALUES (1, 'secret clipboard content')`,
		`INSERT INTO ping_loss_notifications VALUES (1, '2026-08-01T00:00:00Z', 1)`,
		`INSERT INTO records VALUES ('node-a', 1)`,
		`INSERT INTO metric_points VALUES ('cpu', 2)`,
		`INSERT INTO logs VALUES (1, 'log')`,
		`INSERT INTO return_route_events VALUES (1, 'target')`,
		`INSERT INTO traffic_calibration_adjustments VALUES (1, 'node-a', '2026-08-01')`,
	}
	for _, statement := range statements {
		if _, err := db.Exec(statement); err != nil {
			db.Close()
			t.Fatalf("prepare fixture with %q: %v", statement, err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close fixture: %v", err)
	}
	return path
}

func TestSanitizeConfigSnapshotKeepsServersAndTasksWithoutHistory(t *testing.T) {
	path := createConfigSnapshotFixture(t)
	if err := sanitizeConfigSnapshot(context.Background(), path, backupScopeConfig); err != nil {
		t.Fatalf("sanitize snapshot: %v", err)
	}
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatalf("open sanitized snapshot: %v", err)
	}
	defer db.Close()
	for table, want := range map[string]int{
		"users": 1, "clients": 1, "ping_tasks": 1, "return_route_tasks": 1,
		"sessions": 0, "clipboards": 0, "logs": 0, "return_route_events": 0,
		"traffic_calibration_adjustments": 0,
		"telemetry_traffic_minutes":       0, "telemetry_traffic_tails": 0,
	} {
		var got int
		if err := db.QueryRow("SELECT COUNT(*) FROM " + quoteSQLiteIdentifier(table)).Scan(&got); err != nil {
			t.Fatalf("count %s: %v", table, err)
		}
		if got != want {
			t.Fatalf("%s count = %d, want %d", table, got, want)
		}
	}
	var lastNotified any
	var alertActive int
	if err := db.QueryRow(`SELECT last_notified, alert_active FROM ping_loss_notifications WHERE id = 1`).Scan(&lastNotified, &alertActive); err != nil {
		t.Fatalf("read reset notification state: %v", err)
	}
	if lastNotified != nil || alertActive != 0 {
		t.Fatalf("notification runtime state was retained: last=%v active=%d", lastNotified, alertActive)
	}
	for _, table := range []string{"records", "metric_points"} {
		var count int
		if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE name = ?`, table).Scan(&count); err != nil {
			t.Fatalf("inspect %s: %v", table, err)
		}
		if count != 0 {
			t.Fatalf("monitoring table %s remains in config snapshot", table)
		}
	}
	for key, want := range map[string]string{
		"metric_db_driver":        `"sqlite"`,
		"metric_db_dsn":           `"./data/metrics.db"`,
		"metric_migration_target": `"sqlite|./data/metrics.db"`,
	} {
		var got string
		if err := db.QueryRow(`SELECT value FROM configs WHERE key = ?`, key).Scan(&got); err != nil {
			t.Fatalf("read %s: %v", key, err)
		}
		if got != want {
			t.Fatalf("%s = %q, want %q", key, got, want)
		}
	}
}

func TestBuildBackupArchiveUsesUpstreamCompatibleRootLayout(t *testing.T) {
	content := t.TempDir()
	if err := os.WriteFile(filepath.Join(content, "komari.db"), []byte("main"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(content, "metrics.db"), []byte("history"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(content, "sample.jsonl.zst"), []byte("immutable-compressed-history"), 0o600); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(t.TempDir(), "backup.zip")
	if err := buildBackupArchive(archive, content, backupScopeFull, timeForBackupTest); err != nil {
		t.Fatalf("build archive: %v", err)
	}
	reader, err := zip.OpenReader(archive)
	if err != nil {
		t.Fatalf("open archive: %v", err)
	}
	defer reader.Close()
	found := map[string]bool{}
	for _, entry := range reader.File {
		found[entry.Name] = true
		if entry.Name == "sample.jsonl.zst" && entry.Method != zip.Store {
			t.Fatal("immutable archive was recompressed")
		}
	}
	for _, name := range []string{"komari.db", "metrics.db", "komari-backup-markup"} {
		if !found[name] {
			t.Fatalf("archive missing %s: %#v", name, found)
		}
	}
}

func TestBuildConfigurationArchiveDoesNotContainMetricHistory(t *testing.T) {
	content := t.TempDir()
	if err := os.WriteFile(filepath.Join(content, "komari.db"), []byte("configuration"), 0o600); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(t.TempDir(), "config.zip")
	if err := buildBackupArchive(archive, content, backupScopeConfig, timeForBackupTest); err != nil {
		t.Fatalf("build configuration archive: %v", err)
	}
	reader, err := zip.OpenReader(archive)
	if err != nil {
		t.Fatalf("open configuration archive: %v", err)
	}
	defer reader.Close()
	found := map[string]bool{}
	for _, entry := range reader.File {
		found[entry.Name] = true
	}
	if !found["komari.db"] || !found["komari-backup-markup"] {
		t.Fatalf("configuration archive is not compatible with upstream restore: %#v", found)
	}
	if found["metrics.db"] || found["metrics.db-wal"] || found["metrics.db-shm"] {
		t.Fatalf("configuration archive contains metric history: %#v", found)
	}
}

var timeForBackupTest = func() time.Time {
	return time.Unix(0, 0).UTC()
}()

func TestFullBackupIncludesPluginsAndRestoresPasskeyCredentials(t *testing.T) {
	srcData := t.TempDir()
	mustWrite := func(rel, content string, perm os.FileMode) {
		t.Helper()
		full := filepath.Join(srcData, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), perm); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(full, perm)
	}

	// Install and approve an active ordinary plugin through the real plugin
	// lifecycle, and also stage a pre-retirement komari-passkey package + approval
	// in state.json to verify that restore discards both approvals.
	_ = plugin.CloseAll()
	oldDir, oldStorage := plugin.DataDir, plugin.StorageDir
	plugin.DataDir = filepath.Join(srcData, "plugin")
	plugin.StorageDir = filepath.Join(srcData, "plugin-data")
	t.Cleanup(func() {
		_ = plugin.CloseAll()
		plugin.DataDir = oldDir
		plugin.StorageDir = oldStorage
	})
	gin.SetMode(gin.TestMode)
	plugin.Init(gin.New())

	helloZip := filepath.Join(t.TempDir(), "hello-backup.zip")
	if err := os.WriteFile(helloZip, admissionArchiveDetails(t, "hello-backup", "0.1.0", `{"node":true,"timeout":5}`, `function load() {}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := plugin.InstallZip(helloZip); err != nil {
		t.Fatalf("install hello-backup fixture: %v", err)
	}
	if err := plugin.SetEnabled("hello-backup", true, true); err != nil {
		t.Fatalf("enable hello-backup fixture: %v", err)
	}
	if err := plugin.CloseAll(); err != nil {
		t.Fatalf("close source plugins before backup: %v", err)
	}

	// Simulate an old backup archive that still had komari-passkey installed,
	// enabled, and approved in plugin/state.json.
	mustWrite("plugin/komari-passkey/komari-plugin.json", `{"name":"Legacy Passkey","short":"komari-passkey","version":"0.1.14","komari":">=0.0.1","entry":"script.js","permissions":{"node":true,"timeout":5}}`, 0o644)
	mustWrite("plugin/komari-passkey/script.js", `function load() {}`, 0o644)
	mustWrite("plugin/komari-passkey/.komari-package.json", `{"digest":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}`, 0o600)
	statePath := filepath.Join(srcData, "plugin", "state.json")
	var stateDoc map[string]map[string]map[string]any
	if rawState, err := os.ReadFile(statePath); err != nil || json.Unmarshal(rawState, &stateDoc) != nil {
		t.Fatalf("read source plugin state.json: %v", err)
	}
	stateDoc["plugins"]["komari-passkey"] = map[string]any{
		"enabled":                   true,
		"approved_permissions_hash": "legacy-approved-hash",
		"approved_package_digest":   "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	}
	mergedState, err := json.MarshalIndent(stateDoc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(statePath, mergedState, 0o600); err != nil {
		t.Fatal(err)
	}

	userUUID := "user-backup-passkey-1"
	credID := base64.RawURLEncoding.EncodeToString([]byte("passkey-cred-id-1"))
	pubKey := base64.RawURLEncoding.EncodeToString([]byte("synthetic-cbor-public-key-bytes"))
	passkeyJSON, err := json.Marshal(map[string]any{
		"version": 1,
		"credentials": []map[string]any{{
			"userUUID":   userUUID,
			"id":         credID,
			"publicKey":  pubKey,
			"counter":    7,
			"deviceType": "singleDevice",
			"backedUp":   false,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}

	mustWrite("theme/custom/theme.json", `{"name":"custom"}`, 0o644)
	mustWrite("plugin-data/hello-backup/settings.json", `{"saved":true}`, 0o600)
	mustWrite("plugin-data/komari-passkey/passkeys.json", string(passkeyJSON), 0o600)

	// Configuration-only backup retains its separate scope without plugin runtime/state.
	configContent := t.TempDir()
	if err := copyPersistentFilesFrom(srcData, configContent, backupScopeConfig); err != nil {
		t.Fatalf("copy config persistent files: %v", err)
	}
	if _, err := os.Stat(filepath.Join(configContent, "theme", "custom", "theme.json")); err != nil {
		t.Fatalf("config backup missing theme: %v", err)
	}
	for _, excluded := range []string{"plugin", "plugin-data"} {
		if _, err := os.Stat(filepath.Join(configContent, excluded)); !os.IsNotExist(err) {
			t.Fatalf("config backup unexpectedly included %s", excluded)
		}
	}

	// Build a complete backup archive with a REAL SQLite komari.db so it goes
	// through the exact startup restore validation and atomic directory swap.
	fullContent := t.TempDir()
	if err := copyPersistentFilesFrom(srcData, fullContent, backupScopeFull); err != nil {
		t.Fatalf("copy full persistent files: %v", err)
	}
	realDB := createConfigSnapshotFixture(t)
	legacy, err := openSnapshotDatabase(realDB)
	if err != nil {
		t.Fatal(err)
	}
	_, err = legacy.Exec(`INSERT INTO configs (key, value) VALUES
		('auto_discovery_key', '"obsolete"'), ('nezha_compat_enabled', 'true'),
		('nezha_compat_listen', '":5555"'), ('sitename', '"Restored Komari"')`)
	closeErr := legacy.Close()
	if err != nil || closeErr != nil {
		t.Fatalf("seed legacy settings: %v; close: %v", err, closeErr)
	}
	if err := copyFile(realDB, filepath.Join(fullContent, "komari.db"), 0o600); err != nil {
		t.Fatalf("stage real komari.db: %v", err)
	}

	targetRoot := t.TempDir()
	restoredData := filepath.Join(targetRoot, "data")
	if err := os.MkdirAll(restoredData, 0o755); err != nil {
		t.Fatal(err)
	}
	oldDB := createConfigSnapshotFixture(t)
	if err := copyFile(oldDB, filepath.Join(restoredData, "komari.db"), 0o600); err != nil {
		t.Fatalf("seed previous komari.db: %v", err)
	}
	stagedBackupZip := filepath.Join(restoredData, "backup.zip")
	if err := buildBackupArchive(stagedBackupZip, fullContent, backupScopeFull, timeForBackupTest); err != nil {
		t.Fatalf("build full archive: %v", err)
	}
	if err := backup.ValidateArchive(stagedBackupZip); err != nil {
		t.Fatalf("full archive with plugins failed validation: %v", err)
	}

	// Run the REAL startup restore path (SQLite header validation + unzip + atomic swap).
	t.Cleanup(func() { dbcore.SetCurrentSecurityEpoch(1) })
	if err := dbcore.RestoreStagedBackup(restoredData); err != nil {
		t.Fatalf("real startup restore failed: %v", err)
	}
	restoredDB, err := gorm.Open(sqlite.Open(filepath.Join(restoredData, "komari.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := restoredDB.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	if err := migrations.Run(migrations.Context{DB: restoredDB}); err != nil {
		t.Fatalf("migrate restored database: %v", err)
	}
	var retiredCount int
	if err := sqlDB.QueryRow(`SELECT COUNT(*) FROM configs WHERE key IN
		('auto_discovery_key','nezha_compat_enabled','nezha_compat_listen')`).Scan(&retiredCount); err != nil || retiredCount != 0 {
		t.Fatalf("restored retired setting count = %d, err = %v", retiredCount, err)
	}
	var sitename string
	if err := sqlDB.QueryRow("SELECT value FROM configs WHERE key = ?", "sitename").Scan(&sitename); err != nil || sitename != `"Restored Komari"` {
		t.Fatalf("restored active setting = %q, err = %v", sitename, err)
	}

	restoredPasskeyPath := filepath.Join(restoredData, "plugin-data", "komari-passkey", "passkeys.json")
	info, err := os.Stat(restoredPasskeyPath)
	if err != nil {
		t.Fatalf("restored passkeys.json missing: %v", err)
	}
	if runtime.GOOS != "windows" {
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("restored passkeys.json perm = %04o, want 0600", perm)
		}
	}

	// Boot from the restored directory before submitting any package approval.
	plugin.DataDir = filepath.Join(restoredData, "plugin")
	plugin.StorageDir = filepath.Join(restoredData, "plugin-data")
	plugin.Init(gin.New())
	if err := plugin.LoadAll(); err != nil {
		t.Fatalf("plugin.LoadAll after restore failed: %v", err)
	}

	var helloFound, legacyFound bool
	for _, item := range plugin.List() {
		switch item.Short {
		case "hello-backup":
			helloFound = true
			if item.Enabled || item.Running {
				t.Fatalf("restored ordinary plugin started before approval: %+v", item)
			}
		case "komari-passkey":
			legacyFound = true
			if item.Enabled || item.Running {
				t.Fatalf("retired Passkey plugin started: %+v", item)
			}
		}
	}
	if !helloFound || !legacyFound {
		t.Fatalf("restored plugin manifests missing: hello=%v legacy=%v", helloFound, legacyFound)
	}
	if err := plugin.SetEnabled("hello-backup", true, false); err == nil {
		t.Fatal("restored ordinary plugin enabled without a new package approval")
	}
	if err := plugin.SetEnabled("komari-passkey", true, true); err == nil {
		t.Fatal("expected enabling retired komari-passkey plugin to fail")
	}
	if _, err := plugin.StageZip(helloZip, "Restore regression", "hello-backup", "0.1.0"); err != nil {
		t.Fatalf("resubmit original plugin package: %v", err)
	}
	reviews, err := plugin.ListPackages()
	if err != nil {
		t.Fatal(err)
	}
	var review *plugin.PackageReview
	for i := range reviews {
		if reviews[i].Plugin.Short == "hello-backup" && reviews[i].Source == "Restore regression" {
			review = &reviews[i]
			break
		}
	}
	if review == nil || !review.RequiresApproval || review.CurrentDigest != "" {
		t.Fatalf("expected the resubmitted package to require a fresh approval, got %+v", review)
	}
	if err := plugin.DecidePackage("hello-backup", review.Digest, "", "activate", "test-admin", func(actual plugin.PackageReview) error {
		if actual.Digest != review.Digest || actual.PermissionsHash != review.PermissionsHash || !actual.RequiresApproval {
			t.Fatalf("approval did not match the resubmitted package: %+v", actual)
		}
		return nil
	}); err != nil {
		t.Fatalf("approve original plugin package: %v", err)
	}
	var helloRunning bool
	for _, item := range plugin.List() {
		if item.Short == "hello-backup" {
			helloRunning = item.Enabled && item.Running
		}
	}
	if !helloRunning {
		t.Fatal("approved plugin did not start")
	}
	rawSettings, err := os.ReadFile(filepath.Join(plugin.StorageDir, "hello-backup", "settings.json"))
	if err != nil || string(rawSettings) != `{"saved":true}` {
		t.Fatalf("restored ordinary plugin storage not preserved: %q, %v", rawSettings, err)
	}

	snapshot, err := passkeycredential.Read(context.Background(), userUUID)
	if err != nil {
		t.Fatalf("passkeycredential.Read after restore failed: %v", err)
	}
	if snapshot.Running {
		t.Fatal("passkeycredential.Read must not report retired legacy plugin as running")
	}
}

func TestBackupMainSQLiteDoesNotBlockPrimaryConnectionPool(t *testing.T) {
	dir := t.TempDir()
	srcPath := filepath.Join(dir, "komari.db")
	dstPath := filepath.Join(dir, "backup.db")

	primary, err := sql.Open("sqlite3", "file:"+filepath.ToSlash(srcPath)+"?_busy_timeout=5000&_txlock=immediate&_journal_mode=WAL&_synchronous=NORMAL")
	if err != nil {
		t.Fatalf("open primary sqlite: %v", err)
	}
	defer primary.Close()
	primary.SetMaxOpenConns(1)
	primary.SetMaxIdleConns(1)

	if _, err := primary.Exec(`CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT); INSERT INTO items VALUES (1, 'committed');`); err != nil {
		t.Fatalf("seed primary sqlite: %v", err)
	}

	// Simulate an active transaction occupying the single primary pool connection.
	tx, err := primary.Begin()
	if err != nil {
		t.Fatalf("begin primary tx: %v", err)
	}
	defer func() { _ = tx.Rollback() }()
	var count int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM items`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("query in primary tx failed: count=%d err=%v", count, err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := backupSQLiteFromPath(ctx, srcPath, dstPath); err != nil {
		t.Fatalf("backupSQLiteFromPath blocked or failed while primary pool occupied: %v", err)
	}

	// Verify the snapshot contains the committed row.
	snap, err := sql.Open("sqlite3", dstPath)
	if err != nil {
		t.Fatalf("open snapshot: %v", err)
	}
	defer snap.Close()
	var name string
	if err := snap.QueryRow(`SELECT name FROM items WHERE id = 1`).Scan(&name); err != nil {
		t.Fatalf("read snapshot row: %v", err)
	}
	if name != "committed" {
		t.Fatalf("snapshot row = %q, want %q", name, "committed")
	}
}

func TestBackupMainSQLiteHonorsContextCancellation(t *testing.T) {
	dir := t.TempDir()
	srcPath := filepath.Join(dir, "komari.db")
	dstPath := filepath.Join(dir, "canceled.db")

	primary, err := sql.Open("sqlite3", "file:"+filepath.ToSlash(srcPath)+"?_journal_mode=WAL")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	if _, err := primary.Exec(`CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT); INSERT INTO items VALUES (1, 'row');`); err != nil {
		primary.Close()
		t.Fatalf("seed sqlite: %v", err)
	}
	_ = primary.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err = backupSQLiteFromPath(ctx, srcPath, dstPath)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if _, statErr := os.Lstat(dstPath); !os.IsNotExist(statErr) {
		t.Fatalf("partial backup file left behind after cancel: %v", statErr)
	}
}

func TestBuildReadOnlySQLiteDSNAndSpecialPathBackup(t *testing.T) {
	// Plain path containing %, ?, # must be URI-escaped in order.
	dsn, ok, err := buildReadOnlySQLiteDSN(filepath.Join("dir#1?q%2", "komari.db"))
	if err != nil || !ok {
		t.Fatalf("expected valid escaped DSN: dsn=%q ok=%v err=%v", dsn, ok, err)
	}
	if !strings.Contains(dsn, "dir%231%3Fq%252/komari.db?mode=ro") {
		t.Fatalf("special URI characters were not escaped properly: %q", dsn)
	}

	// Custom file: URI with mode=rwc should be downgraded to mode=ro while keeping other params.
	customDSN, ok, err := buildReadOnlySQLiteDSN("file:./data/komari.db?mode=rwc&cache=shared")
	if err != nil || !ok {
		t.Fatalf("expected custom file URI to stay on read-only path: dsn=%q ok=%v err=%v", customDSN, ok, err)
	}
	if !strings.Contains(customDSN, "mode=ro") || strings.Contains(customDSN, "mode=rwc") || !strings.Contains(customDSN, "cache=shared") {
		t.Fatalf("custom URI parameters not normalized as expected: %q", customDSN)
	}

	// In-memory paths must return ok=false to fall back to the primary pool.
	for _, mem := range []string{"", ":memory:", "file::memory:?cache=shared", "file:test.db?mode=memory"} {
		if _, ok, err := buildReadOnlySQLiteDSN(mem); err != nil || ok {
			t.Fatalf("expected %q to fall back (ok=false), got ok=%v err=%v", mem, ok, err)
		}
	}

	// Real WAL backup from a directory containing # and %, both as plain path and as mode=rwc URI.
	specialDir := filepath.Join(t.TempDir(), "dir#1%backup")
	if err := os.MkdirAll(specialDir, 0o700); err != nil {
		t.Fatal(err)
	}
	srcPath := filepath.Join(specialDir, "komari.db")
	escapedSrc := escapeSQLiteURIPath(srcPath)
	primary, err := sql.Open("sqlite3", "file:"+escapedSrc+"?_busy_timeout=5000&_txlock=immediate&_journal_mode=WAL&_synchronous=NORMAL")
	if err != nil {
		t.Fatalf("open special-path sqlite: %v", err)
	}
	defer primary.Close()
	primary.SetMaxOpenConns(1)
	primary.SetMaxIdleConns(1)
	if _, err := primary.Exec(`CREATE TABLE items (id INTEGER PRIMARY KEY, val TEXT); INSERT INTO items VALUES (1, 'special');`); err != nil {
		t.Fatalf("seed special-path sqlite: %v", err)
	}
	tx, err := primary.Begin()
	if err != nil {
		t.Fatalf("begin primary tx: %v", err)
	}
	defer func() { _ = tx.Rollback() }()

	for _, tc := range []struct {
		name string
		src  string
	}{
		{"plain special path", srcPath},
		{"custom mode=rwc uri", "file:" + escapedSrc + "?mode=rwc"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dstPath := filepath.Join(t.TempDir(), "out.db")
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := backupSQLiteFromPath(ctx, tc.src, dstPath); err != nil {
				t.Fatalf("backup failed for %s: %v", tc.src, err)
			}
			snap, err := sql.Open("sqlite3", dstPath)
			if err != nil {
				t.Fatal(err)
			}
			defer snap.Close()
			var val string
			if err := snap.QueryRow(`SELECT val FROM items WHERE id = 1`).Scan(&val); err != nil || val != "special" {
				t.Fatalf("snapshot mismatch: val=%q err=%v", val, err)
			}
		})
	}
}
