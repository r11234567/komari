package dbcore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/komari-monitor/komari/internal/restorearchive"
	"github.com/komari-monitor/komari/pkg/historyexport"
	"github.com/komari-monitor/komari/pkg/metric"
	logger "github.com/komari-monitor/komari/utils/log"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// unzipToDir 将 zipPath 解压到 dstDir，包含路径遍历保护
func unzipToDir(zipPath, dstDir string) error {
	zr, err := restorearchive.Open(zipPath)
	if err != nil {
		return err
	}
	defer zr.Close()

	if err := os.MkdirAll(dstDir, 0755); err != nil {
		return err
	}
	root, err := os.OpenRoot(dstDir)
	if err != nil {
		return err
	}
	defer root.Close()
	entries, err := zr.RestoreEntries(false)
	if err != nil {
		return err
	}
	for _, f := range entries {
		name := filepath.FromSlash(f.Path)
		if f.Mode().IsDir() {
			if err := root.MkdirAll(name, 0755); err != nil {
				return err
			}
			continue
		}
		if parent := filepath.Dir(name); parent != "." {
			if err := root.MkdirAll(parent, 0755); err != nil {
				return err
			}
		}
		perm := restoreFilePerm(name, f.Mode())
		out, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
		if err != nil {
			return err
		}
		if err := errors.Join(f.CopyTo(out), out.Chmod(perm), out.Close()); err != nil {
			return err
		}
		if err := atomicRestoreCheckpoint("extract-entry"); err != nil {
			return err
		}
	}
	return nil
}

func restoreFilePerm(cleanPath string, mode os.FileMode) os.FileMode {
	perm := mode.Perm() & 0o644
	if perm == 0 {
		perm = 0o644
	}
	slashed := filepath.ToSlash(cleanPath)
	if slashed == "secret.key" || slashed == restorearchive.LiteInstanceKey || strings.HasPrefix(slashed, "plugin-data/") || strings.HasPrefix(slashed, "tls/") {
		return 0o600
	}
	// Ensure restored runtime and SQLite files remain owner-writable even if an
	// external or legacy archive marked them read-only (e.g. 0444).
	return perm | 0o600
}

// RestoreStagedBackup validates and applies dataDir/backup.zip atomically.
func RestoreStagedBackup(dataDir string) error {
	err := restoreStagedBackup(dataDir)
	if err == nil {
		notifyAuthCacheInvalidators()
	}
	return err
}

func validateRestoredSQLite(path, label string) error {
	file, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open restored %s: %w", label, err)
	}
	defer file.Close()
	header := make([]byte, 16)
	if _, err := io.ReadFull(file, header); err != nil {
		return fmt.Errorf("read restored %s header: %w", label, err)
	}
	if string(header) != "SQLite format 3\x00" {
		return fmt.Errorf("restored %s is not a valid SQLite database", label)
	}
	return nil
}

// restoreStagedBackup extracts and validates the entire archive inside the same
// volume under dataDir/generations/ before switching entries via atomic
// same-filesystem renames and current.json manifest checkpoints.
func restoreStagedBackup(dataDir string) error {
	if err := RecoverPendingGeneration(dataDir); err != nil {
		return fmt.Errorf("recover pending generation: %w", err)
	}
	backupZipPath := filepath.Join(dataDir, backupArchiveFileName)
	if _, err := os.Stat(backupZipPath); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("inspect staged backup: %w", err)
	}

	genRoot := filepath.Join(dataDir, generationsDirName)
	if err := os.MkdirAll(genRoot, 0o700); err != nil {
		return fmt.Errorf("create generations directory: %w", err)
	}
	stageDir := filepath.Join(genRoot, newGenerationID("gen"))
	if err := os.MkdirAll(stageDir, 0o755); err != nil {
		return fmt.Errorf("create restore staging directory: %w", err)
	}
	manifestCommitted := false
	defer func() {
		if !manifestCommitted {
			_ = os.RemoveAll(stageDir)
		}
	}()
	newEpoch, err := prepareStagedGeneration(backupZipPath, stageDir, dataDir, func(stageDir string) (uint64, error) {
		_, epoch, err := reconcileRestoreSecurityState(dataDir, stageDir)
		return epoch, err
	})
	if err != nil {
		return err
	}

	if _, err := os.Stat(filepath.Join(dataDir, "exports-v2")); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		release, err := historyexport.LockMaintenance(ctx, filepath.Join(dataDir, "exports-v2"))
		cancel()
		if err != nil {
			return fmt.Errorf("quiesce export worker before restore: %w", err)
		}
		defer release()
	} else if !os.IsNotExist(err) {
		return err
	}

	preRestorePath, err := writePreRestoreSnapshot(dataDir, backupZipPath)
	if err != nil {
		return err
	}
	if err := commitStagedGeneration(dataDir, stageDir, newEpoch, &manifestCommitted); err != nil {
		return err
	}
	logger.Infof("dbcore", "[restore] verified generation published (epoch=%d); previous data saved to %s", newEpoch, preRestorePath)
	return nil
}

func prepareStagedGeneration(backupZipPath, stageDir, publishDir string, reconcileSecurity func(string) (uint64, error)) (uint64, error) {
	if err := unzipToDir(backupZipPath, stageDir); err != nil {
		return 0, fmt.Errorf("extract backup into staging directory: %w", err)
	}
	if err := validateRestoredSQLite(filepath.Join(stageDir, "komari.db"), "komari.db"); err != nil {
		return 0, err
	}
	if err := prepareLiteCredentials(stageDir); err != nil {
		return 0, fmt.Errorf("prepare Lite credentials: %w", err)
	}
	if err := clearRestoredPluginApprovals(stageDir); err != nil {
		return 0, fmt.Errorf("clear restored plugin approvals: %w", err)
	}
	newEpoch, err := reconcileSecurity(stageDir)
	if err != nil {
		return 0, fmt.Errorf("reconcile security state across restore: %w", err)
	}
	metricsPath := filepath.Join(stageDir, "metrics.db")
	if _, err := os.Stat(metricsPath); err == nil {
		if err := validateRestoredSQLite(metricsPath, "metrics.db"); err != nil {
			return 0, err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		err := metric.ValidateTelemetryBackup(ctx, metricsPath, filepath.Join(stageDir, "telemetry"))
		cancel()
		if err != nil {
			return 0, fmt.Errorf("validate restored telemetry bundle: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return 0, fmt.Errorf("inspect restored metrics.db: %w", err)
	}
	_ = os.Remove(filepath.Join(stageDir, restorearchive.MarkupName))
	queueDir := filepath.Join(stageDir, "exports-v2")
	if _, err := os.Stat(queueDir); err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		err = historyexport.ValidateAndRebindBackup(ctx, queueDir, publishDir)
		cancel()
		if err != nil {
			return 0, fmt.Errorf("validate restored export queue: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return 0, err
	}
	if err := os.MkdirAll(filepath.Join(stageDir, "theme"), 0o755); err != nil {
		return 0, fmt.Errorf("prepare restored theme directory: %w", err)
	}

	return newEpoch, nil
}

func writePreRestoreSnapshot(dataDir, backupZipPath string) (string, error) {
	return writePreRestoreSnapshotFrom(dataDir, dataDir, backupZipPath, configuredSQLiteFilePath())
}

func writePreRestoreSnapshotFrom(dataDir, activeDir, backupZipPath, custom string) (string, error) {
	timestamp := time.Now().UTC().Format("20060102-150405")
	filename := fmt.Sprintf("pre-restore-%s-%d.zip", timestamp, time.Now().UnixNano())

	var preRestoreOverlays []map[string]string
	if isCustomConfiguredSQLitePath(activeDir, custom) {
		extSnapDir, err := snapshotExternalDatabaseForBackup(custom)
		if err != nil {
			return "", fmt.Errorf("snapshot configured database before restore: %w", err)
		}
		if extSnapDir != "" {
			defer os.RemoveAll(extSnapDir)
			preRestoreOverlays = append(preRestoreOverlays, map[string]string{"external-database": extSnapDir})
		}
	}

	primaryDir := filepath.Join(filepath.Dir(dataDir), "backup")
	primaryPath := filepath.Join(primaryDir, filename)
	if mkErr := os.MkdirAll(primaryDir, 0o700); mkErr == nil {
		if err := backupDataDirectory(activeDir, primaryPath, map[string]struct{}{backupZipPath: {}}, true, preRestoreOverlays...); err == nil {
			return primaryPath, nil
		} else {
			_ = os.Remove(primaryPath)
			// Fall back into the same volume when the parent mount is read-only.
			fallbackDir := filepath.Join(dataDir, fallbackPreRestoreDir)
			if fbMkErr := os.MkdirAll(fallbackDir, 0o700); fbMkErr != nil {
				return "", fmt.Errorf("preserve current data before restore: %w", err)
			}
			fallbackPath := filepath.Join(fallbackDir, filename)
			if fbErr := backupDataDirectory(activeDir, fallbackPath, map[string]struct{}{backupZipPath: {}}, true, preRestoreOverlays...); fbErr != nil {
				_ = os.Remove(fallbackPath)
				return "", fmt.Errorf("preserve current data before restore (primary: %v; fallback: %w)", err, fbErr)
			}
			return fallbackPath, nil
		}
	}

	fallbackDir := filepath.Join(dataDir, fallbackPreRestoreDir)
	if err := os.MkdirAll(fallbackDir, 0o700); err != nil {
		return "", fmt.Errorf("create pre-restore backup directory: %w", err)
	}
	fallbackPath := filepath.Join(fallbackDir, filename)
	if err := backupDataDirectory(activeDir, fallbackPath, map[string]struct{}{backupZipPath: {}}, true, preRestoreOverlays...); err != nil {
		_ = os.Remove(fallbackPath)
		return "", fmt.Errorf("preserve current data before restore: %w", err)
	}
	return fallbackPath, nil
}

// NormalizePortableMetricConfig binds restored history to the generation that
// holds the files, even when an older backup used absolute paths or a DSN.
func NormalizePortableMetricConfig(ctx context.Context, db *sql.DB) error {
	if exists, err := sqliteTableExists(db, "configs"); err != nil || !exists {
		return err
	}
	values := map[string]string{
		"metric_archive_directory": `"./data/telemetry"`,
		"metric_db_driver":         `"sqlite"`,
		"metric_db_dsn":            `"./data/metrics.db"`,
		"metric_migration_target":  `"sqlite|./data/metrics.db"`,
	}
	for key, value := range values {
		if _, err := db.ExecContext(ctx, `INSERT INTO configs (key, value) VALUES (?, ?)
			ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value); err != nil {
			return fmt.Errorf("normalize portable metric config %s: %w", key, err)
		}
	}
	return nil
}

func sqliteTableExists(db *sql.DB, name string) (bool, error) {
	var found string
	err := db.QueryRow(`SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?`, name).Scan(&found)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return found == name, nil
}

// Uploaded archives do not carry local authority to start plugin code. Keep
// recognizable state for the management UI, and leave all restored code disabled.
func clearRestoredPluginApprovals(stageDir string) error {
	statePath := filepath.Join(stageDir, "plugin", "state.json")
	data, err := os.ReadFile(statePath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var doc struct {
		Plugins map[string]map[string]any `json:"plugins"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		doc.Plugins = nil
	}
	for short, entry := range doc.Plugins {
		if entry == nil {
			continue
		}
		entry["enabled"] = false
		entry["approved_permissions_hash"] = ""
		delete(entry, "approved_package_digest")
		entry["last_error"] = "restored plugin requires a new approval"
		if strings.EqualFold(short, "komari-passkey") {
			entry["last_error"] = "legacy Passkey plugin is retired; configure native Passkey instead"
		}
	}
	updated, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(statePath, updated, 0o600)
}
