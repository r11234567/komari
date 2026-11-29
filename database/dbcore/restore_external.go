package dbcore

import (
	"database/sql"
	"errors"
	"fmt"
	"github.com/komari-monitor/komari/cmd/flags"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func configuredSQLiteFilePath() string {
	raw := strings.TrimSpace(flags.DatabaseFile)
	if raw == "" || raw == ":memory:" || strings.HasPrefix(raw, "file::memory:") {
		return ""
	}
	raw = strings.TrimPrefix(raw, "file:")
	if idx := strings.IndexByte(raw, '?'); idx >= 0 {
		raw = raw[:idx]
	}
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == ":memory:" {
		return ""
	}
	return filepath.Clean(raw)
}

func isCustomConfiguredSQLitePath(dataDir, custom string) bool {
	if custom == "" {
		return false
	}
	defaultRel := filepath.Clean("./data/komari.db")
	defaultInData := filepath.Clean(filepath.Join(dataDir, "komari.db"))
	if custom == defaultInData {
		return false
	}
	if custom == defaultRel {
		absData, err1 := filepath.Abs(dataDir)
		absDefaultData, err2 := filepath.Abs("./data")
		if err1 == nil && err2 == nil && absData != absDefaultData {
			// A test passed an isolated dataDir without overriding the default
			// flags.DatabaseFile ("./data/komari.db").
			return false
		}
		return false
	}
	return true
}

func publishRestoredCustomDatabase(dataDir string) error {
	custom := configuredSQLiteFilePath()
	if !isCustomConfiguredSQLitePath(dataDir, custom) {
		return nil
	}
	restoredKomari := filepath.Join(dataDir, "komari.db")
	absRestored, err1 := filepath.Abs(restoredKomari)
	absCustom, err2 := filepath.Abs(custom)
	if err1 == nil && err2 == nil && absRestored == absCustom {
		return nil
	}
	return atomicCopySQLiteFile(restoredKomari, custom)
}

func atomicCopySQLiteFile(srcPath, dstPath string) error {
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()
	if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dstPath), ".komari-db-restore-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	removeTmp := true
	defer func() {
		_ = tmp.Close()
		if removeTmp {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := io.Copy(tmp, src); err != nil {
		return err
	}
	_ = tmp.Chmod(0o600)
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := checkpointRestoreDestination(dstPath); err != nil {
		return err
	}
	if err := os.Rename(tmpName, dstPath); err != nil {
		return err
	}
	removeTmp = false
	return syncDir(filepath.Dir(dstPath))
}

func checkpointRestoreDestination(path string) error {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return nil
	} else if err != nil {
		return err
	}
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		return err
	}
	var busy, logPages, flushed int
	checkpointErr := db.QueryRow("PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &logPages, &flushed)
	if err := errors.Join(checkpointErr, db.Close()); err != nil {
		return fmt.Errorf("checkpoint configured database before restore: %w", err)
	}
	if busy != 0 {
		return errors.New("configured database has an active SQLite writer")
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		if err := os.Remove(path + suffix); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return syncDir(filepath.Dir(path))
}
