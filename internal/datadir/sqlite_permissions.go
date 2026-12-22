package datadir

import (
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	logger "github.com/komari-monitor/komari/utils/log"
)

func resolveSQLiteFilePath(dsnOrPath string) string {
	trimmed := strings.TrimSpace(dsnOrPath)
	if trimmed == "" || trimmed == ":memory:" {
		return ""
	}
	if strings.HasPrefix(trimmed, "file:") {
		rest := strings.TrimPrefix(trimmed, "file:")
		rawPath, rawQuery, hasQuery := strings.Cut(rest, "?")
		if hasQuery {
			if values, err := url.ParseQuery(rawQuery); err == nil && values.Get("mode") == "memory" {
				return ""
			}
		}
		if unescaped, err := url.PathUnescape(rawPath); err == nil {
			rawPath = unescaped
		}
		rawPath = strings.TrimSpace(rawPath)
		if rawPath == "" || rawPath == ":memory:" {
			return ""
		}
		return rawPath
	}
	return trimmed
}

// TightenSQLitePermissions restricts a SQLite database directory to 0700 and
// the database, WAL, and SHM files to 0600 on non-Windows platforms.
func TightenSQLitePermissions(dsnOrPath string) {
	if runtime.GOOS == "windows" {
		return
	}
	dbPath := resolveSQLiteFilePath(dsnOrPath)
	if dbPath == "" {
		return
	}
	dir := filepath.Dir(dbPath)
	if dir != "" && dir != "." {
		if err := os.Chmod(dir, 0o700); err != nil && !errors.Is(err, os.ErrNotExist) {
			logger.Warnf("dbcore", "Failed to restrict database directory permissions on %s: %v", dir, err)
		}
	}
	for _, candidate := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
		if err := os.Chmod(candidate, 0o600); err != nil && !errors.Is(err, os.ErrNotExist) {
			logger.Warnf("dbcore", "Failed to restrict database file permissions on %s: %v", candidate, err)
		}
	}
}
