package datadir

import (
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

// TightenSQLitePermissions restricts a SQLite database directory inside the
// application data root to 0700 and the database, WAL, and SHM regular files
// to 0600 on non-Windows platforms.
func TightenSQLitePermissions(dsnOrPath string) {
	if runtime.GOOS == "windows" {
		return
	}
	dbPath := resolveSQLiteFilePath(dsnOrPath)
	if dbPath == "" {
		return
	}
	absPath, err := filepath.Abs(dbPath)
	if err != nil {
		return
	}
	// Only restrict the parent directory when it resides inside datadir.Root
	// so custom external paths never tighten shared system directories (e.g. /tmp).
	if rootAbs, err := filepath.Abs(Root); err == nil {
		if rel, err := filepath.Rel(rootAbs, absPath); err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			if root, err := os.OpenRoot(rootAbs); err == nil {
				relDir := filepath.Dir(rel)
				if relDir != "" {
					if d, err := root.Open(relDir); err == nil {
						if err := d.Chmod(0o700); err != nil {
							logger.Warnf("dbcore", "Failed to restrict database directory permissions on %s: %v", filepath.Join(rootAbs, relDir), err)
						}
						_ = d.Close()
					}
				}
				_ = root.Close()
			}
		}
	}

	dir := filepath.Dir(absPath)
	base := filepath.Base(absPath)
	if base == "" || base == "." || base == string(filepath.Separator) {
		return
	}
	dirRoot, err := os.OpenRoot(dir)
	if err != nil {
		return
	}
	defer dirRoot.Close()
	for _, name := range []string{base, base + "-wal", base + "-shm"} {
		info, err := dirRoot.Lstat(name)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		f, err := dirRoot.Open(name)
		if err != nil {
			continue
		}
		if err := f.Chmod(0o600); err != nil {
			logger.Warnf("dbcore", "Failed to restrict database file permissions on %s: %v", filepath.Join(dir, name), err)
		}
		_ = f.Close()
	}
}
