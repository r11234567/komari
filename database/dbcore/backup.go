package dbcore

import (
	"archive/zip"
	"context"
	"errors"
	"fmt"
	"github.com/komari-monitor/komari/internal/datadir"
	"github.com/komari-monitor/komari/internal/restorearchive"
	"github.com/komari-monitor/komari/pkg/historyexport"
	logger "github.com/komari-monitor/komari/utils/log"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// zipDirectoryExcluding 将 srcDir 打包为 dstZip，exclude 是绝对路径集合需要排除
func zipDirectoryExcluding(srcDir, dstZip string, exclude map[string]struct{}, overlays ...map[string]string) error {
	// 规范化排除路径为绝对路径
	normExclude := make(map[string]struct{}, len(exclude))
	for p := range exclude {
		abs, _ := filepath.Abs(p)
		normExclude[abs] = struct{}{}
	}

	absZip, err := filepath.Abs(dstZip)
	if err != nil {
		return err
	}
	// Keep sensitive backup contents private even in existing backup directories
	// with wider permissions. Publish the complete archive by replacing the entry.
	out, err := os.CreateTemp(filepath.Dir(absZip), ".komari-backup-*.zip")
	if err != nil {
		return err
	}
	defer os.Remove(out.Name())
	defer out.Close()
	normExclude[absZip] = struct{}{}
	normExclude[out.Name()] = struct{}{}

	zw := zip.NewWriter(out)
	marker, err := zw.Create(restorearchive.MarkupName)
	if err != nil {
		return err
	}
	if _, err := io.WriteString(marker, "full"); err != nil {
		return err
	}

	addFile := func(path string, info os.FileInfo, zipName string) error {
		if info.IsDir() {
			_, err := zw.Create(zipName + "/")
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("unsupported backup file: %s", path)
		}
		// 普通文件
		fh, err := os.Open(path)
		if err != nil {
			return err
		}
		method := uint16(zip.Deflate)
		if strings.HasSuffix(zipName, ".jsonl.zst") {
			method = zip.Store
		}
		w, err := zw.CreateHeader(&zip.FileHeader{Name: zipName, Method: method, Modified: info.ModTime()})
		if err != nil {
			fh.Close()
			return err
		}
		if _, err := io.Copy(w, fh); err != nil {
			fh.Close()
			return err
		}
		fh.Close()
		return nil
	}
	overlay := map[string]string{}
	for _, entries := range overlays {
		for name, source := range entries {
			overlay[name] = source
		}
	}
	absSrc, err := filepath.Abs(srcDir)
	if err != nil {
		return err
	}
	walkErr := filepath.Walk(absSrc, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(absSrc, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		_, excluded := normExclude[path]
		excluded = excluded || rel == restorearchive.MarkupName
		_, replaced := overlay[rel]
		if excluded || replaced {
			if info.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		return addFile(path, info, filepath.ToSlash(rel))
	})
	if walkErr != nil {
		return walkErr
	}
	for name, source := range overlay {
		if !filepath.IsLocal(name) {
			return fmt.Errorf("invalid backup overlay: %s", name)
		}
		if err = filepath.Walk(source, func(path string, info os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(source, path)
			if err != nil {
				return err
			}
			return addFile(path, info, filepath.ToSlash(filepath.Join(name, rel)))
		}); err != nil {
			return err
		}
	}
	if err := zw.Close(); err != nil {
		return err
	}
	if err := out.Sync(); err != nil {
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	if err := datadir.Rename(out.Name(), absZip); err != nil {
		return err
	}
	return syncDir(filepath.Dir(absZip))
}

// Automatic upgrade/pre-restore packages use the same portable queue snapshot
// as explicit full backups. The panel is stopped here; an old standalone
// worker may still be alive, so its mutations must be excluded as well.
func backupDataDirectory(dataDir, destination string, exclude map[string]struct{}, exportLocked bool, extraOverlays ...map[string]string) error {
	exclude = mergeReservedDataExcludes(dataDir, exclude)
	queueDir := filepath.Join(dataDir, "exports-v2")
	if _, err := os.Stat(filepath.Join(queueDir, "queue.db")); os.IsNotExist(err) {
		return zipDirectoryExcluding(dataDir, destination, exclude, extraOverlays...)
	} else if err != nil {
		return err
	}
	q, err := historyexport.Open(queueDir)
	if err != nil {
		return err
	}
	defer q.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	if !exportLocked {
		lockCtx, lockCancel := context.WithTimeout(ctx, 30*time.Second)
		release, err := historyexport.LockMaintenance(lockCtx, queueDir)
		lockCancel()
		if err != nil {
			return err
		}
		defer release()
	}
	tempParent := filepath.Dir(destination)
	temp, err := os.MkdirTemp(tempParent, ".komari-export-backup-*")
	if err != nil {
		temp, err = os.MkdirTemp("", ".komari-export-backup-*")
		if err != nil {
			return err
		}
	}
	defer os.RemoveAll(temp)
	snapshot := filepath.Join(temp, "exports-v2")
	if err = q.BackupLocked(ctx, snapshot); err != nil {
		return err
	}
	overlays := append([]map[string]string{{"exports-v2": snapshot}}, extraOverlays...)
	return zipDirectoryExcluding(dataDir, destination, exclude, overlays...)
}

const upgradeBackupName = "upgrade-20060102-150405.zip"

// Rotate only after the new rollback package has been written and synced.
func rotateUpgradeBackup(dataDir, backupDir string, now time.Time) (string, error) {
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		return "", err
	}
	// Preserve an existing archive if two version changes use the same second.
	now = now.UTC()
	var path string
	for {
		path = filepath.Join(backupDir, now.Format(upgradeBackupName))
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			break
		} else if err != nil {
			return "", err
		}
		now = now.Add(time.Second)
	}
	if err := backupDataDirectory(dataDir, path, map[string]struct{}{backupDir: {}}, false); err != nil {
		return "", err
	}
	if err := pruneUpgradeBackups(backupDir, filepath.Base(path)); err != nil {
		logger.Warnf("dbcore", "[upgrade-backup] failed to remove superseded archives: %v", err)
	}
	return path, nil
}

func pruneUpgradeBackups(dir, keep string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if name == keep || !entry.Type().IsRegular() || len(name) != len(upgradeBackupName) {
			continue
		}
		if _, parseErr := time.Parse(upgradeBackupName, name); parseErr != nil {
			continue
		}
		if removeErr := os.Remove(filepath.Join(dir, name)); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			err = errors.Join(err, removeErr)
		}
	}
	return err
}

func snapshotExternalDatabaseForBackup(customPath string) (string, error) {
	info, err := os.Stat(customPath)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", fmt.Errorf("inspect configured database %s: %w", customPath, err)
	}
	if !info.Mode().IsRegular() {
		return "", nil
	}
	snapDir, err := os.MkdirTemp("", ".komari-extdb-snap-*")
	if err != nil {
		return "", err
	}
	ok := false
	defer func() {
		if !ok {
			_ = os.RemoveAll(snapDir)
		}
	}()
	base := filepath.Base(customPath)
	for _, suffix := range []string{"", "-wal", "-shm"} {
		srcPath := customPath + suffix
		src, err := os.Open(srcPath)
		if err != nil {
			if suffix != "" && os.IsNotExist(err) {
				continue
			}
			return "", err
		}
		dst, err := os.OpenFile(filepath.Join(snapDir, base+suffix), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			_ = src.Close()
			return "", err
		}
		_, copyErr := io.Copy(dst, src)
		closeErr := errors.Join(src.Close(), dst.Close())
		if copyErr != nil || closeErr != nil {
			return "", errors.Join(copyErr, closeErr)
		}
	}
	ok = true
	return snapDir, nil
}
