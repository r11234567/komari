package dbcore

import (
	"archive/zip"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRotateUpgradeBackup(t *testing.T) {
	dataDir, backupDir := t.TempDir(), t.TempDir()
	now := time.Date(2026, 12, 2, 10, 11, 12, 0, time.UTC)
	oldNames := []string{"upgrade-20261129-101112.zip", now.Format(upgradeBackupName)}
	otherNames := []string{"pre-autovacuum-20261130.zip", "pre-restore-20261130-101112.zip", "upgrade-manual.zip"}
	for _, name := range append(oldNames, otherNames...) {
		if err := os.WriteFile(filepath.Join(backupDir, name), []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	otherDir := filepath.Join(backupDir, "upgrade-20261130-101112.zip")
	if err := os.Mkdir(otherDir, 0o700); err != nil {
		t.Fatal(err)
	}

	if _, err := rotateUpgradeBackup(filepath.Join(dataDir, "missing"), backupDir, now); err == nil {
		t.Fatal("backup of missing data unexpectedly succeeded")
	}
	for _, name := range oldNames {
		data, err := os.ReadFile(filepath.Join(backupDir, name))
		if err != nil || string(data) != name {
			t.Fatalf("failed backup changed %q: %q, %v", name, data, err)
		}
	}

	if err := os.WriteFile(filepath.Join(dataDir, "komari.db"), []byte("data before upgrade"), 0o600); err != nil {
		t.Fatal(err)
	}
	kept, err := rotateUpgradeBackup(dataDir, backupDir, now)
	if err != nil {
		t.Fatal(err)
	}
	z, err := zip.OpenReader(kept)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	f, err := z.Open("komari.db")
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(f)
	f.Close()
	if err != nil || string(data) != "data before upgrade" {
		t.Fatalf("retained archive contents: %q, %v", data, err)
	}
	for _, name := range oldNames {
		if _, err := os.Lstat(filepath.Join(backupDir, name)); !os.IsNotExist(err) {
			t.Fatalf("superseded archive %q still present: %v", name, err)
		}
	}
	for _, name := range otherNames {
		if _, err := os.Stat(filepath.Join(backupDir, name)); err != nil {
			t.Fatalf("unrelated archive %q changed: %v", name, err)
		}
	}
	if info, err := os.Stat(otherDir); err != nil || !info.IsDir() {
		t.Fatalf("directory changed: %v", err)
	}
}
