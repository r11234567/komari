package cmd

import (
	"path/filepath"
	"testing"

	"github.com/komari-monitor/komari/cmd/flags"
)

func TestResolveExportWorkerQueueDir(t *testing.T) {
	origDBType, origDBFile, origDataDir := flags.DatabaseType, flags.DatabaseFile, flags.DataDir
	t.Cleanup(func() {
		flags.DatabaseType, flags.DatabaseFile, flags.DataDir = origDBType, origDBFile, origDataDir
	})
	flags.DatabaseType = flags.DatabaseTypeSQLite
	t.Setenv("KOMARI_DATA_DIR", "")

	// Default mode keeps ./data/exports-v2.
	flags.DatabaseFile = "./data/komari.db"
	flags.DataDir = ""
	if got := resolveExportWorkerQueueDir("./data/exports-v2", false); got != "./data/exports-v2" {
		t.Fatalf("default queue = %q, want ./data/exports-v2", got)
	}

	// Custom -d with unset --queue derives <custom>/exports-v2.
	customDir := filepath.Join(t.TempDir(), "custom-d")
	flags.DatabaseFile = filepath.Join(customDir, "komari.db")
	if got := resolveExportWorkerQueueDir("./data/exports-v2", false); got != filepath.Join(customDir, "exports-v2") {
		t.Fatalf("custom -d queue = %q, want %q", got, filepath.Join(customDir, "exports-v2"))
	}

	// Custom --data-dir with unset --queue derives <data-dir>/exports-v2.
	explicitDir := filepath.Join(t.TempDir(), "custom-data")
	flags.DatabaseFile = "./data/komari.db"
	flags.DataDir = explicitDir
	if got := resolveExportWorkerQueueDir("./data/exports-v2", false); got != filepath.Join(explicitDir, "exports-v2") {
		t.Fatalf("custom --data-dir queue = %q, want %q", got, filepath.Join(explicitDir, "exports-v2"))
	}

	// Explicit --queue always wins.
	overrideQueue := filepath.Join(t.TempDir(), "explicit-queue")
	if got := resolveExportWorkerQueueDir(overrideQueue, true); got != overrideQueue {
		t.Fatalf("explicit --queue = %q, want %q", got, overrideQueue)
	}
}

func TestResolveLegacyImportTargetPath(t *testing.T) {
	customDir := filepath.Join(t.TempDir(), "custom-data")
	got, err := resolveLegacyImportTargetPath(customDir, "./data/komari.db")
	if err != nil {
		t.Fatalf("resolveLegacyImportTargetPath failed: %v", err)
	}
	want, err := filepath.Abs(filepath.Join(customDir, "komari.db"))
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("targetPath = %q, want %q", got, want)
	}
}
