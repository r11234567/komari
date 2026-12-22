package dbcore

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestTightenSQLitePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file permissions are not enforced on Windows")
	}

	dir := filepath.Join(t.TempDir(), "data")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(dir, "komari.db")
	for _, path := range []string{dbPath, dbPath + "-wal"} {
		if err := os.WriteFile(path, []byte("test"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	tightenSQLitePermissions(dbPath)

	dirInfo, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := dirInfo.Mode().Perm(); got != 0o700 {
		t.Fatalf("dir mode = %o, want 700", got)
	}
	for _, path := range []string{dbPath, dbPath + "-wal"} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != 0o600 {
			t.Fatalf("%s mode = %o, want 600", path, got)
		}
	}

	// Non-filesystem DSNs should be ignored safely.
	tightenSQLitePermissions("")
	tightenSQLitePermissions(":memory:")
	tightenSQLitePermissions("file:memdb1?mode=memory")
}
