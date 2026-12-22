package datadir

import (
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestTightenSQLitePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file permissions are not enforced on Windows")
	}

	// Plain filesystem path outside Root: files tightened to 0600, parent dir left unchanged.
	dir1 := filepath.Join(t.TempDir(), "plain")
	if err := os.MkdirAll(dir1, 0o755); err != nil {
		t.Fatal(err)
	}
	db1 := filepath.Join(dir1, "komari.db")
	for _, path := range []string{db1, db1 + "-wal", db1 + "-shm"} {
		if err := os.WriteFile(path, []byte("test"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	TightenSQLitePermissions(db1)
	assertMode(t, dir1, 0o755)
	for _, path := range []string{db1, db1 + "-wal", db1 + "-shm"} {
		assertMode(t, path, 0o600)
	}

	// file: URI DSN inside datadir.Root: both directory (0700) and files (0600) tightened.
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	tmpRoot := t.TempDir()
	if err := os.Chdir(tmpRoot); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })
	dir2 := filepath.Join(tmpRoot, "data")
	if err := os.MkdirAll(dir2, 0o755); err != nil {
		t.Fatal(err)
	}
	db2 := filepath.Join(dir2, "metrics.db")
	for _, path := range []string{db2, db2 + "-wal", db2 + "-shm"} {
		if err := os.WriteFile(path, []byte("test"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	dsn := "file:" + (&url.URL{Path: filepath.ToSlash(db2)}).EscapedPath() + "?mode=rwc&_txlock=immediate"
	TightenSQLitePermissions(dsn)
	assertMode(t, dir2, 0o700)
	for _, path := range []string{db2, db2 + "-wal", db2 + "-shm"} {
		assertMode(t, path, 0o600)
	}

	// Non-filesystem DSNs should be ignored safely.
	TightenSQLitePermissions("")
	TightenSQLitePermissions(":memory:")
	TightenSQLitePermissions("file:memdb1?mode=memory")
}

func assertMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Fatalf("%s mode = %o, want %o", path, got, want)
	}
}
