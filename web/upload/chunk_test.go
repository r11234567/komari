package upload

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/komari-monitor/komari/cmd/flags"
	"github.com/komari-monitor/komari/internal/datadir"
)

func TestChunksRetryOwnershipAndOrderedMerge(t *testing.T) {
	s := NewStore(t.TempDir())
	first := bytes.Repeat([]byte("a"), int(ChunkSize))
	last := []byte("last")
	session, err := s.Init("owner", PurposePlugin, "plugin.zip", ChunkSize+int64(len(last)))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SaveChunk("other", session.ID, 0, bytes.NewReader(first)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross owner: %v", err)
	}
	if err := s.Cancel("other", session.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross cancel: %v", err)
	}
	if err := s.SaveChunk("owner", session.ID, 2, bytes.NewReader(last)); err == nil {
		t.Fatal("invalid index")
	}
	if err := s.SaveChunk("owner", session.ID, 1, bytes.NewReader(last[:1])); err == nil {
		t.Fatal("short chunk")
	}
	if err := s.SaveChunk("owner", session.ID, 1, bytes.NewReader(last)); err != nil {
		t.Fatal(err)
	}
	called := false
	finish := func(session Session) (Result, error) {
		called = true
		data, err := os.ReadFile(session.ArchivePath)
		if err != nil {
			return Result{}, err
		}
		if !bytes.Equal(data, append(first, last...)) {
			t.Fatal("merge content/order mismatch")
		}
		return Result{Message: "done"}, nil
	}
	if _, err := s.Finalize("owner", session.ID, finish); err == nil || called {
		t.Fatal("missing chunk finalized")
	}
	for range 2 {
		if err := s.SaveChunk("owner", session.ID, 0, bytes.NewReader(first)); err != nil {
			t.Fatal(err)
		}
	}
	result, err := s.Finalize("owner", session.ID, finish)
	if err != nil || result.Message != "done" || !called {
		t.Fatalf("finalize: %v", err)
	}
	if _, err := os.Stat(session.Directory); !os.IsNotExist(err) {
		t.Fatal("finalized archive retained")
	}
	if _, err := s.Finalize("owner", session.ID, finish); !errors.Is(err, ErrNotFound) {
		t.Fatal("duplicate finalize accepted")
	}
}

func TestUploadLimitsExpirationAndCancellation(t *testing.T) {
	s := NewStore(t.TempDir())
	now := time.Now()
	s.now = func() time.Time { return now }
	for _, size := range []int64{0, -1, 100<<20 + 1} {
		if _, err := s.Init("owner", PurposePlugin, "p.zip", size); err == nil {
			t.Fatalf("size %d accepted", size)
		}
	}
	if _, err := s.Init("owner", "unknown", "p.zip", 1); err == nil {
		t.Fatal("unknown purpose")
	}
	a, err := s.Init("owner", PurposeBackup, "b.zip", 256<<20)
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.Init("owner", PurposeBackup, "b.zip", 256<<20)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Init("other", PurposePlugin, "p.zip", 1); err == nil {
		t.Fatal("global quota exceeded")
	}
	if err := s.Cancel("owner", b.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Init("owner", PurposePlugin, "p.zip", 1); err != nil {
		t.Fatal("cancel did not free quota")
	}
	now = now.Add(Lifetime)
	s.Sweep()
	if err := s.SaveChunk("owner", a.ID, 0, bytes.NewReader(nil)); !errors.Is(err, ErrNotFound) {
		t.Fatal("expired upload accepted")
	}
	if _, err := os.Stat(a.Directory); !os.IsNotExist(err) {
		t.Fatal("expired files retained")
	}
	if err := s.Cancel("owner", "../outside"); !errors.Is(err, ErrNotFound) {
		t.Fatal("unsafe ID")
	}
}

func TestFinalizeSerializesCancelAndCleansUpFailures(t *testing.T) {
	s := NewStore(t.TempDir())
	item, err := s.Init("owner", PurposePlugin, "p.zip", 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SaveChunk("owner", item.ID, 0, bytes.NewReader([]byte("x"))); err != nil {
		t.Fatal(err)
	}
	started, release := make(chan struct{}), make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, _ = s.Finalize("owner", item.ID, func(session Session) (Result, error) {
			close(started)
			<-release
			if _, err := os.Stat(session.ArchivePath); err != nil {
				t.Error("cancel removed active archive")
			}
			return Result{}, io.ErrUnexpectedEOF
		})
	}()
	<-started
	wg.Add(1)
	go func() { defer wg.Done(); _ = s.Cancel("owner", item.ID) }()
	close(release)
	wg.Wait()
	if _, err := os.Stat(item.Directory); !os.IsNotExist(err) {
		t.Fatal("failed finalizer leaked files")
	}
}

func TestRestartOnlyRemovesOwnedOrphanDirectories(t *testing.T) {
	root := t.TempDir()
	old := filepath.Join(root, "upload-old")
	if err := os.Mkdir(old, 0700); err != nil {
		t.Fatal(err)
	}
	keep := filepath.Join(root, "keep.txt")
	if err := os.WriteFile(keep, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	s := NewStore(root)
	if _, err := s.Init("owner", PurposePlugin, "p.zip", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatal("orphan retained")
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatal("unrelated file removed")
	}
}

func TestStoreDefaultRootResolvesViaDatadirAtRuntime(t *testing.T) {
	firstRoot := t.TempDir()
	t.Chdir(firstRoot)

	s := NewStore("")
	session, err := s.Init("owner", PurposePlugin, "p.zip", 1)
	if err != nil {
		t.Fatal(err)
	}
	wantDir := filepath.Join("data", ".uploading", session.ID)
	if filepath.Clean(session.Directory) != filepath.Clean(wantDir) {
		t.Fatalf("session dir = %q, want %q", session.Directory, wantDir)
	}
	if err := s.SaveChunk("owner", session.ID, 0, bytes.NewReader([]byte("x"))); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(firstRoot, "data", ".uploading", session.ID, "0.part")); err != nil {
		t.Fatalf("chunk not stored under first cwd data dir: %v", err)
	}
	res, err := s.Finalize("owner", session.ID, func(sess Session) (Result, error) {
		if _, err := os.Stat(sess.ArchivePath); err != nil {
			return Result{}, err
		}
		return Result{Message: "ok"}, nil
	})
	if err != nil || res.Message != "ok" {
		t.Fatalf("finalize first root: res=%+v err=%v", res, err)
	}

	// Changing cwd triggers a fresh runtime root resolution via datadir.Resolve.
	secondRoot := t.TempDir()
	t.Chdir(secondRoot)
	session2, err := s.Init("owner", PurposePlugin, "p.zip", 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SaveChunk("owner", session2.ID, 0, bytes.NewReader([]byte("y"))); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(secondRoot, "data", ".uploading", session2.ID, "0.part")); err != nil {
		t.Fatalf("chunk not stored under second cwd data dir: %v", err)
	}
	if _, err := os.Stat(filepath.Join(secondRoot, "data", ".uploading", session2.ID)); err != nil {
		t.Fatalf("session dir missing under second cwd: %v", err)
	}
	if err := s.Cancel("owner", session2.ID); err != nil {
		t.Fatal(err)
	}
}

func TestStoreDefaultRootFollowsCustomDatabaseDirAndReadOnlyCWD(t *testing.T) {
	origDBType, origDBFile, origDataDir := flags.DatabaseType, flags.DatabaseFile, flags.DataDir
	origPinned := datadir.SwapPinned(nil)
	t.Cleanup(func() {
		flags.DatabaseType, flags.DatabaseFile, flags.DataDir = origDBType, origDBFile, origDataDir
		datadir.SwapPinned(origPinned)
	})

	customDir := filepath.Join(t.TempDir(), "custom-data")
	flags.DatabaseType = flags.DatabaseTypeSQLite
	flags.DataDir = ""
	flags.DatabaseFile = filepath.Join(customDir, "komari.db")

	// Scenario A: read-only CWD (0555) with -d pointing to customDir/komari.db and pinned layout.
	readonlyCwd := t.TempDir()
	if err := os.Chmod(readonlyCwd, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(readonlyCwd, 0o755) })
	t.Chdir(readonlyCwd)

	layout, err := datadir.Open(flags.EffectiveDataDir())
	if err != nil {
		t.Fatal(err)
	}
	layout.Custom = true
	datadir.Pin(layout)

	s := NewStore("")
	sessionA, err := s.Init("owner", PurposePlugin, "p.zip", 1)
	if err != nil {
		t.Fatalf("Init under read-only CWD failed: %v", err)
	}
	wantDirA := filepath.Join(customDir, ".uploading", sessionA.ID)
	if filepath.Clean(sessionA.Directory) != filepath.Clean(wantDirA) {
		t.Fatalf("sessionA dir = %q, want %q", sessionA.Directory, wantDirA)
	}
	if err := s.SaveChunk("owner", sessionA.ID, 0, bytes.NewReader([]byte("a"))); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(customDir, ".uploading", sessionA.ID, "0.part")); err != nil {
		t.Fatalf("chunk missing in customDir/.uploading: %v", err)
	}
	if _, err := os.Stat(filepath.Join(readonlyCwd, "data")); !os.IsNotExist(err) {
		t.Fatalf("unexpected data dir leaked into readonlyCwd: err=%v", err)
	}
	if _, err := s.Finalize("owner", sessionA.ID, func(sess Session) (Result, error) {
		return Result{Message: "ok"}, nil
	}); err != nil {
		t.Fatal(err)
	}

	// Scenario B: separate writable CWD with -d customDir/komari.db must NOT leak to CWD/data/.uploading.
	writableCwd := t.TempDir()
	t.Chdir(writableCwd)
	sessionB, err := s.Init("owner", PurposePlugin, "p.zip", 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(customDir, ".uploading", sessionB.ID)); err != nil {
		t.Fatalf("sessionB missing in customDir/.uploading: %v", err)
	}
	if _, err := os.Stat(filepath.Join(writableCwd, "data")); !os.IsNotExist(err) {
		t.Fatalf("unexpected data dir leaked into writableCwd: err=%v", err)
	}
	if err := s.Cancel("owner", sessionB.ID); err != nil {
		t.Fatal(err)
	}

	// Also verify unpinned fallback when only flags.DatabaseFile is configured.
	datadir.SwapPinned(nil)
	sUnpinned := NewStore("")
	sessionC, err := sUnpinned.Init("owner", PurposePlugin, "p.zip", 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(customDir, ".uploading", sessionC.ID)); err != nil {
		t.Fatalf("unpinned sessionC missing in customDir/.uploading: %v", err)
	}
	if _, err := os.Stat(filepath.Join(writableCwd, "data")); !os.IsNotExist(err) {
		t.Fatalf("unpinned fallback leaked data dir into writableCwd: err=%v", err)
	}
	if err := sUnpinned.Cancel("owner", sessionC.ID); err != nil {
		t.Fatal(err)
	}
}

func TestFinalizeReleasesGlobalLockPreservesChunksOnTransientErrorAndSkipsSweep(t *testing.T) {
	s := NewStore(t.TempDir())
	now := time.Now()
	s.now = func() time.Time { return now }

	item, err := s.Init("owner-1", PurposePlugin, "retry.zip", 4)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SaveChunk("owner-1", item.ID, 0, bytes.NewReader([]byte("test"))); err != nil {
		t.Fatal(err)
	}

	entered, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := s.Finalize("owner-1", item.ID, func(session Session) (Result, error) {
			close(entered)
			<-release
			return Result{}, errors.New("transient install error")
		})
		done <- err
	}()
	<-entered

	// Another admin must be able to Init + SaveChunk concurrently while Finalize runs.
	other, err := s.Init("owner-2", PurposePlugin, "other.zip", 2)
	if err != nil {
		t.Fatalf("concurrent Init blocked during Finalize: %v", err)
	}
	if err := s.SaveChunk("owner-2", other.ID, 0, bytes.NewReader([]byte("ok"))); err != nil {
		t.Fatalf("concurrent SaveChunk blocked during Finalize: %v", err)
	}

	// Sweep must NOT delete the finalizing session even after Lifetime elapses.
	now = now.Add(Lifetime + time.Second)
	s.Sweep()
	if _, err := os.Stat(item.Directory); err != nil {
		t.Fatalf("Sweep removed finalizing session: %v", err)
	}

	close(release)
	if err := <-done; err == nil {
		t.Fatal("expected transient finish error")
	}
	// Chunks must be preserved after transient finish failure without Cancel.
	if _, err := os.Stat(filepath.Join(item.Directory, "0.part")); err != nil {
		t.Fatalf("chunks were deleted after transient Finalize failure: %v", err)
	}
	// Extend clock back within session lifetime and verify retry succeeds.
	now = time.Now()
	s.mu.Lock()
	cur := s.sessions[item.ID]
	cur.expires = now.Add(Lifetime)
	s.sessions[item.ID] = cur
	s.mu.Unlock()
	if _, err := s.Finalize("owner-1", item.ID, func(session Session) (Result, error) {
		return Result{Message: "retried"}, nil
	}); err != nil {
		t.Fatalf("retry Finalize failed: %v", err)
	}
}

func TestFinalizePanicResetsFinalizingAndAllowsRetryOrCancel(t *testing.T) {
	s := NewStore(t.TempDir())
	item, err := s.Init("owner-1", PurposePlugin, "panic.zip", 4)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SaveChunk("owner-1", item.ID, 0, bytes.NewReader([]byte("test"))); err != nil {
		t.Fatal(err)
	}

	var recovered any
	func() {
		defer func() { recovered = recover() }()
		_, _ = s.Finalize("owner-1", item.ID, func(session Session) (Result, error) {
			panic("boom")
		})
	}()
	if recovered != "boom" {
		t.Fatalf("expected panic to propagate, got %v", recovered)
	}
	if _, err := os.Stat(filepath.Join(item.Directory, "archive.zip")); !os.IsNotExist(err) {
		t.Fatalf("merged archive should be removed after panic, err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(item.Directory, "0.part")); err != nil {
		t.Fatalf("chunks should be preserved after panic: %v", err)
	}
	if _, err := s.Finalize("owner-1", item.ID, func(session Session) (Result, error) {
		return Result{Message: "ok"}, nil
	}); err != nil {
		t.Fatalf("retry after panic failed: %v", err)
	}

	item2, err := s.Init("owner-1", PurposePlugin, "panic-cancel.zip", 4)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SaveChunk("owner-1", item2.ID, 0, bytes.NewReader([]byte("test"))); err != nil {
		t.Fatal(err)
	}
	func() {
		defer func() { _ = recover() }()
		_, _ = s.Finalize("owner-1", item2.ID, func(session Session) (Result, error) {
			if err := s.Cancel("owner-1", item2.ID); !errors.Is(err, ErrUploadFinalizing) {
				t.Fatalf("expected ErrUploadFinalizing on Cancel during Finalize, got %v", err)
			}
			panic("boom-cancel")
		})
	}()
	if _, err := os.Stat(item2.Directory); !os.IsNotExist(err) {
		t.Fatalf("session directory should be removed after cancel+panic, err=%v", err)
	}
}
