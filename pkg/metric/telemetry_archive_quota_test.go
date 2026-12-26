package metric

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestEnforceArchiveQuotaEvictsOldestAndAdvancesFloor(t *testing.T) {
	ctx := context.Background()
	_, engine := telemetryFixture(t, "")
	base := time.Now().UTC().Add(-72 * time.Hour).Truncate(time.Hour)

	for i := 0; i < 2; i++ {
		ts := base.Add(time.Duration(i*26) * time.Hour)
		if _, err := engine.Accept(ctx, telemetryBatch(fmt.Sprintf("quota-%d", i), ts, float64(i*2+1), float64(i*2+2)), ts); err != nil {
			t.Fatal(err)
		}
		summarizeAll(t, engine)
		if _, err := engine.SealDue(ctx, ts.Add(2*time.Hour)); err != nil {
			t.Fatal(err)
		}
		if ok, err := engine.ArchiveNext(ctx); !ok || err != nil {
			t.Fatalf("archive %d: ok=%v err=%v", i, ok, err)
		}
		if _, err := engine.DeleteArchivedChunk(ctx, ts.Add(3*time.Hour), 64); err != nil {
			t.Fatalf("delete archived %d: %v", i, err)
		}
	}

	sizeBefore, err := engine.ArchiveSize(ctx)
	if err != nil || sizeBefore <= 0 {
		t.Fatalf("ArchiveSize before=%d err=%v", sizeBefore, err)
	}
	evicted, err := engine.EnforceArchiveQuotaNext(ctx, time.Now().UTC(), sizeBefore-1)
	if err != nil || !evicted {
		t.Fatalf("EnforceArchiveQuotaNext evicted=%v err=%v", evicted, err)
	}
	sizeAfter, err := engine.ArchiveSize(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if sizeAfter >= sizeBefore {
		t.Fatalf("expected archive size to drop after quota eviction: before=%d after=%d", sizeBefore, sizeAfter)
	}
	var floor int64
	if err := engine.s.db.QueryRowContext(ctx, "SELECT COALESCE(MAX(value),0) FROM "+engine.table("progress")+" WHERE task='raw_history_floor'").Scan(&floor); err != nil {
		t.Fatal(err)
	}
	if floor <= 0 {
		t.Fatalf("expected raw_history_floor to advance after quota eviction, got %d", floor)
	}
}

func TestPruneOrphanArchivesRespectsAgeAndOwnership(t *testing.T) {
	ctx := context.Background()
	_, engine := telemetryFixture(t, "")
	now := time.Now().UTC()

	// Create one owned archived segment.
	if _, err := engine.Accept(ctx, telemetryBatch("owned", now, 1, 2), now); err != nil {
		t.Fatal(err)
	}
	summarizeAll(t, engine)
	if _, err := engine.SealDue(ctx, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if ok, err := engine.ArchiveNext(ctx); !ok || err != nil {
		t.Fatalf("archive: ok=%v err=%v", ok, err)
	}

	oldOrphan := filepath.Join(engine.cfg.ArchiveDirectory, "stale-orphan.jsonl.zst")
	freshOrphan := filepath.Join(engine.cfg.ArchiveDirectory, "fresh-orphan.jsonl.zst")
	for _, p := range []string{oldOrphan, freshOrphan} {
		if err := os.WriteFile(p, []byte("orphan"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	twoHoursAgo := now.Add(-2 * time.Hour)
	if err := os.Chtimes(oldOrphan, twoHoursAgo, twoHoursAgo); err != nil {
		t.Fatal(err)
	}

	removed, freed, err := engine.PruneOrphanArchives(ctx, now, time.Hour)
	if err != nil {
		t.Fatalf("PruneOrphanArchives: %v", err)
	}
	if removed != 1 || freed != int64(len("orphan")) {
		t.Fatalf("PruneOrphanArchives removed=%d freed=%d, want 1 and %d", removed, freed, len("orphan"))
	}
	if _, err := os.Stat(oldOrphan); !os.IsNotExist(err) {
		t.Fatalf("stale orphan should have been deleted: err=%v", err)
	}
	if _, err := os.Stat(freshOrphan); err != nil {
		t.Fatalf("fresh orphan must be preserved: err=%v", err)
	}
	if got := telemetryCount(t, engine, "segments"); got != 1 {
		t.Fatalf("owned segment count changed: %d", got)
	}
}

func TestArchiveAuditPreservesPendingPathOnTransientError(t *testing.T) {
	ctx := context.Background()
	_, engine := telemetryFixture(t, "")
	if err := os.WriteFile(filepath.Join(engine.cfg.ArchiveDirectory, "orphan-a.jsonl.zst"), []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Advance into disk phase.
	done, err := engine.AuditArchiveStep(ctx)
	if err != nil || done {
		t.Fatalf("advance to disk phase: done=%v err=%v", done, err)
	}
	// Consume the entry from the directory stream just like ReadDir(1) does
	// before a transient SQL failure in auditFileOwner records pendingPath.
	engine.archiveAudit.Lock()
	entries, readErr := engine.archiveAudit.dirs[len(engine.archiveAudit.dirs)-1].file.ReadDir(1)
	if readErr != nil || len(entries) != 1 || entries[0].Name() != "orphan-a.jsonl.zst" {
		engine.archiveAudit.Unlock()
		t.Fatalf("expected to consume orphan-a.jsonl.zst, got %v err=%v", entries, readErr)
	}
	engine.archiveAudit.pendingPath = "orphan-a.jsonl.zst"
	engine.archiveAudit.Unlock()

	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := engine.AuditArchiveStep(canceledCtx); err == nil {
		t.Fatal("expected canceled error")
	}
	engine.archiveAudit.Lock()
	stillPending := engine.archiveAudit.pendingPath
	stillDisk := engine.archiveAudit.disk
	engine.archiveAudit.Unlock()
	if !stillDisk || stillPending != "orphan-a.jsonl.zst" {
		t.Fatalf("transient error cleared disk audit cursor: disk=%v pending=%q", stillDisk, stillPending)
	}
	// Subsequent healthy step resolves pendingPath and finishes with 1 orphan issue.
	done, err = engine.AuditArchiveStep(ctx)
	if err != nil || !done {
		t.Fatalf("resume audit: done=%v err=%v", done, err)
	}
	status := engine.ArchiveAuditStatus()
	if status.Issues != 1 || len(status.Samples) != 1 || status.Samples[0].Kind != "orphan" {
		t.Fatalf("unexpected audit status after resume: %+v", status)
	}
}

func TestReclaimSpaceSingleConnWithTelemetryDoesNotDeadlock(t *testing.T) {
	dir := t.TempDir()
	dsn := filepath.Join(dir, "metrics-single-conn.db")
	archiveDir := filepath.Join(dir, "archive")

	store, err := Open(
		context.Background(),
		SQLite(dsn, WithRetiredLegacyStorage(), WithSQLiteProfile(SQLiteProfileDurable), WithMaxOpenConns(1)),
	)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })

	if err := store.EnableTelemetry(context.Background(), TelemetryConfig{
		ArchiveDirectory: archiveDir,
		RawWindow:        15 * time.Minute,
		SegmentDuration:  time.Hour,
		MaxHotBytes:      4 << 20,
		MaxArchiveBytes:  64 << 20,
	}); err != nil {
		t.Fatalf("EnableTelemetry: %v", err)
	}

	staleOrphan := filepath.Join(archiveDir, "stale-orphan-reclaim.jsonl.zst")
	if err := os.WriteFile(staleOrphan, []byte("orphan"), 0o600); err != nil {
		t.Fatal(err)
	}
	twoHoursAgo := time.Now().UTC().Add(-2 * time.Hour)
	if err := os.Chtimes(staleOrphan, twoHoursAgo, twoHoursAgo); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := store.ReclaimSpace(ctx); err != nil {
		t.Fatalf("ReclaimSpace deadlocked or failed on MaxOpenConns=1: %v", err)
	}
	if _, err := os.Stat(staleOrphan); !os.IsNotExist(err) {
		t.Fatalf("expected ReclaimSpace to prune stale orphan archive after releasing sole conn, stat err=%v", err)
	}
}
