package metric

import (
	"context"
	"os"
	"testing"
	"time"
)

func TestArchiveAuditReportsWithoutChangingData(t *testing.T) {
	ctx := context.Background()
	_, engine := telemetryFixture(t, "")
	now := time.Now().UTC()
	if _, err := engine.Accept(ctx, telemetryBatch("audit", now, 1, 2), now); err != nil {
		t.Fatal(err)
	}
	summarizeAll(t, engine)
	if _, err := engine.SealDue(ctx, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if ok, err := engine.ArchiveNext(ctx); !ok || err != nil {
		t.Fatalf("archive: %v, %v", ok, err)
	}
	var id string
	if err := engine.s.db.QueryRowContext(ctx, "SELECT id FROM "+engine.table("segments")).Scan(&id); err != nil {
		t.Fatal(err)
	}
	seg, err := engine.segment(ctx, engine.s.db, id)
	if err != nil {
		t.Fatal(err)
	}

	check := func(kinds ...string) {
		t.Helper()
		for i := 0; i < 30; i++ {
			done, err := engine.AuditArchiveStep(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if !done {
				continue
			}
			status := engine.ArchiveAuditStatus()
			if status.Running || status.CheckedAt == nil || status.Issues != len(kinds) {
				t.Fatalf("status %+v, want %v", status, kinds)
			}
			for i, kind := range kinds {
				if status.Samples[i].Kind != kind {
					t.Fatalf("got %+v, want %s", status.Samples[i], kind)
				}
			}
			return
		}
		t.Fatal("audit did not finish")
	}
	check()
	path := engine.segmentPath(seg)
	f, err := engine.root.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Change a byte in the compressed frame but leave the size and index intact.
	if _, err = f.WriteAt([]byte{0}, seg.ArchiveOffset); err != nil {
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	check("corrupt")

	if err = engine.root.Rename(path, "orphan.jsonl.zst"); err != nil {
		t.Fatal(err)
	}
	check("missing", "orphan")
	if _, err := engine.root.Stat("orphan.jsonl.zst"); err != nil {
		t.Fatal(err)
	}
	if got := telemetryCount(t, engine, "segments"); got != 1 {
		t.Fatal(got)
	}
	// An inaccessible archive root must not turn a previous warning into a
	// successful empty scan.
	if err := engine.root.Close(); err != nil {
		t.Fatal(err)
	}
	if done, err := engine.AuditArchiveStep(ctx); done || err == nil {
		t.Fatalf("inaccessible root: done=%v err=%v", done, err)
	}
	if status := engine.ArchiveAuditStatus(); !status.Failed || status.Running || status.Issues != 2 {
		t.Fatalf("failed check should preserve the last results: %+v", status)
	}
}
