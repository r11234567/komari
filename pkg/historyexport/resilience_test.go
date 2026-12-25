package historyexport

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestEscapeCSVFormula(t *testing.T) {
	cases := map[string]string{
		"=1+1":    "'=1+1",
		"+cmd":    "'+cmd",
		"-2+3":    "'-2+3",
		"@SUM(A)": "'@SUM(A)",
		"\ttab":   "'\ttab",
		"\rcr":    "'\rcr",
		"node-1":  "node-1",
		"":        "",
	}
	for in, want := range cases {
		if got := escapeCSVFormula(in); got != want {
			t.Errorf("escapeCSVFormula(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestInProcessIOBudgetUsesTrackedBytes(t *testing.T) {
	b := &ioBudget{rate: 1 << 20, inProcess: true}
	if err := b.wait(context.Background()); err != nil {
		t.Fatalf("initial wait failed: %v", err)
	}
	b.add(64)
	if err := b.wait(context.Background()); err != nil {
		t.Fatalf("small tracked wait failed: %v", err)
	}
	if got := b.tracked.Load(); got != 64 {
		t.Fatalf("tracked=%d, want 64", got)
	}
}

func TestQueueRecoverIsolatesCorruptRecordAndOpenOutput(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "exports")
	q, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()

	// Insert one corrupt running row and one valid running row.
	corruptID := "deadbeef0000000000000001"
	goodID := "deadbeef0000000000000002"
	if _, err := q.db.ExecContext(ctx, "INSERT INTO jobs(id,owner,dedupe,created,status,control,body) VALUES(?,?,?,?,?,?,?)",
		corruptID, "u1", "dedupe-corrupt", time.Now().Unix(), "running", "", "{not-json"); err != nil {
		t.Fatal(err)
	}
	good := &Job{
		ID:            goodID,
		Owner:         "u1",
		UUID:          "node-1",
		Status:        "running",
		CreatedAt:     time.Now().UTC(),
		ExpiresAt:     time.Now().UTC().Add(time.Hour),
		FormatVersion: FormatVersion,
	}
	goodBody, err := encodeJob(good)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := q.db.ExecContext(ctx, "INSERT INTO jobs(id,owner,dedupe,created,status,control,body) VALUES(?,?,?,?,?,?,?)",
		goodID, "u1", "dedupe-good", time.Now().Unix(), "running", "", goodBody); err != nil {
		t.Fatal(err)
	}

	if err := q.Recover(ctx); err != nil {
		t.Fatalf("Recover must isolate corrupt row instead of failing: %v", err)
	}
	var corruptStatus, goodStatus string
	if err := q.db.QueryRowContext(ctx, "SELECT status FROM jobs WHERE id=?", corruptID).Scan(&corruptStatus); err != nil {
		t.Fatal(err)
	}
	if err := q.db.QueryRowContext(ctx, "SELECT status FROM jobs WHERE id=?", good.ID).Scan(&goodStatus); err != nil {
		t.Fatal(err)
	}
	if corruptStatus != "failed" {
		t.Fatalf("corrupt status=%q, want failed", corruptStatus)
	}
	if goodStatus != "recovering" {
		t.Fatalf("good status=%q, want recovering", goodStatus)
	}

	// OpenOutput returns error before file exists, and opens cleanly once created.
	if f, _, err := q.OpenOutput(ctx, good.ID); err == nil {
		_ = f.Close()
		t.Fatal("expected error for missing CSV output")
	}
	if err := os.WriteFile(q.Path(good.ID, ".csv"), []byte("ok\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, info, err := q.OpenOutput(ctx, good.ID)
	if err != nil {
		t.Fatalf("OpenOutput failed: %v", err)
	}
	_ = f.Close()
	if info.Size() != 3 {
		t.Fatalf("size=%d, want 3", info.Size())
	}
}
