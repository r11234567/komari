package historyexport

import (
	"context"
	"crypto/sha256"
	"encoding"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/komari-monitor/komari/pkg/metric"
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

func TestRecoverPruneAndNextIsolateCorruptRows(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "exports")
	q, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()

	now := time.Now().UTC()
	corruptRunningID := "deadbeef0000000000000011"
	corruptQueuedID := "deadbeef0000000000000012"
	invalidID := "not-a-valid-hex-id"
	healthyID := "deadbeef0000000000000013"

	// 1) Corrupt running row (triggers E2E R-01: Recover -> Prune crash loop).
	if _, err := q.db.ExecContext(ctx, "INSERT INTO jobs(id,owner,dedupe,created,status,control,body) VALUES(?,?,?,?,?,?,?)",
		corruptRunningID, "u1", "d1", now.Add(-2*time.Minute).Unix(), "running", "", "{corrupt-running"); err != nil {
		t.Fatal(err)
	}
	// 2) Corrupt row with invalid ID in running state (must be deleted safely).
	if _, err := q.db.ExecContext(ctx, "INSERT INTO jobs(id,owner,dedupe,created,status,control,body) VALUES(?,?,?,?,?,?,?)",
		invalidID, "u1", "d2", now.Add(-2*time.Minute).Unix(), "running", "", "{corrupt-invalid-id"); err != nil {
		t.Fatal(err)
	}
	// 3) Corrupt queued row ordered ahead of a healthy queued job.
	if _, err := q.db.ExecContext(ctx, "INSERT INTO jobs(id,owner,dedupe,created,status,control,body) VALUES(?,?,?,?,?,?,?)",
		corruptQueuedID, "u1", "d3", now.Add(-1*time.Minute).Unix(), "queued", "", "{corrupt-queued"); err != nil {
		t.Fatal(err)
	}
	// 4) Healthy queued job behind the corrupt rows.
	healthy := &Job{
		Request:       Request{Owner: "u1", UUID: "node-1", Mode: "raw"},
		ID:            healthyID,
		Status:        "queued",
		Phase:         "queued",
		ProgressKind:  "indeterminate",
		CreatedAt:     now,
		FormatVersion: FormatVersion,
	}
	healthyBody, err := encodeJob(healthy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := q.db.ExecContext(ctx, "INSERT INTO jobs(id,owner,dedupe,created,status,control,body) VALUES(?,?,?,?,?,?,?)",
		healthyID, "u1", "d4", now.Unix(), "queued", "", healthyBody); err != nil {
		t.Fatal(err)
	}

	// Recover must rewrite corruptRunningID to a valid failed body and delete invalidID.
	if err := q.Recover(ctx); err != nil {
		t.Fatalf("Recover failed: %v", err)
	}
	// Prune must succeed without choking on the failed row (or any corrupt terminal row).
	if err := q.Prune(ctx, now); err != nil {
		t.Fatalf("Prune failed after Recover: %v", err)
	}
	var count int
	if err := q.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM jobs WHERE id=?", invalidID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("invalid ID row should have been deleted, count=%d", count)
	}
	// Inject another corrupt terminal row directly and ensure Prune deletes it too.
	corruptFailedID := "deadbeef0000000000000014"
	if _, err := q.db.ExecContext(ctx, "INSERT INTO jobs(id,owner,dedupe,created,status,control,body) VALUES(?,?,?,?,?,?,?)",
		corruptFailedID, "u1", "d5", now.Unix(), "failed", "", "{corrupt-failed"); err != nil {
		t.Fatal(err)
	}
	if err := q.Prune(ctx, now); err != nil {
		t.Fatalf("Prune failed on direct corrupt failed row: %v", err)
	}
	if err := q.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM jobs WHERE id=?", corruptFailedID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 {
		t.Fatalf("corrupt failed row should have been deleted by Prune, count=%d", count)
	}

	// Next must isolate corruptQueuedID and return the healthy job.
	got, err := q.Next(ctx, "")
	if err != nil {
		t.Fatalf("Next failed: %v", err)
	}
	if got == nil || got.ID != healthyID {
		t.Fatalf("Next returned %v, want %s", got, healthyID)
	}
	// List must also succeed without choking if a row is corrupt.
	if _, err := q.List(ctx, "u1"); err != nil {
		t.Fatalf("List failed: %v", err)
	}
}

func TestVerifyCheckpointTracksInProcessIOBudget(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "exports")
	q, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()

	id := "deadbeef0000000000000021"
	payload := []byte("header,value\nnode-1,42\n")
	if err := os.WriteFile(q.Path(id, ".csv.part"), payload, 0o600); err != nil {
		t.Fatal(err)
	}
	h := sha256.New()
	_, _ = h.Write(payload)
	state, err := h.(encoding.BinaryMarshaler).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	j := &Job{
		ID:        id,
		Status:    "recovering",
		Phase:     "decoding_and_generating",
		Committed: Commit{Offset: int64(len(payload)), Hash: state},
	}
	budget := &ioBudget{rate: 1 << 30, inProcess: true}
	w := &Worker{Queue: q, io: budget}
	if err := w.verifyCheckpoint(ctx, j); err != nil {
		t.Fatalf("verifyCheckpoint failed: %v", err)
	}
	if got := budget.tracked.Load(); got != int64(len(payload)) {
		t.Fatalf("tracked=%d, want %d", got, len(payload))
	}
}

func TestRecoverIsolatesPausedCorruptRowPreservingOwnerAndClearingControl(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "exports")
	q, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()

	now := time.Now().UTC()
	corruptPausedID := "deadbeef0000000000000031"
	if _, err := q.db.ExecContext(ctx, "INSERT INTO jobs(id,owner,dedupe,created,status,control,body) VALUES(?,?,?,?,?,?,?)",
		corruptPausedID, "u1", "dedupe-paused", now.Unix(), "paused", "pause", "{broken-json-n01"); err != nil {
		t.Fatal(err)
	}

	if err := q.Recover(ctx); err != nil {
		t.Fatalf("Recover failed: %v", err)
	}

	var status, control, owner string
	if err := q.db.QueryRowContext(ctx, "SELECT status, control, owner FROM jobs WHERE id=?", corruptPausedID).Scan(&status, &control, &owner); err != nil {
		t.Fatal(err)
	}
	if status != "failed" || control != "" || owner != "u1" {
		t.Fatalf("got status=%q control=%q owner=%q, want failed/\"\"/u1", status, control, owner)
	}

	// Owner must still see the isolated failed record in List.
	jobs, err := q.List(ctx, "u1")
	if err != nil {
		t.Fatalf("List failed: %v", err)
	}
	if len(jobs) != 1 || jobs[0].ID != corruptPausedID || jobs[0].Owner != "u1" || jobs[0].Status != "failed" {
		t.Fatalf("unexpected jobs from List: %+v", jobs)
	}

	// Corrupt paused row must no longer occupy an active queue slot.
	var activeCount int
	if err := q.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM jobs WHERE status IN ('queued','running','paused','publishing','recovering','retry_wait')").Scan(&activeCount); err != nil {
		t.Fatal(err)
	}
	if activeCount != 0 {
		t.Fatalf("activeCount=%d, want 0", activeCount)
	}
}

func TestCreateGetControlHandleCorruptRows(t *testing.T) {
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "exports")
	q, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()

	now := time.Now().UTC()
	corruptID := "deadbeef0000000000000041"
	if _, err := q.db.ExecContext(ctx, "INSERT INTO jobs(id,owner,dedupe,created,status,control,body) VALUES(?,?,?,?,?,?,?)",
		corruptID, "u1", "d-ctrl", now.Unix(), "queued", "", "{broken-ctrl"); err != nil {
		t.Fatal(err)
	}

	// Get must map corrupt row to ErrNotFound rather than JSON error.
	if _, err := q.Get(ctx, "u1", corruptID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get err=%v, want ErrNotFound", err)
	}

	// Control must isolate corrupt row and return clean error.
	if err := q.Control(ctx, "u1", corruptID, "pause"); err == nil {
		t.Fatal("Control must fail on corrupt row")
	}
	var status, control string
	if err := q.db.QueryRowContext(ctx, "SELECT status, control FROM jobs WHERE id=?", corruptID).Scan(&status, &control); err != nil {
		t.Fatal(err)
	}
	if status != "failed" || control != "" {
		t.Fatalf("Control did not isolate corrupt row: status=%q control=%q", status, control)
	}

	// Create must isolate a corrupt dedupe row instead of failing.
	req := Request{
		Owner:   "u1",
		UUID:    "node-1",
		Mode:    "raw",
		Start:   now.Add(-time.Hour),
		End:     now.Add(-time.Minute),
		Metrics: []string{"cpu"},
		Source: Source{
			DSN:       filepath.Join(dir, "metrics.db"),
			Telemetry: metric.TelemetryConfig{ArchiveDirectory: filepath.Join(dir, "archive")},
		},
	}
	created, err := q.Create(ctx, req)
	if err != nil {
		t.Fatalf("initial Create failed: %v", err)
	}
	if _, err := q.db.ExecContext(ctx, "UPDATE jobs SET body=? WHERE id=?", "{broken-dedupe", created.ID); err != nil {
		t.Fatal(err)
	}
	replacement, err := q.Create(ctx, req)
	if err != nil {
		t.Fatalf("Create failed when matching dedupe row was corrupt: %v", err)
	}
	if replacement.ID == created.ID {
		t.Fatal("Create reused corrupt dedupe job instead of isolating and creating a new one")
	}
	if err := q.db.QueryRowContext(ctx, "SELECT status, control FROM jobs WHERE id=?", created.ID).Scan(&status, &control); err != nil {
		t.Fatal(err)
	}
	if status != "failed" || control != "" {
		t.Fatalf("Create did not isolate corrupt dedupe row: status=%q control=%q", status, control)
	}
}
