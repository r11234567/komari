package historyexport

import (
	"context"
	"runtime"
	"testing"
)

func TestInProcessWorkerProofAndHeartbeat(t *testing.T) {
	q, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("open queue: %v", err)
	}
	defer func() { _ = q.Close() }()

	before := runtime.GOMAXPROCS(0)
	w := Worker{Queue: q, InProcess: true}
	proof, err := w.proof()
	if err != nil {
		t.Fatalf("in-process proof failed: %v", err)
	}
	if proof.Cgroup != "in-process" {
		t.Fatalf("proof.Cgroup = %q, want in-process", proof.Cgroup)
	}
	if err := w.heartbeat(context.Background()); err != nil {
		t.Fatalf("in-process heartbeat failed: %v", err)
	}
	avail := q.Availability()
	if !avail.Available || avail.Mode != "in_process" {
		t.Fatalf("unexpected availability: %+v", avail)
	}
	if after := runtime.GOMAXPROCS(0); after != before {
		t.Fatalf("GOMAXPROCS changed from %d to %d", before, after)
	}
}
