package executionapp

import (
	"testing"
	"time"

	commonv1 "github.com/r11234567/komari-proto/gen/go/komari/common/v1"
	execv1 "github.com/r11234567/komari-proto/gen/go/komari/exec/v1"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestNormalizeSpecAppliesBounds(t *testing.T) {
	spec, err := normalizeSpec(&execv1.ExecutionSpec{Command: " echo ok ", Timeout: durationpb.New(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	if spec.Command != "echo ok" || spec.Timeout.AsDuration() != time.Minute || spec.MaxOutputBytes != defaultOutput {
		t.Fatalf("normalized spec = %#v", spec)
	}
	if _, err := normalizeSpec(&execv1.ExecutionSpec{Command: "echo", Timeout: durationpb.New(maximumTimeout + time.Second)}); err == nil {
		t.Fatal("oversized timeout was accepted")
	}
}

func TestExecutionStateTransitions(t *testing.T) {
	if !validTransition(commonv1.OperationState_OPERATION_STATE_QUEUED, commonv1.OperationState_OPERATION_STATE_RUNNING) {
		t.Fatal("queued execution cannot start")
	}
	if !validTransition(commonv1.OperationState_OPERATION_STATE_CANCEL_REQUESTED, commonv1.OperationState_OPERATION_STATE_CANCELLED) {
		t.Fatal("cancel-requested execution cannot finish cancelled")
	}
	if validTransition(commonv1.OperationState_OPERATION_STATE_SUCCEEDED, commonv1.OperationState_OPERATION_STATE_RUNNING) {
		t.Fatal("terminal execution restarted")
	}
}

func TestExecutionReportTruncatesTerminalOutputOverflowInsteadOfStalling(t *testing.T) {
	store.Lock()
	origTasks := store.values
	store.values = make(map[string]*Task)
	store.Unlock()
	t.Cleanup(func() {
		store.Lock()
		store.values = origTasks
		store.Unlock()
	})

	now := time.Now().UTC()
	task := &Task{
		ID:             "exec-overflow-1",
		AgentID:        "agent-1",
		OwnerID:        "owner-1",
		LeaseExpiresAt: now.Add(time.Minute),
		Spec:           &execv1.ExecutionSpec{Command: "echo", MaxOutputBytes: 8, Timeout: durationpb.New(time.Minute)},
		Execution: &execv1.Execution{
			ExecutionId: "exec-overflow-1",
			AgentId:     "agent-1",
			State:       commonv1.OperationState_OPERATION_STATE_RUNNING,
			OutputBytes: 5,
			CreatedAt:   timestamppb.New(now),
			StartedAt:   timestamppb.New(now),
		},
		notify: make(chan struct{}),
	}
	store.Lock()
	store.values[task.ID] = task
	store.Unlock()

	// Non-terminal event exceeding MaxOutputBytes must still return ErrOutput.
	if _, err := Report("agent-1", &execv1.ExecutionEvent{
		ExecutionId: task.ID,
		Sequence:    1,
		State:       commonv1.OperationState_OPERATION_STATE_RUNNING,
		Output:      []byte("1234"),
	}); err != ErrOutput {
		t.Fatalf("non-terminal overflow err = %v, want ErrOutput", err)
	}

	// Terminal SUCCEEDED event exceeding MaxOutputBytes must truncate to remaining quota
	// (3 bytes) and converge to FAILED rather than stalling RUNNING forever.
	seq, err := Report("agent-1", &execv1.ExecutionEvent{
		ExecutionId: task.ID,
		Sequence:    1,
		State:       commonv1.OperationState_OPERATION_STATE_SUCCEEDED,
		Output:      []byte("ABCDEF"),
	})
	if err != nil {
		t.Fatalf("terminal overflow should converge, got err=%v", err)
	}
	if seq != 1 {
		t.Fatalf("seq = %d, want 1", seq)
	}
	snap := task.Snapshot()
	if snap.State != commonv1.OperationState_OPERATION_STATE_FAILED {
		t.Fatalf("terminal overflow state = %v, want FAILED", snap.State)
	}
	if snap.OutputBytes != 8 {
		t.Fatalf("OutputBytes = %d, want 8", snap.OutputBytes)
	}
	if task.Output.String() != "ABC" {
		t.Fatalf("truncated output = %q, want %q", task.Output.String(), "ABC")
	}
}
