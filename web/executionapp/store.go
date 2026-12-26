package executionapp

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/komari-monitor/komari/database/enrollment"
	"github.com/komari-monitor/komari/database/tasks"
	"github.com/komari-monitor/komari/internal/credentialaction"
	logger "github.com/komari-monitor/komari/utils/log"
	commonv1 "github.com/r11234567/komari-proto/gen/go/komari/common/v1"
	execv1 "github.com/r11234567/komari-proto/gen/go/komari/exec/v1"
	securityv1 "github.com/r11234567/komari-proto/gen/go/komari/security/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	defaultTimeout    = 5 * time.Minute
	maximumTimeout    = 30 * time.Minute
	defaultOutput     = 1 << 20
	maximumOutput     = 8 << 20
	leaseDuration     = 30 * time.Second
	finishedRetention = 15 * time.Minute
	maximumTasks      = 256
	maximumCommand    = 64 << 10
	maximumArguments  = 128
)

var (
	ErrNotFound            = errors.New("execution not found")
	ErrForbidden           = errors.New("execution is owned by another user")
	ErrInvalid             = errors.New("invalid execution event")
	ErrOutput              = errors.New("execution output limit exceeded")
	ErrTaskLimit           = errors.New("too many active executions")
	ErrTerminal            = errors.New("execution already reached a terminal state")
	ErrIdempotencyConflict = errors.New("idempotency key already used with different execution parameters")
)

type Task struct {
	mu sync.Mutex

	ID             string
	AgentID        string
	OwnerID        string
	AssignmentID   string
	IdempotencyKey string
	SpecDigest     string
	Spec           *execv1.ExecutionSpec
	Execution      *execv1.Execution
	LeaseExpiresAt time.Time
	Events         []*execv1.ExecutionEvent
	Sequence       uint64
	Output         strings.Builder
	notify         chan struct{}
}

type Dispatch struct {
	Assignment   *execv1.ExecutionAssignment
	Cancellation *execv1.ExecutionCancellation
}

var store = struct {
	sync.Mutex
	values   map[string]*Task
	notify   map[string]chan struct{}
	reserved int
}{values: make(map[string]*Task), notify: make(map[string]chan struct{})}

func Create(agentID, ownerID, idempotencyKey string, spec *execv1.ExecutionSpec) (*execv1.Execution, error) {
	result, err := CreateBatch([]string{agentID}, ownerID, idempotencyKey, spec)
	if err != nil {
		return nil, err
	}
	return result[0], nil
}

func CreateBatch(agentIDs []string, ownerID, idempotencyKey string, spec *execv1.ExecutionSpec) ([]*execv1.Execution, error) {
	ownerID = strings.TrimSpace(ownerID)
	idempotencyKey = strings.TrimSpace(idempotencyKey)
	if len(agentIDs) == 0 || ownerID == "" {
		return nil, errors.New("agent and owner are required")
	}
	normalized, err := normalizeSpec(spec)
	if err != nil {
		return nil, err
	}
	specDigest := credentialaction.ExecutionSpecDigest(
		normalized.Command,
		normalized.Arguments,
		normalized.Environment,
		normalized.WorkingDirectory,
		int64(normalized.Timeout.AsDuration()/time.Second),
		normalized.MaxOutputBytes,
		normalized.RunAsRoot,
	)
	store.Lock()
	pruneLocked(time.Now().UTC())
	results := make([]*execv1.Execution, 0, len(agentIDs))
	newTasks := make([]*Task, 0, len(agentIDs))
	databaseTasks := make([]tasks.CommandTask, 0, len(agentIDs))
	for _, rawAgentID := range agentIDs {
		agentID := strings.TrimSpace(rawAgentID)
		if agentID == "" {
			store.Unlock()
			return nil, errors.New("agent ID is required")
		}
		if idempotencyKey != "" {
			found := false
			for _, existing := range store.values {
				if existing.AgentID == agentID && existing.OwnerID == ownerID && existing.IdempotencyKey == idempotencyKey {
					if existing.SpecDigest != specDigest {
						store.Unlock()
						return nil, ErrIdempotencyConflict
					}
					existing.mu.Lock()
					results = append(results, cloneExecution(existing.Execution))
					existing.mu.Unlock()
					found = true
					break
				}
			}
			if found {
				continue
			}
		}
		now := time.Now().UTC()
		id := uuid.NewString()
		task := &Task{
			ID: id, AgentID: agentID, OwnerID: ownerID, AssignmentID: uuid.NewString(), IdempotencyKey: idempotencyKey, SpecDigest: specDigest,
			Spec: cloneSpec(normalized), Execution: &execv1.Execution{ExecutionId: id, AgentId: agentID, State: commonv1.OperationState_OPERATION_STATE_QUEUED, CreatedAt: timestamppb.New(now)},
			notify: make(chan struct{}),
		}
		newTasks = append(newTasks, task)
		databaseTasks = append(databaseTasks, tasks.CommandTask{ID: id, Client: agentID, Command: displayCommand(normalized)})
	}
	if len(store.values)+store.reserved+len(newTasks) > maximumTasks {
		store.Unlock()
		return nil, ErrTaskLimit
	}
	store.reserved += len(newTasks)
	store.Unlock()

	if err := tasks.CreateTaskBatch(databaseTasks); err != nil {
		store.Lock()
		store.reserved -= len(newTasks)
		store.Unlock()
		return nil, err
	}
	store.Lock()
	store.reserved -= len(newTasks)
	for _, task := range newTasks {
		store.values[task.ID] = task
		results = append(results, cloneExecution(task.Execution))
		signalAgentLocked(task.AgentID)
	}
	store.Unlock()
	return results, nil
}

func GetOwned(id, ownerID string) (*Task, error) {
	store.Lock()
	task := store.values[id]
	store.Unlock()
	if task == nil {
		return nil, ErrNotFound
	}
	if task.OwnerID != ownerID {
		return nil, ErrForbidden
	}
	task.expire(time.Now().UTC())
	return task, nil
}

func Get(id string) (*Task, error) {
	store.Lock()
	task := store.values[id]
	store.Unlock()
	if task == nil {
		return nil, ErrNotFound
	}
	task.expire(time.Now().UTC())
	return task, nil
}

func (task *Task) Snapshot() *execv1.Execution {
	task.mu.Lock()
	defer task.mu.Unlock()
	return cloneExecution(task.Execution)
}

func (task *Task) NextEvent(ctx context.Context, after uint64) (*execv1.ExecutionEvent, error) {
	for {
		task.expire(time.Now().UTC())
		task.mu.Lock()
		for _, event := range task.Events {
			if event.Sequence > after {
				result := cloneEvent(event)
				task.mu.Unlock()
				return result, nil
			}
		}
		if terminal(task.Execution.State) {
			task.mu.Unlock()
			return nil, ErrTerminal
		}
		signal := task.notify
		task.mu.Unlock()
		timer := time.NewTimer(time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-signal:
			timer.Stop()
		case <-timer.C:
		}
	}
}

func Cancel(id, reason string) (*execv1.Execution, error) {
	task, err := Get(id)
	if err != nil {
		return nil, err
	}
	task.mu.Lock()
	if terminal(task.Execution.State) || task.Execution.State == commonv1.OperationState_OPERATION_STATE_CANCEL_REQUESTED {
		result := cloneExecution(task.Execution)
		task.mu.Unlock()
		return result, nil
	}
	now := time.Now().UTC()
	var persistOutput string
	var shouldPersist bool
	if task.Execution.State == commonv1.OperationState_OPERATION_STATE_QUEUED {
		persistOutput = task.appendTerminalLocked(commonv1.OperationState_OPERATION_STATE_CANCELLED, nil, "CANCELLED", reason, now)
		shouldPersist = true
	} else {
		task.Execution.State = commonv1.OperationState_OPERATION_STATE_CANCEL_REQUESTED
		task.signalLocked()
	}
	result := cloneExecution(task.Execution)
	task.mu.Unlock()
	if shouldPersist {
		if err := tasks.SaveTaskResult(task.ID, task.AgentID, persistOutput, -1, now); err != nil {
			logger.Errorf("execution", "failed to persist cancelled task result id=%s client=%s: %v", task.ID, task.AgentID, err)
		}
	}
	signalAgent(task.AgentID)
	return result, nil
}

func NextDispatch(ctx context.Context, agentID, afterAssignment string, delivered map[string]bool) (*Dispatch, error) {
	var pendingPersist []struct {
		id, agentID, output string
		now                 time.Time
	}
	for {
		store.Lock()
		now := time.Now().UTC()
		pruneLocked(now)
		for _, task := range store.values {
			if task.AgentID != agentID {
				continue
			}
			task.mu.Lock()
			if output, expired := task.expireLocked(now); expired {
				pendingPersist = append(pendingPersist, struct {
					id, agentID, output string
					now                 time.Time
				}{task.ID, task.AgentID, output, now})
			}
			if task.Execution.State == commonv1.OperationState_OPERATION_STATE_CANCEL_REQUESTED && !delivered["cancel:"+task.ID] {
				delivered["cancel:"+task.ID] = true
				result := &Dispatch{Cancellation: &execv1.ExecutionCancellation{ExecutionId: task.ID, Reason: "cancel requested", RequestedAt: timestamppb.New(now)}}
				task.mu.Unlock()
				store.Unlock()
				for _, p := range pendingPersist {
					if err := tasks.SaveTaskResult(p.id, p.agentID, p.output, -1, p.now); err != nil {
						logger.Errorf("execution", "failed to persist expired task result id=%s client=%s: %v", p.id, p.agentID, err)
					}
				}
				return result, nil
			}
			assignable := task.Execution.State == commonv1.OperationState_OPERATION_STATE_QUEUED && !task.LeaseExpiresAt.After(now)
			if assignable && (task.AssignmentID != afterAssignment || !delivered["assign:"+task.AssignmentID]) {
				task.LeaseExpiresAt = now.Add(leaseDuration)
				delivered["assign:"+task.AssignmentID] = true
				envelope, err := buildExecutionEnvelope(task.AgentID, task.Spec, task.LeaseExpiresAt)
				if err != nil {
					task.mu.Unlock()
					store.Unlock()
					for _, p := range pendingPersist {
						if saveErr := tasks.SaveTaskResult(p.id, p.agentID, p.output, -1, p.now); saveErr != nil {
							logger.Errorf("execution", "failed to persist expired task result id=%s client=%s: %v", p.id, p.agentID, saveErr)
						}
					}
					return nil, fmt.Errorf("failed to sign execution envelope: %w", err)
				}
				result := &Dispatch{Assignment: &execv1.ExecutionAssignment{
					AssignmentId:   task.AssignmentID,
					Execution:      cloneExecution(task.Execution),
					LeaseExpiresAt: timestamppb.New(task.LeaseExpiresAt),
					Spec:           cloneSpec(task.Spec),
					Envelope:       envelope,
				}}
				task.mu.Unlock()
				store.Unlock()
				for _, p := range pendingPersist {
					if err := tasks.SaveTaskResult(p.id, p.agentID, p.output, -1, p.now); err != nil {
						logger.Errorf("execution", "failed to persist expired task result id=%s client=%s: %v", p.id, p.agentID, err)
					}
				}
				return result, nil
			}
			task.mu.Unlock()
		}
		signal := store.notify[agentID]
		if signal == nil {
			signal = make(chan struct{})
			store.notify[agentID] = signal
		}
		store.Unlock()
		for _, p := range pendingPersist {
			if err := tasks.SaveTaskResult(p.id, p.agentID, p.output, -1, p.now); err != nil {
				logger.Errorf("execution", "failed to persist expired task result id=%s client=%s: %v", p.id, p.agentID, err)
			}
		}
		pendingPersist = pendingPersist[:0]
		timer := time.NewTimer(time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-signal:
			timer.Stop()
		case <-timer.C:
		}
	}
}

func Report(agentID string, event *execv1.ExecutionEvent) (uint64, error) {
	if event == nil || strings.TrimSpace(event.ExecutionId) == "" || event.Sequence == 0 {
		return 0, ErrInvalid
	}
	task, err := Get(event.ExecutionId)
	if err != nil {
		return 0, err
	}
	if task.AgentID != agentID {
		return 0, ErrForbidden
	}
	task.mu.Lock()
	if event.Sequence <= task.Sequence {
		for _, stored := range task.Events {
			if stored.Sequence == event.Sequence && proto.Equal(stored, event) {
				seq := task.Sequence
				task.mu.Unlock()
				return seq, nil
			}
		}
		// A prior output response may have been lost after commit. Permit the
		// authenticated Agent's terminal update to advance to the next sequence
		// instead of leaving an otherwise completed process stuck as running.
		if !terminal(task.Execution.State) && terminal(event.State) {
			event.Sequence = task.Sequence + 1
		} else {
			seq := task.Sequence
			task.mu.Unlock()
			return seq, nil
		}
	}
	if event.Sequence != task.Sequence+1 || terminal(task.Execution.State) {
		seq := task.Sequence
		task.mu.Unlock()
		return seq, ErrInvalid
	}
	if uint64(len(event.Output))+task.Execution.OutputBytes > task.Spec.MaxOutputBytes {
		if !terminal(event.State) {
			seq := task.Sequence
			task.mu.Unlock()
			return seq, ErrOutput
		}
		var remaining uint64
		if task.Execution.OutputBytes < task.Spec.MaxOutputBytes {
			remaining = task.Spec.MaxOutputBytes - task.Execution.OutputBytes
		}
		event = cloneEvent(event)
		if remaining == 0 {
			event.Output = nil
		} else if uint64(len(event.Output)) > remaining {
			event.Output = event.Output[:remaining]
		}
		if event.State == commonv1.OperationState_OPERATION_STATE_SUCCEEDED {
			event.State = commonv1.OperationState_OPERATION_STATE_FAILED
			if event.Error == nil {
				event.Error = &commonv1.ErrorDetail{Code: "OUTPUT_LIMIT_EXCEEDED", Message: ErrOutput.Error()}
			}
		} else if event.Error == nil {
			event.Error = &commonv1.ErrorDetail{Code: "OUTPUT_LIMIT_EXCEEDED", Message: ErrOutput.Error()}
		}
	}
	currentState := task.Execution.State
	if !validTransition(currentState, event.State) {
		seq := task.Sequence
		task.mu.Unlock()
		return seq, ErrInvalid
	}
	now := time.Now().UTC()
	if event.OccurredAt == nil || !event.OccurredAt.IsValid() {
		event.OccurredAt = timestamppb.New(now)
	}
	event.ExecutionId = task.ID
	if event.State == commonv1.OperationState_OPERATION_STATE_RUNNING && task.Execution.StartedAt == nil {
		task.Execution.StartedAt = timestamppb.New(now)
	}
	if event.State != commonv1.OperationState_OPERATION_STATE_UNSPECIFIED &&
		!(currentState == commonv1.OperationState_OPERATION_STATE_CANCEL_REQUESTED && event.State == commonv1.OperationState_OPERATION_STATE_RUNNING) {
		task.Execution.State = event.State
	}
	if len(event.Output) > 0 {
		task.Execution.OutputBytes += uint64(len(event.Output))
		task.Output.Write(event.Output)
	}
	stored := cloneEvent(event)
	task.Sequence = event.Sequence
	task.Events = append(task.Events, stored)
	var persistOutput string
	var persistExitCode int
	shouldPersist := false
	if terminal(task.Execution.State) {
		task.Execution.FinishedAt = timestamppb.New(now)
		task.Execution.ExitCode = event.ExitCode
		persistExitCode = -1
		if event.ExitCode != nil {
			persistExitCode = int(*event.ExitCode)
		}
		persistOutput = task.Output.String()
		shouldPersist = true
	}
	seq := task.Sequence
	task.signalLocked()
	task.mu.Unlock()
	if shouldPersist {
		if err := tasks.SaveTaskResult(task.ID, task.AgentID, persistOutput, persistExitCode, now); err != nil {
			logger.Errorf("execution", "failed to persist task result id=%s client=%s: %v", task.ID, task.AgentID, err)
		}
	}
	return seq, nil
}

func (task *Task) expire(now time.Time) {
	task.mu.Lock()
	output, expired := task.expireLocked(now)
	task.mu.Unlock()
	if expired {
		if err := tasks.SaveTaskResult(task.ID, task.AgentID, output, -1, now); err != nil {
			logger.Errorf("execution", "failed to persist expired task result id=%s client=%s: %v", task.ID, task.AgentID, err)
		}
		signalAgent(task.AgentID)
	}
}

func (task *Task) expireLocked(now time.Time) (string, bool) {
	if terminal(task.Execution.State) {
		return "", false
	}
	created := task.Execution.CreatedAt.AsTime()
	if now.Before(created.Add(task.Spec.Timeout.AsDuration())) {
		return "", false
	}
	return task.appendTerminalLocked(commonv1.OperationState_OPERATION_STATE_DEADLINE_EXCEEDED, nil, "DEADLINE_EXCEEDED", "execution deadline exceeded", now), true
}

func (task *Task) appendTerminalLocked(state commonv1.OperationState, exitCode *int32, code, message string, now time.Time) string {
	task.Sequence++
	event := &execv1.ExecutionEvent{ExecutionId: task.ID, Sequence: task.Sequence, OccurredAt: timestamppb.New(now), State: state, ExitCode: exitCode}
	if message != "" {
		event.Error = &commonv1.ErrorDetail{Code: code, Message: message}
	}
	task.Events = append(task.Events, event)
	task.Execution.State = state
	task.Execution.FinishedAt = timestamppb.New(now)
	task.Execution.ExitCode = exitCode
	output := task.Output.String() + message
	task.signalLocked()
	return output
}

func NormalizeSpec(spec *execv1.ExecutionSpec) (*execv1.ExecutionSpec, error) {
	if spec == nil || strings.TrimSpace(spec.Command) == "" {
		return nil, errors.New("command is required")
	}
	if len(spec.Command) > maximumCommand || len(spec.Arguments) > maximumArguments {
		return nil, errors.New("command or argument list is too large")
	}
	timeout := defaultTimeout
	if spec.Timeout != nil {
		if err := spec.Timeout.CheckValid(); err != nil {
			return nil, err
		}
		timeout = spec.Timeout.AsDuration()
	}
	if timeout < time.Second || timeout > maximumTimeout || timeout%time.Second != 0 {
		return nil, fmt.Errorf("execution timeout must be a whole number of seconds between 1s and %s", maximumTimeout)
	}
	maxOutput := spec.MaxOutputBytes
	if maxOutput == 0 {
		maxOutput = defaultOutput
	}
	if maxOutput > maximumOutput {
		return nil, fmt.Errorf("execution output exceeds %d bytes", maximumOutput)
	}
	result := cloneSpec(spec)
	result.Command = strings.TrimSpace(result.Command)
	result.Timeout = durationpb.New(timeout)
	result.MaxOutputBytes = maxOutput
	return result, nil
}

func normalizeSpec(spec *execv1.ExecutionSpec) (*execv1.ExecutionSpec, error) {
	return NormalizeSpec(spec)
}

func displayCommand(spec *execv1.ExecutionSpec) string {
	if len(spec.Arguments) == 0 {
		return spec.Command
	}
	return strings.Join(append([]string{spec.Command}, spec.Arguments...), " ")
}

func terminal(state commonv1.OperationState) bool {
	return state == commonv1.OperationState_OPERATION_STATE_CANCELLED || state == commonv1.OperationState_OPERATION_STATE_DEADLINE_EXCEEDED ||
		state == commonv1.OperationState_OPERATION_STATE_FAILED || state == commonv1.OperationState_OPERATION_STATE_SUCCEEDED
}

func validTransition(current, next commonv1.OperationState) bool {
	if terminal(next) {
		return current == commonv1.OperationState_OPERATION_STATE_QUEUED || current == commonv1.OperationState_OPERATION_STATE_RUNNING || current == commonv1.OperationState_OPERATION_STATE_CANCEL_REQUESTED
	}
	switch current {
	case commonv1.OperationState_OPERATION_STATE_QUEUED:
		return next == commonv1.OperationState_OPERATION_STATE_RUNNING
	case commonv1.OperationState_OPERATION_STATE_RUNNING, commonv1.OperationState_OPERATION_STATE_CANCEL_REQUESTED:
		return next == commonv1.OperationState_OPERATION_STATE_RUNNING || next == commonv1.OperationState_OPERATION_STATE_UNSPECIFIED
	default:
		return false
	}
}

func cloneExecution(value *execv1.Execution) *execv1.Execution {
	if value == nil {
		return nil
	}
	return proto.Clone(value).(*execv1.Execution)
}

func cloneEvent(value *execv1.ExecutionEvent) *execv1.ExecutionEvent {
	return proto.Clone(value).(*execv1.ExecutionEvent)
}

func cloneSpec(value *execv1.ExecutionSpec) *execv1.ExecutionSpec {
	return proto.Clone(value).(*execv1.ExecutionSpec)
}

func (task *Task) signalLocked() {
	close(task.notify)
	task.notify = make(chan struct{})
}

func signalAgent(agentID string) {
	store.Lock()
	signalAgentLocked(agentID)
	store.Unlock()
}

func signalAgentLocked(agentID string) {
	if signal := store.notify[agentID]; signal != nil {
		close(signal)
		delete(store.notify, agentID)
	}
}

func pruneLocked(now time.Time) {
	for id, task := range store.values {
		task.mu.Lock()
		finished := task.Execution.FinishedAt
		remove := finished != nil && finished.IsValid() && now.Sub(finished.AsTime()) > finishedRetention
		task.mu.Unlock()
		if remove {
			delete(store.values, id)
		}
	}
}

func buildExecutionEnvelope(agentID string, spec *execv1.ExecutionSpec, leaseExpires time.Time) (*securityv1.SignedEnvelope, error) {
	specBytes, err := proto.Marshal(spec)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	instruction := &securityv1.SignedInstruction{
		AgentId:         agentID,
		Nonce:           uuid.NewString(),
		IssuedAt:        timestamppb.New(now),
		ExpiresAt:       timestamppb.New(leaseExpires),
		InstructionType: "exec:identity:v1",
		Body:            specBytes,
	}
	payloadBytes, err := proto.Marshal(instruction)
	if err != nil {
		return nil, err
	}
	keyID, algo, sigValue, err := enrollment.SignForAgent(agentID, payloadBytes)
	if err != nil {
		return nil, err
	}
	return &securityv1.SignedEnvelope{
		Payload: payloadBytes,
		Signatures: []*securityv1.Signature{
			{
				Algorithm: securityv1.SignatureAlgorithm(algo),
				Value:     sigValue,
				KeyId:     keyID,
			},
		},
	}, nil
}
