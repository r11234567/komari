package plugin

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/google/uuid"
	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"github.com/r11234567/komari-proto/pluginjob"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const MaxPluginJobTargets = 128
const pluginJobRetention = 5 * time.Minute
const pluginJobMaxWait = 2 * time.Minute
const pluginJobReconnectGrace = 15 * time.Second
const maxPluginJobReconnectAgents = 1024
const maxPendingPluginJobsPerAgent = 4
const maxPluginJobs = 128

type PluginJobQueue struct {
	mu           sync.Mutex
	agents       map[string]*PluginJobAgent
	reconnecting map[string]pluginJobReconnect
	pending      map[string][]*PluginJob
	batches      map[string]*pluginJobBatch
}

var PluginJobs = newPluginJobQueue()

func newPluginJobQueue() *PluginJobQueue {
	return &PluginJobQueue{
		agents: map[string]*PluginJobAgent{}, reconnecting: map[string]pluginJobReconnect{},
		pending: map[string][]*PluginJob{}, batches: map[string]*pluginJobBatch{},
	}
}

type pluginJobReconnect struct {
	request *pluginjobv1.LeasePluginJobsRequest
	until   time.Time
}

type PluginJobAgent struct {
	Request *pluginjobv1.LeasePluginJobsRequest
	Jobs    chan *PluginJob
	Closed  chan struct{}
	active  *PluginJob
}

type PluginJob struct {
	Lease     *pluginjobv1.PluginLease
	Ctx       context.Context
	Done      chan struct{}
	cancel    context.CancelFunc
	done      *pluginjobv1.ReportPluginJobRequest
	parent    context.Context
	waitUntil time.Time
	duration  time.Duration
}

type pluginJobBatch struct {
	pluginID   string
	digest     string
	generation uint64
	task       pluginjob.Task
	created    time.Time
	jobs       map[string]*PluginJob
	rejected   map[string]pluginjobv1.JobOutcome
}

func (q *PluginJobQueue) Attach(req *pluginjobv1.LeasePluginJobsRequest) (*PluginJobAgent, error) {
	if len(req.StreamChallenge) != 32 || req.AgentId == "" || len(req.Grants) > MaxPluginJobTargets ||
		(req.Availability != pluginjobv1.Availability_AVAILABILITY_READY && len(req.Grants) != 0) {
		return nil, errors.New("invalid plugin capability report")
	}
	switch req.Availability {
	case pluginjobv1.Availability_AVAILABILITY_READY, pluginjobv1.Availability_AVAILABILITY_ROOT_REQUIRED,
		pluginjobv1.Availability_AVAILABILITY_HOST_SETUP_REQUIRED, pluginjobv1.Availability_AVAILABILITY_SANDBOX_UNAVAILABLE:
	default:
		return nil, errors.New("invalid plugin availability")
	}
	if len(req.SupportedTasks) > MaxPluginJobTargets {
		return nil, errors.New("too many advertised plugin tasks")
	}
	type grantKey struct {
		pluginID, digest string
		task             pluginjobv1.PluginTask
	}
	seen := make(map[grantKey]bool, len(req.Grants))
	for _, grant := range req.Grants {
		key := grantKey{grant.GetPluginId(), grant.GetPackageSha256(), grant.GetTask()}
		id, err := hex.DecodeString(grant.GetGrantId())
		if err != nil || len(id) != 16 || !validShort(key.pluginID) || !validDigest(key.digest) || seen[key] ||
			!supportsAgentTask(req, key.task) || len(grant.ProtoReflect().GetUnknown()) != 0 {
			return nil, errors.New("invalid or duplicate local plugin approval")
		}
		seen[key] = true
	}

	q.mu.Lock()
	defer q.mu.Unlock()
	if previous := q.agents[req.AgentId]; previous != nil {
		if bytes.Equal(previous.Request.StreamChallenge, req.StreamChallenge) {
			return nil, errors.New("duplicate plugin stream challenge")
		}
		q.detachLocked(previous)
	}
	agent := &PluginJobAgent{Request: proto.CloneOf(req), Jobs: make(chan *PluginJob, 1), Closed: make(chan struct{})}
	q.agents[req.AgentId] = agent
	delete(q.reconnecting, req.AgentId)
	q.dispatchNextLocked(agent, time.Now())
	return agent, nil
}

func (q *PluginJobQueue) Detach(agent *PluginJobAgent) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.agents[agent.Request.AgentId] == agent {
		if len(agent.Request.Grants) != 0 {
			now := time.Now()
			q.pruneReconnectLocked(now)
			if len(q.reconnecting) < maxPluginJobReconnectAgents {
				q.reconnecting[agent.Request.AgentId] = pluginJobReconnect{
					request: agent.Request, until: now.Add(pluginJobReconnectGrace),
				}
			}
		}
		q.detachLocked(agent)
	}
}

func (q *PluginJobQueue) pruneReconnectLocked(now time.Time) {
	for node, reconnect := range q.reconnecting {
		if !now.Before(reconnect.until) {
			delete(q.reconnecting, node)
		}
	}
}

func (q *PluginJobQueue) detachLocked(agent *PluginJobAgent) {
	delete(q.agents, agent.Request.AgentId)
	if agent.active != nil && agent.active.done == nil {
		q.finishLocked(agent.active, &pluginjobv1.ReportPluginJobRequest{Outcome: pluginjobv1.JobOutcome_JOB_OUTCOME_CANCELLED})
	}
	close(agent.Closed)
}

func (q *PluginJobQueue) dispatchNextLocked(agent *PluginJobAgent, now time.Time) {
	node := agent.Request.AgentId
	if agent.active != nil {
		return
	}
	pending := q.pending[node]
	for len(pending) > 0 {
		job := pending[0]
		pending[0] = nil
		pending = pending[1:]
		if job.done != nil {
			continue
		}
		lease := job.Lease
		if job.parent.Err() != nil {
			q.finishLocked(job, &pluginjobv1.ReportPluginJobRequest{Outcome: pluginjobv1.JobOutcome_JOB_OUTCOME_CANCELLED})
			continue
		}
		if !now.Before(job.waitUntil) {
			q.finishLocked(job, &pluginjobv1.ReportPluginJobRequest{Outcome: pluginjobv1.JobOutcome_JOB_OUTCOME_EXPIRED})
			continue
		}
		grant := findPluginGrant(agent.Request, lease.Grant.PluginId, lease.Grant.PackageSha256, lease.Grant.Task)
		if grant == nil || !pluginJobStillAuthorized(lease) {
			q.finishLocked(job, &pluginjobv1.ReportPluginJobRequest{Outcome: pluginjobv1.JobOutcome_JOB_OUTCOME_DENIED})
			continue
		}
		deadline := now.Add(job.duration)
		lease.Deadline = timestamppb.New(deadline)
		lease.StreamChallenge = agent.Request.StreamChallenge
		lease.Grant = proto.CloneOf(grant)
		job.Ctx, job.cancel = context.WithDeadline(job.parent, deadline)
		agent.active = job
		agent.Jobs <- job
		break
	}
	if len(pending) == 0 {
		delete(q.pending, node)
	} else {
		q.pending[node] = pending
	}
}

func (q *PluginJobQueue) prunePendingLocked(now time.Time) {
	for node, pending := range q.pending {
		pending = slices.DeleteFunc(pending, func(job *PluginJob) bool {
			switch {
			case job.done != nil:
				return true
			case job.parent.Err() != nil:
				q.finishLocked(job, &pluginjobv1.ReportPluginJobRequest{Outcome: pluginjobv1.JobOutcome_JOB_OUTCOME_CANCELLED})
			case !now.Before(job.waitUntil):
				q.finishLocked(job, &pluginjobv1.ReportPluginJobRequest{Outcome: pluginjobv1.JobOutcome_JOB_OUTCOME_EXPIRED})
			default:
				return false
			}
			return true
		})
		if len(pending) == 0 {
			delete(q.pending, node)
		} else {
			q.pending[node] = pending
		}
	}
}

func (q *PluginJobQueue) Status(agentID, short, digest string, task pluginjobv1.PluginTask) (pluginjobv1.Availability, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	agent := q.agents[agentID]
	if agent == nil {
		return pluginjobv1.Availability_AVAILABILITY_UNSPECIFIED, false
	}
	if agent.Request.Availability == pluginjobv1.Availability_AVAILABILITY_READY && !supportsAgentTask(agent.Request, task) {
		return pluginjobv1.Availability_AVAILABILITY_TASK_UNSUPPORTED, false
	}
	return agent.Request.Availability, findPluginGrant(agent.Request, short, digest, task) != nil
}

func supportsAgentTask(req *pluginjobv1.LeasePluginJobsRequest, task pluginjobv1.PluginTask) bool {
	if len(req.SupportedTasks) == 0 {
		// The first Agent implementation advertised only the CPU probe.
		return task == pluginjobv1.PluginTask_PLUGIN_TASK_CPU_STEAL_SAMPLE
	}
	return task != pluginjobv1.PluginTask_PLUGIN_TASK_UNSPECIFIED && slices.Contains(req.SupportedTasks, task)
}

func findPluginGrant(request *pluginjobv1.LeasePluginJobsRequest, short, digest string, task pluginjobv1.PluginTask) *pluginjobv1.PluginGrant {
	for _, grant := range request.Grants {
		if grant.PluginId == short && grant.PackageSha256 == digest && grant.Task == task {
			return grant
		}
	}
	return nil
}

func (q *PluginJobQueue) submit(ctx context.Context, short, digest string, generation uint64, task pluginjob.Task, params []byte, targets, denied []string) (string, error) {
	if len(targets)+len(denied) == 0 || len(targets) > MaxPluginJobTargets || len(denied) > maxLegacyInventory || generation == 0 {
		return "", errors.New("invalid plugin job targets")
	}
	template := &pluginjobv1.PluginLease{}
	if err := task.DecodeParameters(template, params); err != nil {
		return "", err
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	now := time.Now()
	q.pruneReconnectLocked(now)
	q.prunePendingLocked(now)
	for id, batch := range q.batches {
		if now.Sub(batch.created) >= pluginJobRetention {
			delete(q.batches, id)
		}
	}
	if len(q.batches) >= maxPluginJobs {
		return "", errors.New("plugin job queue is full")
	}
	batchID := uuid.NewString()
	batch := &pluginJobBatch{
		pluginID: short, digest: digest, generation: generation, task: task, created: now,
		jobs: make(map[string]*PluginJob), rejected: make(map[string]pluginjobv1.JobOutcome),
	}
	for _, node := range denied {
		batch.rejected[node] = pluginjobv1.JobOutcome_JOB_OUTCOME_DENIED
	}
	for _, node := range targets {
		agent := q.agents[node]
		request, waitUntil := q.reconnecting[node].request, q.reconnecting[node].until
		if agent != nil {
			request, waitUntil = agent.Request, now.Add(pluginJobMaxWait)
		}
		if request == nil || request.Availability != pluginjobv1.Availability_AVAILABILITY_READY || !supportsAgentTask(request, task.ID) {
			batch.rejected[node] = pluginjobv1.JobOutcome_JOB_OUTCOME_DENIED
			continue
		}
		grant := findPluginGrant(request, short, digest, task.ID)
		if grant == nil {
			batch.rejected[node] = pluginjobv1.JobOutcome_JOB_OUTCOME_DENIED
			continue
		}
		if !pluginJobStillAuthorized(&pluginjobv1.PluginLease{AgentId: node, Grant: grant, RuntimeGeneration: generation}) {
			batch.rejected[node] = pluginjobv1.JobOutcome_JOB_OUTCOME_DENIED
			continue
		}
		if len(q.pending[node]) >= maxPendingPluginJobsPerAgent {
			batch.rejected[node] = pluginjobv1.JobOutcome_JOB_OUTCOME_FAILED
			continue
		}
		lease := proto.CloneOf(template)
		lease.AgentId = node
		lease.JobId, lease.LeaseId = uuid.NewString(), uuid.NewString()
		lease.Grant, lease.RuntimeGeneration = proto.CloneOf(grant), generation
		job := &PluginJob{
			Done: make(chan struct{}), Lease: lease, parent: ctx,
			waitUntil: waitUntil, duration: task.Timeout,
		}
		batch.jobs[node] = job
		q.pending[node] = append(q.pending[node], job)
		if agent != nil {
			q.dispatchNextLocked(agent, now)
		}
	}
	q.batches[batchID] = batch
	return batchID, nil
}

func (q *PluginJobQueue) ConfirmDispatch(agent *PluginJobAgent, job *PluginJob) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.agents[agent.Request.AgentId] == agent && agent.active == job && job.done == nil && job.Ctx.Err() == nil &&
		pluginJobStillAuthorized(job.Lease)
}

func (q *PluginJobQueue) Finish(job *PluginJob, outcome pluginjobv1.JobOutcome) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.finishLocked(job, &pluginjobv1.ReportPluginJobRequest{Outcome: outcome})
}

func (q *PluginJobQueue) finishLocked(job *PluginJob, report *pluginjobv1.ReportPluginJobRequest) {
	if job.done == nil {
		job.done = report
		if job.cancel != nil {
			job.cancel()
		}
		close(job.Done)
	}
}

func (q *PluginJobQueue) Report(report *pluginjobv1.ReportPluginJobRequest) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	agent := q.agents[report.AgentId]
	if agent == nil || agent.active == nil || !bytes.Equal(agent.Request.StreamChallenge, report.StreamChallenge) {
		return errors.New("plugin result does not match an active Agent stream")
	}
	job := agent.active
	if job.Lease.JobId != report.JobId || job.Lease.LeaseId != report.LeaseId {
		return errors.New("plugin result does not match the active lease")
	}
	if job.done != nil {
		if proto.Equal(job.done, report) {
			return nil
		}
		return errors.New("plugin result is already final")
	}
	if job.Ctx.Err() != nil || !pluginJobStillAuthorized(job.Lease) {
		return errors.New("plugin lease has expired or permission has been withdrawn")
	}
	switch report.Outcome {
	case pluginjobv1.JobOutcome_JOB_OUTCOME_SUCCEEDED:
		task, ok := pluginjob.ByID(job.Lease.Grant.Task)
		if !ok {
			return errors.New("unknown plugin task")
		}
		if _, valid := task.Result(report); !valid {
			return errors.New("invalid plugin task result")
		}
		if result := report.GetMediaUnlockProbe(); result != nil && !pluginjob.MediaUnlockResultMatches(job.Lease.GetMediaUnlockProbe(), result) {
			return errors.New("media unlock results do not match the requested groups and address family")
		}
	case pluginjobv1.JobOutcome_JOB_OUTCOME_DENIED, pluginjobv1.JobOutcome_JOB_OUTCOME_FAILED,
		pluginjobv1.JobOutcome_JOB_OUTCOME_CANCELLED, pluginjobv1.JobOutcome_JOB_OUTCOME_EXPIRED:
		if report.Result != nil {
			return errors.New("failed plugin task must not carry a result")
		}
	default:
		return errors.New("invalid plugin job outcome")
	}
	q.finishLocked(job, proto.CloneOf(report))
	return nil
}

func (q *PluginJobQueue) cancelDeselected(short, digest string, targets []string) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for node, pending := range q.pending {
		if slices.Contains(targets, node) {
			continue
		}
		for _, job := range pending {
			grant := job.Lease.Grant
			if grant.PluginId == short && grant.PackageSha256 == digest {
				q.finishLocked(job, &pluginjobv1.ReportPluginJobRequest{Outcome: pluginjobv1.JobOutcome_JOB_OUTCOME_CANCELLED})
			}
		}
	}
	q.prunePendingLocked(time.Now())
	for _, agent := range q.agents {
		if agent.active == nil {
			continue
		}
		lease := agent.active.Lease
		if lease.Grant.PluginId == short && lease.Grant.PackageSha256 == digest && !slices.Contains(targets, lease.AgentId) {
			agent.active.cancel()
		}
	}
}
