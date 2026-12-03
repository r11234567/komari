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
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const MaxPluginJobTargets = 128
const pluginJobDuration = 15 * time.Second
const pluginJobRetention = 2 * time.Minute
const maxPluginJobs = 128

type PluginJobQueue struct {
	mu      sync.Mutex
	agents  map[string]*PluginJobAgent
	batches map[string]*pluginJobBatch
}

var PluginJobs = newPluginJobQueue()

func newPluginJobQueue() *PluginJobQueue {
	return &PluginJobQueue{agents: map[string]*PluginJobAgent{}, batches: map[string]*pluginJobBatch{}}
}

type PluginJobAgent struct {
	Request *pluginjobv1.LeasePluginJobsRequest
	Jobs    chan *PluginJob
	Closed  chan struct{}
	active  *PluginJob
}

type PluginJob struct {
	Lease  *pluginjobv1.PluginLease
	Ctx    context.Context
	Done   chan struct{}
	cancel context.CancelFunc
	done   *pluginjobv1.ReportPluginJobRequest
}

type pluginJobBatch struct {
	pluginID   string
	digest     string
	generation uint64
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
	type grantKey struct{ pluginID, digest string }
	seen := make(map[grantKey]bool, len(req.Grants))
	for _, grant := range req.Grants {
		key := grantKey{grant.GetPluginId(), grant.GetPackageSha256()}
		id, err := hex.DecodeString(grant.GetGrantId())
		if err != nil || len(id) != 16 || !validShort(key.pluginID) || !validDigest(key.digest) || seen[key] ||
			grant.GetTask() != pluginjobv1.PluginTask_PLUGIN_TASK_CPU_STEAL_SAMPLE || len(grant.ProtoReflect().GetUnknown()) != 0 {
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
	return agent, nil
}

func (q *PluginJobQueue) Detach(agent *PluginJobAgent) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.agents[agent.Request.AgentId] == agent {
		q.detachLocked(agent)
	}
}

func (q *PluginJobQueue) detachLocked(agent *PluginJobAgent) {
	delete(q.agents, agent.Request.AgentId)
	if agent.active != nil && agent.active.done == nil {
		q.finishLocked(agent.active, &pluginjobv1.ReportPluginJobRequest{Outcome: pluginjobv1.JobOutcome_JOB_OUTCOME_CANCELLED})
	}
	close(agent.Closed)
}

func (q *PluginJobQueue) Status(agentID, short, digest string) (pluginjobv1.Availability, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	agent := q.agents[agentID]
	if agent == nil {
		return pluginjobv1.Availability_AVAILABILITY_UNSPECIFIED, false
	}
	return agent.Request.Availability, findPluginGrant(agent, short, digest) != nil
}

func findPluginGrant(agent *PluginJobAgent, short, digest string) *pluginjobv1.PluginGrant {
	for _, grant := range agent.Request.Grants {
		if grant.PluginId == short && grant.PackageSha256 == digest {
			return grant
		}
	}
	return nil
}

func (q *PluginJobQueue) submit(ctx context.Context, short, digest string, generation uint64, targets, denied []string) (string, error) {
	if len(targets)+len(denied) == 0 || len(targets) > MaxPluginJobTargets || len(denied) > maxLegacyCPUInventory || generation == 0 {
		return "", errors.New("invalid plugin job targets")
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return "", err
	}
	now := time.Now()
	for id, batch := range q.batches {
		if now.Sub(batch.created) >= pluginJobRetention {
			delete(q.batches, id)
		}
	}
	if len(q.batches) >= maxPluginJobs {
		return "", errors.New("plugin job queue is full")
	}
	batchID := uuid.NewString()
	batch := &pluginJobBatch{short, digest, generation, now, map[string]*PluginJob{}, map[string]pluginjobv1.JobOutcome{}}
	for _, node := range denied {
		batch.rejected[node] = pluginjobv1.JobOutcome_JOB_OUTCOME_DENIED
	}
	for _, node := range targets {
		agent := q.agents[node]
		if agent == nil || agent.Request.Availability != pluginjobv1.Availability_AVAILABILITY_READY {
			batch.rejected[node] = pluginjobv1.JobOutcome_JOB_OUTCOME_DENIED
			continue
		}
		grant := findPluginGrant(agent, short, digest)
		if grant == nil {
			batch.rejected[node] = pluginjobv1.JobOutcome_JOB_OUTCOME_DENIED
			continue
		}
		if !pluginJobStillAuthorized(&pluginjobv1.PluginLease{AgentId: node, Grant: grant, RuntimeGeneration: generation}) {
			batch.rejected[node] = pluginjobv1.JobOutcome_JOB_OUTCOME_DENIED
			continue
		}
		if agent.active != nil {
			batch.rejected[node] = pluginjobv1.JobOutcome_JOB_OUTCOME_FAILED
			continue
		}
		deadline := now.Add(pluginJobDuration)
		runCtx, cancel := context.WithDeadline(ctx, deadline)
		job := &PluginJob{Ctx: runCtx, cancel: cancel, Done: make(chan struct{}), Lease: &pluginjobv1.PluginLease{
			AgentId: node, StreamChallenge: agent.Request.StreamChallenge, JobId: uuid.NewString(), LeaseId: uuid.NewString(),
			Grant: proto.CloneOf(grant), RuntimeGeneration: generation, Deadline: timestamppb.New(deadline),
			Parameters: &pluginjobv1.PluginLease_CpuStealSample{CpuStealSample: &pluginjobv1.CpuStealSampleRequest{}},
		}}
		agent.active, batch.jobs[node] = job, job
		agent.Jobs <- job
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
		job.cancel()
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
		sample := report.GetCpuStealSample()
		if sample == nil || sample.ObservedAt == nil || sample.ObservedAt.CheckValid() != nil ||
			sample.TotalTicks == 0 || sample.StealTicks > sample.TotalTicks {
			return errors.New("invalid CPU steal result")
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
