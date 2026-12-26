package plugin

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"log"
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
const pluginJobRetention = 7 * time.Minute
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
	changes      chan struct{}
}

var PluginJobs = newPluginJobQueue()

func newPluginJobQueue() *PluginJobQueue {
	return &PluginJobQueue{
		agents: map[string]*PluginJobAgent{}, reconnecting: map[string]pluginJobReconnect{},
		pending: map[string][]*PluginJob{}, batches: map[string]*pluginJobBatch{}, changes: make(chan struct{}),
	}
}

type pluginJobReconnect struct {
	request         *pluginjobv1.LeasePluginJobsRequest
	until           time.Time
	cleanRefresh    bool
	timer           *time.Timer
	streamChallenge []byte
	recentReports   map[string]*pluginjobv1.ReportPluginJobRequest
}

type PluginJobAgent struct {
	Request       *pluginjobv1.LeasePluginJobsRequest
	Jobs          chan *PluginJob
	Closed        chan struct{}
	active        *PluginJob
	recentReports map[string]*pluginjobv1.ReportPluginJobRequest
	recentOrder   []string
}

const maxRecentPluginJobReports = 16

func pluginJobReportKey(jobID, leaseID string) string {
	return jobID + "\x00" + leaseID
}

func (a *PluginJobAgent) recordRecentReport(report *pluginjobv1.ReportPluginJobRequest) {
	if a == nil || report == nil || report.JobId == "" || report.LeaseId == "" {
		return
	}
	key := pluginJobReportKey(report.JobId, report.LeaseId)
	if a.recentReports == nil {
		a.recentReports = make(map[string]*pluginjobv1.ReportPluginJobRequest, maxRecentPluginJobReports)
	}
	if _, exists := a.recentReports[key]; !exists {
		if len(a.recentOrder) >= maxRecentPluginJobReports {
			evict := a.recentOrder[0]
			a.recentOrder[0] = ""
			a.recentOrder = a.recentOrder[1:]
			delete(a.recentReports, evict)
		}
		a.recentOrder = append(a.recentOrder, key)
	}
	a.recentReports[key] = proto.CloneOf(report)
}

type PluginJob struct {
	Lease           *pluginjobv1.PluginLease
	Ctx             context.Context
	Done            chan struct{}
	cancel          context.CancelFunc
	done            *pluginjobv1.ReportPluginJobRequest
	finishedAt      time.Time
	serverCancelled bool
	parent          context.Context
	waitUntil       time.Time
	duration        time.Duration
	parameters      []byte
	task            pluginjob.Task
}

// ServerCancelled reports whether the panel cancelled this job before the Agent
// reported a result. It is safe to call after <-job.Done completes.
func (j *PluginJob) ServerCancelled() bool {
	if j == nil {
		return false
	}
	return j.serverCancelled
}

func syntheticOutcomeReport(lease *pluginjobv1.PluginLease, outcome pluginjobv1.JobOutcome) *pluginjobv1.ReportPluginJobRequest {
	report := &pluginjobv1.ReportPluginJobRequest{Outcome: outcome}
	if lease != nil {
		report.AgentId = lease.AgentId
		report.StreamChallenge = slices.Clone(lease.StreamChallenge)
		report.JobId = lease.JobId
		report.LeaseId = lease.LeaseId
	}
	return report
}

func sameTerminalReport(prev, incoming *pluginjobv1.ReportPluginJobRequest) bool {
	if prev == nil || incoming == nil {
		return false
	}
	if proto.Equal(prev, incoming) {
		return true
	}
	if len(incoming.ProtoReflect().GetUnknown()) != 0 ||
		incoming.Result != nil || incoming.TaskResult != nil ||
		prev.Result != nil || prev.TaskResult != nil {
		return false
	}
	if incoming.Outcome != pluginjobv1.JobOutcome_JOB_OUTCOME_CANCELLED &&
		incoming.Outcome != pluginjobv1.JobOutcome_JOB_OUTCOME_EXPIRED {
		return false
	}
	if prev.Outcome != incoming.Outcome {
		return false
	}
	if prev.AgentId != incoming.AgentId || prev.JobId != incoming.JobId ||
		prev.LeaseId != incoming.LeaseId || !bytes.Equal(prev.StreamChallenge, incoming.StreamChallenge) {
		return false
	}
	return pluginjob.ValidJobDiagnostic(incoming.Outcome, incoming.Error)
}

type pluginJobBatch struct {
	pluginID   string
	digest     string
	generation uint64
	task       pluginjob.Task
	created    time.Time
	jobs       map[string]*PluginJob
	rejected   map[string]pluginjobv1.JobOutcome
	legacyRun  string
}

func grantPermittedOnRequest(req *pluginjobv1.LeasePluginJobsRequest, key pluginjob.TaskKey) bool {
	if req.Availability == pluginjobv1.Availability_AVAILABILITY_READY {
		return true
	}
	return req.Availability == pluginjobv1.Availability_AVAILABILITY_SANDBOX_UNAVAILABLE &&
		key == (pluginjob.TaskKey{Name: "host.exec", Version: 1})
}

func (q *PluginJobQueue) Attach(req *pluginjobv1.LeasePluginJobsRequest) (*PluginJobAgent, error) {
	if len(req.StreamChallenge) != 32 || req.AgentId == "" || len(req.Grants) > MaxPluginJobTargets ||
		len(req.ProtoReflect().GetUnknown()) != 0 ||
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
		task             pluginjob.TaskKey
	}
	versioned := req.GetVersioned()
	if versioned != nil {
		if len(versioned.SupportedTasks) > MaxPluginJobTargets || len(versioned.Grants) > MaxPluginJobTargets ||
			len(versioned.PolicyTasks) > MaxPluginJobTargets || len(versioned.TaskDiagnostics) > MaxPluginJobTargets ||
			len(versioned.ExportNames) > 32 ||
			len(versioned.ProtoReflect().GetUnknown()) != 0 ||
			pluginjobv1.SandboxDiagnostic_name[int32(versioned.SandboxDiagnostic)] == "" ||
			!validDiagnosticDetail(versioned.SandboxDiagnosticDetail) {
			return nil, errors.New("invalid versioned plugin capability report")
		}
		seenDiagnostics := make(map[pluginjob.TaskKey]bool, len(versioned.TaskDiagnostics))
		for _, entry := range versioned.TaskDiagnostics {
			if entry == nil || len(entry.ProtoReflect().GetUnknown()) != 0 ||
				pluginjobv1.TaskDiagnostic_name[int32(entry.Diagnostic)] == "" ||
				!validDiagnosticDetail(entry.Detail) {
				return nil, errors.New("invalid versioned plugin capability report")
			}
			key, ok := pluginjob.KeyFromRef(entry.Task)
			if !ok || seenDiagnostics[key] {
				return nil, errors.New("invalid versioned plugin capability report")
			}
			seenDiagnostics[key] = true
		}
		switch versioned.ProbePolicyState {
		case pluginjobv1.ProbePolicyState_PROBE_POLICY_STATE_UNSPECIFIED, pluginjobv1.ProbePolicyState_PROBE_POLICY_STATE_ENABLED:
		case pluginjobv1.ProbePolicyState_PROBE_POLICY_STATE_DISABLED, pluginjobv1.ProbePolicyState_PROBE_POLICY_STATE_PANEL_KEY_REQUIRED:
			if len(versioned.PolicyTasks) != 0 {
				return nil, errors.New("unavailable probe policy advertised runnable tasks")
			}
		}
		seen := make(map[pluginjob.TaskKey]bool, len(versioned.SupportedTasks))
		for _, ref := range versioned.SupportedTasks {
			key, valid := pluginjob.KeyFromRef(ref)
			if task, _ := pluginjob.ByKey(key); !valid || seen[key] || task.PolicyTask {
				return nil, errors.New("invalid or duplicate versioned task")
			}
			seen[key] = true
		}
		for _, ref := range versioned.PolicyTasks {
			key, valid := pluginjob.KeyFromRef(ref)
			if task, known := pluginjob.ByKey(key); !valid || seen[key] || (known && !task.PolicyTask) {
				return nil, errors.New("invalid or duplicate policy-controlled task")
			}
			seen[key] = true
		}
		if (len(versioned.ExportNames) != 0) != seen[pluginjob.TaskKey{Name: "export.read", Version: 1}] {
			return nil, errors.New("export names do not match export capability")
		}
		names := make(map[string]bool, len(versioned.ExportNames))
		for _, name := range versioned.ExportNames {
			if !pluginjob.ValidExportName(name) || names[name] {
				return nil, errors.New("invalid or duplicate export name")
			}
			names[name] = true
		}
	}
	for index, grants := range [][]*pluginjobv1.PluginGrant{req.Grants, versioned.GetGrants()} {
		seen := make(map[grantKey]bool, len(grants))
		for _, grant := range grants {
			key, valid, isVersioned := pluginGrantKey(grant)
			identity := grantKey{grant.GetPluginId(), grant.GetPackageSha256(), key}
			id, err := hex.DecodeString(grant.GetGrantId())
			if !valid || isVersioned != (index == 1) || err != nil || len(id) != 16 ||
				len(grant.ProtoReflect().GetUnknown()) != 0 ||
				!validShort(identity.pluginID) || !validDigest(identity.digest) || seen[identity] ||
				!supportsAgentTask(req, key, isVersioned) || !grantPermittedOnRequest(req, key) {
				return nil, errors.New("invalid or duplicate local plugin approval")
			}
			seen[identity] = true
		}
	}

	q.mu.Lock()
	defer q.mu.Unlock()
	if previous := q.agents[req.AgentId]; previous != nil {
		if bytes.Equal(previous.Request.StreamChallenge, req.StreamChallenge) {
			return nil, errors.New("duplicate plugin stream challenge")
		}
		q.detachLocked(previous, false)
	}
	agent := &PluginJobAgent{Request: proto.CloneOf(req), Jobs: make(chan *PluginJob, 1), Closed: make(chan struct{})}
	if versioned != nil {
		logPluginAgentDiagnostics(req.AgentId, versioned)
	}
	q.agents[req.AgentId] = agent
	q.stopReconnectTimerLocked(req.AgentId)
	delete(q.reconnecting, req.AgentId)
	q.notifyLocked()
	q.dispatchNextLocked(agent, time.Now())
	return agent, nil
}

func (q *PluginJobQueue) Detach(agent *PluginJobAgent) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.detachWithReconnectLocked(agent, false)
}

// RefreshIdle ends an idle stream without racing queued work.
func (q *PluginJobQueue) RefreshIdle(agent *PluginJobAgent) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if agent.active != nil {
		return false
	}
	q.detachWithReconnectLocked(agent, true)
	return true
}

// RefreshAfterJob finishes the current job slot and ends the stream for a
// scheduled refresh while keeping UI target readiness across the brief gap.
func (q *PluginJobQueue) RefreshAfterJob(agent *PluginJobAgent, job *PluginJob) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.agents[agent.Request.AgentId] != agent || agent.active != job || job.done == nil {
		return false
	}
	agent.active = nil
	q.detachWithReconnectLocked(agent, true)
	return true
}

func (q *PluginJobQueue) stopReconnectTimerLocked(node string) {
	if reconnect, ok := q.reconnecting[node]; ok && reconnect.timer != nil {
		reconnect.timer.Stop()
	}
}

func (q *PluginJobQueue) expireReconnect(agentID string, until time.Time) {
	q.mu.Lock()
	defer q.mu.Unlock()
	reconnect, ok := q.reconnecting[agentID]
	if !ok || !reconnect.until.Equal(until) {
		return
	}
	delete(q.reconnecting, agentID)
	q.notifyLocked()
}

func (q *PluginJobQueue) detachWithReconnectLocked(agent *PluginJobAgent, cleanRefresh bool) {
	node := agent.Request.AgentId
	if q.agents[node] == agent {
		now := time.Now()
		q.pruneReconnectLocked(now)
		q.stopReconnectTimerLocked(node)
		notify := !cleanRefresh
		if len(q.reconnecting) < maxPluginJobReconnectAgents {
			until := now.Add(pluginJobReconnectGrace)
			var timer *time.Timer
			if cleanRefresh {
				timer = time.AfterFunc(pluginJobReconnectGrace, func() {
					q.expireReconnect(node, until)
				})
			}
			q.detachLocked(agent, notify)
			if agent.active != nil && agent.active.done != nil {
				agent.recordRecentReport(agent.active.done)
			}
			var recent map[string]*pluginjobv1.ReportPluginJobRequest
			if len(agent.recentReports) > 0 {
				recent = make(map[string]*pluginjobv1.ReportPluginJobRequest, len(agent.recentReports))
				for key, report := range agent.recentReports {
					recent[key] = proto.CloneOf(report)
				}
			}
			q.reconnecting[node] = pluginJobReconnect{
				request:         agent.Request,
				until:           until,
				cleanRefresh:    cleanRefresh,
				timer:           timer,
				streamChallenge: slices.Clone(agent.Request.StreamChallenge),
				recentReports:   recent,
			}
			return
		}
		notify = true
		q.detachLocked(agent, notify)
	}
}

func (q *PluginJobQueue) pruneReconnectLocked(now time.Time) {
	for node, reconnect := range q.reconnecting {
		if !now.Before(reconnect.until) {
			if reconnect.timer != nil {
				reconnect.timer.Stop()
			}
			delete(q.reconnecting, node)
		}
	}
}

func (q *PluginJobQueue) detachLocked(agent *PluginJobAgent, notify bool) {
	delete(q.agents, agent.Request.AgentId)
	if notify {
		q.notifyLocked()
	}
	if agent.active != nil && agent.active.done == nil {
		q.finishLocked(agent.active, syntheticOutcomeReport(agent.active.Lease, pluginjobv1.JobOutcome_JOB_OUTCOME_CANCELLED))
	}
	close(agent.Closed)
}

func (q *PluginJobQueue) TargetChanges() <-chan struct{} {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.changes
}

func (q *PluginJobQueue) notifyLocked() {
	close(q.changes)
	q.changes = make(chan struct{})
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
		if availability, approved := pluginTaskStatus(agent.Request, lease.Grant.PluginId, lease.Grant.PackageSha256, job.task.Key()); availability != pluginjobv1.Availability_AVAILABILITY_READY || !approved {
			q.finishLocked(job, &pluginjobv1.ReportPluginJobRequest{Outcome: pluginjobv1.JobOutcome_JOB_OUTCOME_DENIED})
			continue
		}
		grant := findPluginGrant(agent.Request, lease.Grant.PluginId, lease.Grant.PackageSha256, job.task.Key())
		if grant != nil {
			lease.Grant = proto.CloneOf(grant)
		}
		if grant == nil || !pluginJobStillAuthorized(lease) {
			q.finishLocked(job, &pluginjobv1.ReportPluginJobRequest{Outcome: pluginjobv1.JobOutcome_JOB_OUTCOME_DENIED})
			continue
		}
		if err := job.task.DecodeParameters(lease, job.parameters); err != nil {
			q.finishLocked(job, &pluginjobv1.ReportPluginJobRequest{Outcome: pluginjobv1.JobOutcome_JOB_OUTCOME_FAILED})
			continue
		}
		if job.task.Name == "export.read" {
			value, _ := job.task.Parameters(lease)
			read := value.(*pluginjobv1.ExportReadRequest)
			if !slices.Contains(agent.Request.GetVersioned().GetExportNames(), read.ExportName) {
				q.finishLocked(job, &pluginjobv1.ReportPluginJobRequest{Outcome: pluginjobv1.JobOutcome_JOB_OUTCOME_DENIED})
				continue
			}
		} else if job.task.Name == "sandbox.exec" || job.task.Name == "sandbox.execNet" {
			if value, ok := job.task.Parameters(lease); ok {
				execReq := value.(*pluginjobv1.SandboxExecRequest)
				missingExport := false
				for _, name := range execReq.GetExportNames() {
					if !slices.Contains(agent.Request.GetVersioned().GetExportNames(), name) {
						missingExport = true
						break
					}
				}
				if missingExport {
					q.finishLocked(job, &pluginjobv1.ReportPluginJobRequest{Outcome: pluginjobv1.JobOutcome_JOB_OUTCOME_DENIED})
					continue
				}
			}
		}
		job.parameters = nil
		deadline := now.Add(job.duration)
		lease.Deadline = timestamppb.New(deadline)
		lease.StreamChallenge = agent.Request.StreamChallenge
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

func (q *PluginJobQueue) Status(agentID, short, digest string, task pluginjob.TaskKey) (pluginjobv1.Availability, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	var request *pluginjobv1.LeasePluginJobsRequest
	if agent := q.agents[agentID]; agent != nil {
		request = agent.Request
	} else if reconnect := q.reconnecting[agentID]; time.Now().Before(reconnect.until) {
		request = reconnect.request
	}
	return pluginTaskStatus(request, short, digest, task)
}

func (q *PluginJobQueue) LiveStatus(agentID, short, digest string, tasks []pluginjob.Task, exports []string) (bool, []*pluginjobv1.PluginJobTaskStatus) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if agent := q.agents[agentID]; agent != nil {
		return pluginTaskStatuses(agent.Request, short, digest, tasks, exports)
	}
	return pluginTaskStatuses(nil, short, digest, tasks, exports)
}

// TargetStatuses keeps a preparation reason visible during a short reconnect,
// and preserves ready state during a scheduled stream refresh grace window.
func (q *PluginJobQueue) TargetStatuses(agentID, short, digest string, tasks []pluginjob.Task, exports []string) []*pluginjobv1.PluginJobTaskStatus {
	q.mu.Lock()
	defer q.mu.Unlock()
	if agent := q.agents[agentID]; agent != nil {
		_, statuses := pluginTaskStatuses(agent.Request, short, digest, tasks, exports)
		return statuses
	}
	if reconnect := q.reconnecting[agentID]; time.Now().Before(reconnect.until) {
		ready, statuses := pluginTaskStatuses(reconnect.request, short, digest, tasks, exports)
		if !ready || reconnect.cleanRefresh {
			return statuses
		}
	}
	_, statuses := pluginTaskStatuses(nil, short, digest, tasks, exports)
	return statuses
}

func validDiagnosticDetail(detail string) bool {
	if len(detail) > 160 {
		return false
	}
	for i := 0; i < len(detail); i++ {
		if detail[i] < 0x20 || detail[i] > 0x7e {
			return false
		}
	}
	return true
}

func logPluginAgentDiagnostics(agentID string, versioned *pluginjobv1.VersionedTaskCapabilities) {
	if versioned.SandboxDiagnostic != pluginjobv1.SandboxDiagnostic_SANDBOX_DIAGNOSTIC_UNSPECIFIED {
		if versioned.SandboxDiagnosticDetail != "" {
			log.Printf("Plugin job stream %s sandbox diagnostic=%s detail=%q", agentID, versioned.SandboxDiagnostic.String(), versioned.SandboxDiagnosticDetail)
		} else {
			log.Printf("Plugin job stream %s sandbox diagnostic=%s", agentID, versioned.SandboxDiagnostic.String())
		}
	}
	for _, entry := range versioned.TaskDiagnostics {
		if entry.Diagnostic == pluginjobv1.TaskDiagnostic_TASK_DIAGNOSTIC_UNSPECIFIED ||
			entry.Diagnostic == pluginjobv1.TaskDiagnostic_TASK_DIAGNOSTIC_READY {
			continue
		}
		if entry.Detail != "" {
			log.Printf("Plugin job stream %s task=%s@%d diagnostic=%s detail=%q", agentID, entry.GetTask().GetName(), entry.GetTask().GetVersion(), entry.Diagnostic.String(), entry.Detail)
		} else {
			log.Printf("Plugin job stream %s task=%s@%d diagnostic=%s", agentID, entry.GetTask().GetName(), entry.GetTask().GetVersion(), entry.Diagnostic.String())
		}
	}
}

func (q *PluginJobQueue) diagnosticRequestLocked(agentID string) *pluginjobv1.LeasePluginJobsRequest {
	if agent := q.agents[agentID]; agent != nil {
		return agent.Request
	}
	if reconnect := q.reconnecting[agentID]; time.Now().Before(reconnect.until) {
		return reconnect.request
	}
	return nil
}

func (q *PluginJobQueue) SandboxDiagnostic(agentID string) pluginjobv1.SandboxDiagnostic {
	q.mu.Lock()
	defer q.mu.Unlock()
	return pluginSandboxDiagnostic(q.diagnosticRequestLocked(agentID))
}

func (q *PluginJobQueue) SandboxDiagnosticDetail(agentID string) string {
	q.mu.Lock()
	defer q.mu.Unlock()
	return pluginSandboxDiagnosticDetail(q.diagnosticRequestLocked(agentID))
}

func (q *PluginJobQueue) SupportsPreparePlugin(agentID string) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.diagnosticRequestLocked(agentID).GetVersioned().GetSupportsPreparePlugin()
}

func (q *PluginJobQueue) CapabilityFlags(agentID string) (egressApproved, egressDenied, supportsSandboxExec, supportsHostExec bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	v := q.diagnosticRequestLocked(agentID).GetVersioned()
	return v.GetSandboxEgressApproved(), v.GetSandboxEgressDenied(), v.GetSupportsSandboxExec(), v.GetSupportsHostExec()
}

func pluginTaskReadiness(request *pluginjobv1.LeasePluginJobsRequest, key pluginjob.TaskKey) (pluginjobv1.TaskDiagnostic, string) {
	for _, entry := range request.GetVersioned().GetTaskDiagnostics() {
		if entryKey, ok := pluginjob.KeyFromRef(entry.GetTask()); ok && entryKey == key {
			return entry.GetDiagnostic(), entry.GetDetail()
		}
	}
	return pluginjobv1.TaskDiagnostic_TASK_DIAGNOSTIC_UNSPECIFIED, ""
}

func pluginSandboxDiagnostic(request *pluginjobv1.LeasePluginJobsRequest) pluginjobv1.SandboxDiagnostic {
	switch request.GetAvailability() {
	case pluginjobv1.Availability_AVAILABILITY_SANDBOX_UNAVAILABLE, pluginjobv1.Availability_AVAILABILITY_HOST_SETUP_REQUIRED:
		return request.GetVersioned().GetSandboxDiagnostic()
	default:
		return pluginjobv1.SandboxDiagnostic_SANDBOX_DIAGNOSTIC_UNSPECIFIED
	}
}

func pluginSandboxDiagnosticDetail(request *pluginjobv1.LeasePluginJobsRequest) string {
	switch request.GetAvailability() {
	case pluginjobv1.Availability_AVAILABILITY_SANDBOX_UNAVAILABLE, pluginjobv1.Availability_AVAILABILITY_HOST_SETUP_REQUIRED:
		return request.GetVersioned().GetSandboxDiagnosticDetail()
	default:
		return ""
	}
}

func pluginTaskStatuses(request *pluginjobv1.LeasePluginJobsRequest, short, digest string, tasks []pluginjob.Task, exports []string) (bool, []*pluginjobv1.PluginJobTaskStatus) {
	ready := len(tasks) > 0
	statuses := make([]*pluginjobv1.PluginJobTaskStatus, 0, len(tasks))
	for _, task := range tasks {
		availability, approved := pluginTaskStatus(request, short, digest, task.Key())
		var missingExports []string
		requiresExportCheck := task.Name == "export.read" || ((task.Name == "sandbox.exec" || task.Name == "sandbox.execNet") && len(exports) > 0)
		if requiresExportCheck && (availability == pluginjobv1.Availability_AVAILABILITY_READY ||
			request.GetVersioned().GetProbePolicyState() == pluginjobv1.ProbePolicyState_PROBE_POLICY_STATE_ENABLED) {
			for _, name := range exports {
				if !slices.Contains(request.GetVersioned().GetExportNames(), name) {
					missingExports = append(missingExports, name)
				}
			}
			if len(missingExports) > 0 {
				availability, approved = pluginjobv1.Availability_AVAILABILITY_EXPORT_REQUIRED, false
			}
		}
		var sandboxDiag pluginjobv1.SandboxDiagnostic
		var sandboxDetail string
		if availability == pluginjobv1.Availability_AVAILABILITY_SANDBOX_UNAVAILABLE ||
			availability == pluginjobv1.Availability_AVAILABILITY_HOST_SETUP_REQUIRED {
			sandboxDiag = pluginSandboxDiagnostic(request)
			sandboxDetail = pluginSandboxDiagnosticDetail(request)
		}
		taskDiag, taskDetail := pluginTaskReadiness(request, task.Key())
		if task.Name == "sandbox.execNet" && availability == pluginjobv1.Availability_AVAILABILITY_READY && !approved {
			taskDiag = pluginjobv1.TaskDiagnostic_TASK_DIAGNOSTIC_EGRESS_APPROVAL_REQUIRED
		}
		ready = ready && availability == pluginjobv1.Availability_AVAILABILITY_READY && approved
		statuses = append(statuses, &pluginjobv1.PluginJobTaskStatus{
			Task: task.Name, Version: task.Version, Availability: availability, LocallyApproved: approved, MissingExports: missingExports,
			Diagnostic: taskDiag, SandboxDiagnostic: sandboxDiag, DiagnosticDetail: taskDetail, SandboxDiagnosticDetail: sandboxDetail,
		})
	}
	return ready, statuses
}

// CanEnable requires a live stream. A reconnect snapshot can preserve an
// existing selection during a short gap, but cannot authorize a new node.
func (q *PluginJobQueue) CanEnable(agentID, short, digest string, tasks []pluginjob.Task, exports []string) bool {
	ready, _ := q.LiveStatus(agentID, short, digest, tasks, exports)
	return ready
}

// CanDispatch allows TARGET_MODE_ALL_READY job dispatch to queue work during
// a node's short reconnect grace window. Attach and ConfirmDispatch still
// verify live capabilities on the new stream before sending any lease.
func (q *PluginJobQueue) CanDispatch(agentID, short, digest string, tasks []pluginjob.Task, exports []string) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	var request *pluginjobv1.LeasePluginJobsRequest
	if agent := q.agents[agentID]; agent != nil {
		request = agent.Request
	} else if reconnect := q.reconnecting[agentID]; time.Now().Before(reconnect.until) {
		request = reconnect.request
	}
	ready, _ := pluginTaskStatuses(request, short, digest, tasks, exports)
	return ready
}

func pluginTaskStatus(request *pluginjobv1.LeasePluginJobsRequest, short, digest string, task pluginjob.TaskKey) (pluginjobv1.Availability, bool) {
	if request == nil {
		return pluginjobv1.Availability_AVAILABILITY_UNSPECIFIED, false
	}
	if definition, _ := pluginjob.ByKey(task); definition.PolicyTask {
		if supportsAgentTask(request, task, request.Versioned != nil) {
			return pluginjobv1.Availability_AVAILABILITY_READY, true
		}
		if task.Name == "sandbox.execNet" {
			switch request.GetAvailability() {
			case pluginjobv1.Availability_AVAILABILITY_ROOT_REQUIRED,
				pluginjobv1.Availability_AVAILABILITY_HOST_SETUP_REQUIRED,
				pluginjobv1.Availability_AVAILABILITY_SANDBOX_UNAVAILABLE:
				return request.GetAvailability(), false
			case pluginjobv1.Availability_AVAILABILITY_READY:
				if request.GetVersioned().GetSupportsSandboxExec() &&
					request.GetVersioned().GetSandboxEgressDenied() &&
					request.GetVersioned().GetProbePolicyState() != pluginjobv1.ProbePolicyState_PROBE_POLICY_STATE_PANEL_KEY_REQUIRED {
					return pluginjobv1.Availability_AVAILABILITY_READY, false
				}
			}
		}
		switch request.GetVersioned().GetProbePolicyState() {
		case pluginjobv1.ProbePolicyState_PROBE_POLICY_STATE_DISABLED:
			return pluginjobv1.Availability_AVAILABILITY_PROBES_DISABLED, false
		case pluginjobv1.ProbePolicyState_PROBE_POLICY_STATE_PANEL_KEY_REQUIRED:
			return pluginjobv1.Availability_AVAILABILITY_PANEL_KEY_REQUIRED, false
		}
		return pluginjobv1.Availability_AVAILABILITY_TASK_UNSUPPORTED, false
	}
	if task == (pluginjob.TaskKey{Name: "host.exec", Version: 1}) &&
		supportsAgentTask(request, task, request.Versioned != nil) {
		return pluginjobv1.Availability_AVAILABILITY_READY, findPluginGrant(request, short, digest, task) != nil
	}
	if request.Availability == pluginjobv1.Availability_AVAILABILITY_READY && !supportsAgentTask(request, task, request.Versioned != nil) {
		return pluginjobv1.Availability_AVAILABILITY_TASK_UNSUPPORTED, false
	}
	return request.Availability, findPluginGrant(request, short, digest, task) != nil
}

func supportsAgentTask(req *pluginjobv1.LeasePluginJobsRequest, key pluginjob.TaskKey, versioned bool) bool {
	if versioned {
		refs := req.GetVersioned().GetSupportedTasks()
		if task, _ := pluginjob.ByKey(key); task.PolicyTask {
			refs = req.GetVersioned().GetPolicyTasks()
		}
		return slices.ContainsFunc(refs, func(ref *pluginjobv1.TaskRef) bool {
			advertised, valid := pluginjob.KeyFromRef(ref)
			return valid && key == advertised
		})
	}
	task, known := pluginjob.ByKey(key)
	if !known {
		return false
	}
	if len(req.SupportedTasks) == 0 {
		// The first Agent implementation advertised only the CPU probe.
		return task.ID == pluginjobv1.PluginTask_PLUGIN_TASK_CPU_STEAL_SAMPLE
	}
	return task.ID != pluginjobv1.PluginTask_PLUGIN_TASK_UNSPECIFIED && slices.Contains(req.SupportedTasks, task.ID)
}

func pluginGrantKey(grant *pluginjobv1.PluginGrant) (pluginjob.TaskKey, bool, bool) {
	if grant == nil || len(grant.ProtoReflect().GetUnknown()) != 0 {
		return pluginjob.TaskKey{}, false, false
	}
	if grant.TaskRef != nil {
		key, valid := pluginjob.KeyFromRef(grant.TaskRef)
		return key, valid && grant.Task == pluginjobv1.PluginTask_PLUGIN_TASK_UNSPECIFIED, true
	}
	task, known := pluginjob.ByID(grant.Task)
	return task.Key(), known, false
}

func findPluginGrant(request *pluginjobv1.LeasePluginJobsRequest, short, digest string, task pluginjob.TaskKey) *pluginjobv1.PluginGrant {
	if definition, _ := pluginjob.ByKey(task); definition.PolicyTask {
		if supportsAgentTask(request, task, true) {
			return &pluginjobv1.PluginGrant{PluginId: short, PackageSha256: digest, TaskRef: task.Ref()}
		}
		return nil
	}
	grants := request.Grants
	if request.Versioned != nil {
		grants = request.Versioned.Grants
	}
	for _, grant := range grants {
		key, _, _ := pluginGrantKey(grant)
		if grant.PluginId == short && grant.PackageSha256 == digest && key == task {
			return grant
		}
	}
	return nil
}

func (q *PluginJobQueue) submit(ctx context.Context, short, digest string, generation uint64, task pluginjob.Task, params []byte, targets, denied []string) (string, error) {
	return q.submitLegacy(ctx, short, digest, generation, task, params, targets, denied, "")
}

func (q *PluginJobQueue) submitLegacy(ctx context.Context, short, digest string, generation uint64, task pluginjob.Task, params []byte, targets, denied []string, runID string) (string, error) {
	if len(targets)+len(denied) == 0 || len(targets) > MaxPluginJobTargets || len(denied) > maxLegacyInventory || generation == 0 {
		return "", errors.New("invalid plugin job targets")
	}
	template := &pluginjobv1.PluginLease{Grant: &pluginjobv1.PluginGrant{TaskRef: task.Key().Ref()}}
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
		} else if runID != "" && batch.legacyRun == runID && batch.pluginID == short &&
			batch.generation == generation && batch.digest == digest && batch.task.Key() == task.Key() {
			return "", errors.New("plugin run identifier is already in use")
		}
	}
	if len(q.batches) >= maxPluginJobs {
		return "", errors.New("plugin job queue is full")
	}
	batchID := uuid.NewString()
	batch := &pluginJobBatch{
		pluginID: short, digest: digest, generation: generation, task: task, created: now,
		jobs: make(map[string]*PluginJob), rejected: make(map[string]pluginjobv1.JobOutcome),
		legacyRun: runID,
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
		if availability, allowed := pluginTaskStatus(request, short, digest, task.Key()); availability != pluginjobv1.Availability_AVAILABILITY_READY || !allowed {
			batch.rejected[node] = pluginjobv1.JobOutcome_JOB_OUTCOME_DENIED
			continue
		}
		grant := findPluginGrant(request, short, digest, task.Key())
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
		lease := &pluginjobv1.PluginLease{}
		lease.AgentId = node
		lease.JobId, lease.LeaseId = uuid.NewString(), uuid.NewString()
		lease.Grant, lease.RuntimeGeneration = proto.CloneOf(grant), generation
		job := &PluginJob{
			Done: make(chan struct{}), Lease: lease, parent: ctx,
			waitUntil: waitUntil, duration: task.Timeout, task: task, parameters: slices.Clone(params),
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

// Advance releases the finished slot on this stream and binds the next lease
// to the same stream challenge. Only the stream that consumed Jobs may call it.
func (q *PluginJobQueue) Advance(agent *PluginJobAgent, job *PluginJob) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.agents[agent.Request.AgentId] != agent || agent.active != job || job.done == nil {
		return false
	}
	agent.recordRecentReport(job.done)
	agent.active = nil
	q.dispatchNextLocked(agent, time.Now())
	return true
}

func (q *PluginJobQueue) Finish(job *PluginJob, outcome pluginjobv1.JobOutcome) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.finishLocked(job, syntheticOutcomeReport(job.Lease, outcome))
}

// cancelLocked returns true while a dispatched lease still needs cancellation.
func (q *PluginJobQueue) cancelLocked(job *PluginJob) bool {
	if job.done != nil {
		return false
	}
	if job.cancel != nil {
		job.cancel()
		return true
	}
	q.finishLocked(job, syntheticOutcomeReport(job.Lease, pluginjobv1.JobOutcome_JOB_OUTCOME_CANCELLED))
	return false
}

func (q *PluginJobQueue) finishLocked(job *PluginJob, report *pluginjobv1.ReportPluginJobRequest) {
	if job.done == nil {
		job.done = report
		job.finishedAt = time.Now()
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
	if agent == nil || !bytes.Equal(agent.Request.StreamChallenge, report.StreamChallenge) {
		if reconnect, ok := q.reconnecting[report.AgentId]; ok && time.Now().Before(reconnect.until) &&
			bytes.Equal(reconnect.streamChallenge, report.StreamChallenge) {
			if prev, exists := reconnect.recentReports[pluginJobReportKey(report.JobId, report.LeaseId)]; exists {
				if sameTerminalReport(prev, report) {
					return nil
				}
				return errors.New("plugin result is already final")
			}
		}
		return errors.New("plugin result does not match an active Agent stream")
	}
	job := agent.active
	if job == nil || job.Lease.JobId != report.JobId || job.Lease.LeaseId != report.LeaseId {
		if prev, ok := agent.recentReports[pluginJobReportKey(report.JobId, report.LeaseId)]; ok {
			if sameTerminalReport(prev, report) {
				return nil
			}
			return errors.New("plugin result is already final")
		}
		if job == nil {
			return errors.New("plugin result does not match an active Agent stream")
		}
		return errors.New("plugin result does not match the active lease")
	}
	if job.done != nil {
		if sameTerminalReport(job.done, report) {
			return nil
		}
		return errors.New("plugin result is already final")
	}
	if len(report.ProtoReflect().GetUnknown()) != 0 || !pluginjob.ValidJobDiagnostic(report.Outcome, report.Error) {
		return errors.New("invalid plugin job diagnostic")
	}
	isCancelOrExpired := report.Outcome == pluginjobv1.JobOutcome_JOB_OUTCOME_CANCELLED ||
		report.Outcome == pluginjobv1.JobOutcome_JOB_OUTCOME_EXPIRED
	if !isCancelOrExpired && (job.Ctx.Err() != nil || !pluginJobStillAuthorized(job.Lease)) {
		return errors.New("plugin lease has expired or permission has been withdrawn")
	}
	switch report.Outcome {
	case pluginjobv1.JobOutcome_JOB_OUTCOME_SUCCEEDED:
		task := job.task
		if (job.Lease.Grant.TaskRef != nil) != (report.TaskResult != nil) {
			return errors.New("plugin result does not match the lease encoding")
		}
		value, valid := task.Result(report)
		if !valid {
			return errors.New("invalid plugin task result")
		}
		if !task.ResultMatches(job.Lease, value) {
			return errors.New("plugin result does not match the lease parameters")
		}
	case pluginjobv1.JobOutcome_JOB_OUTCOME_DENIED, pluginjobv1.JobOutcome_JOB_OUTCOME_FAILED,
		pluginjobv1.JobOutcome_JOB_OUTCOME_CANCELLED, pluginjobv1.JobOutcome_JOB_OUTCOME_EXPIRED:
		if report.Result != nil || report.TaskResult != nil {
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
	q.notifyLocked()
	for node, pending := range q.pending {
		if slices.Contains(targets, node) {
			continue
		}
		for _, job := range pending {
			grant := job.Lease.Grant
			if grant.PluginId == short && grant.PackageSha256 == digest {
				q.finishLocked(job, syntheticOutcomeReport(job.Lease, pluginjobv1.JobOutcome_JOB_OUTCOME_CANCELLED))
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
			if agent.active.done == nil {
				agent.active.serverCancelled = true
				q.finishLocked(agent.active, syntheticOutcomeReport(agent.active.Lease, pluginjobv1.JobOutcome_JOB_OUTCOME_CANCELLED))
			}
		}
	}
}
