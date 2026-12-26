package connectapi

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/komari-monitor/komari/database/auditlog"
	"github.com/komari-monitor/komari/database/clients"
	"github.com/komari-monitor/komari/database/enrollment"
	"github.com/komari-monitor/komari/internal/credentialaction"
	plugin "github.com/komari-monitor/komari/internal/plugin"
	"github.com/komari-monitor/komari/pkg/rpc"
	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	securityv1 "github.com/r11234567/komari-proto/gen/go/komari/security/v1"
	"github.com/r11234567/komari-proto/pluginjob"
	"github.com/r11234567/komari-proto/signatures"
	"google.golang.org/protobuf/proto"
)

type pluginJobService struct{}

func requirePluginJobAgent(ctx context.Context, agentID string, header http.Header) (string, error) {
	// bridge has already verified the DPoP JWT against the enrolled Agent key.
	// The dedicated service excludes legacy unsigned and legacy signature auth.
	authorization := strings.Fields(header.Get("Authorization"))
	if agentID == "" || len(authorization) != 2 || !strings.EqualFold(authorization[0], "DPoP") || header.Get("DPoP") == "" {
		return "", connectError(connect.CodeUnauthenticated, errors.New("plugin tasks require enrolled Agent proof"))
	}
	return requireAgent(rpc.MetaFromContext(ctx), agentID)
}

func (s *pluginJobService) LeasePluginJobs(ctx context.Context, req *connect.Request[pluginjobv1.LeasePluginJobsRequest], stream *connect.ServerStream[pluginjobv1.LeasePluginJobsResponse]) error {
	if _, err := requirePluginJobAgent(ctx, req.Msg.AgentId, req.Header()); err != nil {
		return err
	}
	agent, err := plugin.PluginJobs.Attach(req.Msg)
	if err != nil {
		return connectError(connect.CodeInvalidArgument, err)
	}
	defer plugin.PluginJobs.Detach(agent)
	heartbeatFrame := &pluginjobv1.LeasePluginJobsResponse{Frame: &pluginjobv1.LeasePluginJobsResponse_Heartbeat{Heartbeat: true}}
	if err := stream.Send(heartbeatFrame); err != nil {
		return err
	}
	heartbeat := time.NewTicker(12 * time.Second)
	defer heartbeat.Stop()
	sequential := req.Header().Get("Komari-Plugin-Lease-Mode") == "sequential-v1"
	// Refresh the local grant snapshot at a job boundary, without truncating
	// a running task. Older Agents use a fresh stream for each lease.
	refreshAt := time.Now().Add(15 * time.Minute)
	refresh := time.NewTimer(time.Until(refreshAt))
	defer refresh.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-agent.Closed:
			return nil
		case <-refresh.C:
			if plugin.PluginJobs.RefreshIdle(agent) {
				return nil
			}
		case <-heartbeat.C:
			if err := stream.Send(heartbeatFrame); err != nil {
				return err
			}
		case job := <-agent.Jobs:
			reusable, err := sendPluginLease(ctx, agent, job, stream, heartbeat.C, heartbeatFrame)
			if err != nil || !sequential || !reusable {
				return err
			}
			if !time.Now().Before(refreshAt) {
				plugin.PluginJobs.RefreshAfterJob(agent, job)
				return nil
			}
			if !plugin.PluginJobs.Advance(agent, job) {
				return nil
			}
		}
	}
}

func sendPluginLease(ctx context.Context, agent *plugin.PluginJobAgent, job *plugin.PluginJob, stream *connect.ServerStream[pluginjobv1.LeasePluginJobsResponse], heartbeat <-chan time.Time, heartbeatFrame *pluginjobv1.LeasePluginJobsResponse) (bool, error) {
	lease := job.Lease
	if !plugin.PluginJobs.ConfirmDispatch(agent, job) {
		plugin.PluginJobs.Finish(job, pluginjobv1.JobOutcome_JOB_OUTCOME_DENIED)
		return true, nil
	}
	envelope, err := signPluginControl(lease, "plugin-job:"+lease.JobId, lease)
	if err != nil {
		plugin.PluginJobs.Finish(job, pluginjobv1.JobOutcome_JOB_OUTCOME_FAILED)
		return false, connectError(connect.CodeUnavailable, errors.New("plugin task signing unavailable"))
	}
	if !plugin.PluginJobs.ConfirmDispatch(agent, job) {
		plugin.PluginJobs.Finish(job, pluginjobv1.JobOutcome_JOB_OUTCOME_DENIED)
		return true, nil
	}
	if err := stream.Send(&pluginjobv1.LeasePluginJobsResponse{Frame: &pluginjobv1.LeasePluginJobsResponse_Lease{
		Lease: &pluginjobv1.SignedPluginLease{Lease: lease, Envelope: envelope},
	}}); err != nil {
		return false, err
	}

	sendServerCancel := func() (bool, error) {
		message := &pluginjobv1.PluginCancellation{Lease: lease}
		envelope, err := signPluginControl(lease, "plugin-cancel:"+lease.LeaseId, message)
		if err != nil {
			return false, nil // Closing the stream also cancels the running task.
		}
		return false, stream.Send(&pluginjobv1.LeasePluginJobsResponse{Frame: &pluginjobv1.LeasePluginJobsResponse_Cancellation{
			Cancellation: &pluginjobv1.SignedPluginCancellation{Cancellation: message, Envelope: envelope},
		}})
	}

	for {
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-agent.Closed:
			return false, nil
		case <-job.Done:
			if job.ServerCancelled() {
				return sendServerCancel()
			}
			return true, nil
		case <-heartbeat:
			if err := stream.Send(heartbeatFrame); err != nil {
				return false, err
			}
		case <-job.Ctx.Done():
			// Reporting closes both channels. Only an unfinished or panel-cancelled
			// execution needs a cancellation frame.
			select {
			case <-job.Done:
				if job.ServerCancelled() {
					return sendServerCancel()
				}
				return true, nil
			default:
			}
			if errors.Is(job.Ctx.Err(), context.DeadlineExceeded) {
				plugin.PluginJobs.Finish(job, pluginjobv1.JobOutcome_JOB_OUTCOME_EXPIRED)
				return false, nil
			}
			plugin.PluginJobs.Finish(job, pluginjobv1.JobOutcome_JOB_OUTCOME_CANCELLED)
			return sendServerCancel()
		}
	}
}

func signPluginControl(lease *pluginjobv1.PluginLease, nonce string, message proto.Message) (*securityv1.SignedEnvelope, error) {
	deadline := lease.Deadline.AsTime()
	if task, _ := pluginjob.ByGrant(lease.Grant); task.PolicyTask {
		key, err := enrollment.ActiveSigningKeyFor(signatures.MLDSA65)
		if err != nil {
			return nil, err
		}
		return signControlWithKey(key, lease.AgentId, nonce, deadline, message)
	}
	return signAgentControl(lease.AgentId, nonce, deadline, message)
}

func (s *pluginJobService) ReportPluginJob(ctx context.Context, req *connect.Request[pluginjobv1.ReportPluginJobRequest]) (*connect.Response[pluginjobv1.ReportPluginJobResponse], error) {
	if _, err := requirePluginJobAgent(ctx, req.Msg.AgentId, req.Header()); err != nil {
		return nil, err
	}
	if err := plugin.PluginJobs.Report(req.Msg); err != nil {
		return nil, connectError(connect.CodeFailedPrecondition, err)
	}
	return connect.NewResponse(&pluginjobv1.ReportPluginJobResponse{}), nil
}

func (s *pluginJobService) GetPluginJobTargets(ctx context.Context, req *connect.Request[pluginjobv1.GetPluginJobTargetsRequest]) (*connect.Response[pluginjobv1.GetPluginJobTargetsResponse], error) {
	if _, err := pluginHuman(ctx); err != nil {
		return nil, err
	}
	snapshot, err := pluginJobTargetsSnapshot(req.Msg.PluginId)
	if err != nil {
		return nil, err
	}
	result := connect.NewResponse(snapshot)
	result.Header().Set("Cache-Control", "no-store")
	return result, nil
}

func (s *pluginJobService) WatchPluginJobTargets(ctx context.Context, req *connect.Request[pluginjobv1.WatchPluginJobTargetsRequest], stream *connect.ServerStream[pluginjobv1.WatchPluginJobTargetsResponse]) error {
	if _, err := pluginHuman(ctx); err != nil {
		return err
	}
	var previous *pluginjobv1.GetPluginJobTargetsResponse
	heartbeat := false
	refresh := time.NewTicker(15 * time.Second)
	defer refresh.Stop()
	for {
		changes := plugin.PluginJobs.TargetChanges()
		snapshot, err := pluginJobTargetsSnapshot(req.Msg.PluginId)
		if err != nil {
			return err
		}
		if !proto.Equal(previous, snapshot) {
			if err := stream.Send(&pluginjobv1.WatchPluginJobTargetsResponse{Snapshot: snapshot}); err != nil {
				return err
			}
			previous = snapshot
		} else if heartbeat {
			if err := stream.Send(&pluginjobv1.WatchPluginJobTargetsResponse{}); err != nil {
				return err
			}
		}
		heartbeat = false
		select {
		case <-changes:
			// Coalesce reconnect churn from multiple Agents.
			select {
			case <-time.After(100 * time.Millisecond):
			case <-ctx.Done():
				return ctx.Err()
			}
		case <-refresh.C:
			heartbeat = true
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func isNonLinuxClientOS(osName string) bool {
	normalized := strings.ToLower(strings.TrimSpace(osName))
	if normalized == "" || strings.Contains(normalized, "linux") {
		return false
	}
	for _, prefix := range []string{"windows", "darwin", "macos", "mac os", "freebsd", "openbsd", "netbsd"} {
		if strings.Contains(normalized, prefix) {
			return true
		}
	}
	return false
}

func pluginJobTargetsSnapshot(short string) (*pluginjobv1.GetPluginJobTargetsResponse, error) {
	digest, selected, revision, err := plugin.PluginJobTargets(short)
	if err != nil {
		return nil, connectError(connect.CodeFailedPrecondition, err)
	}
	nodes, err := clients.GetAllClientBasicInfo()
	if err != nil {
		return nil, connectError(connect.CodeInternal, errors.New("could not list Agents"))
	}
	response := &pluginjobv1.GetPluginJobTargetsResponse{
		PackageSha256: digest,
		Revision:      revision,
		ExecutionTier: plugin.PluginExecutionTier(short, digest),
		TargetMode:    plugin.PluginJobTargetMode(short, digest),
	}
	tasks := plugin.PluginJobTasks(short, digest)
	exports := plugin.PluginJobExports(digest)
	seen := make(map[string]bool, len(selected))
	for _, node := range nodes {
		egressApproved, egressDenied, supportsSandboxExec, supportsHostExec := plugin.PluginJobs.CapabilityFlags(node.UUID)
		target := &pluginjobv1.PluginJobTarget{
			AgentId:                 node.UUID,
			Name:                    node.Name,
			Selected:                slices.Contains(selected, node.UUID),
			SandboxDiagnostic:       plugin.PluginJobs.SandboxDiagnostic(node.UUID),
			SandboxDiagnosticDetail: plugin.PluginJobs.SandboxDiagnosticDetail(node.UUID),
			SupportsPreparePlugin:   plugin.PluginJobs.SupportsPreparePlugin(node.UUID),
			SandboxEgressApproved:   egressApproved,
			SandboxEgressDenied:     egressDenied,
			SupportsSandboxExec:     supportsSandboxExec,
			SupportsHostExec:        supportsHostExec,
		}
		statuses := plugin.PluginJobs.TargetStatuses(node.UUID, short, digest, tasks, exports)
		if isNonLinuxClientOS(node.OS) {
			for _, status := range statuses {
				if status.Diagnostic == pluginjobv1.TaskDiagnostic_TASK_DIAGNOSTIC_UNSPECIFIED &&
					(status.Availability == pluginjobv1.Availability_AVAILABILITY_UNSPECIFIED ||
						status.Availability == pluginjobv1.Availability_AVAILABILITY_ROOT_REQUIRED) {
					status.Diagnostic = pluginjobv1.TaskDiagnostic_TASK_DIAGNOSTIC_PLATFORM_UNSUPPORTED
					status.DiagnosticDetail = "requires-linux"
				}
			}
		}
		seen[node.UUID] = true
		target.Tasks = statuses
		if len(target.Tasks) > 0 {
			target.Availability = target.Tasks[0].Availability
			target.LocallyApproved = target.Tasks[0].LocallyApproved
		}
		response.Targets = append(response.Targets, target)
	}
	for _, id := range selected {
		if !seen[id] {
			response.Targets = append(response.Targets, &pluginjobv1.PluginJobTarget{AgentId: id, Selected: true})
		}
	}
	return response, nil
}

func (s *pluginJobService) SetPluginJobTargets(ctx context.Context, req *connect.Request[pluginjobv1.SetPluginJobTargetsRequest]) (*connect.Response[pluginjobv1.SetPluginJobTargetsResponse], error) {
	owner, err := pluginHuman(ctx)
	if err != nil {
		return nil, err
	}
	input := req.Msg
	nodes := slices.Clone(input.AgentIds)
	slices.Sort(nodes)
	if len(nodes) > plugin.MaxPluginJobTargets || len(slices.Compact(slices.Clone(nodes))) != len(nodes) {
		return nil, connectError(connect.CodeInvalidArgument, errors.New("invalid or duplicate Agent selection"))
	}
	err = plugin.SetPluginJobTargetsWithMode(input.PluginId, input.PackageSha256, input.TargetMode, nodes, input.ExpectedRevision, func() error {
		if input.TargetMode != pluginjobv1.TargetMode_TARGET_MODE_ALL_READY {
			_, selected, _, err := plugin.PluginJobTargets(input.PluginId)
			if err != nil {
				return err
			}
			additions := slices.DeleteFunc(slices.Clone(nodes), func(id string) bool { return slices.Contains(selected, id) })
			found, err := clients.GetClientBasicInfoByUUIDs(additions)
			if err != nil {
				return connectError(connect.CodeInternal, errors.New("could not validate Agent"))
			}
			if len(found) != len(additions) {
				return connectError(connect.CodeInvalidArgument, errors.New("unknown Agent selected"))
			}
		}
		var targets []string
		if input.TargetMode == pluginjobv1.TargetMode_TARGET_MODE_ALL_READY {
			targets = []string{input.PluginId, input.PackageSha256, strconv.FormatUint(input.ExpectedRevision, 10), "mode:all-ready"}
		} else {
			targets = append([]string{input.PluginId, input.PackageSha256, strconv.FormatUint(input.ExpectedRevision, 10)}, nodes...)
		}
		proofCtx := credentialaction.WithToken(ctx, input.TwoFactor.GetAuthorizationToken())
		if err := credentialaction.RequireAction(proofCtx, "plugin-job:set-targets", targets...); err != nil {
			return connectError(connect.CodePermissionDenied, err)
		}
		return nil
	})
	if err != nil {
		var connectErr *connect.Error
		if errors.As(err, &connectErr) {
			return nil, connectErr
		}
		if errors.Is(err, plugin.ErrPluginJobTargetConflict) {
			return nil, connectError(connect.CodeAborted, err)
		}
		return nil, connectError(connect.CodeFailedPrecondition, err)
	}
	auditlog.Log(rpc.MetaFromContext(ctx).RemoteIP, owner, "update plugin Agent targets:"+input.PluginId+":"+strings.Join(nodes, ","), "info")
	return connect.NewResponse(&pluginjobv1.SetPluginJobTargetsResponse{}), nil
}
