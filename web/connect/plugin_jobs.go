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
	"github.com/komari-monitor/komari/internal/credentialaction"
	plugin "github.com/komari-monitor/komari/internal/plugin"
	"github.com/komari-monitor/komari/pkg/rpc"
	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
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
	refreshAt := time.Now().Add(time.Minute)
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
			if err != nil || !sequential || !reusable || !time.Now().Before(refreshAt) ||
				!plugin.PluginJobs.Advance(agent, job) {
				return err
			}
		}
	}
}

func sendPluginLease(ctx context.Context, agent *plugin.PluginJobAgent, job *plugin.PluginJob, stream *connect.ServerStream[pluginjobv1.LeasePluginJobsResponse], heartbeat <-chan time.Time, heartbeatFrame *pluginjobv1.LeasePluginJobsResponse) (bool, error) {
	lease := job.Lease
	deadline := lease.Deadline.AsTime()
	if !plugin.PluginJobs.ConfirmDispatch(agent, job) {
		plugin.PluginJobs.Finish(job, pluginjobv1.JobOutcome_JOB_OUTCOME_DENIED)
		return true, nil
	}
	envelope, err := signAgentControl(lease.AgentId, "plugin-job:"+lease.JobId, deadline, lease)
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

	for {
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case <-agent.Closed:
			return false, nil
		case <-job.Done:
			return true, nil
		case <-heartbeat:
			if err := stream.Send(heartbeatFrame); err != nil {
				return false, err
			}
		case <-job.Ctx.Done():
			// Reporting closes both channels. Only an unfinished, cancelled
			// execution needs a cancellation frame.
			select {
			case <-job.Done:
				return true, nil
			default:
			}
			if errors.Is(job.Ctx.Err(), context.DeadlineExceeded) {
				plugin.PluginJobs.Finish(job, pluginjobv1.JobOutcome_JOB_OUTCOME_EXPIRED)
				return false, nil
			}
			plugin.PluginJobs.Finish(job, pluginjobv1.JobOutcome_JOB_OUTCOME_CANCELLED)
			message := &pluginjobv1.PluginCancellation{Lease: lease}
			envelope, err := signAgentControl(lease.AgentId, "plugin-cancel:"+lease.LeaseId, deadline, message)
			if err != nil {
				return false, nil // Closing the stream also cancels the running task.
			}
			return false, stream.Send(&pluginjobv1.LeasePluginJobsResponse{Frame: &pluginjobv1.LeasePluginJobsResponse_Cancellation{
				Cancellation: &pluginjobv1.SignedPluginCancellation{Cancellation: message, Envelope: envelope},
			}})
		}
	}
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
	digest, selected, revision, err := plugin.PluginJobTargets(req.Msg.PluginId)
	if err != nil {
		return nil, connectError(connect.CodeFailedPrecondition, err)
	}
	nodes, err := clients.GetAllClientBasicInfo()
	if err != nil {
		return nil, connectError(connect.CodeInternal, errors.New("could not list Agents"))
	}
	response := &pluginjobv1.GetPluginJobTargetsResponse{PackageSha256: digest, Revision: revision}
	tasks := plugin.PluginJobTasks(req.Msg.PluginId, digest)
	for _, node := range nodes {
		target := &pluginjobv1.PluginJobTarget{AgentId: node.UUID, Name: node.Name, Selected: slices.Contains(selected, node.UUID)}
		for _, task := range tasks {
			availability, approved := plugin.PluginJobs.Status(node.UUID, req.Msg.PluginId, digest, task.Key())
			target.Tasks = append(target.Tasks, &pluginjobv1.PluginJobTaskStatus{
				Task: task.Name, Version: task.Version, Availability: availability, LocallyApproved: approved,
			})
		}
		if len(target.Tasks) > 0 {
			target.Availability = target.Tasks[0].Availability
			target.LocallyApproved = target.Tasks[0].LocallyApproved
		}
		response.Targets = append(response.Targets, target)
	}
	result := connect.NewResponse(response)
	result.Header().Set("Cache-Control", "no-store")
	return result, nil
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
	if len(nodes) != 0 {
		found, err := clients.GetClientBasicInfoByUUIDs(nodes)
		if err != nil {
			return nil, connectError(connect.CodeInternal, errors.New("could not validate Agents"))
		}
		if len(found) != len(nodes) {
			return nil, connectError(connect.CodeInvalidArgument, errors.New("unknown Agent selected"))
		}
	}
	err = plugin.SetPluginJobTargets(input.PluginId, input.PackageSha256, nodes, input.ExpectedRevision, func() error {
		targets := append([]string{input.PluginId, input.PackageSha256, strconv.FormatUint(input.ExpectedRevision, 10)}, nodes...)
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
