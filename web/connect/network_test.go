package connectapi

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/komari-monitor/komari/database/metricstore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/pkg/metric"
	"github.com/komari-monitor/komari/pkg/rpc"
	"github.com/komari-monitor/komari/utils"
	agentRuntime "github.com/komari-monitor/komari/web/agent"
	networkv1 "github.com/r11234567/komari-proto/gen/go/komari/network/v1"
	networkv1connect "github.com/r11234567/komari-proto/gen/go/komari/network/v1/networkv1connect"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestConnectPingWriteTimeoutIsRetryable(t *testing.T) {
	const (
		node   = "ping-timeout-node"
		taskID = 180002
	)
	ctx := rpc.NewContextWithMeta(t.Context(), &rpc.ContextMeta{Principal: rpc.NewAgentPrincipal(node)})
	dir := t.TempDir()
	s, err := metric.Open(ctx, metric.SQLite(filepath.Join(dir, "metrics.db"), metric.WithRetiredLegacyStorage(), metric.WithSQLiteProfile(metric.SQLiteProfileDurable)))
	require.NoError(t, err)
	defer s.Close()
	require.NoError(t, s.CreateMetric(ctx, metric.Definition{Name: metricstore.MetricPingLatency, RetentionDays: 30}))
	var fail atomic.Bool
	fail.Store(true)
	require.NoError(t, s.EnableTelemetry(ctx, metric.TelemetryConfig{
		ArchiveDirectory: filepath.Join(dir, "archive"),
		Fault: func(stage string) error {
			if stage == "ingest-before-commit" && fail.Load() {
				return fmt.Errorf("write batch: %w", context.DeadlineExceeded)
			}
			return nil
		},
	}))
	defer metricstore.SwapStoreForTest(s)()
	require.NoError(t, utils.ReloadPingSchedule([]models.PingTask{{Id: taskID, Interval: 3600, Clients: []string{node}, Type: "tcp", Target: "localhost:12345"}}))
	defer func() { require.NoError(t, utils.ReloadPingSchedule(nil)) }()
	require.True(t, agentRuntime.EnqueuePingProbe(node, taskID, "tcp", "localhost:12345"))
	assignment, err := agentRuntime.WaitPingProbe(ctx, node)
	require.NoError(t, err)
	req := &networkv1.SubmitPingProbeResultRequest{
		AgentId: node, TaskId: taskID, AssignmentId: assignment.AssignmentID, FinishedAt: timestamppb.Now(), LatencyMs: 12,
	}
	service := &networkProbeService{}
	_, err = service.SubmitPingProbeResult(ctx, connect.NewRequest(req))
	require.Equal(t, connect.CodeUnavailable, connect.CodeOf(err))
	completed, err := agentRuntime.ValidatePingProbeResult(node, assignment.AssignmentID, taskID)
	require.NoError(t, err)
	require.False(t, completed)

	fail.Store(false)
	resp, err := service.SubmitPingProbeResult(ctx, connect.NewRequest(req))
	require.NoError(t, err)
	require.True(t, resp.Msg.Accepted)
	d, err := s.Telemetry().Diagnostics(ctx)
	require.NoError(t, err)
	require.EqualValues(t, 1, d.Accepted)
}

func TestConnectPingResultsShareDurableCommit(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	dir := t.TempDir()
	s, err := metric.Open(ctx, metric.SQLite(filepath.Join(dir, "metrics.db"), metric.WithRetiredLegacyStorage(), metric.WithSQLiteProfile(metric.SQLiteProfileDurable)))
	require.NoError(t, err)
	defer s.Close()
	require.NoError(t, s.CreateMetric(ctx, metric.Definition{Name: metricstore.MetricPingLatency, RetentionDays: 30}))
	var commits atomic.Int32
	require.NoError(t, s.EnableTelemetry(ctx, metric.TelemetryConfig{
		ArchiveDirectory: filepath.Join(dir, "archive"),
		Fault: func(stage string) error {
			if stage == "ingest-after-commit" {
				commits.Add(1)
			}
			return nil
		},
	}))
	defer metricstore.SwapStoreForTest(s)()
	const clients = 5
	const taskID = 180001
	nodes := make([]string, clients)
	for i := range nodes {
		nodes[i] = fmt.Sprintf("ping-commit-node-%d", i)
	}
	require.NoError(t, utils.ReloadPingSchedule([]models.PingTask{{Id: taskID, Interval: 3600, Clients: nodes, Type: "tcp", Target: "localhost:12345"}}))
	defer func() { require.NoError(t, utils.ReloadPingSchedule(nil)) }()
	_, handler := networkv1connect.NewNetworkProbeServiceHandler(&networkProbeService{})
	submitting := make(chan struct{}, clients)
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		submitting <- struct{}{}
		select {
		case <-release:
		case <-r.Context().Done():
			return
		}
		node := r.Header.Get("X-Test-Node")
		meta := &rpc.ContextMeta{Principal: rpc.NewAgentPrincipal(node)}
		handler.ServeHTTP(w, r.WithContext(rpc.NewContextWithMeta(r.Context(), meta)))
	}))
	defer server.Close()
	client := networkv1connect.NewNetworkProbeServiceClient(server.Client(), server.URL)
	results := make([]*networkv1.SubmitPingProbeResultRequest, clients)
	for i, node := range nodes {
		require.True(t, agentRuntime.EnqueuePingProbe(node, taskID, "tcp", "localhost:12345"))
		assignment, err := agentRuntime.WaitPingProbe(ctx, node)
		require.NoError(t, err)
		results[i] = &networkv1.SubmitPingProbeResultRequest{AgentId: node, TaskId: taskID, AssignmentId: assignment.AssignmentID, LatencyMs: 12, FinishedAt: timestamppb.Now()}
	}
	submit := func(result *networkv1.SubmitPingProbeResultRequest) error {
		req := connect.NewRequest(result)
		req.Header().Set("X-Test-Node", result.AgentId)
		resp, err := client.SubmitPingProbeResult(ctx, req)
		if err == nil && !resp.Msg.Accepted {
			return fmt.Errorf("ping result was not accepted")
		}
		return err
	}
	errs := make(chan error, clients)
	var requests sync.WaitGroup
	for _, result := range results {
		requests.Go(func() { errs <- submit(result) })
	}
	for range clients {
		select {
		case <-submitting:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	close(release)
	requests.Wait()
	for range clients {
		require.NoError(t, <-errs)
	}
	require.EqualValues(t, 1, commits.Load())
	require.NoError(t, submit(results[0]))
	require.EqualValues(t, 1, commits.Load())
	d, err := s.Telemetry().Diagnostics(ctx)
	require.NoError(t, err)
	require.EqualValues(t, clients, d.Accepted)
}
