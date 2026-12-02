package connectapi

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/google/uuid"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	metricsv1 "github.com/r11234567/komari-proto/gen/go/komari/metrics/v1"
	"github.com/r11234567/komari-proto/gen/go/komari/metrics/v1/metricsv1connect"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestMetricAdmissionFailsFastAndKeepsRecentLaneAvailable(t *testing.T) {
	var held []func()
	defer func() {
		for _, release := range held {
			release()
		}
	}()
	for range connectMetricHeavyCapacity / 2 {
		release, err := acquireMetricReadSlot(context.Background(), 2)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, release)
	}
	started := time.Now()
	_, err := acquireMetricReadSlot(context.Background(), 2)
	var failure *connect.Error
	if !errors.As(err, &failure) || failure.Code() != connect.CodeResourceExhausted || failure.Meta().Get("Retry-After") == "" {
		t.Fatalf("missing bounded admission response: %v", err)
	}
	if time.Since(started) > 100*time.Millisecond {
		t.Fatal("overload queued physical reads")
	}
	// A normal burst of dashboard requests must still fit in the recent lane,
	// even with the historical lane at capacity.
	for i := range 20 {
		release, err := acquireMetricReadSlot(t.Context(), 1)
		if err != nil {
			t.Fatalf("recent read %d hit admission: %v", i+1, err)
		}
		held = append(held, release)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := acquireMetricReadSlot(ctx, 1); connect.CodeOf(err) != connect.CodeCanceled {
		t.Fatalf("client cancellation became overload: %v", err)
	}
}

func TestQueryMetricsServesValidMultiNodeChart(t *testing.T) {
	db := dbcore.GetDBInstance()
	nodes := make([]models.Client, 4)
	ids := make([]string, len(nodes))
	for i := range nodes {
		ids[i] = uuid.NewString()
		nodes[i] = models.Client{UUID: ids[i], Token: uuid.NewString(), MemTotal: 8 << 30}
	}
	require.NoError(t, db.Create(&nodes).Error)
	t.Cleanup(func() {
		require.NoError(t, db.Where("uuid IN ?", ids).Delete(&models.Client{}).Error)
	})

	now := time.Now().UTC()
	client := metricsv1connect.NewMetricsServiceClient(testServer.Client(), testServer.URL)
	// A ceiling of 10,000 points per series does not mean the server will
	// return 120,000 points. These derived metrics produce just two each.
	response, err := client.QueryMetrics(t.Context(), connect.NewRequest(&metricsv1.QueryMetricsRequest{
		AgentIds: ids, Metrics: []string{connectMetricMemoryTotal, connectMetricSwapTotal, connectMetricDiskTotal},
		StartTime: timestamppb.New(now.Add(-time.Hour)), EndTime: timestamppb.New(now), MaxPoints: 10_000,
	}))
	require.NoError(t, err)
	require.Len(t, response.Msg.Series, 12)
	for _, series := range response.Msg.Series {
		require.Len(t, series.QueryPoints, 2)
	}
}

func TestSlowMetricReadDoesNotSuspendOtherCharts(t *testing.T) {
	release, err := acquireMetricReadSlot(context.Background(), 2)
	if err != nil {
		t.Fatal(err)
	}
	// Reproduce the old two-second threshold with an actual held request.
	time.Sleep(2100 * time.Millisecond)
	release()
	for range 8 {
		release, err := acquireMetricReadSlot(context.Background(), 3)
		if err != nil {
			t.Fatalf("completed slow read suspended another chart: %v", err)
		}
		defer release()
	}
}

func TestPingSummarySharesReadCacheAndCancelsPhysicalWork(t *testing.T) {
	resetMetricQueryCache(t)
	var calls atomic.Int32
	load := func(context.Context) (proto.Message, error) {
		calls.Add(1)
		return &metricsv1.GetPingStatsResponse{}, nil
	}
	for range 2 {
		message, err := cachedMetricRead(context.Background(), "ping:summary-test", load)
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := message.(*metricsv1.GetPingStatsResponse); !ok {
			t.Fatal("wrong cached response type")
		}
	}
	if calls.Load() != 1 {
		t.Fatal("summary repeated its physical read")
	}
	ctx, cancel := context.WithCancel(context.Background())
	started := make(chan struct{})
	finished := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := cachedMetricRead(ctx, "ping:cancel-test", func(ctx context.Context) (proto.Message, error) {
			close(started)
			<-ctx.Done()
			close(finished)
			return nil, ctx.Err()
		})
		done <- err
	}()
	<-started
	cancel()
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("abandoned shared read kept running")
	}
	if err := <-done; connect.CodeOf(err) != connect.CodeCanceled {
		t.Fatalf("wrong cancellation: %v", err)
	}
}
