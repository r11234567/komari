package connectapi

import (
	"context"
	"math"
	"testing"

	"connectrpc.com/connect"
	"github.com/komari-monitor/komari/database/metricstore"
	"github.com/komari-monitor/komari/pkg/metric"
	metricsv1 "github.com/r11234567/komari-proto/gen/go/komari/metrics/v1"
)

func TestFI16UpdateMetricDefinitionRetentionBounds(t *testing.T) {
	ctx := context.Background()
	svc := &metricsService{}

	for _, bad := range []uint32{metric.MaxRetentionDays + 1, 106752, math.MaxUint32} {
		_, err := svc.UpdateMetricDefinition(ctx, connect.NewRequest(&metricsv1.UpdateMetricDefinitionRequest{
			Name:          metricstore.MetricCPU,
			RetentionDays: bad,
		}))
		if err == nil {
			t.Fatalf("UpdateMetricDefinition(retentionDays=%d) succeeded, want CodeInvalidArgument", bad)
		}
		if got := connect.CodeOf(err); got != connect.CodeInvalidArgument {
			t.Fatalf("UpdateMetricDefinition(retentionDays=%d) code = %v, want CodeInvalidArgument (err=%v)", bad, got, err)
		}
	}

	// Valid boundary: MaxRetentionDays. Restore original retention afterward.
	store, release, err := metricstore.AcquireStore(ctx)
	if err != nil {
		t.Fatalf("AcquireStore failed: %v", err)
	}
	origDef, err := store.GetMetric(ctx, metricstore.MetricCPU)
	release()
	if err != nil {
		t.Fatalf("GetMetric(%s) failed: %v", metricstore.MetricCPU, err)
	}
	t.Cleanup(func() {
		s, rel, acqErr := metricstore.AcquireStore(context.Background())
		if acqErr != nil {
			return
		}
		defer rel()
		_, _ = s.UpdateMetricRetention(context.Background(), metricstore.MetricCPU, origDef.RetentionDays)
	})

	resp, err := svc.UpdateMetricDefinition(ctx, connect.NewRequest(&metricsv1.UpdateMetricDefinitionRequest{
		Name:          metricstore.MetricCPU,
		RetentionDays: metric.MaxRetentionDays,
	}))
	if err != nil {
		t.Fatalf("UpdateMetricDefinition(retentionDays=%d) failed: %v", metric.MaxRetentionDays, err)
	}
	if resp.Msg.GetDefinition().GetRetentionDays() != metric.MaxRetentionDays {
		t.Fatalf("response retentionDays = %d, want %d", resp.Msg.GetDefinition().GetRetentionDays(), metric.MaxRetentionDays)
	}
}
