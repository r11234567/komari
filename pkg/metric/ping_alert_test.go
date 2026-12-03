package metric

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestReadPingAlertWindowWeightsSuccessfulSamples(t *testing.T) {
	ctx := context.Background()
	store, telemetry := telemetryFixture(t, "")
	store.telemetry.Store(telemetry)
	now := time.Now().UTC().Truncate(time.Minute)
	start := now.Add(-time.Minute)
	tags := map[string]string{"task_id": "1"}
	point := func(offset time.Duration, value float64, tags map[string]string) Point {
		return Point{MetricName: sqliteMergedPingLatencyMetric, EntityID: "node", Timestamp: start.Add(offset), Value: value, Tags: tags}
	}
	_, err := telemetry.Accept(ctx, TelemetryBatch{Source: "node", Identity: "latency", Points: []Point{
		point(time.Second, 0, tags), point(11*time.Second, 20, tags),
		point(21*time.Second, 100, tags), point(22*time.Second, 100, tags), point(23*time.Second, 100, tags),
		point(24*time.Second, -1, tags), point(59*time.Second, -1, tags),
		point(40*time.Second, 999, map[string]string{"task_id": "2"}),
	}}, now)
	require.NoError(t, err)
	query := Query{EntityID: "node", Start: start, End: now, Tags: tags}
	stats, err := store.ReadPingAlertWindow(ctx, query, now, true)
	require.NoError(t, err)
	require.Equal(t, int64(5), stats.Successful)
	require.Equal(t, 64.0, stats.Average)
	require.Equal(t, 100.0, stats.Baseline)
	require.Zero(t, stats.Min)
	require.Equal(t, 100.0, stats.Max)
	require.True(t, stats.First.Equal(start.Add(time.Second)))
	require.False(t, stats.Last.After(start.Add(23*time.Second)))
	query.Start = start.Add(30 * time.Second)
	stats, err = store.ReadPingAlertWindow(ctx, query, now, false)
	require.NoError(t, err)
	require.Zero(t, stats.Successful)
}
