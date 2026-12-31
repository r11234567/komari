package jsonrpc

import (
	"github.com/komari-monitor/komari/pkg/metric"
	"testing"
)

func TestPingVolatilityWithZeroMedian(t *testing.T) {
	points := func(value float64) []metric.AggregatePoint {
		return []metric.AggregatePoint{{Count: 100, Value: value, Tags: map[string]string{"task_id": "9"}}}
	}
	for _, loss := range []float64{0, 1} {
		summary := metric.SeriesSummary{Avg: points(2), P50: points(0), P99: points(100), Loss: points(loss)}
		stats := publicPingStatsFromAggregateGroups("node", publicPingMetricGroupsFromSummary(summary), nil, nil)
		if len(stats) != 1 || stats[0].P99P50Ratio != 10*(1-loss) {
			t.Fatalf("loss %v: unexpected volatility %+v", loss, stats)
		}
	}
}
