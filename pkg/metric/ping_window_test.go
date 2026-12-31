package metric

import (
	"context"
	"math"
	"testing"
	"time"
)

func TestPingVolatility(t *testing.T) {
	for _, tt := range []struct {
		valid              int
		median, tail, want float64
	}{
		{100, 0, 100, 10}, {10, 0, 0, 0}, {0, 0, 100, 0}, {1, 12, 12, 0},
		{5, 20, 50, 1.5}, {5, 80, 130, 1}, {10, 10, 5, 0}, {1, -1, 10, 0},
	} {
		if got := PingVolatility(tt.valid, tt.median, tt.tail); got != tt.want {
			t.Errorf("PingVolatility(%d, %v, %v) = %v, want %v", tt.valid, tt.median, tt.tail, got, tt.want)
		}
	}
}

func TestPingWindowDistributionAcrossChartBuckets(t *testing.T) {
	ctx := context.Background()
	s := newMemStore(t)
	for _, name := range []string{sqliteMergedPingLatencyMetric, sqliteVirtualPingLossMetric} {
		if err := s.CreateMetric(ctx, Definition{Name: name, Type: TypeGauge, RetentionDays: 7}); err != nil {
			t.Fatal(err)
		}
	}
	start := time.Date(2026, 8, 7, 8, 0, 30, 0, time.UTC)
	var points []Point
	for i := 0; i < 200; i++ {
		latency := 10.0
		if i >= 100 {
			latency = 110
		}
		points = append(points, Point{MetricName: sqliteMergedPingLatencyMetric, EntityID: "a", Tags: map[string]string{"task_id": "9"}, Value: latency, Timestamp: start.Add(time.Duration(i) * time.Second)})
	}
	if err := s.WriteBatch(ctx, points); err != nil {
		t.Fatal(err)
	}
	end := start.Add(200 * time.Second)
	q := AggregateQuery{Query: Query{MetricName: sqliteMergedPingLatencyMetric, Start: start, End: end, Order: OrderAsc}, PreserveSeries: true}
	for _, interval := range []time.Duration{10 * time.Second, time.Minute, 5 * time.Minute} {
		q.Interval = interval
		batch, err := s.PingSummariesForEntities(ctx, q, []string{"a", "b"}, end)
		if err != nil {
			t.Fatal(err)
		}
		a := batch.ByEntity["a"]
		if len(batch.ByEntity["b"].Avg) != 0 || len(a.Avg) != 1 || a.Avg[0].Count != 200 || a.Avg[0].Value != 60 || a.Avg[0].Tags["task_id"] != "9" {
			t.Fatalf("interval %v: unexpected series %+v", interval, batch)
		}
		if len(a.P99) != 1 || math.Abs(a.P99[0].Value-110) > 0.01 || len(a.StdDev) != 1 || a.StdDev[0].Value != 50 {
			t.Fatalf("interval %v: expected P99=110 and population stddev=50, got %+v", interval, a)
		}
	}
	q.EntityID = "a"
	q.Interval = time.Minute
	chart, err := s.PingSeriesSummary(ctx, q, end)
	if err != nil || len(chart.Avg) < 2 {
		t.Fatalf("chart lost buckets: %+v, %v", chart, err)
	}
}

func TestPingWindowRollupsKeepTasksAndLossSeparate(t *testing.T) {
	buckets := map[rollupKey]*rollupBucket{}
	for i, value := range []float64{10, 110, -1, 0} {
		task := "one"
		if i == 3 {
			task = "two"
		}
		b := newRollupBucketWithDigest(100, true)
		for j := 0; j < 100; j++ {
			b.addMetricPoint(sqliteMergedPingLatencyMetric, value, int64(i*100+j))
		}
		buckets[rollupKey{entityID: "a", tagsHash: task, bucket: int64(i)}] = b
	}
	window := mergePingWindow(buckets, time.Unix(0, 0))
	one := window[rollupKey{entityID: "a", tagsHash: "one"}]
	if len(window) != 2 || one == nil || one.count != 300 || one.lossCount != 100 {
		t.Fatalf("bad merge: %+v", window)
	}
	for agg, want := range map[Aggregation]float64{AggAvg: 60, AggStdDev: 50, AggP99: 110, aggPingLossAvg: 1.0 / 3} {
		if got, ok := one.value(agg); !ok || math.Abs(got-want) > 0.01 {
			t.Errorf("%s got %v want %v", agg, got, want)
		}
	}
}
