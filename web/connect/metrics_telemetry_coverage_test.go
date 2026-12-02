package connectapi

import (
	"bytes"
	"context"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/komari-monitor/komari/pkg/metric"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
)

func TestTelemetryCoveragePreservesZeroAndIsolatesEntitiesAndTags(t *testing.T) {
	at := time.Date(2026, 11, 11, 0, 0, 0, 0, time.UTC)
	result := metric.TelemetryQueryResult{
		AccountedThrough: 5, AcceptedThrough: 7,
		Points:  []metric.AggregatePoint{{EntityID: "node", MetricName: "cpu", Bucket: at, Value: 0, Count: 1, Tags: map[string]string{"device": "0"}}},
		Sources: []metric.TelemetrySourceSpan{{MetricName: "cpu", EntityID: "node", Tags: map[string]string{"device": "0"}, Start: at, End: at.Add(time.Minute), Resolution: time.Minute}},
		Gaps: []metric.TelemetrySourceSpan{
			{MetricName: "cpu", EntityID: "node", Tags: map[string]string{"device": "1"}, Start: at, End: at.Add(time.Minute), Resolution: time.Hour, Reason: "precision"},
			{MetricName: "cpu", EntityID: "other", Tags: map[string]string{"device": "0"}, Start: at, End: at.Add(time.Minute), Reason: "other"},
		},
	}
	budget := metricResponseBudget(100)
	got, err := connectTelemetryAggregateSeries(context.Background(), "cpu", "node", metric.Definition{}, metric.AggAvg, time.Minute, false, at, at.Add(2*time.Minute), result, []int{0}, &budget)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatal(got)
	}
	for _, s := range got {
		if s.SummarizedThrough != 5 || s.AcceptedThrough != 7 || s.RequestedInterval.AsDuration() != time.Minute {
			t.Fatalf("lost metadata: %+v", s)
		}
		if s.Labels["device"] == "0" {
			if s.Coverage != "complete" || len(s.Gaps) != 0 || len(s.QueryPoints) != 1 || s.QueryPoints[0].Value == nil || *s.QueryPoints[0].Value != 0 || s.QueryPoints[0].SourceInterval.AsDuration() != time.Minute {
				t.Fatalf("zero or isolation: %+v", s)
			}
		} else if s.Coverage != "unavailable" || len(s.QueryPoints) != 1 || s.QueryPoints[0].Value != nil || s.QueryPoints[0].CoverageReason != "precision" {
			t.Fatalf("unknown became a number: %+v", s)
		}
	}
	// An unavailable contribution replaces the numeric result for the same
	// bucket even if another segment provided an otherwise valid subtotal.
	result.Gaps[0].Tags = map[string]string{"device": "0"}
	got, err = connectTelemetryAggregateSeries(context.Background(), "cpu", "node", metric.Definition{}, metric.AggAvg, time.Minute, false, at, at.Add(2*time.Minute), result, []int{0}, &budget)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].QueryPoints[0].Value != nil || got[0].Coverage != "unavailable" {
		t.Fatal(got)
	}
}

func TestTelemetrySharedLabelsAndIntervalsPreserveWireResponse(t *testing.T) {
	at := time.Date(2026, 11, 11, 0, 0, 0, 0, time.UTC)
	tags := map[string]string{"device": "0", "type": "disk"}
	result := metric.TelemetryQueryResult{
		Points: []metric.AggregatePoint{
			{EntityID: "node", Bucket: at, Value: 1, Count: 1, Tags: tags},
			{EntityID: "node", Bucket: at.Add(time.Minute), Value: 2, Count: 1, Tags: tags},
		},
		Sources: []metric.TelemetrySourceSpan{{EntityID: "node", Tags: tags, Start: at, End: at.Add(2 * time.Minute), Resolution: time.Minute}},
	}
	budget := metricResponseBudget(100)
	series, err := connectTelemetryAggregateSeries(t.Context(), "disk", "node", metric.Definition{}, metric.AggAvg, time.Minute, false, at, at.Add(2*time.Minute), result, []int{0, 1}, &budget)
	if err != nil {
		t.Fatal(err)
	}
	want := proto.CloneOf(series[0])
	for _, point := range want.QueryPoints {
		point.Labels = cloneLabels(tags)
		point.SourceInterval = durationpb.New(time.Minute)
	}
	options := proto.MarshalOptions{Deterministic: true}
	wire, err := options.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	var writers sync.WaitGroup
	for range 16 {
		writers.Go(func() {
			got, err := options.Marshal(series[0])
			if err != nil || !bytes.Equal(got, wire) {
				t.Errorf("shared fields changed serialized chart: %v", err)
			}
		})
	}
	writers.Wait()
}

func TestTelemetryGapExpansionStopsAtPointBudget(t *testing.T) {
	at := time.Date(2026, 11, 11, 0, 0, 0, 0, time.UTC)
	end := at.Add(time.Hour)
	result := metric.TelemetryQueryResult{
		Gaps: []metric.TelemetrySourceSpan{{EntityID: "node", Start: at, End: end}},
	}
	budget := metricResponseBudget(2)
	got, err := connectTelemetryAggregateSeries(t.Context(), "cpu", "node", metric.Definition{}, metric.AggAvg, time.Minute, true, at, end, result, nil, &budget)
	if got != nil || connect.CodeOf(err) != connect.CodeResourceExhausted {
		t.Fatalf("gap expansion exceeded the point budget: %v, %v", got, err)
	}
}

func TestTelemetryCoverageDisclosesMetricSpecificRetention(t *testing.T) {
	at := time.Date(2026, 11, 11, 0, 0, 0, 0, time.UTC)
	result := metric.TelemetryQueryResult{CoverageStart: at.Add(time.Hour), CoverageEnd: at.Add(2 * time.Hour), Points: []metric.AggregatePoint{{MetricName: "cpu", EntityID: "node", Bucket: at.Add(time.Hour), Value: 0, Count: 1}}}
	budget := metricResponseBudget(100)
	got, err := connectTelemetryAggregateSeries(context.Background(), "cpu", "node", metric.Definition{RetentionDays: 1}, metric.AggAvg, time.Hour, false, at, at.Add(2*time.Hour), result, []int{0}, &budget)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Coverage != "partial" || len(got[0].Gaps) != 1 || got[0].Gaps[0].Reason != "retention_expired" || len(got[0].QueryPoints) != 2 || got[0].QueryPoints[0].Value != nil || got[0].QueryPoints[1].Value == nil || *got[0].QueryPoints[1].Value != 0 {
		t.Fatal(got)
	}
}
