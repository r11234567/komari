package metric

import (
	"context"
	"math"
	"sort"
	"time"
)

// PingAlertWindow keeps successful RTTs separate from failed attempts.
type PingAlertWindow struct {
	Successful        int64
	Average, Min, Max float64
	Baseline          float64
	First, Last       time.Time
}

type pingAlertSpan struct {
	count, lost    int64
	sum, min, max  float64
	first, last    time.Time
	lastSuccessful bool
}

// ReadPingAlertWindow uses the same retained cells and hot tail as the ping
// charts. For baseline learning, the scalar store supplies a weighted median
// of bucket averages since it does not retain individual RTT distributions.
func (s *Store) ReadPingAlertWindow(ctx context.Context, q Query, now time.Time, learning bool) (PingAlertWindow, error) {
	q.MetricName = sqliteMergedPingLatencyMetric
	if t := s.Telemetry(); t != nil {
		interval := 10 * time.Second
		if learning {
			interval = max(interval, (q.End.Sub(q.Start) / 1000).Round(interval))
		}
		planned, interval, err := t.PlanChartInterval(ctx, q, now, interval, 0)
		if err != nil {
			return PingAlertWindow{}, err
		}
		if learning && !t.scalar {
			summary, err := t.PingSummary(ctx, AggregateQuery{Query: planned, Interval: interval}, now)
			if err != nil || len(summary.Loss) == 0 {
				return PingAlertWindow{}, err
			}
			stats := PingAlertWindow{}
			for _, loss := range summary.Loss {
				stats.Successful += int64(loss.Count) - int64(math.Round(loss.Value*float64(loss.Count)))
			}
			if len(summary.P50) == 1 && len(summary.Avg) == 1 {
				stats.Average, stats.Baseline = summary.Avg[0].Value, summary.P50[0].Value
				if stats.Baseline <= 0 {
					stats.Baseline = stats.Average
				}
				return stats, nil
			}
		}
		result, err := t.Chart(ctx, AggregateQuery{Query: planned, Aggregation: AggAvg, Interval: interval, PreserveSeries: true}, now)
		if err != nil {
			return PingAlertWindow{}, err
		}
		if len(result.Gaps) > 0 {
			return PingAlertWindow{}, ErrTelemetryCoverage
		}
		spans := make([]pingAlertSpan, 0, len(result.stats))
		for _, stats := range result.stats {
			if stats.N <= 0 {
				continue
			}
			spans = append(spans, pingAlertSpan{
				count: stats.N, lost: stats.Loss, sum: stats.Sum, min: stats.Min, max: stats.Max,
				first: time.Unix(0, stats.FirstNano), last: time.Unix(0, stats.LastNano), lastSuccessful: stats.Last >= 0,
			})
		}
		return summarizePingAlertSpans(spans, learning), nil
	}

	// For a store without telemetry cells, use the bounded raw read.
	q.Limit = 100001
	points, err := s.Query(ctx, q)
	if err != nil {
		return PingAlertWindow{}, err
	}
	if len(points) == q.Limit {
		return PingAlertWindow{}, ErrTelemetryBackpressure
	}
	spans := make([]pingAlertSpan, 0, len(points))
	for _, point := range points {
		if point.Value >= 0 && !math.IsInf(point.Value, 0) {
			spans = append(spans, pingAlertSpan{
				count: 1, sum: point.Value, min: point.Value, max: point.Value,
				first: point.Timestamp, last: point.Timestamp, lastSuccessful: true,
			})
		}
	}
	return summarizePingAlertSpans(spans, learning), nil
}

func summarizePingAlertSpans(spans []pingAlertSpan, learning bool) PingAlertWindow {
	var out PingAlertWindow
	var sum float64
	for _, span := range spans {
		first, last := span.first, span.last
		if span.lost > 0 {
			// Mixed cells retain timestamps of attempts. Use the conservative
			// bounds so failures at a window edge cannot qualify as recovery.
			first = span.last
			if !span.lastSuccessful {
				last = span.first
			}
		}
		if out.Successful == 0 || first.Before(out.First) {
			out.First = first
		}
		if last.After(out.Last) {
			out.Last = last
		}
		if out.Successful == 0 || span.min < out.Min {
			out.Min = span.min
		}
		out.Max = max(out.Max, span.max)
		out.Successful += span.count
		sum += span.sum
	}
	if out.Successful == 0 {
		return out
	}
	out.Average = sum / float64(out.Successful)
	if learning {
		out.Baseline = pingAlertMedian(spans, out.Successful)
		if out.Baseline <= 0 {
			out.Baseline = out.Average
		}
	}
	return out
}

func pingAlertMedian(spans []pingAlertSpan, count int64) float64 {
	sort.Slice(spans, func(i, j int) bool {
		return spans[i].sum/float64(spans[i].count) < spans[j].sum/float64(spans[j].count)
	})
	left, right := (count-1)/2, count/2
	var seen int64
	var low float64
	foundLow := false
	for _, span := range spans {
		seen += span.count
		value := span.sum / float64(span.count)
		if seen > left && !foundLow {
			low = value
			foundLow = true
		}
		if seen > right {
			return (low + value) / 2
		}
	}
	return 0
}
