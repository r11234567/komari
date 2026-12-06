package jsonrpc

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/komari-monitor/komari/database/clients"
	"github.com/komari-monitor/komari/database/metricstore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/database/tasks"
	"github.com/komari-monitor/komari/database/trafficledger"
	"github.com/komari-monitor/komari/pkg/metric"
	"github.com/komari-monitor/komari/pkg/rpc"
)

const defaultMetricQueryPoints = 600
const maxMetricQueryPoints = 10_000
const historicalQueryTimeout = 20 * time.Second
const maxRawMetricQueryRange = time.Hour

func init() {
	regPublic("listMetricDefinitions", publicListMetricDefinitions, "List public metric definitions")
	regPublic("queryMetrics", publicQueryMetrics, "Query metric points")
	regPublic("getPingMetricStats", publicGetPingMetricStats, "Get ping metric statistics")
}

type publicMetricQueryParams struct {
	MetricKey  string   `json:"metric_key"`
	MetricKeys []string `json:"metric_keys"`
	Metrics    []string `json:"metrics"`

	EntityID  string   `json:"entity_id"`
	EntityIDs []string `json:"entity_ids"`

	Start     *time.Time `json:"start"`
	StartTime *time.Time `json:"start_time"`
	End       *time.Time `json:"end"`
	EndTime   *time.Time `json:"end_time"`
	Hours     float64    `json:"hours"`

	Tags map[string]string `json:"tags"`

	Downsample               *bool           `json:"downsample"`
	ServerDownsample         *bool           `json:"server_downsample"`
	DownsampleByMetric       map[string]bool `json:"downsample_by_metric"`
	ServerDownsampleByMetric map[string]bool `json:"server_downsample_by_metric"`
	FillEmpty                *bool           `json:"fill_empty"`

	MaxPoints         int            `json:"max_points"`
	DownsamplePoints  int            `json:"downsample_points"`
	MaxPointsByMetric map[string]int `json:"max_points_by_metric"`
	PointsByMetric    map[string]int `json:"points_by_metric"`

	Aggregation                 string            `json:"aggregation"`
	DownsampleAlgorithm         string            `json:"downsample_algorithm"`
	Algorithm                   string            `json:"algorithm"`
	AggregationByMetric         map[string]string `json:"aggregation_by_metric"`
	DownsampleAlgorithmByMetric map[string]string `json:"downsample_algorithm_by_metric"`
	AlgorithmByMetric           map[string]string `json:"algorithm_by_metric"`
}

type publicMetricPoint struct {
	Coverage              string            `json:"coverage,omitempty"`
	CoverageReason        string            `json:"coverage_reason,omitempty"`
	SourceIntervalSeconds float64           `json:"source_interval_seconds,omitempty"`
	Time                  time.Time         `json:"time"`
	Value                 *float64          `json:"value"`
	Count                 int               `json:"count,omitempty"`
	Tags                  map[string]string `json:"tags,omitempty"`
	Labels                map[string]string `json:"labels,omitempty"`
}

type publicMetricSeries struct {
	Coverage                 string                   `json:"coverage,omitempty"`
	Sources                  []publicMetricSourceSpan `json:"sources,omitempty"`
	Gaps                     []publicMetricSourceSpan `json:"gaps,omitempty"`
	AcceptedThrough          int64                    `json:"accepted_through,omitempty"`
	SummarizedThrough        int64                    `json:"summarized_through,omitempty"`
	RequestedIntervalSeconds float64                  `json:"requested_interval_seconds,omitempty"`
	MetricKey                string                   `json:"metric_key"`
	EntityID                 string                   `json:"entity_id"`
	Type                     string                   `json:"type,omitempty"`
	Unit                     string                   `json:"unit,omitempty"`
	RetentionDays            int                      `json:"retention_days,omitempty"`
	Tags                     map[string]string        `json:"tags,omitempty"`
	Downsampled              bool                     `json:"downsampled"`
	DownsampleAlgorithm      string                   `json:"downsample_algorithm,omitempty"`
	FillEmpty                bool                     `json:"fill_empty,omitempty"`
	MaxPoints                int                      `json:"max_points,omitempty"`
	IntervalSeconds          float64                  `json:"interval_seconds,omitempty"`
	CoverageStart            *time.Time               `json:"coverage_start,omitempty"`
	CoverageEnd              *time.Time               `json:"coverage_end,omitempty"`
	BoundaryAdjusted         bool                     `json:"boundary_adjusted,omitempty"`
	Count                    int                      `json:"count"`
	Points                   []publicMetricPoint      `json:"points"`
}

type publicPingMetricStatsParams struct {
	UUID      string   `json:"uuid"`
	EntityID  string   `json:"entity_id"`
	EntityIDs []string `json:"entity_ids"`

	TaskID  any   `json:"task_id"`
	TaskIDs []any `json:"task_ids"`

	Start     *time.Time `json:"start"`
	StartTime *time.Time `json:"start_time"`
	End       *time.Time `json:"end"`
	EndTime   *time.Time `json:"end_time"`
	Hours     float64    `json:"hours"`

	MaxPoints        int `json:"max_points"`
	DownsamplePoints int `json:"downsample_points"`
}

type publicPingMetricTaskStats struct {
	EntityID        string            `json:"entity_id"`
	TaskID          string            `json:"task_id"`
	Name            string            `json:"name,omitempty"`
	Type            string            `json:"type,omitempty"`
	Interval        int               `json:"interval,omitempty"`
	Tags            map[string]string `json:"tags,omitempty"`
	Total           int               `json:"total"`
	Valid           int               `json:"valid"`
	Loss            float64           `json:"loss"`
	LossApproximate bool              `json:"loss_approximate,omitempty"`
	Min             *float64          `json:"min,omitempty"`
	Max             *float64          `json:"max,omitempty"`
	Avg             *float64          `json:"avg,omitempty"`
	Latest          *float64          `json:"latest,omitempty"`
	P50             *float64          `json:"p50,omitempty"`
	P99             *float64          `json:"p99,omitempty"`
	StdDev          *float64          `json:"stddev,omitempty"`
	P99P50Ratio     float64           `json:"p99_p50_ratio"`
}

type publicPingMetricStatsResponse struct {
	Start           time.Time                   `json:"start"`
	End             time.Time                   `json:"end"`
	IntervalSeconds float64                     `json:"interval_seconds,omitempty"`
	Stats           []publicPingMetricTaskStats `json:"stats"`
	Count           int                         `json:"count"`
}

func publicListMetricDefinitions(ctx context.Context, _ *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	store, releaseStore, err := metricstore.AcquireStore(ctx)
	if err != nil {
		return nil, rpc.MakeError(rpc.InternalError, "acquire metric store: "+err.Error(), nil)
	}
	defer releaseStore()
	defs, err := store.ListMetrics(ctx)
	if err != nil {
		return nil, rpc.MakeError(rpc.InternalError, "Failed to list metric definitions: "+err.Error(), nil)
	}
	telemetryEnabled := metricstore.TelemetryEnabled()
	out := make([]metricDefinitionResponse, 0, len(defs))
	for _, def := range defs {
		retentionDays := def.RetentionDays
		if telemetryEnabled && (def.Name == metricstore.MetricTrafficUp || def.Name == metricstore.MetricTrafficDown) {
			retentionDays = maxInt(retentionDays, trafficledger.TelemetryDailyRetentionDays)
		}
		out = append(out, metricDefinitionResponse{
			Name:          def.Name,
			Description:   metricDescriptionValue(def.Description),
			Type:          string(def.Type),
			Unit:          def.Unit,
			RetentionDays: retentionDays,
			Metadata:      def.Metadata,
			CreatedAt:     def.CreatedAt,
			UpdatedAt:     def.UpdatedAt,
		})
	}
	return out, nil
}

func publicQueryMetrics(ctx context.Context, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	ctx, cancel := context.WithTimeout(ctx, historicalQueryTimeout)
	defer cancel()
	var params publicMetricQueryParams
	if err := req.BindParams(&params); err != nil {
		return nil, rpc.MakeError(rpc.InvalidParams, "Invalid request body: "+err.Error(), nil)
	}

	metricKeys := normalizeStringList(params.MetricKeys, params.Metrics, []string{params.MetricKey})
	if len(metricKeys) == 0 {
		return nil, rpc.MakeError(rpc.InvalidParams, "metric_keys is required", nil)
	}

	end := metricQueryTimeOrDefault(firstMetricQueryTime(params.End, params.EndTime), time.Now().UTC())
	startFallback := end.Add(-metricQueryHours(params.Hours))
	start := metricQueryTimeOrDefault(firstMetricQueryTime(params.Start, params.StartTime), startFallback)
	if !end.After(start) {
		return nil, rpc.MakeError(rpc.InvalidParams, "end must be after start", nil)
	}

	entityIDs, rpcErr := publicMetricEntityIDs(ctx, normalizeStringList(params.EntityIDs, []string{params.EntityID}))
	if rpcErr != nil {
		return nil, rpcErr
	}

	downsample := true
	if params.Downsample != nil {
		downsample = *params.Downsample
	}
	if params.ServerDownsample != nil {
		downsample = *params.ServerDownsample
	}

	store, releaseStore, err := metricstore.AcquireStore(ctx)
	if err != nil {
		return nil, rpc.MakeError(rpc.InternalError, "acquire metric store: "+err.Error(), nil)
	}
	defer releaseStore()
	series, rpcErr := queryPublicMetricSeries(ctx, store, params, metricKeys, entityIDs, start, end, time.Now().UTC())
	if rpcErr != nil {
		return nil, rpcErr
	}
	return map[string]any{
		"start": start.UTC(), "end": end.UTC(),
		"server_downsample_default": downsample,
		"default_points":            defaultMetricQueryPoints,
		"series":                    series, "count": len(series),
	}, nil
}

// Telemetry reads each metric once, independently of the number of authorized
// entities. Keep that authorization in SQL as well as the response.
func queryPublicMetricSeries(ctx context.Context, store *metric.Store, params publicMetricQueryParams, metricKeys, entityIDs []string, start, end, now time.Time) ([]publicMetricSeries, *rpc.JsonRpcError) {
	defs, err := store.ListMetrics(ctx)
	if err != nil {
		return nil, rpc.MakeError(rpc.InternalError, "Failed to list metric definitions: "+err.Error(), nil)
	}
	defMap := make(map[string]metric.Definition, len(defs))
	for _, def := range defs {
		defMap[def.Name] = def
	}

	type publicMetricBatchPlan struct {
		item          publicMetricSeries
		metricKey     string
		downsampled   bool
		aggregateSlot int
		rawSlot       int
		ledgerSeries  []publicMetricSeries
	}
	type trafficLedgerResult struct {
		buckets  map[string][]trafficledger.HourlyUsage
		interval time.Duration
	}
	shared := store.Telemetry() != nil
	if shared {
		ctx = metric.WithTelemetryEntities(ctx, entityIDs)
	}
	ledgerCache := make(map[time.Duration]trafficLedgerResult)
	plans := make([]publicMetricBatchPlan, 0)
	aggregateQueries := make([]metric.AggregateQuery, 0, len(plans))
	rawQueries := make([]metric.Query, 0, len(plans))
	for _, metricKey := range metricKeys {
		def, ok := defMap[metricKey]
		if !ok {
			return nil, rpc.MakeError(rpc.InvalidParams, "unknown metric key: "+metricKey, nil)
		}
		maxPoints, err := resolveMetricMaxPoints(metricKey, params)
		if err != nil {
			return nil, rpc.MakeError(rpc.InvalidParams, err.Error(), nil)
		}
		metricDownsample := resolveMetricDownsample(metricKey, params)
		if !metricDownsample && end.Sub(start) > maxRawMetricQueryRange {
			return nil, rpc.MakeError(rpc.InvalidParams, "raw metric queries are limited to 1 hour; enable downsampling for longer ranges", nil)
		}
		algorithm := resolveMetricAggregation(metricKey, params)
		if algorithm == metric.AggRate && end.Sub(start) > maxRawMetricQueryRange {
			return nil, rpc.MakeError(rpc.InvalidParams, "rate metric queries are limited to 1 hour", nil)
		}
		metricFillEmpty := resolveMetricFillEmpty(params)

		if shared && metricDownsample && algorithm == metric.AggSum &&
			(metricKey == metricstore.MetricTrafficUp || metricKey == metricstore.MetricTrafficDown) &&
			len(params.Tags) == 0 && len(entityIDs) > 0 {
			reqInterval := metricDownsampleInterval(end.Sub(start), maxPoints)
			if reqInterval < time.Minute {
				reqInterval = time.Minute
			}
			if reqInterval < time.Hour && end.Sub(start) > 48*time.Hour {
				reqInterval = time.Hour
			}
			cached, ok := ledgerCache[reqInterval]
			var ledgerErr error
			if !ok {
				var buckets map[string][]trafficledger.HourlyUsage
				var effectiveInterval time.Duration
				buckets, effectiveInterval, ledgerErr = trafficledger.TelemetryPublicSeries(ctx, entityIDs, start, end, reqInterval)
				if ledgerErr == nil {
					cached = trafficLedgerResult{buckets: buckets, interval: effectiveInterval}
					ledgerCache[reqInterval] = cached
				} else if !errors.Is(ledgerErr, trafficledger.ErrTelemetryMetadataUnavailable) {
					return nil, metricQueryError(ledgerErr, "Failed to query traffic metrics")
				}
			}
			if ledgerErr == nil {
				retentionDays := maxInt(def.RetentionDays, trafficledger.TelemetryDailyRetentionDays)
				for _, entityID := range entityIDs {
					rows := cached.buckets[entityID]
					points := make([]publicMetricPoint, 0, len(rows))
					for _, row := range rows {
						var v float64
						if metricKey == metricstore.MetricTrafficUp {
							v = float64(row.Usage.Up)
						} else {
							v = float64(row.Usage.Down)
						}
						points = append(points, publicMetricPoint{
							Coverage:              "complete",
							SourceIntervalSeconds: cached.interval.Seconds(),
							Time:                  row.Hour.UTC(),
							Value:                 &v,
							Count:                 1,
						})
					}
					covStart, covEnd := start, end
					entry := publicMetricSeries{
						Coverage:                 "complete",
						RequestedIntervalSeconds: cached.interval.Seconds(),
						MetricKey:                metricKey,
						EntityID:                 entityID,
						Type:                     string(def.Type),
						Unit:                     def.Unit,
						RetentionDays:            retentionDays,
						Downsampled:              true,
						DownsampleAlgorithm:      string(metric.AggSum),
						FillEmpty:                metricFillEmpty,
						MaxPoints:                maxPoints,
						IntervalSeconds:          cached.interval.Seconds(),
						CoverageStart:            &covStart,
						CoverageEnd:              &covEnd,
						Count:                    len(points),
						Points:                   points,
					}
					if metricFillEmpty {
						entry = adaptiveFillPublicMetricSeries(entry, covStart, covEnd)
					}
					plans = append(plans, publicMetricBatchPlan{
						metricKey:    metricKey,
						ledgerSeries: []publicMetricSeries{entry},
					})
				}
				continue
			}
		}

		interval := time.Duration(0)
		if metricDownsample {
			if store.Telemetry() == nil {
				interval = metricDownsampleInterval(end.Sub(start), maxPoints)
				interval = store.CompatibleSeriesIntervalForMetric(ctx, metricKey, start, now, interval)
			}
		}
		query := metric.Query{
			MetricName: metricKey,
			Start:      start,
			End:        end,
			Tags:       params.Tags,
			Order:      metric.OrderAsc,
		}
		if telemetry := store.Telemetry(); telemetry != nil && metricDownsample && len(entityIDs) > 0 {
			query, interval, err = telemetry.PlanChart(ctx, query, now, maxPoints, def.RetentionDays)
			if err != nil {
				return nil, metricQueryError(err, "Failed to resolve chart window")
			}
		}
		aggregateSlot, rawSlot := -1, -1
		for _, entityID := range entityIDs {
			if !shared {
				query.EntityID = entityID
			}
			plan := publicMetricBatchPlan{
				metricKey:   metricKey,
				downsampled: metricDownsample,
				item: publicMetricSeries{
					MetricKey:     metricKey,
					EntityID:      entityID,
					Type:          string(def.Type),
					Unit:          def.Unit,
					RetentionDays: def.RetentionDays,
					Tags:          params.Tags,
					Downsampled:   metricDownsample,
					FillEmpty:     metricFillEmpty,
					MaxPoints:     maxPoints,
				},
				aggregateSlot: -1,
				rawSlot:       -1,
			}
			if metricDownsample {
				if store.Telemetry() != nil {
					actualStart, actualEnd := query.Start, query.End
					plan.item.CoverageStart, plan.item.CoverageEnd = &actualStart, &actualEnd
					plan.item.BoundaryAdjusted = !query.Start.Equal(start) || !query.End.Equal(end)
				}
				plan.item.DownsampleAlgorithm = string(algorithm)
				plan.item.IntervalSeconds = interval.Seconds()
				if !shared || aggregateSlot < 0 {
					aggregateSlot = len(aggregateQueries)
					aggregateQueries = append(aggregateQueries, metric.AggregateQuery{
						Query:          query,
						Aggregation:    algorithm,
						Interval:       interval,
						PreserveSeries: true,
					})
				}
				plan.aggregateSlot = aggregateSlot
			} else {
				if !shared || rawSlot < 0 {
					rawSlot = len(rawQueries)
					rawQueries = append(rawQueries, query)
				}
				plan.rawSlot = rawSlot
			}
			plans = append(plans, plan)
		}
	}

	var aggregateResults [][]metric.AggregatePoint
	var telemetryResults []metric.TelemetryQueryResult
	if shared {
		telemetryResults, err = store.Telemetry().ChartBatch(ctx, aggregateQueries, now)
		aggregateResults = make([][]metric.AggregatePoint, len(telemetryResults))
		for i, r := range telemetryResults {
			aggregateResults[i] = r.Points
		}
	} else {
		aggregateResults, err = store.SeriesBatch(ctx, aggregateQueries, now)
	}
	if err != nil {
		return nil, metricQueryError(err, "Failed to query metrics")
	}
	rawResults, err := store.QueryBatch(ctx, rawQueries)
	if err != nil {
		return nil, metricQueryError(err, "Failed to query metrics")
	}
	series := make([]publicMetricSeries, 0, len(plans))
	// Distribute each physical result once; rescanning it for every entity
	// would reintroduce the same multiplicative work after the SQL read.
	aggregateEntities := make(map[int]map[string][]publicMetricPoint)
	coverageEntities := make(map[int]map[string]metric.TelemetryQueryResult)
	rawEntities := make(map[int]map[string][]publicMetricPoint)
	for _, plan := range plans {
		if len(plan.ledgerSeries) > 0 {
			series = append(series, plan.ledgerSeries...)
			continue
		}
		item := plan.item
		if plan.downsampled {
			byEntity, ok := aggregateEntities[plan.aggregateSlot]
			if !ok {
				byEntity = make(map[string][]publicMetricPoint)
				if shared {
					byCoverage := map[string]metric.TelemetryQueryResult{}
					for _, sp := range telemetryResults[plan.aggregateSlot].Sources {
						v := byCoverage[sp.EntityID]
						v.Sources = append(v.Sources, sp)
						byCoverage[sp.EntityID] = v
					}
					for _, sp := range telemetryResults[plan.aggregateSlot].Gaps {
						v := byCoverage[sp.EntityID]
						v.Gaps = append(v.Gaps, sp)
						byCoverage[sp.EntityID] = v
					}
					coverageEntities[plan.aggregateSlot] = byCoverage
				}
				for _, point := range aggregateResults[plan.aggregateSlot] {
					byEntity[point.EntityID] = append(byEntity[point.EntityID], publicMetricPoint{
						Time: point.Bucket.UTC(), Value: publicRawMetricValue(point.MetricName, point.Value, item.FillEmpty),
						Count: point.Count, Tags: point.Tags,
					})
				}
				aggregateEntities[plan.aggregateSlot] = byEntity
			}
			item.Points = byEntity[item.EntityID]
		} else {
			byEntity, ok := rawEntities[plan.rawSlot]
			if !ok {
				byEntity = make(map[string][]publicMetricPoint)
				for _, point := range rawResults[plan.rawSlot] {
					byEntity[point.EntityID] = append(byEntity[point.EntityID], publicMetricPoint{
						Time: point.Timestamp.UTC(), Value: publicRawMetricValue(plan.metricKey, point.Value, item.FillEmpty),
						Tags: point.Tags, Labels: point.Labels,
					})
				}
				rawEntities[plan.rawSlot] = byEntity
			}
			item.Points = byEntity[item.EntityID]
		}
		if item.Points == nil {
			item.Points = []publicMetricPoint{}
		}
		if shared && plan.downsampled {
			r := telemetryResults[plan.aggregateSlot]
			parts := coverageEntities[plan.aggregateSlot][item.EntityID]
			r.Points = nil
			r.Sources = parts.Sources
			r.Gaps = parts.Gaps
			series = append(series, publicTelemetryMetricSeries(item, r)...)
			continue
		}
		for _, split := range splitPublicMetricSeries(item) {
			if item.FillEmpty {
				fillStart, fillEnd := start, end
				if item.CoverageStart != nil {
					fillStart = *item.CoverageStart
				}
				if item.CoverageEnd != nil {
					fillEnd = *item.CoverageEnd
				}
				split = adaptiveFillPublicMetricSeries(split, fillStart, fillEnd)
			}
			series = append(series, split)
		}
	}

	return series, nil
}

func publicGetPingMetricStats(ctx context.Context, req *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
	ctx, cancel := context.WithTimeout(ctx, historicalQueryTimeout)
	defer cancel()
	var params publicPingMetricStatsParams
	if err := req.BindParams(&params); err != nil {
		return nil, rpc.MakeError(rpc.InvalidParams, "Invalid request body: "+err.Error(), nil)
	}

	end := metricQueryTimeOrDefault(firstMetricQueryTime(params.End, params.EndTime), time.Now().UTC())
	startFallback := end.Add(-metricQueryHours(params.Hours))
	start := metricQueryTimeOrDefault(firstMetricQueryTime(params.Start, params.StartTime), startFallback)
	if !end.After(start) {
		return nil, rpc.MakeError(rpc.InvalidParams, "end must be after start", nil)
	}

	requestedEntities := normalizeStringList(params.EntityIDs, []string{firstNonEmpty(params.EntityID, params.UUID)})
	entityIDs, rpcErr := publicMetricEntityIDs(ctx, requestedEntities)
	if rpcErr != nil {
		return nil, rpcErr
	}
	if len(entityIDs) == 0 {
		return publicPingMetricStatsResponse{
			Start: start.UTC(),
			End:   end.UTC(),
			Stats: []publicPingMetricTaskStats{},
			Count: 0,
		}, nil
	}

	store, releaseStore, err := metricstore.AcquireStore(ctx)
	if err != nil {
		return nil, rpc.MakeError(rpc.InternalError, "acquire metric store: "+err.Error(), nil)
	}
	defer releaseStore()

	taskList, err := tasks.GetAllPingTasks()
	if err != nil {
		return nil, rpc.MakeError(rpc.InternalError, "Failed to fetch ping tasks: "+err.Error(), nil)
	}
	taskMap := make(map[string]models.PingTask, len(taskList))
	for _, task := range taskList {
		taskMap[strconv.FormatUint(uint64(task.Id), 10)] = task
	}
	taskFilter := normalizePingMetricTaskIDs(params.TaskID, params.TaskIDs)
	var tags map[string]string
	if len(taskFilter) == 1 {
		for id := range taskFilter {
			tags = map[string]string{"task_id": id}
		}
	}

	maxPoints := params.MaxPoints
	if maxPoints == 0 {
		maxPoints = params.DownsamplePoints
	}
	if maxPoints <= 0 {
		maxPoints = defaultMetricQueryPoints
	}
	now := time.Now().UTC()
	ctx = metric.WithTelemetryEntities(ctx, entityIDs)
	interval := metricDownsampleInterval(end.Sub(start), maxPoints)
	if telemetry := store.Telemetry(); telemetry != nil {
		definition, e := store.GetMetric(ctx, metricstore.MetricPingLatency)
		if e != nil {
			return nil, metricQueryError(e, "Failed to resolve ping retention")
		}
		q := metric.Query{MetricName: metricstore.MetricPingLatency, Start: start, End: end, Tags: tags}
		q, interval, err = telemetry.PlanChart(ctx, q, now, maxPoints, definition.RetentionDays)
		if err != nil {
			return nil, metricQueryError(err, "Failed to resolve ping statistics window")
		}
		start, end = q.Start, q.End
	} else {
		interval = store.CompatibleSeriesIntervalForMetric(ctx, metricstore.MetricPingLatency, start, now, interval)
	}

	summaries, err := store.PingSummariesForEntities(ctx, metric.AggregateQuery{Query: metric.Query{MetricName: metricstore.MetricPingLatency, Start: start, End: end, Tags: tags, Order: metric.OrderAsc}, Interval: interval, PreserveSeries: true}, entityIDs, now)
	if err != nil {
		return nil, metricQueryError(err, "Failed to query ping stats")
	}
	start, end, interval = summaries.CoverageStart, summaries.CoverageEnd, summaries.Interval
	stats := make([]publicPingMetricTaskStats, 0)
	for _, entityID := range entityIDs {
		summary := summaries.ByEntity[entityID]
		groups := publicPingMetricGroupsFromSummary(summary)
		entityStats := publicPingStatsFromAggregateGroups(entityID, groups, taskMap, taskFilter)
		stats = append(stats, entityStats...)
	}

	sort.Slice(stats, func(i, j int) bool {
		if stats[i].EntityID != stats[j].EntityID {
			return stats[i].EntityID < stats[j].EntityID
		}
		return stats[i].TaskID < stats[j].TaskID
	})

	return publicPingMetricStatsResponse{
		Start:           start.UTC(),
		End:             end.UTC(),
		IntervalSeconds: interval.Seconds(),
		Stats:           stats,
		Count:           len(stats),
	}, nil
}

type publicMetricSeriesGroup struct {
	entityID string
	tagsKey  string
	tags     map[string]string
	points   []publicMetricPoint
}

func splitPublicMetricSeries(base publicMetricSeries) []publicMetricSeries {
	if len(base.Points) == 0 {
		base.Count = 0
		return []publicMetricSeries{base}
	}

	groups := make(map[string]*publicMetricSeriesGroup)
	order := make([]string, 0)
	for _, point := range base.Points {
		entityID := base.EntityID
		tags := point.Tags
		point.Tags = tags
		tagsKey := publicMetricTagsKey(tags)
		key := entityID + "\x00" + tagsKey
		group := groups[key]
		if group == nil {
			group = &publicMetricSeriesGroup{
				entityID: entityID,
				tagsKey:  tagsKey,
				tags:     clonePublicMetricTags(tags),
			}
			groups[key] = group
			order = append(order, key)
		}
		group.points = append(group.points, point)
	}

	sort.SliceStable(order, func(i, j int) bool {
		a := groups[order[i]]
		b := groups[order[j]]
		if a.entityID != b.entityID {
			return a.entityID < b.entityID
		}
		return a.tagsKey < b.tagsKey
	})

	out := make([]publicMetricSeries, 0, len(order))
	for _, key := range order {
		group := groups[key]
		item := base
		item.EntityID = group.entityID
		item.Tags = group.tags
		item.Points = group.points
		item.Count = len(group.points)
		out = append(out, item)
	}
	return out
}

// adaptiveFillPublicMetricSeries inserts only the null points needed to mark
// chart boundaries and real collection gaps. The typical collection interval
// is inferred per metric/entity/tag series, so sparse periodic data does not
// expand into hundreds of artificial empty buckets.
func adaptiveFillPublicMetricSeries(series publicMetricSeries, start, end time.Time) publicMetricSeries {
	pointTimes := make([]time.Time, len(series.Points))
	deltas := make([]time.Duration, 0, len(series.Points))
	for i, point := range series.Points {
		pointTimes[i] = point.Time
		if i > 0 {
			delta := point.Time.Sub(pointTimes[i-1])
			if delta > 0 {
				deltas = append(deltas, delta)
			}
		}
	}

	expectedInterval := time.Duration(series.IntervalSeconds * float64(time.Second))
	// Two deltas are the minimum needed to distinguish a regular cadence from
	// one isolated long gap. A lower quartile keeps outages from inflating the
	// inferred cadence when the rest of the series is regular.
	if len(deltas) >= 2 {
		sort.Slice(deltas, func(i, j int) bool { return deltas[i] < deltas[j] })
		observedInterval := deltas[(len(deltas)-1)/4]
		if observedInterval > expectedInterval {
			expectedInterval = observedInterval
		}
	}
	if expectedInterval > 0 {
		series.IntervalSeconds = expectedInterval.Seconds()
	}

	nullPoint := func(at time.Time) publicMetricPoint {
		return publicMetricPoint{
			Time:  at.UTC(),
			Value: nil,
			Tags:  series.Tags,
		}
	}
	filled := make([]publicMetricPoint, 0, len(series.Points)+2)
	if len(pointTimes) == 0 || start.Before(pointTimes[0]) {
		filled = append(filled, nullPoint(start))
	}
	for i, point := range series.Points {
		if i > 0 && expectedInterval > 0 && series.Points[i-1].Value != nil && point.Value != nil {
			delta := pointTimes[i].Sub(pointTimes[i-1])
			if delta > expectedInterval+expectedInterval/2 {
				filled = append(filled, nullPoint(pointTimes[i-1].Add(expectedInterval)))
			}
		}
		filled = append(filled, point)
	}
	if len(pointTimes) == 0 || pointTimes[len(pointTimes)-1].Before(end) {
		filled = append(filled, nullPoint(end))
	}
	series.Points = filled
	series.Count = len(filled)
	return series
}

func publicMetricTagsKey(tags map[string]string) string {
	if len(tags) == 0 {
		return ""
	}
	keys := make([]string, 0, len(tags))
	for key := range tags {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, key := range keys {
		b.WriteString(key)
		b.WriteByte('=')
		b.WriteString(tags[key])
		b.WriteByte('\x00')
	}
	return b.String()
}

func clonePublicMetricTags(tags map[string]string) map[string]string {
	if len(tags) == 0 {
		return nil
	}
	out := make(map[string]string, len(tags))
	for key, value := range tags {
		out[key] = value
	}
	return out
}

func publicMetricEntityIDs(_ context.Context, requested []string) ([]string, *rpc.JsonRpcError) {
	allClients, err := clients.GetAllClientBasicInfo()
	if err != nil {
		return nil, rpc.MakeError(rpc.InternalError, "Failed to retrieve client information: "+err.Error(), nil)
	}
	hidden := make(map[string]bool, len(allClients))
	visible := make(map[string]bool, len(allClients))
	var allVisible []string
	for _, client := range allClients {
		if client.Hidden {
			hidden[client.UUID] = true
			continue
		}
		visible[client.UUID] = true
		allVisible = append(allVisible, client.UUID)
	}
	if len(requested) == 0 {
		return allVisible, nil
	}
	out := make([]string, 0, len(requested))
	for _, entityID := range requested {
		if visible[entityID] {
			out = append(out, entityID)
		}
	}
	return out, nil
}

func normalizeStringList(groups ...[]string) []string {
	seen := map[string]struct{}{}
	var out []string
	for _, group := range groups {
		for _, item := range group {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			if _, ok := seen[item]; ok {
				continue
			}
			seen[item] = struct{}{}
			out = append(out, item)
		}
	}
	return out
}

func firstMetricQueryTime(values ...*time.Time) *time.Time {
	for _, value := range values {
		if value != nil {
			return value
		}
	}
	return nil
}

func metricQueryTimeOrDefault(value *time.Time, fallback time.Time) time.Time {
	if value == nil {
		return fallback.UTC()
	}
	return value.UTC()
}

func metricQueryHours(hours float64) time.Duration {
	if hours <= 0 {
		return 4 * time.Hour
	}
	return time.Duration(hours * float64(time.Hour))
}

func resolveMetricMaxPoints(metricKey string, params publicMetricQueryParams) (int, error) {
	maxPoints := params.MaxPoints
	if maxPoints == 0 {
		maxPoints = params.DownsamplePoints
	}
	if maxPoints == 0 {
		maxPoints = defaultMetricQueryPoints
	}
	if v, ok := params.PointsByMetric[metricKey]; ok {
		maxPoints = v
	}
	if v, ok := params.MaxPointsByMetric[metricKey]; ok {
		maxPoints = v
	}
	if maxPoints <= 0 {
		return 0, fmt.Errorf("max points for %s must be a positive integer", metricKey)
	}
	if maxPoints > maxMetricQueryPoints {
		return 0, fmt.Errorf("max points for %s cannot exceed %d", metricKey, maxMetricQueryPoints)
	}
	return maxPoints, nil
}

func metricQueryError(err error, message string) *rpc.JsonRpcError {
	if errors.Is(err, context.DeadlineExceeded) {
		return rpc.MakeError(rpc.DeadlineExceeded, message+": query timed out", nil)
	}
	if errors.Is(err, context.Canceled) {
		return rpc.MakeError(rpc.Cancelled, message+": query cancelled", nil)
	}
	return rpc.MakeError(rpc.InternalError, message+": "+err.Error(), nil)
}

func resolveMetricAggregation(metricKey string, params publicMetricQueryParams) metric.Aggregation {
	raw := firstNonEmpty(params.Aggregation, params.DownsampleAlgorithm, params.Algorithm)
	if v := firstNonEmpty(
		params.AggregationByMetric[metricKey],
		params.DownsampleAlgorithmByMetric[metricKey],
		params.AlgorithmByMetric[metricKey],
	); v != "" {
		raw = v
	}
	if raw == "" {
		raw = string(metric.AggAvg)
	}
	return metric.Aggregation(normalizeMetricAggregation(raw))
}

func resolveMetricDownsample(metricKey string, params publicMetricQueryParams) bool {
	downsample := true
	if params.Downsample != nil {
		downsample = *params.Downsample
	}
	if params.ServerDownsample != nil {
		downsample = *params.ServerDownsample
	}
	if v, ok := params.DownsampleByMetric[metricKey]; ok {
		downsample = v
	}
	if v, ok := params.ServerDownsampleByMetric[metricKey]; ok {
		downsample = v
	}
	return downsample
}

func resolveMetricFillEmpty(params publicMetricQueryParams) bool {
	return params.FillEmpty != nil && *params.FillEmpty
}

func publicMetricValue(value float64) *float64 {
	return &value
}

func publicRawMetricValue(metricName string, value float64, fillEmpty bool) *float64 {
	if isNullPingMetricValue(metricName, value, fillEmpty) {
		return nil
	}
	return publicMetricValue(value)
}

func isNullPingMetricValue(metricName string, value float64, fillEmpty bool) bool {
	if !fillEmpty || value != -1 {
		return false
	}
	return metricName == metricstore.MetricPingLatency || metricName == metricstore.MetricPingLoss
}

type publicPingMetricAggregateGroups struct {
	Avg    map[string][]metric.AggregatePoint
	Min    map[string][]metric.AggregatePoint
	Max    map[string][]metric.AggregatePoint
	Last   map[string][]metric.AggregatePoint
	P50    map[string][]metric.AggregatePoint
	P99    map[string][]metric.AggregatePoint
	StdDev map[string][]metric.AggregatePoint
	Loss   map[string][]metric.AggregatePoint
}

func publicPingMetricGroupsFromSummary(summary metric.SeriesSummary) publicPingMetricAggregateGroups {
	loss := groupPingMetricAggregatePointsByTask(summary.Loss)
	return publicPingMetricAggregateGroups{
		Avg:    groupPingMetricAggregatePointsByTask(summary.Avg),
		Min:    groupPingMetricAggregatePointsByTask(summary.Min),
		Max:    groupPingMetricAggregatePointsByTask(summary.Max),
		Last:   groupPingMetricAggregatePointsByTask(summary.Last),
		P50:    groupPingMetricAggregatePointsByTask(summary.P50),
		P99:    groupPingMetricAggregatePointsByTask(summary.P99),
		StdDev: groupPingMetricAggregatePointsByTask(summary.StdDev),
		Loss:   loss,
	}
}

func groupPingMetricAggregatePointsByTask(points []metric.AggregatePoint) map[string][]metric.AggregatePoint {
	out := make(map[string][]metric.AggregatePoint)
	for _, point := range points {
		taskID := strings.TrimSpace(point.Tags["task_id"])
		if taskID == "" {
			continue
		}
		out[taskID] = append(out[taskID], point)
	}
	return out
}

func publicPingStatsFromAggregateGroups(entityID string, groups publicPingMetricAggregateGroups, taskMap map[string]models.PingTask, taskFilter map[string]bool) []publicPingMetricTaskStats {
	taskIDs := make(map[string]struct{})
	for _, group := range []map[string][]metric.AggregatePoint{
		groups.Avg, groups.Min, groups.Max, groups.Last, groups.P50, groups.P99, groups.StdDev, groups.Loss,
	} {
		for taskID := range group {
			taskIDs[taskID] = struct{}{}
		}
	}

	out := make([]publicPingMetricTaskStats, 0, len(taskIDs))
	for taskID := range taskIDs {
		if len(taskFilter) > 0 && !taskFilter[taskID] {
			continue
		}

		// Latency counts contain successful probes; loss counts contain all
		// attempts. The denominator must describe the same probe population.
		total := aggregatePointCount(groups.Loss[taskID])
		lossAvailable := total > 0
		if total == 0 {
			total = aggregatePointCount(groups.Avg[taskID])
		}
		if total == 0 {
			continue
		}

		lossRate, valid, approximate := publicPingLossRate(groups.Avg[taskID], groups.Loss[taskID], total, lossAvailable)
		avg, _ := weightedAggregateValue(groups.Avg[taskID], true)
		p50, _ := weightedAggregateValue(groups.P50[taskID], true)
		p99, _ := weightedAggregateValue(groups.P99[taskID], true)
		stddev, _ := weightedAggregateValue(groups.StdDev[taskID], false)
		minimum := positiveAggregateMin(groups.Min[taskID])
		maximum := positiveAggregateMax(groups.Max[taskID])
		latest := latestPositiveAggregate(groups.Last[taskID])
		if latest == nil {
			latest = latestPositiveAggregate(groups.Avg[taskID])
		}

		stat := publicPingMetricTaskStats{
			EntityID:        entityID,
			TaskID:          taskID,
			Tags:            map[string]string{"task_id": taskID},
			Total:           total,
			Valid:           valid,
			Loss:            lossRate,
			LossApproximate: approximate,
			Min:             minimum,
			Max:             maximum,
			Avg:             avg,
			Latest:          latest,
			P50:             p50,
			P99:             p99,
			StdDev:          stddev,
		}
		if task, ok := taskMap[taskID]; ok {
			stat.Name = task.Name
			stat.Type = task.Type
			stat.Interval = task.Interval
		}
		if p50 != nil && p99 != nil && *p50 > 0 && *p99 >= *p50 {
			adjustedBase := math.Max(math.Min(*p50, 50.0), 10.0)
			stat.P99P50Ratio = (*p99 - *p50) / adjustedBase
		}
		out = append(out, stat)
	}

	sort.Slice(out, func(i, j int) bool {
		return out[i].TaskID < out[j].TaskID
	})
	return out
}

func normalizePingMetricTaskIDs(taskID any, taskIDs []any) map[string]bool {
	out := make(map[string]bool)
	add := func(value any) {
		switch v := value.(type) {
		case nil:
			return
		case string:
			if raw := strings.TrimSpace(v); raw != "" {
				out[raw] = true
			}
		case float64:
			out[strconv.FormatInt(int64(v), 10)] = true
		case int:
			out[strconv.Itoa(v)] = true
		case int64:
			out[strconv.FormatInt(v, 10)] = true
		case jsonNumber:
			if raw := strings.TrimSpace(v.String()); raw != "" {
				out[raw] = true
			}
		default:
			raw := strings.TrimSpace(fmt.Sprint(v))
			if raw != "" {
				out[raw] = true
			}
		}
	}
	add(taskID)
	for _, value := range taskIDs {
		add(value)
	}
	return out
}

type jsonNumber interface {
	String() string
}

func aggregatePointCount(points []metric.AggregatePoint) int {
	total := 0
	for _, point := range points {
		total += point.Count
	}
	return total
}

func publicPingLossRate(latencyPoints, lossPoints []metric.AggregatePoint, total int, lossAvailable bool) (float64, int, bool) {
	if total <= 0 {
		return 0, 0, !lossAvailable
	}
	if lossAvailable {
		lossCount := 0.0
		for _, point := range lossPoints {
			if point.Count <= 0 {
				continue
			}
			lossCount += math.Max(0, math.Min(1, point.Value)) * float64(point.Count)
		}
		lost := int(math.Round(lossCount))
		if lost > total {
			lost = total
		}
		return lossCount / float64(total) * 100, total - lost, false
	}

	lost := 0
	valid := 0
	for _, point := range latencyPoints {
		if point.Count <= 0 {
			continue
		}
		if point.Value < 0 {
			lost += point.Count
			continue
		}
		valid += point.Count
	}
	return float64(lost) / float64(total) * 100, valid, true
}

func weightedAggregateValue(points []metric.AggregatePoint, skipNegative bool) (*float64, int) {
	sum := 0.0
	count := 0
	for _, point := range points {
		if point.Count <= 0 {
			continue
		}
		if skipNegative && point.Value < 0 {
			continue
		}
		sum += point.Value * float64(point.Count)
		count += point.Count
	}
	if count == 0 {
		return nil, 0
	}
	value := sum / float64(count)
	return &value, count
}

func positiveAggregateMin(points []metric.AggregatePoint) *float64 {
	var out *float64
	for _, point := range points {
		if point.Count <= 0 || point.Value < 0 {
			continue
		}
		value := point.Value
		if out == nil || value < *out {
			out = &value
		}
	}
	return out
}

func positiveAggregateMax(points []metric.AggregatePoint) *float64 {
	var out *float64
	for _, point := range points {
		if point.Count <= 0 || point.Value < 0 {
			continue
		}
		value := point.Value
		if out == nil || value > *out {
			out = &value
		}
	}
	return out
}

func latestPositiveAggregate(points []metric.AggregatePoint) *float64 {
	var out *float64
	var latest time.Time
	for _, point := range points {
		if point.Count <= 0 || point.Value < 0 {
			continue
		}
		if out == nil || point.Bucket.After(latest) {
			value := point.Value
			out = &value
			latest = point.Bucket
		}
	}
	return out
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func normalizeMetricAggregation(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "average", "mean":
		return string(metric.AggAvg)
	case "std_dev", "stddev_pop", "std_dev_pop":
		return string(metric.AggStdDev)
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

func metricDownsampleInterval(rangeDuration time.Duration, maxPoints int) time.Duration {
	if maxPoints <= 0 {
		maxPoints = defaultMetricQueryPoints
	}
	nanos := rangeDuration.Nanoseconds()
	if nanos <= 0 {
		return time.Second
	}
	interval := time.Duration((nanos + int64(maxPoints) - 1) / int64(maxPoints))
	if interval < time.Second {
		return time.Second
	}
	return metric.CeilStandardInterval(interval)
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
