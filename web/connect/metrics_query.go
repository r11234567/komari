package connectapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/metricstore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/database/tasks"
	"github.com/komari-monitor/komari/pkg/metric"
	"github.com/komari-monitor/komari/pkg/rpc"
	metricsv1 "github.com/r11234567/komari-proto/gen/go/komari/metrics/v1"
	"golang.org/x/sync/semaphore"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const (
	connectDefaultMetricPoints = 600
	connectMaxMetricPoints     = 10_000
	connectMaxRawMetricRange   = time.Hour
	connectMetricMemoryTotal   = "memory.total"
	connectMetricSwapTotal     = "swap.total"
	connectMetricDiskTotal     = "disk.total"
	connectMetricReadTimeout   = 15 * time.Second
	connectMetricCacheTTL      = 5 * time.Second
)

var connectMetricReadProfile = metricstore.CurrentHistoryReadProfile()
var connectMetricLightCapacity = int64(connectMetricReadProfile.RecentReads)
var connectMetricHeavyCapacity = int64(connectMetricReadProfile.HistoryReads * 3)

// Recent reads have their own lane so multi-day scans cannot starve normal
// dashboard/live views.
var connectMetricLightReadGate = semaphore.NewWeighted(connectMetricLightCapacity)
var connectMetricHeavyReadGate = semaphore.NewWeighted(connectMetricHeavyCapacity)
var connectMetricLookupGate = semaphore.NewWeighted(connectMetricLightCapacity)
var connectMetricFlights = struct {
	sync.Mutex
	active map[string]*metricReadFlight
}{active: make(map[string]*metricReadFlight)}

type metricReadFlight struct {
	done    chan struct{}
	cancel  context.CancelFunc
	waiters int
	message proto.Message
	err     error
}

var connectMetricQueryCache struct {
	sync.Mutex
	items            map[string]metricQueryCacheEntry
	bytes            int
	cleanupScheduled bool
}

const connectMetricCacheCleanupInterval = 5 * time.Second

// Cache only bytes, never the much larger decoded protobuf graph. In-flight
// callers can share the immutable graph until their responses are encoded.
type metricQueryCacheEntry struct {
	expiresAt time.Time
	data      []byte
	typ       protoreflect.MessageType
	size      int
}

// acquireMetricReadSlot admits a bounded amount of physical metric work.
// Busy readers receive Retry-After immediately instead of waiting in the server.
// Report ingestion, probe leases and agent streams use separate paths.
func acquireMetricReadSlot(ctx context.Context, weight int64) (func(), error) {
	if weight < 1 {
		weight = 1
	}
	gate := connectMetricLightReadGate
	capacity := connectMetricLightCapacity
	if weight > 1 {
		gate = connectMetricHeavyReadGate
		capacity = connectMetricHeavyCapacity
	}
	if weight > 1 {
		// Each historical read occupies an entire slot. A one-core host must
		// not run two medium queries while both build response graphs.
		weight = min(3, capacity)
	}
	if err := ctx.Err(); err != nil {
		return nil, connectMetricStoreError(err)
	}
	acquired := gate.TryAcquire(weight)
	if !acquired {
		return nil, metricReadBusy(2 * time.Second)
	}
	// Releasing a slow read immediately makes capacity available again. Its
	// latency alone is not evidence that every other chart should be refused.
	return func() { gate.Release(weight) }, nil
}

func metricReadBusy(wait time.Duration) error {
	// Spread browser retries without requiring every client to implement its own
	// jitter. The web queue honours this Retry-After value and keeps its last
	// rendered chart while waiting.
	if wait < 2*time.Second {
		wait = 2 * time.Second
	}
	wait += time.Duration(rand.IntN(3)) * time.Second
	err := connect.NewError(connect.CodeResourceExhausted, errors.New("metric query capacity is busy; retry shortly"))
	err.Meta().Set("Retry-After", strconv.Itoa(max(1, int(math.Ceil(wait.Seconds())))))
	return err
}

func connectMetricReadWeight(start, end time.Time) int64 {
	duration := end.Sub(start)
	if duration <= time.Hour {
		return 1
	}
	if duration <= 24*time.Hour {
		return 2
	}
	return 3
}

var connectDerivedMetricDefinitions = []metric.Definition{
	{Name: connectMetricMemoryTotal, Description: "Installed memory", Type: metric.TypeGauge, Unit: "bytes"},
	{Name: connectMetricSwapTotal, Description: "Configured swap", Type: metric.TypeGauge, Unit: "bytes"},
	{Name: connectMetricDiskTotal, Description: "Configured disk capacity", Type: metric.TypeGauge, Unit: "bytes"},
}

// QueryMetrics is the canonical public historical-read path. It intentionally
// reads the metric store directly rather than calling the JSON-RPC adapter.
func (s *metricsService) QueryMetrics(ctx context.Context, req *connect.Request[metricsv1.QueryMetricsRequest]) (*connect.Response[metricsv1.QueryMetricsResponse], error) {
	message, err := cachedMetricRead(ctx, connectMetricQueryKey(ctx, req.Msg), func(loadCtx context.Context) (proto.Message, error) {
		response, err := s.queryMetrics(loadCtx, req)
		if err != nil {
			return nil, err
		}
		return response.Msg, nil
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(message.(*metricsv1.QueryMetricsResponse)), nil
}

func cachedMetricRead(ctx context.Context, key string, load func(context.Context) (proto.Message, error)) (proto.Message, error) {
	if err := ctx.Err(); err != nil {
		return nil, connectMetricStoreError(err)
	}
	if cached, ok := cachedMetricReadMessage(key, time.Now()); ok {
		return cached, nil
	}
	connectMetricFlights.Lock()
	flight := connectMetricFlights.active[key]
	if flight == nil {
		// Preserve authorization values independently of any caller's lifetime.
		loadCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), connectMetricReadTimeout)
		flight = &metricReadFlight{done: make(chan struct{}), cancel: cancel}
		connectMetricFlights.active[key] = flight
		go finishSharedMetricRead(loadCtx, key, flight, load)
	}
	flight.waiters++
	connectMetricFlights.Unlock()

	defer func() {
		connectMetricFlights.Lock()
		defer connectMetricFlights.Unlock()
		flight.waiters--
		if flight.waiters == 0 && connectMetricFlights.active[key] == flight {
			delete(connectMetricFlights.active, key)
			flight.cancel()
		}
	}()
	select {
	case <-ctx.Done():
		return nil, connectMetricStoreError(ctx.Err())
	case <-flight.done:
		if err := ctx.Err(); err != nil {
			return nil, connectMetricStoreError(err)
		}
		return flight.message, flight.err
	}
}

func finishSharedMetricRead(ctx context.Context, key string, flight *metricReadFlight, load func(context.Context) (proto.Message, error)) {
	defer flight.cancel()
	if cached, ok := cachedMetricReadMessage(key, time.Now()); ok {
		flight.message = cached
	} else {
		flight.message, flight.err = load(ctx)
		if flight.err == nil && ctx.Err() == nil {
			storeMetricQueryMessage(key, flight.message, time.Now())
		}
	}
	connectMetricFlights.Lock()
	if connectMetricFlights.active[key] == flight {
		delete(connectMetricFlights.active, key)
	}
	close(flight.done)
	connectMetricFlights.Unlock()
}

const (
	connectMetricQueryCacheLimit      = 64
	connectMetricQueryCacheBytes      = 2 << 20
	connectMetricQueryCacheEntryBytes = 32 << 10
)

func cachedMetricQueryMessage(key string, at time.Time) (*metricsv1.QueryMetricsResponse, bool) {
	message, ok := cachedMetricReadMessage(key, at)
	if !ok {
		return nil, false
	}
	query, ok := message.(*metricsv1.QueryMetricsResponse)
	return query, ok
}

func cachedMetricReadMessage(key string, at time.Time) (proto.Message, bool) {
	connectMetricQueryCache.Lock()
	purgeMetricQueryCacheExpiredLocked(at)
	cached, ok := connectMetricQueryCache.items[key]
	connectMetricQueryCache.Unlock()
	if !ok {
		return nil, false
	}
	message := cached.typ.New().Interface()
	if err := proto.Unmarshal(cached.data, message); err != nil {
		return nil, false
	}
	return message, true
}

func storeMetricQueryMessage(key string, message proto.Message, at time.Time) {
	if message == nil {
		return
	}
	size := proto.Size(message)
	if size > connectMetricQueryCacheEntryBytes {
		return
	}
	data, err := proto.Marshal(message)
	if err != nil || len(data) > connectMetricQueryCacheEntryBytes {
		return
	}
	accounted := cap(data) + len(key) + 256
	connectMetricQueryCache.Lock()
	defer connectMetricQueryCache.Unlock()
	if connectMetricQueryCache.items == nil {
		connectMetricQueryCache.items = make(map[string]metricQueryCacheEntry)
		connectMetricQueryCache.bytes = 0
	}
	purgeMetricQueryCacheExpiredLocked(at)
	if previous, ok := connectMetricQueryCache.items[key]; ok {
		connectMetricQueryCache.bytes -= previous.size
		delete(connectMetricQueryCache.items, key)
	}
	if len(connectMetricQueryCache.items) >= connectMetricQueryCacheLimit || connectMetricQueryCache.bytes+accounted > connectMetricQueryCacheBytes {
		return
	}
	connectMetricQueryCache.items[key] = metricQueryCacheEntry{expiresAt: at.Add(connectMetricCacheTTL), data: data, typ: message.ProtoReflect().Type(), size: accounted}
	connectMetricQueryCache.bytes += accounted
	scheduleMetricQueryCacheCleanupLocked()
}

func purgeMetricQueryCacheExpiredLocked(at time.Time) {
	for key, cached := range connectMetricQueryCache.items {
		if !at.Before(cached.expiresAt) {
			delete(connectMetricQueryCache.items, key)
			connectMetricQueryCache.bytes -= cached.size
		}
	}
}

func scheduleMetricQueryCacheCleanupLocked() {
	if connectMetricQueryCache.cleanupScheduled || len(connectMetricQueryCache.items) == 0 {
		return
	}
	connectMetricQueryCache.cleanupScheduled = true
	time.AfterFunc(connectMetricCacheCleanupInterval, func() {
		connectMetricQueryCache.Lock()
		defer connectMetricQueryCache.Unlock()
		purgeMetricQueryCacheExpiredLocked(time.Now())
		connectMetricQueryCache.cleanupScheduled = false
		scheduleMetricQueryCacheCleanupLocked()
	})
}

func connectMetricQueryKey(ctx context.Context, request *metricsv1.QueryMetricsRequest) string {
	// Explicit timestamps define the observed population and coverage bounds.
	// Even nearby windows can cut different hot cells, so they cannot share a
	// response. Preserve nanoseconds for both caching and in-flight reads.
	canonical := proto.Clone(request).(*metricsv1.QueryMetricsRequest)
	// These request spellings have identical server semantics, but protobuf
	// encoding would otherwise give them different singleflight keys.
	if canonical.Downsample == nil {
		defaultDownsample := true
		canonical.Downsample = &defaultDownsample
	}
	if strings.TrimSpace(canonical.Aggregation) == "" {
		canonical.Aggregation = string(metric.AggAvg)
	}
	if canonical.MaxPoints == 0 {
		canonical.MaxPoints = connectDefaultMetricPoints
	}
	sort.Strings(canonical.AgentIds)
	sort.Strings(canonical.Metrics)
	encoded, _ := (proto.MarshalOptions{Deterministic: true}).Marshal(canonical)
	meta := rpc.MetaFromContext(ctx)
	scope := "guest"
	if meta != nil && meta.Principal != nil {
		scope = strconv.Itoa(int(meta.Principal.Type)) + ":" + meta.Principal.UserUUID + ":" + meta.Principal.ClientUUID
		if token := meta.Principal.APIToken; token != nil {
			scope += ":token:" + token.ID
		}
	}
	digest := sha256.Sum256(append([]byte(scope+"\x00"), encoded...))
	return hex.EncodeToString(digest[:])
}

func (s *metricsService) queryMetrics(ctx context.Context, req *connect.Request[metricsv1.QueryMetricsRequest]) (*connect.Response[metricsv1.QueryMetricsResponse], error) {
	ctx, cancel := context.WithTimeout(ctx, connectMetricReadTimeout)
	defer cancel()
	if len(req.Msg.Metrics) == 0 {
		return nil, connectError(connect.CodeInvalidArgument, errors.New("at least one metric is required"))
	}
	start, end, err := connectMetricWindow(req.Msg.StartTime, req.Msg.EndTime)
	if err != nil {
		return nil, connectError(connect.CodeInvalidArgument, err)
	}
	if req.Msg.Downsample != nil && !*req.Msg.Downsample && end.Sub(start) > connectMaxRawMetricRange {
		return nil, connectError(connect.CodeInvalidArgument, errors.New("raw metric queries are limited to one hour"))
	}
	maxPoints := int(req.Msg.MaxPoints)
	if maxPoints == 0 {
		maxPoints = connectDefaultMetricPoints
	}
	if maxPoints < 1 || maxPoints > connectMaxMetricPoints {
		return nil, connectError(connect.CodeInvalidArgument, fmtRange("max_points must be between 1 and %d", connectMaxMetricPoints))
	}
	metricNames := uniqueStrings(req.Msg.Metrics)
	if len(metricNames) > 64 {
		return nil, metricQueryBudgetError()
	}
	entityIDs, err := lookupMetricAgentIDs(ctx, req.Msg.AgentIds)
	if err != nil {
		return nil, err
	}
	if len(entityIDs) == 0 {
		return connect.NewResponse(&metricsv1.QueryMetricsResponse{Series: []*metricsv1.MetricsSeries{}}), nil
	}
	if len(entityIDs) > connectMetricReadProfile.ResponsePoints/max(1, len(metricNames))/max(2, maxPoints+2) {
		return nil, metricQueryBudgetError()
	}
	weight := connectMetricReadWeight(start, end)
	if len(entityIDs)*len(metricNames)*(maxPoints+2) > 8_000 || req.Msg.Downsample != nil && !*req.Msg.Downsample {
		weight = 3
	}
	release, err := acquireMetricReadSlot(ctx, weight)
	if err != nil {
		return nil, err
	}
	defer release()
	ctx = metric.WithTelemetryEntities(ctx, entityIDs)
	store, releaseStore, err := metricstore.AcquireStore(ctx)
	if err != nil {
		return nil, connectMetricStoreError(err)
	}
	defer releaseStore()
	definitions, err := store.ListMetrics(ctx)
	if err != nil {
		return nil, connectMetricStoreError(err)
	}
	definitionByName := make(map[string]metric.Definition, len(definitions))
	for _, definition := range definitions {
		definitionByName[definition.Name] = definition
	}
	for _, definition := range connectDerivedMetricDefinitions {
		definitionByName[definition.Name] = definition
	}

	downsample := req.Msg.Downsample == nil || *req.Msg.Downsample
	now := time.Now().UTC()
	aggregation := metric.Aggregation(strings.ToLower(strings.TrimSpace(req.Msg.Aggregation)))
	if aggregation == "" {
		aggregation = metric.AggAvg
	}
	baseInterval := metric.CeilStandardInterval(time.Duration((end.Sub(start).Nanoseconds() + int64(maxPoints) - 1) / int64(maxPoints)))
	if store.Telemetry() != nil {
		baseInterval = metric.TelemetryChartInterval(end.Sub(start), maxPoints)
	}
	if baseInterval < time.Second {
		baseInterval = time.Second
	}

	resultParts := make([][]*metricsv1.MetricsSeries, 0, len(metricNames)*len(entityIDs))
	budget := metricResponseBudget(connectMetricReadProfile.ResponsePoints)
	derivedTotals, err := connectDerivedMetricValues(ctx, entityIDs, metricNames)
	if err != nil {
		return nil, connectError(connect.CodeInternal, err)
	}
	queries := make([]metric.AggregateQuery, 0)
	rawQueries := make([]metric.Query, 0)
	type pending struct {
		index      int
		queryIndex int
		metricName string
		agentID    string
		definition metric.Definition
		interval   time.Duration
		start, end time.Time
	}
	pendingDownsample := make([]pending, 0)
	pendingRaw := make([]pending, 0)
	for _, metricName := range metricNames {
		if err := ctx.Err(); err != nil {
			return nil, connectMetricStoreError(err)
		}
		definition, ok := definitionByName[metricName]
		if !ok {
			return nil, connectError(connect.CodeInvalidArgument, fmtRange("unknown metric %q", metricName))
		}
		query := metric.Query{MetricName: metricName, Start: start, End: end, Tags: req.Msg.Tags, Order: metric.OrderAsc}
		interval := store.CompatibleSeriesIntervalForMetric(ctx, metricName, start, now, baseInterval)
		if telemetry := store.Telemetry(); telemetry != nil && downsample {
			query, interval, err = telemetry.PlanChart(ctx, query, now, maxPoints, definition.RetentionDays)
			if err != nil {
				return nil, connectMetricStoreError(err)
			}
		}
		queryIndex := len(queries)
		if !downsample {
			queryIndex = len(rawQueries)
		}
		hasPhysicalQuery := false
		for _, agentID := range entityIDs {
			if value, ok := derivedTotals[metricName][agentID]; ok {
				if err := budget.take(2); err != nil {
					return nil, err
				}
				resultParts = append(resultParts, []*metricsv1.MetricsSeries{connectDerivedMetricSeries(metricName, agentID, definition, value, start, end, downsample, aggregation, interval)})
				continue
			}
			if downsample {
				pendingDownsample = append(pendingDownsample, pending{index: len(resultParts), queryIndex: queryIndex, metricName: metricName, agentID: agentID, definition: definition, interval: interval, start: query.Start, end: query.End})
				resultParts = append(resultParts, nil)
				hasPhysicalQuery = true
				continue
			}
			pendingRaw = append(pendingRaw, pending{index: len(resultParts), queryIndex: queryIndex, metricName: metricName, agentID: agentID, definition: definition})
			resultParts = append(resultParts, nil)
			hasPhysicalQuery = true
		}
		if !hasPhysicalQuery {
			continue
		}
		if downsample {
			queries = append(queries, metric.AggregateQuery{Query: query, Aggregation: aggregation, Interval: interval, PreserveSeries: true})
		} else {
			rawQueries = append(rawQueries, query)
		}
	}
	if downsample && len(queries) > 0 {
		var batch [][]metric.AggregatePoint
		var telemetryBatch []metric.TelemetryQueryResult
		var queryErr error
		// SQLite V4 can route all ordinary dashboard aggregations through one
		// snapshot. This avoids one block/axis scan per metric in a six-metric
		// page while retaining SeriesBatch for percentile/rate compatibility.
		if telemetry := store.Telemetry(); telemetry != nil {
			telemetryBatch, queryErr = telemetry.ChartBatchBounded(ctx, queries, now, connectMetricReadProfile.ResponsePoints, connectMetricReadProfile.DecodeBytes)
			batch = make([][]metric.AggregatePoint, len(telemetryBatch))
			for i, result := range telemetryBatch {
				batch[i] = result.Points
			}
		} else if aggregation == metric.AggAvg || aggregation == metric.AggSum || aggregation == metric.AggLast {
			batch, queryErr = store.DashboardSeriesBatch(ctx, queries, time.Now().UTC())
		} else {
			batch, queryErr = store.SeriesBatch(ctx, queries, time.Now().UTC())
		}
		if queryErr != nil {
			return nil, connectMetricStoreError(queryErr)
		}
		for _, points := range batch {
			if err := budget.take(len(points)); err != nil {
				return nil, err
			}
		}
		grouped := make([]map[string][]int, len(batch))
		for _, item := range pendingDownsample {
			if err := ctx.Err(); err != nil {
				return nil, connectMetricStoreError(err)
			}
			if item.queryIndex >= len(batch) {
				continue
			}
			if grouped[item.queryIndex] == nil {
				grouped[item.queryIndex] = connectAggregatePointIndices(batch[item.queryIndex], entityIDs...)
			}
			points := grouped[item.queryIndex][item.agentID]
			if telemetryBatch != nil {
				resultParts[item.index], err = connectTelemetryAggregateSeries(ctx, item.metricName, item.agentID, item.definition, aggregation, item.interval, req.Msg.FillEmpty, item.start, item.end, telemetryBatch[item.queryIndex], points, &budget)
				if err != nil {
					return nil, err
				}
				for _, series := range resultParts[item.index] {
					series.BoundaryAdjusted = series.BoundaryAdjusted || !item.start.Equal(start) || !item.end.Equal(end)
				}
			} else if len(points) > 0 {
				resultParts[item.index] = connectAggregateSeries(item.metricName, item.agentID, item.definition, aggregation, item.interval, req.Msg.FillEmpty, start, end, batch[item.queryIndex], points)
			}
		}
	}
	if !downsample && len(rawQueries) > 0 {
		batch, queryErr := store.QueryRawBatchBounded(ctx, rawQueries, int(budget))
		if queryErr != nil {
			return nil, connectMetricStoreError(queryErr)
		}
		for _, points := range batch {
			if err := budget.take(len(points)); err != nil {
				return nil, err
			}
		}
		grouped := make([]map[string][]int, len(batch))
		for _, item := range pendingRaw {
			if err := ctx.Err(); err != nil {
				return nil, connectMetricStoreError(err)
			}
			if item.queryIndex >= len(batch) {
				continue
			}
			if grouped[item.queryIndex] == nil {
				grouped[item.queryIndex] = connectRawPointIndices(batch[item.queryIndex], entityIDs...)
			}
			resultParts[item.index] = connectRawSeries(item.metricName, item.agentID, item.definition, batch[item.queryIndex], grouped[item.queryIndex][item.agentID])
		}
	}
	result := make([]*metricsv1.MetricsSeries, 0, len(resultParts))
	for _, part := range resultParts {
		result = append(result, part...)
	}
	return connect.NewResponse(&metricsv1.QueryMetricsResponse{Series: result}), nil
}

// Store results stay immutable. Index only visible entities without allocating
// another full Point/AggregatePoint slice for each node.
func connectAggregatePointIndices(points []metric.AggregatePoint, wanted ...string) map[string][]int {
	result := make(map[string][]int, len(wanted))
	for _, id := range wanted {
		result[id] = nil
	}
	for index := range points {
		id := points[index].EntityID
		if indices, ok := result[id]; len(wanted) == 0 || ok {
			result[id] = append(indices, index)
		}
	}
	return result
}

func connectRawPointIndices(points []metric.Point, wanted ...string) map[string][]int {
	result := make(map[string][]int, len(wanted))
	for _, id := range wanted {
		result[id] = nil
	}
	for index := range points {
		id := points[index].EntityID
		if indices, ok := result[id]; len(wanted) == 0 || ok {
			result[id] = append(indices, index)
		}
	}
	return result
}

func (s *metricsService) ListMetricDefinitions(ctx context.Context, _ *connect.Request[metricsv1.ListMetricDefinitionsRequest]) (*connect.Response[metricsv1.ListMetricDefinitionsResponse], error) {
	store, releaseStore, err := metricstore.AcquireStore(ctx)
	if err != nil {
		return nil, connectMetricStoreError(err)
	}
	defer releaseStore()
	definitions, err := store.ListMetrics(ctx)
	if err != nil {
		return nil, connectMetricStoreError(err)
	}
	result := make([]*metricsv1.MetricDefinition, 0, len(definitions))
	for _, definition := range definitions {
		result = append(result, &metricsv1.MetricDefinition{Name: definition.Name, Description: definition.Description, Type: string(definition.Type), Unit: definition.Unit, RetentionDays: uint32(max(definition.RetentionDays, 0)), Metadata: definition.Metadata, CreatedAt: timestamppb.New(definition.CreatedAt), UpdatedAt: timestamppb.New(definition.UpdatedAt)})
	}
	for _, definition := range connectDerivedMetricDefinitions {
		result = append(result, &metricsv1.MetricDefinition{Name: definition.Name, Description: definition.Description, Type: string(definition.Type), Unit: definition.Unit})
	}
	return connect.NewResponse(&metricsv1.ListMetricDefinitionsResponse{Definitions: result}), nil
}

func (s *metricsService) ListPingTasks(ctx context.Context, _ *connect.Request[metricsv1.ListPingTasksRequest]) (*connect.Response[metricsv1.ListPingTasksResponse], error) {
	taskList, err := tasks.GetAllPingTasks()
	if err != nil {
		return nil, connectError(connect.CodeInternal, err)
	}
	result := make([]*metricsv1.PingTask, 0, len(taskList))
	for _, task := range taskList {
		result = append(result, &metricsv1.PingTask{TaskId: uint64(task.Id), Name: task.Name, Type: task.Type, Interval: durationpb.New(time.Duration(max(task.Interval, 0)) * time.Second)})
	}
	return connect.NewResponse(&metricsv1.ListPingTasksResponse{Tasks: result}), nil
}

func (s *metricsService) GetPingStats(ctx context.Context, req *connect.Request[metricsv1.GetPingStatsRequest]) (*connect.Response[metricsv1.GetPingStatsResponse], error) {
	query := &metricsv1.QueryMetricsRequest{AgentIds: req.Msg.AgentIds, StartTime: req.Msg.StartTime, EndTime: req.Msg.EndTime, MaxPoints: req.Msg.MaxPoints}
	taskIDs := make([]string, 0, len(req.Msg.TaskIds))
	for _, id := range req.Msg.TaskIds {
		taskIDs = append(taskIDs, strconv.FormatUint(id, 10))
	}
	sort.Strings(taskIDs)
	key := "ping:" + connectMetricQueryKey(ctx, query) + ":" + strings.Join(uniqueStrings(taskIDs), ",")
	message, err := cachedMetricRead(ctx, key, func(loadCtx context.Context) (proto.Message, error) {
		response, err := s.getPingStats(loadCtx, req)
		if err != nil {
			return nil, err
		}
		return response.Msg, nil
	})
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(message.(*metricsv1.GetPingStatsResponse)), nil
}

func (s *metricsService) getPingStats(ctx context.Context, req *connect.Request[metricsv1.GetPingStatsRequest]) (*connect.Response[metricsv1.GetPingStatsResponse], error) {
	ctx, cancel := context.WithTimeout(ctx, connectMetricReadTimeout)
	defer cancel()
	start, end, err := connectMetricWindow(req.Msg.StartTime, req.Msg.EndTime)
	if err != nil {
		return nil, connectError(connect.CodeInvalidArgument, err)
	}
	maxPoints := int(req.Msg.MaxPoints)
	if maxPoints == 0 {
		maxPoints = connectDefaultMetricPoints
	}
	if maxPoints < 1 || maxPoints > connectMaxMetricPoints {
		return nil, connectError(connect.CodeInvalidArgument, fmtRange("max_points must be between 1 and %d", connectMaxMetricPoints))
	}
	entityIDs, err := lookupMetricAgentIDs(ctx, req.Msg.AgentIds)
	if err != nil {
		return nil, err
	}
	if len(entityIDs) == 0 {
		return connect.NewResponse(&metricsv1.GetPingStatsResponse{StartTime: timestamppb.New(start), EndTime: timestamppb.New(end), Stats: []*metricsv1.PingStat{}}), nil
	}
	release, err := acquireMetricReadSlot(ctx, connectMetricReadWeight(start, end))
	if err != nil {
		return nil, err
	}
	defer release()
	ctx = metric.WithTelemetryEntities(ctx, entityIDs)
	store, releaseStore, err := metricstore.AcquireStore(ctx)
	if err != nil {
		return nil, connectMetricStoreError(err)
	}
	defer releaseStore()
	taskList, err := tasks.GetAllPingTasks()
	if err != nil {
		return nil, connectError(connect.CodeInternal, err)
	}
	taskByID := make(map[string]models.PingTask, len(taskList))
	for _, task := range taskList {
		taskByID[strconv.FormatUint(uint64(task.Id), 10)] = task
	}
	taskFilter := make(map[string]bool, len(req.Msg.TaskIds))
	for _, id := range req.Msg.TaskIds {
		taskFilter[strconv.FormatUint(id, 10)] = true
	}
	var tags map[string]string
	if len(taskFilter) == 1 {
		for id := range taskFilter {
			tags = map[string]string{"task_id": id}
		}
	}
	interval := metric.CeilStandardInterval(time.Duration((end.Sub(start).Nanoseconds() + int64(maxPoints) - 1) / int64(maxPoints)))
	now := time.Now().UTC()
	if telemetry := store.Telemetry(); telemetry != nil {
		definition, e := store.GetMetric(ctx, metricstore.MetricPingLatency)
		if e != nil {
			return nil, connectMetricStoreError(e)
		}
		q := metric.Query{MetricName: metricstore.MetricPingLatency, Start: start, End: end, Tags: tags}
		q, interval, err = telemetry.PlanChart(ctx, q, now, maxPoints, definition.RetentionDays)
		if err != nil {
			return nil, connectMetricStoreError(err)
		}
		start, end = q.Start, q.End
	} else {
		interval = store.CompatibleSeriesIntervalForMetric(ctx, metricstore.MetricPingLatency, start, now, interval)
	}
	result := make([]*metricsv1.PingStat, 0)
	summaries, queryErr := store.PingSummariesForEntities(ctx, metric.AggregateQuery{Query: metric.Query{MetricName: metricstore.MetricPingLatency, Start: start, End: end, Tags: tags, Order: metric.OrderAsc}, Interval: interval, PreserveSeries: true}, entityIDs, now)
	if queryErr != nil {
		return nil, connectMetricStoreError(queryErr)
	}
	start, end, interval = summaries.CoverageStart, summaries.CoverageEnd, summaries.Interval
	for _, agentID := range entityIDs {
		if err := ctx.Err(); err != nil {
			return nil, connectMetricStoreError(err)
		}
		summary := summaries.ByEntity[agentID]
		result = append(result, connectPingStats(agentID, summary, taskByID, taskFilter)...)
	}
	return connect.NewResponse(&metricsv1.GetPingStatsResponse{StartTime: timestamppb.New(start), EndTime: timestamppb.New(end), Interval: durationpb.New(interval), Stats: result}), nil
}

func connectMetricWindow(startValue, endValue *timestamppb.Timestamp) (time.Time, time.Time, error) {
	end := time.Now().UTC()
	if endValue != nil {
		if !endValue.IsValid() {
			return time.Time{}, time.Time{}, errors.New("end_time is invalid")
		}
		end = endValue.AsTime().UTC()
	}
	start := end.Add(-4 * time.Hour)
	if startValue != nil {
		if !startValue.IsValid() {
			return time.Time{}, time.Time{}, errors.New("start_time is invalid")
		}
		start = startValue.AsTime().UTC()
	}
	if !end.After(start) {
		return time.Time{}, time.Time{}, errors.New("end_time must be after start_time")
	}
	return start, end, nil
}

func connectDerivedMetricValues(ctx context.Context, agentIDs, names []string) (map[string]map[string]float64, error) {
	var clientList []models.Client
	for _, name := range names {
		if name == connectMetricMemoryTotal || name == connectMetricSwapTotal || name == connectMetricDiskTotal {
			if err := dbcore.GetDBInstance().WithContext(ctx).Select("uuid", "mem_total", "swap_total", "disk_total").Where("uuid IN ?", agentIDs).Find(&clientList).Error; err != nil {
				return nil, err
			}
			break
		}
	}
	values := map[string]map[string]float64{
		connectMetricMemoryTotal: {},
		connectMetricSwapTotal:   {},
		connectMetricDiskTotal:   {},
	}
	for _, client := range clientList {
		values[connectMetricMemoryTotal][client.UUID] = float64(max(client.MemTotal, 0))
		values[connectMetricSwapTotal][client.UUID] = float64(max(client.SwapTotal, 0))
		values[connectMetricDiskTotal][client.UUID] = float64(max(client.DiskTotal, 0))
	}
	return values, nil
}

func connectDerivedMetricSeries(metricName, agentID string, definition metric.Definition, value float64, start, end time.Time, downsample bool, aggregation metric.Aggregation, interval time.Duration) *metricsv1.MetricsSeries {
	series := &metricsv1.MetricsSeries{
		AgentId: agentID, Metric: metricName, Type: string(definition.Type), Unit: definition.Unit,
		Downsampled: downsample,
	}
	if downsample {
		series.Aggregation = string(aggregation)
		series.Interval = durationpb.New(interval)
	}
	series.QueryPoints = []*metricsv1.QueryPoint{
		{ObservedAt: timestamppb.New(start), Value: proto.Float64(value)},
		{ObservedAt: timestamppb.New(end), Value: proto.Float64(value)},
	}
	return series
}

func connectVisibleAgentIDs(ctx context.Context, requested []string) ([]string, error) {
	meta := rpc.MetaFromContext(ctx)
	if meta != nil {
		for _, id := range requested {
			if !meta.Principal.AllowsAgent(id) {
				return nil, connectError(connect.CodePermissionDenied, errors.New("node is outside API token scope"))
			}
		}
	}
	isAdmin := meta != nil && meta.Principal != nil && (meta.Principal.HasRole(rpc.RoleAdmin) || meta.Principal.APIToken != nil)
	query := dbcore.GetDBInstance().WithContext(ctx).Select("uuid", "hidden").Order("weight ASC, created_at ASC, uuid ASC")
	if len(requested) != 0 {
		query = query.Where("uuid IN ?", requested)
	}
	if !isAdmin {
		query = query.Where("NOT hidden OR hidden IS NULL")
	}
	var all []models.Client
	if err := query.Find(&all).Error; err != nil {
		return nil, connectMetricStoreError(err)
	}
	result := make([]string, 0, len(all))
	for _, client := range all {
		if meta != nil && !meta.Principal.AllowsAgent(client.UUID) {
			continue
		}
		result = append(result, client.UUID)
	}
	return result, nil
}

func lookupMetricAgentIDs(ctx context.Context, requested []string) ([]string, error) {
	if len(requested) > 1024 {
		return nil, metricQueryBudgetError()
	}
	if !connectMetricLookupGate.TryAcquire(1) {
		return nil, metricReadBusy(2 * time.Second)
	}
	defer connectMetricLookupGate.Release(1)
	return connectVisibleAgentIDs(ctx, requested)
}

type metricResponseBudget int

func (b *metricResponseBudget) take(count int) error {
	if count > int(*b) {
		return metricQueryBudgetError()
	}
	*b -= metricResponseBudget(count)
	return nil
}

func metricQueryBudgetError() error {
	err := connect.NewError(connect.CodeResourceExhausted, errors.New("metric query exceeds the server point budget; select fewer nodes, metrics, or points"))
	err.Meta().Set("Retry-After", strconv.Itoa(3+rand.IntN(3)))
	return err
}

func connectAggregateSeries(metricName, agentID string, definition metric.Definition, aggregation metric.Aggregation, interval time.Duration, fillEmpty bool, start, end time.Time, points []metric.AggregatePoint, selected ...[]int) []*metricsv1.MetricsSeries {
	groups := make(map[string]*metricsv1.MetricsSeries)
	count := len(points)
	if len(selected) > 0 {
		count = len(selected[0])
	}
	for index := 0; index < count; index++ {
		physicalIndex := index
		if len(selected) > 0 {
			physicalIndex = selected[0][index]
		}
		point := &points[physicalIndex]
		key := metricTagsKey(point.Tags)
		series := groups[key]
		if series == nil {
			series = &metricsv1.MetricsSeries{AgentId: agentID, Metric: metricName, Labels: cloneLabels(point.Tags), Type: string(definition.Type), Unit: definition.Unit, RetentionDays: uint32(max(definition.RetentionDays, 0)), Downsampled: true, Aggregation: string(aggregation), Interval: durationpb.New(interval)}
			groups[key] = series
		}
		value := point.Value
		if fillEmpty && (metricName == metricstore.MetricPingLatency || metricName == metricstore.MetricPingLoss) && value == -1 {
			series.QueryPoints = append(series.QueryPoints, &metricsv1.QueryPoint{ObservedAt: timestamppb.New(point.Bucket), SampleCount: uint32(max(point.Count, 0)), Labels: series.Labels})
		} else {
			series.QueryPoints = append(series.QueryPoints, &metricsv1.QueryPoint{ObservedAt: timestamppb.New(point.Bucket), Value: proto.Float64(value), SampleCount: uint32(max(point.Count, 0)), Labels: series.Labels})
		}
	}
	result := make([]*metricsv1.MetricsSeries, 0, len(groups))
	for _, series := range groups {
		if fillEmpty && len(series.QueryPoints) == 0 {
			series.QueryPoints = []*metricsv1.QueryPoint{{ObservedAt: timestamppb.New(start), Labels: series.Labels}, {ObservedAt: timestamppb.New(end), Labels: series.Labels}}
		}
		result = append(result, series)
	}
	return result
}

func connectRawSeries(metricName, agentID string, definition metric.Definition, points []metric.Point, selected ...[]int) []*metricsv1.MetricsSeries {
	groups := make(map[string]*metricsv1.MetricsSeries)
	count := len(points)
	if len(selected) > 0 {
		count = len(selected[0])
	}
	for index := 0; index < count; index++ {
		physicalIndex := index
		if len(selected) > 0 {
			physicalIndex = selected[0][index]
		}
		point := &points[physicalIndex]
		key := metricTagsKey(point.Tags)
		series := groups[key]
		if series == nil {
			series = &metricsv1.MetricsSeries{AgentId: agentID, Metric: metricName, Labels: cloneLabels(point.Tags), Type: string(definition.Type), Unit: definition.Unit, RetentionDays: uint32(max(definition.RetentionDays, 0))}
			groups[key] = series
		}
		series.QueryPoints = append(series.QueryPoints, &metricsv1.QueryPoint{ObservedAt: timestamppb.New(point.Timestamp), Value: proto.Float64(point.Value), Labels: cloneLabels(point.Labels)})
	}
	result := make([]*metricsv1.MetricsSeries, 0, len(groups))
	for _, series := range groups {
		result = append(result, series)
	}
	return result
}

func connectPingStats(agentID string, summary metric.SeriesSummary, tasksByID map[string]models.PingTask, filter map[string]bool) []*metricsv1.PingStat {
	group := func(points []metric.AggregatePoint) map[string][]metric.AggregatePoint {
		out := make(map[string][]metric.AggregatePoint)
		for _, point := range points {
			if id := strings.TrimSpace(point.Tags["task_id"]); id != "" {
				out[id] = append(out[id], point)
			}
		}
		return out
	}
	avg, minimum, maximum, latest, p50, p99, stddev, loss := group(summary.Avg), group(summary.Min), group(summary.Max), group(summary.Last), group(summary.P50), group(summary.P99), group(summary.StdDev), group(summary.Loss)
	ids := make(map[string]bool)
	for _, values := range []map[string][]metric.AggregatePoint{avg, minimum, maximum, latest, p50, p99, stddev, loss} {
		for id := range values {
			ids[id] = true
		}
	}
	result := make([]*metricsv1.PingStat, 0, len(ids))
	for id := range ids {
		if len(filter) > 0 && !filter[id] {
			continue
		}
		total := aggregateCount(loss[id])
		if total == 0 {
			total = aggregateCount(avg[id])
		}
		if total == 0 {
			continue
		}
		lossPercent, valid, approximate := connectLossRate(avg[id], loss[id], total)
		stat := &metricsv1.PingStat{AgentId: agentID, TaskId: parseUint(id), Tags: map[string]string{"task_id": id}, Total: uint32(total), Valid: uint32(valid), LossPercent: lossPercent, LossApproximate: approximate, Minimum: aggregateMin(minimum[id]), Maximum: aggregateMax(maximum[id]), Average: aggregateWeighted(avg[id], true), Latest: aggregateLatest(latest[id]), P50: aggregateWeighted(p50[id], true), P99: aggregateWeighted(p99[id], true), StandardDeviation: aggregateWeighted(stddev[id], false)}
		if stat.Latest == nil {
			stat.Latest = aggregateLatest(avg[id])
		}
		if stat.P50 != nil && stat.P99 != nil && *stat.P50 > 0 && *stat.P99 >= *stat.P50 {
			stat.P99P50Ratio = (*stat.P99 - *stat.P50) / math.Max(math.Min(*stat.P50, 50), 10)
		}
		if task, ok := tasksByID[id]; ok {
			stat.Name, stat.Type, stat.ProbeInterval = task.Name, task.Type, durationpb.New(time.Duration(max(task.Interval, 0))*time.Second)
		}
		result = append(result, stat)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].TaskId < result[j].TaskId })
	return result
}

func connectMetricStoreError(err error) error {
	if errors.Is(err, metric.ErrTelemetryBackpressure) {
		return metricReadBusy(2 * time.Second)
	}
	if errors.Is(err, metric.ErrTelemetryCold) || errors.Is(err, metric.ErrTelemetryCoverage) {
		return connectError(connect.CodeFailedPrecondition, err)
	}
	if errors.Is(err, metric.ErrInvalidArgument) {
		return connectError(connect.CodeInvalidArgument, err)
	}
	if errors.Is(err, metricstore.ErrStoreNotInitialized) {
		return connectError(connect.CodeFailedPrecondition, err)
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return connectError(connect.CodeCanceled, err)
	}
	return connectError(connect.CodeInternal, err)
}

func fmtRange(format string, args ...any) error { return fmt.Errorf(format, args...) }
func uniqueStrings(values []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value != "" && !seen[value] {
			seen[value] = true
			out = append(out, value)
		}
	}
	return out
}
func cloneLabels(values map[string]string) map[string]string {
	if len(values) == 0 {
		return nil
	}
	out := make(map[string]string, len(values))
	for key, value := range values {
		out[key] = value
	}
	return out
}
func metricTagsKey(values map[string]string) string {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var out strings.Builder
	for _, key := range keys {
		out.WriteString(key)
		out.WriteByte('=')
		out.WriteString(values[key])
		out.WriteByte(0)
	}
	return out.String()
}
func aggregateCount(points []metric.AggregatePoint) int {
	total := 0
	for _, point := range points {
		total += max(point.Count, 0)
	}
	return total
}
func aggregateWeighted(points []metric.AggregatePoint, positive bool) *float64 {
	total, count := 0.0, 0
	for _, point := range points {
		if point.Count <= 0 || positive && point.Value < 0 {
			continue
		}
		total += point.Value * float64(point.Count)
		count += point.Count
	}
	if count == 0 {
		return nil
	}
	return proto.Float64(total / float64(count))
}
func aggregateMin(points []metric.AggregatePoint) *float64 {
	var out *float64
	for _, point := range points {
		if point.Count > 0 && point.Value >= 0 && (out == nil || point.Value < *out) {
			out = proto.Float64(point.Value)
		}
	}
	return out
}
func aggregateMax(points []metric.AggregatePoint) *float64 {
	var out *float64
	for _, point := range points {
		if point.Count > 0 && point.Value >= 0 && (out == nil || point.Value > *out) {
			out = proto.Float64(point.Value)
		}
	}
	return out
}
func aggregateLatest(points []metric.AggregatePoint) *float64 {
	var out *float64
	var at time.Time
	for _, point := range points {
		if point.Count > 0 && point.Value >= 0 && (out == nil || point.Bucket.After(at)) {
			out, at = proto.Float64(point.Value), point.Bucket
		}
	}
	return out
}
func connectLossRate(latency, loss []metric.AggregatePoint, total int) (float64, int, bool) {
	lost := 0.0
	available := false
	for _, point := range loss {
		if point.Count > 0 {
			available = true
			lost += math.Max(0, math.Min(1, point.Value)) * float64(point.Count)
		}
	}
	if available {
		lost = math.Min(lost, float64(total))
		return lost / float64(total) * 100, total - int(math.Round(lost)), false
	}
	failures := 0
	for _, point := range latency {
		if point.Count > 0 && point.Value < 0 {
			failures += point.Count
		}
	}
	return float64(failures) / float64(total) * 100, total - failures, true
}
func parseUint(value string) uint64 { parsed, _ := strconv.ParseUint(value, 10, 64); return parsed }
