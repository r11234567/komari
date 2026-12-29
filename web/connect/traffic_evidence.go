package connectapi

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"math/bits"
	"net/netip"
	"regexp"
	"time"

	"connectrpc.com/connect"
	"github.com/google/uuid"
	"github.com/komari-monitor/komari/database/auditlog"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/metricstore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/database/trafficevidence"
	"github.com/komari-monitor/komari/pkg/rpc"
	"github.com/komari-monitor/komari/utils/messageSender"
	"github.com/komari-monitor/komari/web/agent"
	metrics "github.com/r11234567/komari-proto/gen/go/komari/metrics/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
	"gorm.io/gorm"
)

const maxEvidenceBytes = 64 << 10

var (
	errInvalidEvidence = errors.New("invalid traffic evidence record")
	evidenceReason     = regexp.MustCompile(`^(fast|slow|sustained)_unexplained_(ingress|egress|bidirectional)$`)
	evidenceLabel      = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,31}$`)
	workloadLabel      = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.@:-]{0,95}$`)
)

func (s *metricsService) SubmitTrafficEvidence(ctx context.Context, req *connect.Request[metrics.SubmitTrafficEvidenceRequest]) (*connect.Response[metrics.SubmitTrafficEvidenceResponse], error) {
	agent, err := requireAgent(rpc.MetaFromContext(ctx), req.Msg.AgentId)
	if err != nil {
		return nil, err
	}
	if !validEvidenceID(agent) || proto.Size(req.Msg) > maxEvidenceBytes {
		return nil, connectError(connect.CodeInvalidArgument, errInvalidEvidence)
	}
	store := trafficevidence.Current()
	if store == nil || metricstore.EntityWritesBlocked(agent) {
		return nil, connectError(connect.CodeUnavailable, nil)
	}
	now := time.Now().UTC()
	var kind, id string
	var finalized bool
	var revision, captured, triggered time.Time
	var summary, detail []byte
	var incomingHour *metrics.TrafficEvidenceHour
	var incomingEvent *metrics.TrafficEvidenceIncident
	var segment bool
	switch r := req.Msg.Record.(type) {
	case *metrics.SubmitTrafficEvidenceRequest_Hour:
		incomingHour = r.Hour
	case *metrics.SubmitTrafficEvidenceRequest_Segment:
		incomingHour, segment = r.Segment, true
	case *metrics.SubmitTrafficEvidenceRequest_Incident:
		incomingEvent = r.Incident
		if incomingEvent == nil {
			return nil, connectError(connect.CodeInvalidArgument, errInvalidEvidence)
		}
	default:
		return nil, connectError(connect.CodeInvalidArgument, errInvalidEvidence)
	}
	if incomingEvent == nil {
		h := incomingHour
		if !validEvidenceHour(h, now) || segment != (h.SegmentId != "") {
			return nil, connectError(connect.CodeInvalidArgument, errInvalidEvidence)
		}
		hour := h.HourUtc.AsTime()
		kind, id = trafficevidence.Hour, hour.Format(time.RFC3339)
		if segment {
			id += "/" + h.SegmentId
		}
		revision, captured = h.Through.AsTime(), hour
		finalized = revision.Equal(hour.Add(time.Hour))
		// Build the stored record from known fields only.
		summary, err = proto.Marshal(&metrics.TrafficEvidenceHour{
			HourUtc: timestamppb.New(hour), Through: timestamppb.New(revision), Observed: cleanEvidenceBytes(h.Observed),
			Services: cleanEvidenceMap(h.Services), Unexplained: cleanEvidenceBytes(h.Unexplained), Partial: h.Partial,
			Coverage: cleanCoverage(h.Coverage), AttributedServices: cleanEvidenceMap(h.AttributedServices),
			SegmentId: h.SegmentId, Workloads: cleanEvidenceMap(h.Workloads),
			ContainerPathState: h.ContainerPathState, OtherContainerPaths: optionalCounts(h.OtherContainerPaths), ContainerPaths: cleanContainers(h.ContainerPaths),
			LocalTcpState: h.LocalTcpState, LocalUnixState: h.LocalUnixState, OtherLocalExchangeBytes: h.OtherLocalExchangeBytes, LocalExchanges: cleanExchanges(h.LocalExchanges),
			SocketPrograms: cleanPrograms(h.SocketPrograms), OtherSocketPrograms: optionalCounts(h.OtherSocketPrograms), SocketProgramState: h.SocketProgramState,
			SocketProgramCoverage: cleanProgramCoverage(h.SocketProgramCoverage), SystemExchangeTotals: cleanSystemExchanges(h.SystemExchangeTotals),
		})
	} else {
		event := incomingEvent
		if !validEvidenceIncident(event, now) {
			return nil, connectError(connect.CodeInvalidArgument, errInvalidEvidence)
		}
		kind, id = trafficevidence.Incident, event.Id
		finalized = event.Complete
		revision = event.End.AsTime()
		captured, triggered = revision, event.TriggeredAt.AsTime()
		event = cleanEvidenceIncident(event)
		detail, err = proto.Marshal(event)
		if err == nil {
			event.IngressSources, event.EgressDestinations = nil, nil
			summary, err = proto.Marshal(event)
		}
	}
	if err != nil {
		return nil, connectError(connect.CodeInternal, nil)
	}
	var channels []string
	var delay time.Duration
	if incomingEvent != nil && incomingEvent.PeerScope != metrics.TrafficEvidencePeerScope_TRAFFIC_EVIDENCE_PEER_SCOPE_UNSPECIFIED {
		kind := messageSender.KindTraffic
		if incomingEvent.Reason == usageTotal15m || incomingEvent.Reason == "usage_high" {
			kind = messageSender.KindTrafficUsage
		}
		channels, delay, err = messageSender.TrafficDeliveryRoute(kind)
		if err != nil {
			return nil, connectError(connect.CodeUnavailable, nil)
		}
	}
	_, err = store.PutWithDelivery(ctx, agent, kind, id, revision, captured, triggered, now, summary, detail, finalized, now.Add(delay), channels...)
	if errors.Is(err, trafficevidence.ErrSegmentConflict) {
		return connect.NewResponse(&metrics.SubmitTrafficEvidenceResponse{SegmentConflict: true}), nil
	}
	if err != nil {
		return nil, connectError(connect.CodeUnavailable, nil)
	}
	return connect.NewResponse(&metrics.SubmitTrafficEvidenceResponse{Accepted: true}), nil
}

func trafficEvidenceReader(ctx context.Context, agent string) (*trafficevidence.Store, error) {
	if evidenceReaderID(ctx) == "" {
		return nil, connectError(connect.CodePermissionDenied, errors.New("an administrator browser session or traffic:read API token is required"))
	}
	if meta := rpc.MetaFromContext(ctx); meta != nil && meta.Principal != nil && !meta.Principal.AllowsAgent(agent) {
		return nil, connectError(connect.CodePermissionDenied, errors.New("API token cannot access this node"))
	}
	if !validEvidenceID(agent) {
		return nil, connectError(connect.CodeInvalidArgument, errors.New("invalid agent ID"))
	}
	var node models.Client
	if err := dbcore.GetDBInstance().WithContext(ctx).Select("uuid").Where("uuid = ?", agent).Take(&node).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, connectError(connect.CodeNotFound, nil)
		}
		return nil, connectError(connect.CodeUnavailable, nil)
	}
	store := trafficevidence.Current()
	if store == nil {
		return nil, connectError(connect.CodeUnavailable, nil)
	}
	return store, nil
}

func evidenceReaderID(ctx context.Context) string {
	meta := rpc.MetaFromContext(ctx)
	if meta == nil || meta.Principal == nil {
		return ""
	}
	if meta.Principal.Type == rpc.PrincipalUser && meta.SessionToken != "" {
		return meta.UserUUID
	}
	if meta.Principal.APIToken != nil && meta.Principal.HasAPIScope(rpc.ScopeTrafficRead) {
		return "api_token:" + meta.Principal.APIToken.ID
	}
	return ""
}

// Read the applied revision for every relevant node using one query. A
// monitoring overview must not initialize privilege state or renew approvals.
func evidenceMonitoringSettings(ctx context.Context, id string) (map[string]bool, error) {
	var rows []struct{ UUID, Config string }
	db := dbcore.GetDBInstance().WithContext(ctx).Model(&models.Client{}).
		Select("clients.uuid AS uuid, coalesce(r.config, '') AS config").
		Joins("LEFT JOIN client_privileged_states s ON s.client=clients.uuid").
		Joins("LEFT JOIN client_privileged_revisions r ON r.client=s.client AND r.revision=s.applied_revision")
	if id != "" {
		db = db.Where("clients.uuid = ?", id)
	}
	if err := db.Scan(&rows).Error; err != nil {
		return nil, err
	}
	out := make(map[string]bool, len(rows))
	for _, row := range rows {
		var config struct {
			Enabled bool `json:"traffic_monitoring_enabled"`
		}
		if row.Config != "" {
			_ = json.Unmarshal([]byte(row.Config), &config)
		}
		out[row.UUID] = config.Enabled
	}
	return out, nil
}

func (s *metricsService) GetTrafficEvidenceOverview(ctx context.Context, _ *connect.Request[metrics.GetTrafficEvidenceOverviewRequest]) (*connect.Response[metrics.GetTrafficEvidenceOverviewResponse], error) {
	reader := evidenceReaderID(ctx)
	if reader == "" {
		return nil, connectError(connect.CodePermissionDenied, nil)
	}
	store := trafficevidence.Current()
	if store == nil {
		return nil, connectError(connect.CodeUnavailable, nil)
	}
	nodes, err := evidenceMonitoringSettings(ctx, "")
	if err != nil {
		return nil, connectError(connect.CodeUnavailable, nil)
	}
	now := time.Now().UTC()
	snapshots, err := store.Overview(ctx, reader, now)
	if err != nil {
		return nil, connectError(connect.CodeUnavailable, nil)
	}
	result := &metrics.GetTrafficEvidenceOverviewResponse{ServerTime: timestamppb.New(now)}
	meta := rpc.MetaFromContext(ctx)
	for id, enabled := range nodes {
		if meta != nil && meta.Principal != nil && !meta.Principal.AllowsAgent(id) {
			continue
		}
		item := snapshots[id]
		node := &metrics.TrafficEvidenceNode{
			AgentId: id, AgentOnline: agent.IsAgentOnline(id), MonitoringEnabled: enabled,
			Monitoring:          agent.GetConnectCapabilities(id).GetTrafficMonitoring(),
			IncidentsIn_72Hours: item.Counts.Recent, UnreadIncidentsIn_72Hours: item.Counts.Unread,
		}
		if len(item.Hour.Summary) != 0 {
			record := new(metrics.TrafficEvidenceHour)
			if err := proto.Unmarshal(item.Hour.Summary, record); err != nil {
				return nil, connectError(connect.CodeInternal, nil)
			}
			node.DataThrough, node.Coverage = record.Through, record.Coverage
			node.SocketProgramState, node.LocalTcpState, node.LocalUnixState, node.ContainerPathState = record.SocketProgramState, record.LocalTcpState, record.LocalUnixState, record.ContainerPathState
			if !item.Hour.Received.IsZero() {
				node.LastReportedAt = timestamppb.New(item.Hour.Received)
			}
		}
		result.Nodes = append(result.Nodes, node)
	}
	return connect.NewResponse(result), nil
}

func (s *metricsService) ListTrafficEvidence(ctx context.Context, req *connect.Request[metrics.ListTrafficEvidenceRequest]) (*connect.Response[metrics.ListTrafficEvidenceResponse], error) {
	store, err := trafficEvidenceReader(ctx, req.Msg.AgentId)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	policy, err := store.Retention(ctx)
	if err != nil {
		return nil, connectError(connect.CodeUnavailable, nil)
	}
	limit := req.Msg.HourLimit
	if limit == 0 {
		limit = 168
	}
	hours, err := store.HourWindow(ctx, req.Msg.AgentId, now, int(min(limit, policy.HourDays*24)))
	if err != nil {
		return nil, connectError(connect.CodeUnavailable, nil)
	}
	incidents, counts, err := store.Incidents(ctx, req.Msg.AgentId, evidenceReaderID(ctx), now)
	if err != nil {
		return nil, connectError(connect.CodeUnavailable, nil)
	}
	result := &metrics.ListTrafficEvidenceResponse{
		ServerTime:        timestamppb.New(now),
		Monitoring:        agent.GetConnectCapabilities(req.Msg.AgentId).GetTrafficMonitoring(),
		AgentOnline:       agent.IsAgentOnline(req.Msg.AgentId),
		HourRetentionDays: policy.HourDays, IncidentRetentionHours: policy.IncidentHours,
		IncidentsIn_72Hours: counts.Recent, UnreadIncidentsIn_72Hours: counts.Unread,
	}
	settings, err := evidenceMonitoringSettings(ctx, req.Msg.AgentId)
	if err != nil {
		return nil, connectError(connect.CodeUnavailable, nil)
	}
	result.MonitoringEnabled = settings[req.Msg.AgentId]
	if len(hours) > 0 && !hours[0].Received.IsZero() {
		result.LastReportedAt = timestamppb.New(hours[0].Received)
	}
	for _, data := range hours {
		record := new(metrics.TrafficEvidenceHour)
		if err := proto.Unmarshal(data.Summary, record); err != nil {
			return nil, connectError(connect.CodeInternal, nil)
		}
		result.Hours = append(result.Hours, record)
	}
	for _, data := range incidents {
		record := new(metrics.TrafficEvidenceIncident)
		if err := proto.Unmarshal(data.Summary, record); err != nil {
			return nil, connectError(connect.CodeInternal, nil)
		}
		record.Read = data.Read
		result.Incidents = append(result.Incidents, record)
	}
	return connect.NewResponse(result), nil
}

func (s *metricsService) MarkTrafficEvidenceRead(ctx context.Context, req *connect.Request[metrics.MarkTrafficEvidenceReadRequest]) (*connect.Response[metrics.MarkTrafficEvidenceReadResponse], error) {
	if meta := rpc.MetaFromContext(ctx); meta != nil && meta.Principal != nil && meta.Principal.APIToken != nil {
		return nil, connectError(connect.CodePermissionDenied, errors.New("API tokens are read-only"))
	}
	store, err := trafficEvidenceReader(ctx, req.Msg.AgentId)
	if err != nil {
		return nil, err
	}
	if !validEvidenceID(req.Msg.IncidentId) {
		return nil, connectError(connect.CodeInvalidArgument, nil)
	}
	err = store.MarkRead(ctx, req.Msg.AgentId, req.Msg.IncidentId, evidenceReaderID(ctx), time.Now().UTC())
	if errors.Is(err, sql.ErrNoRows) {
		return nil, connectError(connect.CodeNotFound, nil)
	}
	if err != nil {
		return nil, connectError(connect.CodeUnavailable, nil)
	}
	return connect.NewResponse(&metrics.MarkTrafficEvidenceReadResponse{}), nil
}

func (s *metricsService) GetTrafficEvidenceIncident(ctx context.Context, req *connect.Request[metrics.GetTrafficEvidenceIncidentRequest]) (*connect.Response[metrics.GetTrafficEvidenceIncidentResponse], error) {
	store, err := trafficEvidenceReader(ctx, req.Msg.AgentId)
	if err != nil {
		return nil, err
	}
	if !validEvidenceID(req.Msg.IncidentId) {
		return nil, connectError(connect.CodeInvalidArgument, errors.New("invalid incident ID"))
	}
	data, err := store.Detail(ctx, req.Msg.AgentId, req.Msg.IncidentId, time.Now().UTC())
	if errors.Is(err, sql.ErrNoRows) {
		return nil, connectError(connect.CodeNotFound, nil)
	}
	if err != nil {
		return nil, connectError(connect.CodeUnavailable, nil)
	}
	record := new(metrics.TrafficEvidenceIncident)
	if err := proto.Unmarshal(data, record); err != nil {
		return nil, connectError(connect.CodeInternal, nil)
	}
	actor := evidenceReaderID(ctx)
	auditlog.EventLog("info", "Traffic evidence viewed by "+actor+" for agent "+req.Msg.AgentId+" incident "+req.Msg.IncidentId)
	return connect.NewResponse(&metrics.GetTrafficEvidenceIncidentResponse{Incident: record}), nil
}

func validEvidenceHour(hour *metrics.TrafficEvidenceHour, now time.Time) bool {
	if hour == nil || !validEvidenceTime(hour.HourUtc, now) || !validEvidenceTime(hour.Through, now) {
		return false
	}
	start, end := hour.HourUtc.AsTime(), hour.Through.AsTime()
	if !start.Equal(start.Truncate(time.Hour)) || !end.After(start) || end.After(start.Add(time.Hour)) || len(hour.Services) > 4 {
		return false
	}
	for name, value := range hour.Services {
		switch name {
		case "xray", "backup", "system_update", "other_proxy":
			if value == nil {
				return false
			}
		default:
			return false
		}
	}
	if hour.Unexplained.GetRxBytes() > hour.Observed.GetRxBytes() || hour.Unexplained.GetTxBytes() > hour.Observed.GetTxBytes() {
		return false
	}
	coverage := hour.Coverage
	if !validPrograms(hour) || !validExchanges(hour) || !validContainers(hour) {
		return false
	}
	if len(hour.Workloads) > 64 || (hour.SegmentId == "" && len(hour.Workloads) != 0) ||
		(hour.SegmentId != "" && (!validEvidenceID(hour.SegmentId) || coverage == nil)) {
		return false
	}
	for label, count := range hour.Workloads {
		if !workloadLabel.MatchString(label) || count == nil {
			return false
		}
	}
	if coverage == nil {
		return len(hour.AttributedServices) == 0
	}
	if !validEvidenceTime(coverage.ObservedSince, now) || coverage.ObservedSince.AsTime().Before(start) ||
		!coverage.ObservedSince.AsTime().Before(end) ||
		time.Duration(coverage.CoveredSeconds)*time.Second > end.Sub(coverage.ObservedSince.AsTime()) ||
		!evidenceLabel.MatchString(coverage.Sampler) || !evidenceLabel.MatchString(coverage.InterfaceName) {
		return false
	}
	if hour.SegmentId != "" {
		from := coverage.ObservedSince.AsTime()
		if coverage.ObservationScope != "interface_counters" || !from.Equal(from.Truncate(30*time.Second)) ||
			!end.Equal(end.Truncate(30*time.Second)) || time.Duration(coverage.CoveredSeconds)*time.Second != end.Sub(from) ||
			len(hour.Services) != 0 || len(hour.AttributedServices) != 0 ||
			hour.Unexplained.GetRxBytes() != 0 || hour.Unexplained.GetTxBytes() != 0 {
			return false
		}
		switch coverage.WorkloadState {
		case "healthy", "partial":
		case "unavailable":
			// Previous slices in the segment may still have workload data.
		default:
			return false
		}
	}
	switch coverage.ObservationScope {
	case "interface_ip", "host_addresses", "mixed", "interface_counters":
	default:
		return false
	}
	for _, labels := range [][]string{coverage.AttributionSources, coverage.Issues, coverage.LatestIssues} {
		if len(labels) > 16 {
			return false
		}
		for _, label := range labels {
			if !evidenceLabel.MatchString(label) {
				return false
			}
		}
	}
	rx, tx := hour.Observed.GetRxBytes(), hour.Observed.GetTxBytes()
	for name, count := range hour.AttributedServices {
		if _, exists := hour.Services[name]; !exists || count == nil || count.RxBytes > rx || count.TxBytes > tx {
			return false
		}
		rx, tx = rx-count.RxBytes, tx-count.TxBytes
	}
	return true
}

func cleanCoverage(c *metrics.TrafficEvidenceCoverage) *metrics.TrafficEvidenceCoverage {
	if c == nil {
		return nil
	}
	return &metrics.TrafficEvidenceCoverage{
		Sampler: c.Sampler, InterfaceName: c.InterfaceName, ObservedSince: timestamppb.New(c.ObservedSince.AsTime()), WorkloadState: c.WorkloadState,
		CoveredSeconds: c.CoveredSeconds, AttributionSources: c.AttributionSources, Issues: c.Issues,
		LatestIssues: c.LatestIssues, UnmatchedIpBytes: c.UnmatchedIpBytes, ObservationScope: c.ObservationScope, InvalidIpBytes: c.InvalidIpBytes,
	}
}

func cleanEvidenceMap(values map[string]*metrics.TrafficEvidenceBytes) map[string]*metrics.TrafficEvidenceBytes {
	result := make(map[string]*metrics.TrafficEvidenceBytes, len(values))
	for name, count := range values {
		result[name] = cleanEvidenceBytes(count)
	}
	return result
}

func validEvidenceIncident(event *metrics.TrafficEvidenceIncident, now time.Time) bool {
	if event == nil || !validEvidenceID(event.Id) ||
		!evidenceLabel.MatchString(event.InterfaceName) || !evidenceLabel.MatchString(event.Sampler) ||
		!validEvidenceTime(event.Start, now) || !validEvidenceTime(event.End, now) || !validEvidenceTime(event.TriggeredAt, now) {
		return false
	}
	start, end, triggered := event.Start.AsTime(), event.End.AsTime(), event.TriggeredAt.AsTime()
	if !end.After(start) || end.Sub(start) > time.Hour || triggered.Before(start) || triggered.After(end) {
		return false
	}
	if (event.FirstPacketAt == nil) != (event.LastPacketAt == nil) {
		return false
	}
	if event.FirstPacketAt != nil && (!validEvidenceTime(event.FirstPacketAt, now) || !validEvidenceTime(event.LastPacketAt, now) ||
		event.LastPacketAt.AsTime().Before(event.FirstPacketAt.AsTime())) {
		return false
	}
	if event.PeerScope == metrics.TrafficEvidencePeerScope_TRAFFIC_EVIDENCE_PEER_SCOPE_UNSPECIFIED {
		return evidenceReason.MatchString(event.Reason) &&
			validEvidencePeers(event.IngressSources, event.Other.GetRxBytes(), event.Observed.GetRxBytes()) &&
			validEvidencePeers(event.EgressDestinations, event.Other.GetTxBytes(), event.Observed.GetTxBytes())
	}
	if !validEvidenceTime(event.TriggerStart, now) || event.TriggerStart.AsTime().Before(start) ||
		!event.TriggerStart.AsTime().Before(triggered) || event.TriggerObserved == nil || event.TriggerLimitBytes == 0 {
		return false
	}
	type scope = metrics.TrafficEvidencePeerScope
	const ingress = metrics.TrafficEvidencePeerScope_TRAFFIC_EVIDENCE_PEER_SCOPE_INGRESS
	const egress = metrics.TrafficEvidencePeerScope_TRAFFIC_EVIDENCE_PEER_SCOPE_EGRESS
	const both = metrics.TrafficEvidencePeerScope_TRAFFIC_EVIDENCE_PEER_SCOPE_BOTH
	const none = metrics.TrafficEvidencePeerScope_TRAFFIC_EVIDENCE_PEER_SCOPE_NONE
	expected := map[string]scope{usageTotal15m: both, "usage_high": none, "ingress_unexplained": ingress, "egress_unexplained": egress,
		"bidirectional_unexplained": both, "ingress_firewall_drop": ingress, "ingress_delivery_suspected": ingress}
	// Accept usage-only snapshots from older agents as well as the full
	// two-direction snapshot sent by new agents for the 15-minute rule.
	legacyUsage := event.Reason == usageTotal15m && event.PeerScope == none
	if expected[event.Reason] != event.PeerScope && !legacyUsage {
		return false
	}
	if event.Reason == usageTotal15m {
		counts := event.TriggerObserved
		total, overflow := bits.Add64(counts.GetRxBytes(), counts.GetTxBytes(), 0)
		if overflow != 0 || total <= event.TriggerLimitBytes || event.TriggerLimitBytes != 6_000_000_000 ||
			!event.Complete || !start.Equal(event.TriggerStart.AsTime()) || !end.Equal(triggered) ||
			end.Sub(start) > 15*time.Minute || (!event.Partial && end.Sub(start) != 15*time.Minute) || counts.GetRxBytes() != event.Observed.GetRxBytes() ||
			counts.GetTxBytes() != event.Observed.GetTxBytes() {
			return false
		}
		if event.FirstPacketAt != nil && (event.FirstPacketAt.AsTime().Before(start) || event.LastPacketAt.AsTime().After(end)) {
			return false
		}
		if event.PeerScope == both && !event.Partial &&
			(counts.GetRxBytes() > 0 && len(event.IngressSources) == 0 || counts.GetTxBytes() > 0 && len(event.EgressDestinations) == 0) {
			return false
		}
	}
	if event.PeerScope == none || event.PeerScope == egress {
		if len(event.IngressSources) != 0 || event.Other.GetRxBytes() != 0 {
			return false
		}
	} else if !validEvidencePeers(event.IngressSources, event.Other.GetRxBytes(), event.Observed.GetRxBytes()) {
		return false
	}
	if event.PeerScope == none && (event.FirstPacketAt != nil || event.LastPacketAt != nil) {
		return false
	}
	if event.PeerScope == none || event.PeerScope == ingress {
		return len(event.EgressDestinations) == 0 && event.Other.GetTxBytes() == 0
	}
	return validEvidencePeers(event.EgressDestinations, event.Other.GetTxBytes(), event.Observed.GetTxBytes())
}

func validEvidencePeers(peers []*metrics.TrafficEvidencePeer, other, total uint64) bool {
	if len(peers) > 20 || other > total {
		return false
	}
	remaining := total - other
	seen := make(map[netip.Addr]bool, len(peers))
	for _, peer := range peers {
		if peer == nil || peer.Bytes == 0 || peer.Bytes > remaining {
			return false
		}
		ip, err := netip.ParseAddr(peer.Ip)
		if err != nil || ip.Zone() != "" || ip.Unmap().String() != peer.Ip || seen[ip] {
			return false
		}
		seen[ip] = true
		remaining -= peer.Bytes
	}
	return remaining == 0
}

func validEvidenceTime(t *timestamppb.Timestamp, now time.Time) bool {
	return t != nil && t.CheckValid() == nil && t.AsTime().After(time.Unix(0, 0)) && !t.AsTime().After(now.Add(time.Minute))
}

func validEvidenceID(value string) bool {
	id, err := uuid.Parse(value)
	return err == nil && id != uuid.Nil && id.String() == value
}

func cleanEvidenceBytes(value *metrics.TrafficEvidenceBytes) *metrics.TrafficEvidenceBytes {
	return &metrics.TrafficEvidenceBytes{RxBytes: value.GetRxBytes(), TxBytes: value.GetTxBytes()}
}

func cleanEvidenceIncident(e *metrics.TrafficEvidenceIncident) *metrics.TrafficEvidenceIncident {
	peers := func(entries []*metrics.TrafficEvidencePeer) []*metrics.TrafficEvidencePeer {
		result := make([]*metrics.TrafficEvidencePeer, 0, len(entries))
		for _, entry := range entries {
			result = append(result, &metrics.TrafficEvidencePeer{Ip: entry.Ip, Bytes: entry.Bytes})
		}
		return result
	}
	result := &metrics.TrafficEvidenceIncident{
		Id: e.Id, Reason: e.Reason, InterfaceName: e.InterfaceName, Sampler: e.Sampler, TriggeredAt: timestamppb.New(e.TriggeredAt.AsTime()),
		Start: timestamppb.New(e.Start.AsTime()), End: timestamppb.New(e.End.AsTime()), FlowsSpanSlices: e.FlowsSpanSlices,
		Observed: cleanEvidenceBytes(e.Observed), TriggerUnexplained: cleanEvidenceBytes(e.TriggerUnexplained),
		UnclassifiedBytes: e.UnclassifiedBytes, Partial: e.Partial, Complete: e.Complete,
		IngressSources: peers(e.IngressSources), EgressDestinations: peers(e.EgressDestinations), Other: cleanEvidenceBytes(e.Other),
	}
	if e.FirstPacketAt != nil {
		result.FirstPacketAt = timestamppb.New(e.FirstPacketAt.AsTime())
		result.LastPacketAt = timestamppb.New(e.LastPacketAt.AsTime())
	}
	if e.PeerScope != metrics.TrafficEvidencePeerScope_TRAFFIC_EVIDENCE_PEER_SCOPE_UNSPECIFIED {
		result.PeerScope = e.PeerScope
		result.TriggerStart = timestamppb.New(e.TriggerStart.AsTime())
		result.TriggerObserved = cleanEvidenceBytes(e.TriggerObserved)
		result.TriggerLimitBytes = e.TriggerLimitBytes
	}
	return result
}
