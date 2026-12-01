package connectapi

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/google/uuid"
	"github.com/komari-monitor/komari/database/trafficevidence"
	metrics "github.com/r11234567/komari-proto/gen/go/komari/metrics/v1"
	metricsconnect "github.com/r11234567/komari-proto/gen/go/komari/metrics/v1/metricsv1connect"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestTrafficEvidenceScopeRejectsUsageAndWrongDirectionPeers(t *testing.T) {
	now := time.Now().UTC()
	from := timestamppb.New(now.Add(-2 * time.Minute))
	e := &metrics.TrafficEvidenceIncident{
		Id: uuid.NewString(), Reason: "usage_high", InterfaceName: "eth0", Sampler: "classic_tc",
		Start: from, End: timestamppb.New(now), TriggerStart: from, TriggeredAt: timestamppb.New(now),
		Observed:          &metrics.TrafficEvidenceBytes{RxBytes: 20, TxBytes: 20},
		TriggerObserved:   &metrics.TrafficEvidenceBytes{RxBytes: 20, TxBytes: 20},
		TriggerLimitBytes: 10, PeerScope: metrics.TrafficEvidencePeerScope_TRAFFIC_EVIDENCE_PEER_SCOPE_NONE,
	}
	require.True(t, validEvidenceIncident(e, now))
	e.IngressSources = []*metrics.TrafficEvidencePeer{{Ip: "192.0.2.2", Bytes: 20}}
	require.False(t, validEvidenceIncident(e, now))
	e.Reason, e.PeerScope = "ingress_unexplained", metrics.TrafficEvidencePeerScope_TRAFFIC_EVIDENCE_PEER_SCOPE_INGRESS
	require.True(t, validEvidenceIncident(e, now))
	e.EgressDestinations = []*metrics.TrafficEvidencePeer{{Ip: "192.0.2.3", Bytes: 20}}
	require.False(t, validEvidenceIncident(e, now))
}

func TestTrafficEvidenceCombinedUsageWithAndWithoutPeers(t *testing.T) {
	now := time.Now().UTC()
	from := timestamppb.New(now.Add(-15 * time.Minute))
	counts := &metrics.TrafficEvidenceBytes{RxBytes: 6_000_000_000, TxBytes: 1}
	e := &metrics.TrafficEvidenceIncident{
		Id: uuid.NewString(), Reason: usageTotal15m, InterfaceName: "eth0", Sampler: "interface_counters",
		Start: from, End: timestamppb.New(now), TriggerStart: from, TriggeredAt: timestamppb.New(now),
		Observed: counts, TriggerObserved: counts, TriggerLimitBytes: 6_000_000_000,
		Complete: true, PeerScope: metrics.TrafficEvidencePeerScope_TRAFFIC_EVIDENCE_PEER_SCOPE_NONE,
	}
	require.True(t, validEvidenceIncident(e, now), "older agents can upload usage without any peer evidence")
	e.Other = counts
	require.False(t, validEvidenceIncident(e, now), "NONE may not carry peer counters")
	e.PeerScope = metrics.TrafficEvidencePeerScope_TRAFFIC_EVIDENCE_PEER_SCOPE_INGRESS
	require.False(t, validEvidenceIncident(e, now), "this rule requests both directions")
	e.PeerScope = metrics.TrafficEvidencePeerScope_TRAFFIC_EVIDENCE_PEER_SCOPE_BOTH
	require.False(t, validEvidenceIncident(e, now), "missing peer evidence cannot be presented as complete")
	e.Partial = true
	require.True(t, validEvidenceIncident(e, now), "the alert survives when only interface totals are available")
}

func TestTrafficEvidenceOnlyBoundAgentCanUpload(t *testing.T) {
	ctx := t.Context()
	closeEvidence, err := trafficevidence.Start(filepath.Join(t.TempDir(), "store.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, closeEvidence(context.Background())) })
	end := time.Now().UTC().Add(-time.Minute)
	event := &metrics.TrafficEvidenceIncident{
		Id: uuid.NewString(), Reason: "fast_unexplained_ingress", InterfaceName: "eth0", Sampler: "nfpcapd",
		Start: timestamppb.New(end.Add(-2 * time.Minute)), End: timestamppb.New(end),
		TriggeredAt: timestamppb.New(end.Add(-time.Minute)),
		Observed:    &metrics.TrafficEvidenceBytes{RxBytes: 1000},
		IngressSources: []*metrics.TrafficEvidencePeer{
			{Ip: "192.0.2.2", Bytes: 700}, {Ip: "2001:db8::1", Bytes: 300},
		},
	}
	body := &metrics.SubmitTrafficEvidenceRequest{
		AgentId: testClientUUID, Record: &metrics.SubmitTrafficEvidenceRequest_Incident{Incident: event},
	}
	anon := metricsconnect.NewMetricsServiceClient(testServer.Client(), testServer.URL)
	_, err = anon.SubmitTrafficEvidence(ctx, connect.NewRequest(body))
	require.Contains(t, []connect.Code{connect.CodeUnauthenticated, connect.CodePermissionDenied}, connect.CodeOf(err))
	agent := metricsconnect.NewMetricsServiceClient(newDPoPTestClient(testAccessToken, testAgentPrivKey), testServer.URL)
	body.AgentId = uuid.NewString()
	_, err = agent.SubmitTrafficEvidence(ctx, connect.NewRequest(body))
	require.Equal(t, connect.CodePermissionDenied, connect.CodeOf(err))
	body.AgentId = testClientUUID
	event.IngressSources[1].Bytes = 9999
	_, err = agent.SubmitTrafficEvidence(ctx, connect.NewRequest(body))
	require.Equal(t, connect.CodeInvalidArgument, connect.CodeOf(err))
	event.IngressSources[1].Bytes = 300
	for range 2 {
		response, err := agent.SubmitTrafficEvidence(ctx, connect.NewRequest(body))
		require.NoError(t, err)
		require.True(t, response.Msg.Accepted)
	}
	event.Complete = true
	event.End = timestamppb.New(end.Add(30 * time.Second))
	response, err := agent.SubmitTrafficEvidence(ctx, connect.NewRequest(body))
	require.NoError(t, err)
	require.True(t, response.Msg.Accepted)
	rows, err := trafficevidence.Current().List(ctx, testClientUUID, trafficevidence.Incident, time.Now())
	require.NoError(t, err)
	require.Len(t, rows, 1)
	summary := new(metrics.TrafficEvidenceIncident)
	require.NoError(t, proto.Unmarshal(rows[0], summary))
	require.True(t, summary.Complete)
	require.Empty(t, summary.IngressSources)
	_, err = agent.GetTrafficEvidenceIncident(ctx, connect.NewRequest(&metrics.GetTrafficEvidenceIncidentRequest{
		AgentId: testClientUUID, IncidentId: event.Id,
	}))
	require.Equal(t, connect.CodePermissionDenied, connect.CodeOf(err))
}

func TestTrafficEvidenceSegmentHandoffThroughConnect(t *testing.T) {
	ctx := t.Context()
	closeEvidence, err := trafficevidence.Start(filepath.Join(t.TempDir(), "store.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, closeEvidence(context.Background())) })
	agent := metricsconnect.NewMetricsServiceClient(newDPoPTestClient(testAccessToken, testAgentPrivKey), testServer.URL)
	admin, _, _ := actionFixture(t)
	hour := time.Now().UTC().Truncate(time.Hour).Add(-time.Hour)
	segment := func(from, to time.Duration, rx uint64) *metrics.TrafficEvidenceHour {
		return &metrics.TrafficEvidenceHour{
			SegmentId: uuid.NewString(), HourUtc: timestamppb.New(hour), Through: timestamppb.New(hour.Add(to)),
			Observed: &metrics.TrafficEvidenceBytes{RxBytes: rx},
			Coverage: &metrics.TrafficEvidenceCoverage{Sampler: "classic_tc", InterfaceName: "eth0", ObservedSince: timestamppb.New(hour.Add(from)),
				CoveredSeconds: uint32((to - from) / time.Second), ObservationScope: "interface_counters", WorkloadState: "healthy"},
			Workloads:          map[string]*metrics.TrafficEvidenceBytes{"gateway.service": {RxBytes: rx / 2}, "session-1.scope": {RxBytes: rx / 5}},
			SocketProgramState: "healthy", SocketPrograms: []*metrics.TrafficSocketProgram{{Workload: "session-1.scope", Comm: "curl", Bytes: &metrics.TrafficEvidenceBytes{RxBytes: rx / 5}}},
			LocalTcpState: "healthy", LocalUnixState: "unavailable", LocalExchanges: []*metrics.TrafficLocalExchange{{SourceWorkload: "gateway.service", TargetWorkload: "site.service", Transport: "tcp", Bytes: rx / 2}},
			ContainerPathState: "partial", ContainerPaths: []*metrics.TrafficContainerPath{{ContainerId: strings.Repeat("a", 64), DisplayName: "site", Path: "uplink", Bytes: &metrics.TrafficEvidenceBytes{TxBytes: rx}}},
		}
	}
	upload := func(h *metrics.TrafficEvidenceHour) *metrics.SubmitTrafficEvidenceResponse {
		t.Helper()
		r, err := agent.SubmitTrafficEvidence(ctx, connect.NewRequest(&metrics.SubmitTrafficEvidenceRequest{
			AgentId: testClientUUID, Record: &metrics.SubmitTrafficEvidenceRequest_Segment{Segment: h},
		}))
		require.NoError(t, err)
		return r.Msg
	}
	first := segment(0, time.Minute, 100)
	require.True(t, upload(first).Accepted)
	require.True(t, upload(first).Accepted)
	altered := proto.CloneOf(first)
	altered.Observed.RxBytes++
	require.True(t, upload(altered).SegmentConflict)
	require.True(t, upload(segment(30*time.Second, 2*time.Minute, 1000)).SegmentConflict)
	require.True(t, upload(segment(2*time.Minute, 3*time.Minute, 80)).Accepted)
	r, err := new(metricsService).ListTrafficEvidence(admin, connect.NewRequest(&metrics.ListTrafficEvidenceRequest{AgentId: testClientUUID, HourLimit: 24}))
	require.NoError(t, err)
	require.NotNil(t, r.Msg.ServerTime)
	require.Len(t, r.Msg.Hours, 1)
	merged := r.Msg.Hours[0]
	require.EqualValues(t, 180, merged.GetObserved().GetRxBytes())
	require.EqualValues(t, 90, merged.Workloads["gateway.service"].GetRxBytes())
	require.Len(t, merged.SocketPrograms, 1)
	require.Equal(t, "curl", merged.SocketPrograms[0].Comm)
	require.EqualValues(t, 36, merged.SocketPrograms[0].Bytes.RxBytes)
	require.Len(t, merged.LocalExchanges, 1)
	require.Equal(t, "site.service", merged.LocalExchanges[0].TargetWorkload)
	require.EqualValues(t, 90, merged.LocalExchanges[0].Bytes)
	require.Len(t, merged.ContainerPaths, 1)
	require.Equal(t, "site", merged.ContainerPaths[0].DisplayName)
	require.EqualValues(t, 180, merged.ContainerPaths[0].Bytes.TxBytes)
	require.EqualValues(t, 120, merged.GetCoverage().GetCoveredSeconds())
}

func TestTrafficEvidenceLiveRevisionsAndLegacyHours(t *testing.T) {
	ctx := t.Context()
	closeEvidence, err := trafficevidence.Start(filepath.Join(t.TempDir(), "store.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, closeEvidence(context.Background())) })

	agent := metricsconnect.NewMetricsServiceClient(newDPoPTestClient(testAccessToken, testAgentPrivKey), testServer.URL)
	admin, _, _ := actionFixture(t)
	now := time.Now().UTC()
	start := now.Truncate(time.Hour).Add(-time.Hour)
	hour := &metrics.TrafficEvidenceHour{
		HourUtc: timestamppb.New(start), Through: timestamppb.New(start.Add(30 * time.Minute)),
		Observed:    &metrics.TrafficEvidenceBytes{RxBytes: 71_172_788, TxBytes: 80_590_468},
		Unexplained: &metrics.TrafficEvidenceBytes{},
		Services:    map[string]*metrics.TrafficEvidenceBytes{"xray": {RxBytes: 90_000_000}},
		Coverage: &metrics.TrafficEvidenceCoverage{
			Sampler: "ebpf", InterfaceName: "eth0", ObservedSince: timestamppb.New(start), CoveredSeconds: 1800,
			ObservationScope: "interface_ip", UnmatchedIpBytes: 872,
			AttributionSources: []string{"xray"}, Issues: []string{"unmatched_ip"},
		},
	}
	submit := func(record *metrics.TrafficEvidenceHour) error {
		_, err := agent.SubmitTrafficEvidence(ctx, connect.NewRequest(&metrics.SubmitTrafficEvidenceRequest{
			AgentId: testClientUUID, Record: &metrics.SubmitTrafficEvidenceRequest_Hour{Hour: record},
		}))
		return err
	}
	m := new(metricsService)
	list := func() *metrics.ListTrafficEvidenceResponse {
		r, err := m.ListTrafficEvidence(admin, connect.NewRequest(&metrics.ListTrafficEvidenceRequest{AgentId: testClientUUID, HourLimit: 24}))
		require.NoError(t, err)
		return r.Msg
	}

	hour.AttributedServices = map[string]*metrics.TrafficEvidenceBytes{"xray": {TxBytes: hour.Observed.TxBytes + 1}}
	require.Equal(t, connect.CodeInvalidArgument, connect.CodeOf(submit(hour)))
	hour.AttributedServices = nil
	require.NoError(t, submit(hour))
	first := list()
	require.Len(t, first.Hours, 1)
	require.NotNil(t, first.LastReportedAt)
	require.True(t, proto.Equal(first.Hours[0], hour))
	time.Sleep(time.Millisecond)
	require.NoError(t, submit(hour))
	require.True(t, proto.Equal(first.LastReportedAt, list().LastReportedAt), "retransmit must not refresh health")
	reset := proto.CloneOf(hour)
	reset.Through = timestamppb.New(start.Add(40 * time.Minute))
	reset.Coverage.ObservedSince = timestamppb.New(start.Add(35 * time.Minute))
	reset.Coverage.CoveredSeconds = 300
	reset.Observed.RxBytes += 2_000
	require.NoError(t, submit(reset))
	require.True(t, proto.Equal(first.Hours[0], list().Hours[0]), "a reset must not overwrite an earlier prefix")

	final := proto.CloneOf(hour)
	final.Through = timestamppb.New(start.Add(time.Hour))
	final.Coverage.CoveredSeconds = 3540
	final.Coverage.Issues = append(final.Coverage.Issues, "sample_gap")
	final.Observed.RxBytes += 1234
	final.Partial = true
	require.NoError(t, submit(final))
	require.NoError(t, submit(hour))
	require.True(t, proto.Equal(list().Hours[0], final))

	before := start.Add(-time.Hour)
	legacy := &metrics.TrafficEvidenceHour{
		HourUtc: timestamppb.New(before), Through: timestamppb.New(start), Observed: &metrics.TrafficEvidenceBytes{TxBytes: 123},
		Partial: true,
	}
	require.NoError(t, submit(legacy))
	result := list()
	require.Len(t, result.Hours, 2)
	require.Nil(t, result.Hours[1].Coverage)
	report, err := m.GetTrafficEvidenceOverview(admin, connect.NewRequest(&metrics.GetTrafficEvidenceOverviewRequest{}))
	require.NoError(t, err)
	for _, node := range report.Msg.Nodes {
		if node.AgentId == testClientUUID {
			require.True(t, proto.Equal(node.Coverage, final.Coverage))
			require.True(t, proto.Equal(node.LastReportedAt, result.LastReportedAt))
			return
		}
	}
	t.Fatal("overview missed the bound node")
}
