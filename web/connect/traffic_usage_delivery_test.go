package connectapi

import (
	"connectrpc.com/connect"
	"context"
	"encoding/json"
	"github.com/google/uuid"
	"github.com/komari-monitor/komari/database"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/database/trafficevidence"
	"github.com/komari-monitor/komari/pkg/config"
	"github.com/komari-monitor/komari/utils/messageSender"
	"github.com/komari-monitor/komari/utils/messageSender/javascript"
	metrics "github.com/r11234567/komari-proto/gen/go/komari/metrics/v1"
	metricsconnect "github.com/r11234567/komari-proto/gen/go/komari/metrics/v1/metricsv1connect"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// Isolate the real channel registry, settings and JS runtime from other Connect tests.
func TestUsageAlertDeliveredOnceThroughJavascript(t *testing.T) {
	if os.Getenv("KOMARI_TEST_USAGE_CHANNEL") != "1" {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestUsageAlertDeliveredOnceThroughJavascript$")
		cmd.Dir = t.TempDir()
		cmd.Env = append(os.Environ(), "KOMARI_TEST_USAGE_CHANNEL=1")
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, string(out))
		return
	}
	dir := t.TempDir()
	javascript.DataDir = dir
	closeEvidence, err := trafficevidence.Start(filepath.Join(dir, "store.db"))
	require.NoError(t, err)
	defer closeEvidence(context.Background())
	require.NoError(t, javascript.Register())
	t.Cleanup(func() {
		require.NoError(t, messageSender.UnregisterNotificationChannel(javascript.ChannelID))
	})
	script := "function sendMessage(){throw Error('wrong callback')} function sendEvent(e){if(e.kind!=='traffic_usage')throw Error('wrong route');let fs=require('fs');if(fs.existsSync('receipt'))fs.writeFileSync('duplicate','yes');fs.writeFileSync('receipt',e.message);return true}"
	raw, err := json.Marshal(map[string]string{"script": script})
	require.NoError(t, err)
	require.NoError(t, database.SaveMessageSenderConfig(&models.MessageSenderProvider{Name: javascript.ChannelID, Addition: string(raw)}))
	require.NoError(t, config.SetMany(map[string]any{config.NotificationEnabledKey: true, config.NotificationDigestEnabledKey: true, config.NotificationRoutesKey: map[string][]string{messageSender.KindTrafficUsage: {javascript.ChannelID}}, config.NotificationRoutesMigratedKey: true}))
	end := time.Now().UTC().Add(-time.Minute)
	now := timestamppb.New(end)
	start := timestamppb.New(end.Add(-5 * time.Minute))
	counts := &metrics.TrafficEvidenceBytes{RxBytes: 3_500_000_000, TxBytes: 2_800_000_000}
	event := &metrics.TrafficEvidenceIncident{Id: uuid.NewString(), Reason: usageTotal15m, InterfaceName: "eth0", Sampler: "ebpf",
		Start: start, TriggerStart: start, End: now, TriggeredAt: now, Observed: counts, TriggerObserved: counts, Complete: true, Partial: true,
		TriggerLimitBytes: 6_000_000_000, PeerScope: metrics.TrafficEvidencePeerScope_TRAFFIC_EVIDENCE_PEER_SCOPE_BOTH,
		IngressSources:     []*metrics.TrafficEvidencePeer{{Ip: "192.0.2.10", Bytes: counts.RxBytes}},
		EgressDestinations: []*metrics.TrafficEvidencePeer{{Ip: "2001:db8::10", Bytes: counts.TxBytes}}}
	agent := metricsconnect.NewMetricsServiceClient(newDPoPTestClient(testAccessToken, testAgentPrivKey), testServer.URL)
	send := func() error {
		_, err := agent.SubmitTrafficEvidence(t.Context(), connect.NewRequest(&metrics.SubmitTrafficEvidenceRequest{AgentId: testClientUUID, Record: &metrics.SubmitTrafficEvidenceRequest_Incident{Incident: event}}))
		return err
	}
	counts.TxBytes = 2_500_000_000
	require.Equal(t, connect.CodeInvalidArgument, connect.CodeOf(send()))
	counts.TxBytes = 2_800_000_000
	event.Partial = false
	require.Equal(t, connect.CodeInvalidArgument, connect.CodeOf(send()))
	event.Partial = true
	event.IngressSources[0].Bytes++
	require.Equal(t, connect.CodeInvalidArgument, connect.CodeOf(send()))
	event.IngressSources[0].Bytes--
	for range 2 {
		require.NoError(t, send())
	}
	admin, _, _ := actionFixture(t)
	detail, err := new(metricsService).GetTrafficEvidenceIncident(admin, connect.NewRequest(&metrics.GetTrafficEvidenceIncidentRequest{
		AgentId: testClientUUID, IncidentId: event.Id,
	}))
	require.NoError(t, err)
	require.Equal(t, "192.0.2.10", detail.Msg.Incident.IngressSources[0].Ip)
	require.Equal(t, "2001:db8::10", detail.Msg.Incident.EgressDestinations[0].Ip)
	DispatchTrafficNotifications(t.Context(), time.Now())
	DispatchTrafficNotifications(t.Context(), time.Now())
	b, err := os.ReadFile(filepath.Join(dir, "receipt"))
	require.NoError(t, err)
	require.Contains(t, string(b), "Total 6.30 GB")
	require.NotContains(t, string(b), "192.0.2.10")
	require.NotContains(t, string(b), "2001:db8::10")
	require.NoFileExists(t, filepath.Join(dir, "duplicate"))
}
