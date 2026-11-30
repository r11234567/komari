package connectapi

import (
	"strings"
	"testing"
	"time"

	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/utils/messageSender"
	metrics "github.com/r11234567/komari-proto/gen/go/komari/metrics/v1"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestTrafficIncidentNotificationUsesASeparateOptInRouteForUsage(t *testing.T) {
	start := time.Date(2026, 11, 29, 12, 34, 0, 0, time.UTC)
	event := &metrics.TrafficEvidenceIncident{
		Reason: "usage_high", InterfaceName: "eth0",
		TriggerStart: timestamppb.New(start), TriggeredAt: timestamppb.New(start.Add(2 * time.Minute)),
		TriggerObserved: &metrics.TrafficEvidenceBytes{RxBytes: 5_200_000_000, TxBytes: 26_000_000}, TriggerLimitBytes: 5_000_000_000,
		IngressSources: []*metrics.TrafficEvidencePeer{{Ip: "198.51.100.42", Bytes: 1234}},
	}
	node := models.Client{Name: "edge-fixture"}
	msg := trafficIncidentNotification(node, event)
	if msg.Kind != messageSender.KindTrafficUsage {
		t.Fatalf("unexpected route: %s", msg.Kind)
	}
	for _, want := range []string{"edge-fixture (eth0)", "12:34:00", "12:36:00 UTC", "5.20 GB", "26.00 MB", "5.00 GB"} {
		if !strings.Contains(msg.Message, want) {
			t.Errorf("missing %q from %q", want, msg.Message)
		}
	}
	event.Reason = usageTotal15m
	event.TriggerObserved.TxBytes = 1_200_000_000
	event.TriggerLimitBytes = 6_000_000_000
	event.TriggeredAt = timestamppb.New(start.Add(15 * time.Minute))
	msg = trafficIncidentNotification(node, event)
	if msg.Kind != messageSender.KindTrafficUsage || !strings.Contains(msg.Message, "Total 6.40 GB · Threshold 6.00 GB (RX + TX / 15 min)") ||
		strings.Contains(msg.Message, "per direction") {
		t.Fatal(msg)
	}
	event.Reason = "ingress_firewall_drop"
	msg = trafficIncidentNotification(node, event)
	if msg.Kind != messageSender.KindTraffic || strings.Contains(msg.Message, event.IngressSources[0].Ip) {
		t.Fatalf("unexpected security notification: %+v", msg)
	}
}
