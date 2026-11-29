package connectapi

import (
	"fmt"
	"time"

	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/utils/messageSender"
	metrics "github.com/r11234567/komari-proto/gen/go/komari/metrics/v1"
)

func trafficIncidentNotification(node models.Client, incident *metrics.TrafficEvidenceIncident) models.EventMessage {
	kind, title, emoji := messageSender.KindTraffic, "Traffic security alert", "⚠️"
	reason := map[string]string{
		"ingress_firewall_drop":      "High inbound traffic dropped by the firewall",
		"ingress_delivery_suspected": "High inbound traffic with signs of incomplete delivery",
		"ingress_unexplained":        "Severely imbalanced inbound traffic",
		"egress_unexplained":         "Severely imbalanced outbound traffic",
		"bidirectional_unexplained":  "Unexplained traffic in both directions",
		"usage_high":                 "High observed traffic usage",
	}[incident.Reason]
	if incident.Reason == "usage_high" {
		kind, title, emoji = messageSender.KindTrafficUsage, "Traffic usage reminder", "ℹ️"
	}
	name := node.Name
	if name == "" {
		name = node.UUID
	}
	start, end := incident.GetTriggerStart().AsTime(), incident.GetTriggeredAt().AsTime()
	counts := incident.GetTriggerObserved()
	return models.EventMessage{Kind: kind, Event: title, Emoji: emoji, Clients: []models.Client{node}, Time: end,
		Message: fmt.Sprintf("%s (%s): %s · %s – %s UTC · Received %s · Sent %s · Threshold %s per direction",
			name, incident.GetInterfaceName(), reason, start.UTC().Format(time.DateTime), end.UTC().Format(time.DateTime),
			trafficAlertBytes(counts.GetRxBytes()), trafficAlertBytes(counts.GetTxBytes()), trafficAlertBytes(incident.GetTriggerLimitBytes())),
	}
}

func trafficAlertBytes(n uint64) string {
	for _, unit := range []struct {
		size uint64
		name string
	}{{1_000_000_000_000, "TB"}, {1_000_000_000, "GB"}, {1_000_000, "MB"}, {1_000, "kB"}} {
		if n >= unit.size {
			return fmt.Sprintf("%.2f %s", float64(n)/float64(unit.size), unit.name)
		}
	}
	return fmt.Sprintf("%d B", n)
}
