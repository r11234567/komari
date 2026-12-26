package connectapi

import (
	"context"
	"errors"
	"fmt"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/trafficevidence"
	"google.golang.org/protobuf/proto"
	"gorm.io/gorm"
	"log/slog"
	"time"

	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/utils/messageSender"
	metrics "github.com/r11234567/komari-proto/gen/go/komari/metrics/v1"
)

const usageTotal15m = "usage_total_15m"

func trafficIncidentNotification(node models.Client, incident *metrics.TrafficEvidenceIncident) models.EventMessage {
	kind, title, emoji := messageSender.KindTraffic, "Traffic security alert", "⚠️"
	reason := map[string]string{
		"ingress_firewall_drop":      "High inbound traffic dropped by the firewall",
		"ingress_delivery_suspected": "High inbound traffic with signs of incomplete delivery",
		"ingress_unexplained":        "Severely imbalanced inbound traffic",
		"egress_unexplained":         "Severely imbalanced outbound traffic",
		"bidirectional_unexplained":  "Unexplained traffic in both directions",
		usageTotal15m:                "Combined traffic exceeded the rolling 15-minute limit",
		"usage_high":                 "High observed traffic usage",
	}[incident.Reason]
	if incident.Reason == "usage_high" || incident.Reason == usageTotal15m {
		kind, title, emoji = messageSender.KindTrafficUsage, "Traffic usage reminder", "ℹ️"
	}
	name := node.Name
	if name == "" {
		name = node.UUID
	}
	start, end := incident.GetTriggerStart().AsTime(), incident.GetTriggeredAt().AsTime()
	counts := incident.GetTriggerObserved()
	limit := trafficAlertBytes(incident.GetTriggerLimitBytes())
	rule := fmt.Sprintf("Threshold %s per direction", limit)
	if incident.Reason == usageTotal15m {
		rule = fmt.Sprintf("Total %s · Threshold %s (RX + TX / 15 min)", trafficAlertBytes(counts.GetRxBytes()+counts.GetTxBytes()), limit)
		if incident.Partial {
			rule += " · Partial coverage"
		}
	}
	return models.EventMessage{Kind: kind, Event: title, Emoji: emoji, Clients: []models.Client{node}, Time: end,
		Message: fmt.Sprintf("%s (%s): %s · %s – %s UTC · Received %s · Sent %s · %s",
			name, incident.GetInterfaceName(), reason, start.UTC().Format(time.DateTime), end.UTC().Format(time.DateTime),
			trafficAlertBytes(counts.GetRxBytes()), trafficAlertBytes(counts.GetTxBytes()), rule),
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

func DispatchTrafficNotifications(ctx context.Context, now time.Time) {
	store := trafficevidence.Current()
	if store == nil {
		return
	}
	for range 32 {
		d, err := store.ClaimDelivery(ctx, now)
		if err != nil {
			slog.Warn("Traffic delivery claim failed", "error", err)
			return
		}
		if d == nil {
			return
		}
		var ev metrics.TrafficEvidenceIncident
		var node models.Client
		err = proto.Unmarshal(d.Summary, &ev)
		if err == nil {
			err = dbcore.GetDBInstance().WithContext(ctx).Select("uuid", "name").Where("uuid = ?", d.Agent).Take(&node).Error
		}
		if err == nil {
			err = messageSender.SendRoutedChannelContext(ctx, trafficIncidentNotification(node, &ev), d.Channel)
		}
		retry := err != nil && !errors.Is(err, gorm.ErrRecordNotFound)
		if retry {
			slog.Warn("Traffic notification delivery deferred", "node", d.Agent, "channel", d.Channel)
		}
		// Finish an already-claimed delivery even if shutdown races with the
		// provider response. A bounded cleanup keeps shutdown responsive.
		ackCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		err = store.FinishDelivery(ackCtx, d, time.Now(), retry)
		cancel()
		if err != nil {
			slog.Warn("Traffic delivery acknowledgement failed", "error", err)
			return
		}
	}
}
