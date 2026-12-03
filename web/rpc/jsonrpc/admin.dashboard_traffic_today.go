package jsonrpc

import (
	"context"
	"time"

	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/metricstore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/database/trafficledger"
	"gorm.io/gorm"
)

type DashboardTrafficNodeBilling struct {
	Included          bool
	Billable          int64
	Raw               trafficledger.Usage
	AccountingThrough time.Time
	usage             trafficledger.Usage
}

type DashboardTrafficToday struct {
	Day               string
	FleetBillable     int64
	AccountingThrough *time.Time
	up, down          int64
	nodes             map[string]DashboardTrafficNodeBilling
}

func (s DashboardTrafficToday) Node(id string) (DashboardTrafficNodeBilling, bool) {
	node, ok := s.nodes[id]
	return node, ok
}

// DashboardTrafficTodayAggregate reads the same billing inputs as the chart
// without loading the historical days, ranking, or monitoring trend.
func DashboardTrafficTodayAggregate(ctx context.Context, now time.Time) (DashboardTrafficToday, error) {
	db := dbcore.GetDBInstance()
	var clientList []models.Client
	// Daily billing uses the persisted quota and counting rule. Do not run the
	// node list's display preparation, which may write expired cycle allowances.
	if err := db.WithContext(ctx).Select("uuid", "traffic_limit", "traffic_limit_type").Find(&clientList).Error; err != nil {
		return DashboardTrafficToday{}, err
	}
	return loadDashboardTrafficTodayFrom(ctx, db, clientList, now, metricstore.TelemetryEnabled())
}

func loadDashboardTrafficTodayFrom(ctx context.Context, db *gorm.DB, clientList []models.Client, now time.Time, telemetry bool) (DashboardTrafficToday, error) {
	ledger, err := readDashboardTrafficLedger(ctx, db, dashboardTrafficClientIDs(clientList), now, 0, telemetry)
	if err != nil {
		return DashboardTrafficToday{}, err
	}
	if ledger.todayErr != nil {
		return DashboardTrafficToday{}, ledger.todayErr
	}
	result := summarizeDashboardTrafficToday(clientList, ledger.todayUsage, ledger.adjustments, trafficledger.BeijingDay(now).Format(time.DateOnly))
	result.AccountingThrough = ledger.through
	for id, at := range ledger.nodeThrough {
		node := result.nodes[id]
		node.AccountingThrough = at
		result.nodes[id] = node
	}
	return result, nil
}

func summarizeDashboardTrafficToday(clientList []models.Client, usage map[string]trafficledger.Usage, adjustments map[string]trafficledger.SignedUsage, day string) DashboardTrafficToday {
	result := DashboardTrafficToday{Day: day, nodes: make(map[string]DashboardTrafficNodeBilling, len(clientList))}
	for _, client := range clientList {
		adjusted := trafficledger.ApplyAdjustment(usage[client.UUID], adjustments[client.UUID+"\x00"+day])
		rule := trafficledger.TrafficCountingRule(client)
		node := DashboardTrafficNodeBilling{
			Included: rule != "",
			Billable: trafficledger.BillableUsage(rule, adjusted.Up, adjusted.Down),
			Raw:      usage[client.UUID],
			usage:    adjusted,
		}
		result.up += adjusted.Up
		result.down += adjusted.Down
		result.FleetBillable += node.Billable
		result.nodes[client.UUID] = node
	}
	return result
}
