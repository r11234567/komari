package connectapi

import (
	"testing"

	jsonRpc "github.com/komari-monitor/komari/web/rpc/jsonrpc"
)

func TestMaintenanceReportToProtoPreservesTrafficEvidenceAndDeferred(t *testing.T) {
	hardReport := jsonRpc.DatabaseMaintenanceReport{
		AllSucceeded: false,
		Main:         jsonRpc.DatabaseMaintenanceOutcome{Driver: "sqlite", Action: "vacuum", Success: true},
		Monitoring:   jsonRpc.DatabaseMaintenanceOutcome{Driver: "sqlite", Action: "vacuum", Success: true},
		TrafficEvidence: &jsonRpc.DatabaseMaintenanceOutcome{
			Driver:   "sqlite",
			Action:   "vacuum",
			Success:  false,
			Deferred: false,
			Error:    "disk full",
		},
	}
	gotHard := maintenanceReportToProto(hardReport)
	if gotHard.AllSucceeded || gotHard.Deferred {
		t.Fatalf("expected hard traffic_evidence failure to stay non-deferred error, got %+v", gotHard)
	}
	if gotHard.TrafficEvidence == nil || gotHard.TrafficEvidence.Error != "disk full" || gotHard.TrafficEvidence.Deferred {
		t.Fatalf("traffic_evidence outcome not preserved: %+v", gotHard.TrafficEvidence)
	}

	deferredReport := jsonRpc.DatabaseMaintenanceReport{
		AllSucceeded: false,
		Main:         jsonRpc.DatabaseMaintenanceOutcome{Driver: "sqlite", Action: "vacuum", Success: true},
		Monitoring:   jsonRpc.DatabaseMaintenanceOutcome{Driver: "sqlite", Action: "vacuum", Success: true},
		TrafficEvidence: &jsonRpc.DatabaseMaintenanceOutcome{
			Driver:   "sqlite",
			Action:   "vacuum",
			Success:  false,
			Deferred: true,
			Error:    "vacuum deferred: active readers hold WAL snapshot",
		},
	}
	gotDeferred := maintenanceReportToProto(deferredReport)
	if gotDeferred.AllSucceeded || !gotDeferred.Deferred {
		t.Fatalf("expected deferred traffic_evidence to report Deferred=true, got %+v", gotDeferred)
	}
	if gotDeferred.TrafficEvidence == nil || !gotDeferred.TrafficEvidence.Deferred {
		t.Fatalf("traffic_evidence deferred flag lost: %+v", gotDeferred.TrafficEvidence)
	}
}
