package agent

import (
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/komari-monitor/komari/database/metricstore"
	v1 "github.com/komari-monitor/komari/protocol/v1"
	v2 "github.com/komari-monitor/komari/protocol/v2"
	"github.com/komari-monitor/komari/web/connection"
	reportv1 "github.com/r11234567/komari-proto/gen/go/komari/report/v1"
	"google.golang.org/protobuf/proto"
)

type connectCapabilityState struct {
	values map[string]bool
	report *reportv1.AgentCapabilities
}

var (
	connectedClients        = make(map[string]*connection.SafeConn)
	connectedClientProtocol = make(map[string]int)
	v2Capabilities          = make(map[string]map[string]bool)
	connectCapabilities     = make(map[string]*connectCapabilityState)
	latestReport            = make(map[string]*v1.Report)
	recentReports           = make(map[string][]v1.Report)
	// presenceOnly stores online state for non-WebSocket agents.
	// value keeps connectionID and a soft expiration to avoid flicker
	presenceOnly = make(map[string]struct {
		id     int64
		expire time.Time
	})
	mu = sync.RWMutex{}
)

const recentReportRetention = time.Minute

func GetConnectedClients() map[string]*connection.SafeConn {
	mu.RLock()
	defer mu.RUnlock()
	clientsCopy := make(map[string]*connection.SafeConn)
	for k, v := range connectedClients {
		clientsCopy[k] = v
	}
	return clientsCopy
}

func SetConnectedClients(uuid string, conn *connection.SafeConn) {
	if metricstore.EntityWritesBlocked(uuid) {
		_ = conn.Close()
		return
	}
	mu.Lock()
	defer mu.Unlock()
	wasOnline := livePresenceLocked(uuid)
	connectedClients[uuid] = conn
	publishPresenceLocked(uuid, wasOnline)
}

func SetClientProtocolVersion(uuid string, version int) {
	if metricstore.EntityWritesBlocked(uuid) {
		return
	}
	mu.Lock()
	defer mu.Unlock()
	connectedClientProtocol[uuid] = version
	if version != 2 {
		delete(v2Capabilities, uuid)
	}
	if version < 3 {
		delete(connectCapabilities, uuid)
		clearConnectInstallation(uuid)
	}
}

func IsV2Client(uuid string) bool {
	mu.RLock()
	defer mu.RUnlock()
	return connectedClientProtocol[uuid] == 2
}

func IsConnectClient(uuid string) bool {
	mu.RLock()
	defer mu.RUnlock()
	return connectedClientProtocol[uuid] >= 3
}

// IsClientOnline reports whether the node currently has a live WebSocket or
// non-expired Connect presence lease.
func IsClientOnline(uuid string) bool {
	mu.RLock()
	defer mu.RUnlock()
	return livePresenceLocked(uuid)
}

// SetConnectCapabilities records typed capabilities from the latest report.
func SetConnectCapabilities(uuid string, capabilities *reportv1.AgentCapabilities) {
	if metricstore.EntityWritesBlocked(uuid) {
		return
	}
	state := &connectCapabilityState{values: make(map[string]bool)}
	if capabilities != nil {
		state.values["execution"] = capabilityAvailable(capabilities.Execution)
		state.values["webssh"] = capabilityAvailable(capabilities.Webssh)
		state.values["return-route"] = capabilityAvailable(capabilities.ReturnRouteProbe)
		state.report = proto.Clone(capabilities).(*reportv1.AgentCapabilities)
	}
	mu.Lock()
	defer mu.Unlock()
	connectCapabilities[uuid] = state
}

func capabilityAvailable(capability *reportv1.CapabilityState) bool {
	return capability != nil && capability.Available
}

func markConnectCapability(uuid, capability string) {
	if metricstore.EntityWritesBlocked(uuid) {
		return
	}
	mu.Lock()
	defer mu.Unlock()
	connectedClientProtocol[uuid] = 3
	state := connectCapabilities[uuid]
	if state == nil {
		state = &connectCapabilityState{values: make(map[string]bool), report: &reportv1.AgentCapabilities{}}
		connectCapabilities[uuid] = state
	}
	if state.values == nil {
		state.values = make(map[string]bool)
	}
	if state.report == nil {
		state.report = &reportv1.AgentCapabilities{}
	}
	state.values[capability] = true
	available := &reportv1.CapabilityState{Available: true}
	switch capability {
	case "execution":
		state.report.Execution = available
	case "webssh":
		state.report.Webssh = available
	case "return-route":
		state.report.ReturnRouteProbe = available
	}
}

// MarkConnectReturnRouteLease restores transport state after a backend restart.
// An authenticated lease request is direct proof that the connected Agent uses
// the typed transport and implements return-route probes.
func MarkConnectReturnRouteLease(uuid string) {
	markConnectCapability(uuid, "return-route")
}

// MarkConnectPingLease restores typed transport state after a backend restart.
func MarkConnectPingLease(uuid string) {
	markConnectCapability(uuid, "ping")
}

func MarkConnectExecutionLease(uuid string) { markConnectCapability(uuid, "execution") }

func MarkConnectWebSSHLease(uuid string) { markConnectCapability(uuid, "webssh") }

func SupportsExecution(uuid string) bool {
	mu.RLock()
	defer mu.RUnlock()
	state := connectCapabilities[uuid]
	return connectedClientProtocol[uuid] >= 3 && state != nil && state.values["execution"]
}

func SupportsWebSSH(uuid string) bool {
	mu.RLock()
	defer mu.RUnlock()
	state := connectCapabilities[uuid]
	return connectedClientProtocol[uuid] >= 3 && state != nil && state.values["webssh"]
}

func GetConnectCapabilities(uuid string) *reportv1.AgentCapabilities {
	mu.RLock()
	defer mu.RUnlock()
	state := connectCapabilities[uuid]
	if connectedClientProtocol[uuid] < 3 || state == nil || state.report == nil {
		return nil
	}
	return proto.Clone(state.report).(*reportv1.AgentCapabilities)
}

// SupportsReturnRoute requires an explicit capability on both transports.
func SupportsReturnRoute(uuid string) bool {
	mu.RLock()
	defer mu.RUnlock()
	version := connectedClientProtocol[uuid]
	if version == 2 {
		return v2Capabilities[uuid]["route"] || v2Capabilities[uuid][v2.MethodAgentRoute]
	}
	if version >= 3 {
		state := connectCapabilities[uuid]
		return state != nil && state.values["return-route"]
	}
	return false
}

// SetV2Capabilities records capabilities declared by a legacy v2 Agent.
// Protocol version alone does not imply support for an optional event.
func SetV2Capabilities(uuid string, capabilities []string) {
	if metricstore.EntityWritesBlocked(uuid) {
		return
	}
	values := make(map[string]bool, len(capabilities))
	for _, capability := range capabilities {
		if capability = strings.TrimSpace(capability); capability != "" {
			values[capability] = true
		}
	}
	mu.Lock()
	defer mu.Unlock()
	v2Capabilities[uuid] = values
}

func SupportsV2Config(uuid string) bool {
	mu.RLock()
	defer mu.RUnlock()
	return connectedClientProtocol[uuid] == 2 && v2Capabilities[uuid][v2.MethodAgentConfig]
}

func IsV2ConfigUpgradeRequired(uuid string) bool {
	mu.RLock()
	defer mu.RUnlock()
	return connectedClientProtocol[uuid] == 2 && !v2Capabilities[uuid][v2.MethodAgentConfig]
}

func DeleteClientConditionally(uuid string, connToRemove *connection.SafeConn) {
	mu.Lock()
	defer mu.Unlock()

	// 检查当前 map 里的 conn 是否就是要删除的这一个
	if currentConn, exists := connectedClients[uuid]; exists && currentConn == connToRemove {
		wasOnline := trackedPresenceLocked(uuid)
		delete(connectedClients, uuid)
		delete(connectedClientProtocol, uuid)
		delete(v2Capabilities, uuid)
		delete(connectCapabilities, uuid)
		clearConnectInstallation(uuid)
		publishPresenceLocked(uuid, wasOnline)
	}
}
func DeleteConnectedClients(uuid string) {
	mu.Lock()
	wasOnline := trackedPresenceLocked(uuid)
	conn := connectedClients[uuid]
	delete(connectedClients, uuid)
	delete(connectedClientProtocol, uuid)
	delete(v2Capabilities, uuid)
	delete(connectCapabilities, uuid)
	clearConnectInstallation(uuid)
	delete(presenceOnly, uuid)
	delete(latestReport, uuid)
	delete(recentReports, uuid)
	publishPresenceLocked(uuid, wasOnline)
	mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
	RemoveV2EventQueue(uuid)
}

// SetPresence sets or clears presence for non-WebSocket agents.
// When present=false, it only clears if the connectionID matches current one.
// KeepAlivePresence sets presence with TTL for non-WebSocket agents.
func KeepAlivePresence(uuid string, connectionID int64, ttl time.Duration) {
	if metricstore.EntityWritesBlocked(uuid) {
		return
	}
	mu.Lock()
	defer mu.Unlock()
	wasOnline := livePresenceLocked(uuid)
	presenceOnly[uuid] = struct {
		id     int64
		expire time.Time
	}{id: connectionID, expire: time.Now().Add(ttl)}
	publishPresenceLocked(uuid, wasOnline)
}

func hasLivePresence(uuid string) bool {
	mu.RLock()
	defer mu.RUnlock()
	presence, ok := presenceOnly[uuid]
	return ok && presence.expire.After(time.Now())
}

var defaultPresenceTTL = 20 * time.Second

// SetPresence keeps compatibility with existing callers.
func SetPresence(uuid string, connectionID int64, present bool) {
	if present && metricstore.EntityWritesBlocked(uuid) {
		return
	}
	mu.Lock()
	defer mu.Unlock()
	wasOnline := trackedPresenceLocked(uuid)
	if present {
		wasOnline = livePresenceLocked(uuid)
		presenceOnly[uuid] = struct {
			id     int64
			expire time.Time
		}{id: connectionID, expire: time.Now().Add(defaultPresenceTTL)}
	} else if cur, ok := presenceOnly[uuid]; ok && cur.id == connectionID {
		delete(presenceOnly, uuid)
	}
	publishPresenceLocked(uuid, wasOnline)
}

// GetAllOnlineUUIDs returns a de-duplicated list of online UUIDs from both WebSocket and non-WebSocket agents.
func GetAllOnlineUUIDs() []string {
	mu.RLock()
	defer mu.RUnlock()
	set := make(map[string]struct{})
	for k := range connectedClients {
		set[k] = struct{}{}
	}
	now := time.Now()
	for k, v := range presenceOnly {
		if v.expire.After(now) {
			set[k] = struct{}{}
		}
	}
	res := make([]string, 0, len(set))
	for k := range set {
		res = append(res, k)
	}
	return res
}
func GetLatestReport() map[string]*v1.Report {
	mu.RLock()
	defer mu.RUnlock()
	reportCopy := make(map[string]*v1.Report)
	for k, v := range latestReport {
		if v == nil {
			continue
		}
		item := *v
		reportCopy[k] = &item
	}
	return reportCopy
}

// RecordReport updates the latest runtime state and keeps only the short raw
// window used by recent-status compatibility endpoints.
func RecordReport(report v1.Report) {
	if report.UUID == "" {
		return
	}
	if metricstore.EntityWritesBlocked(report.UUID) {
		return
	}
	if report.UpdatedAt.IsZero() {
		report.UpdatedAt = time.Now().UTC()
	} else {
		report.UpdatedAt = report.UpdatedAt.UTC()
	}
	mu.Lock()
	defer mu.Unlock()
	if latest := latestReport[report.UUID]; latest == nil || !report.UpdatedAt.Before(latest.UpdatedAt) {
		item := report
		latestReport[report.UUID] = &item
	}
	cutoff := time.Now().UTC().Add(-recentReportRetention)
	reports := reportsAfter(recentReports[report.UUID], cutoff)
	if report.UpdatedAt.Before(cutoff) {
		recentReports[report.UUID] = reports
		return
	}
	insertAt := sort.Search(len(reports), func(i int) bool {
		return reports[i].UpdatedAt.After(report.UpdatedAt)
	})
	reports = append(reports, v1.Report{})
	copy(reports[insertAt+1:], reports[insertAt:])
	reports[insertAt] = report
	recentReports[report.UUID] = reports
}

func GetRecentReports(uuid string) []v1.Report {
	mu.Lock()
	defer mu.Unlock()
	reports := reportsAfter(recentReports[uuid], time.Now().UTC().Add(-recentReportRetention))
	if len(reports) == 0 {
		delete(recentReports, uuid)
		return []v1.Report{}
	}
	recentReports[uuid] = reports
	return append([]v1.Report(nil), reports...)
}

func reportsAfter(reports []v1.Report, cutoff time.Time) []v1.Report {
	first := 0
	for first < len(reports) && reports[first].UpdatedAt.Before(cutoff) {
		first++
	}
	out := make([]v1.Report, len(reports)-first)
	copy(out, reports[first:])
	return out
}

func DeleteLatestReport(uuid string) {
	mu.Lock()
	defer mu.Unlock()
	delete(latestReport, uuid)
	delete(recentReports, uuid)
}
