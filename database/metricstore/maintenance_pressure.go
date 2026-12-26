package metricstore

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

var maintenancePressureState struct {
	sync.Mutex
	lastAt    time.Time
	lastTotal uint64
	lastSteal uint64
	ratio     float64
}

const optionalMaintenancePingBacklogLimit = 64

// OptionalHostMaintenanceBusy reports whether host-level pressure (CPU steal
// or report queue saturation) should pause optional background SQLite reclaim
// for stores other than the metrics writer itself.
func OptionalHostMaintenanceBusy(now time.Time) bool {
	return ReportQueueDiagnostics().Depth >= reportBatchMaxReports || maintenanceStealRatio(now) >= 0.15
}

// OptionalMaintenanceBusy reports whether background database I/O should yield.
func OptionalMaintenanceBusy(now time.Time) bool {
	pingWrites.Lock()
	hasHeavyPingBacklog := len(pingWrites.pending) >= optionalMaintenancePingBacklogLimit
	pingWrites.Unlock()
	if hasHeavyPingBacklog || OptionalHostMaintenanceBusy(now) {
		return true
	}
	if s := GetStore(); s != nil && s.Telemetry() != nil {
		writer := s.PoolStats()["write"]
		return writer.MaxOpenConnections > 0 && writer.InUse >= writer.MaxOpenConnections
	}
	return false
}

// MaintenanceTimeout returns a bounded wall-clock budget for one maintenance
// compatibility pass. A busy host never extends continuous maintenance work.
// The production telemetry scheduler uses shorter independent task budgets.
func MaintenanceTimeout(now time.Time) time.Duration {
	return maintenanceRunBudget + 3*time.Second
}

func maintenanceStealRatio(now time.Time) float64 {
	maintenancePressureState.Lock()
	defer maintenancePressureState.Unlock()
	if !maintenancePressureState.lastAt.IsZero() && now.Sub(maintenancePressureState.lastAt) < time.Second {
		return maintenancePressureState.ratio
	}
	total, steal, ok := readCPUJiffies()
	if !ok {
		return 0
	}
	var ratio float64
	if !maintenancePressureState.lastAt.IsZero() && total > maintenancePressureState.lastTotal && steal >= maintenancePressureState.lastSteal {
		dTotal := total - maintenancePressureState.lastTotal
		dSteal := steal - maintenancePressureState.lastSteal
		if dSteal <= dTotal {
			ratio = float64(dSteal) / float64(dTotal)
		}
	}
	maintenancePressureState.lastAt = now
	maintenancePressureState.lastTotal = total
	maintenancePressureState.lastSteal = steal
	maintenancePressureState.ratio = ratio
	return ratio
}

func readCPUJiffies() (uint64, uint64, bool) {
	file, err := os.Open("/proc/stat")
	if err != nil {
		return 0, 0, false
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	if !scanner.Scan() {
		return 0, 0, false
	}
	fields := strings.Fields(scanner.Text())
	if len(fields) < 9 || fields[0] != "cpu" {
		return 0, 0, false
	}
	var values [8]uint64
	for i := range values {
		value, err := strconv.ParseUint(fields[i+1], 10, 64)
		if err != nil {
			return 0, 0, false
		}
		values[i] = value
	}
	var total uint64
	for _, value := range values {
		total += value
	}
	return total, values[7], true
}
