package notifier

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/komari-monitor/komari/database/clients"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/database/trafficledger"
	"github.com/komari-monitor/komari/pkg/config"
	logger "github.com/komari-monitor/komari/utils/log"
	"github.com/komari-monitor/komari/utils/messageSender"
	agent_runtime "github.com/komari-monitor/komari/web/agent"
	cache "github.com/patrickmn/go-cache"
	"gorm.io/gorm"
)

// trafficCache 用于记录每个客户端在当前流量周期内已触发的阈值步进，避免重复提醒
// key: "traffic:"+clientUUID+":"+cycle, value: trafficReminderState
const defaultAlertTTL = 30 * 24 * time.Hour

var trafficCache = cache.New(defaultAlertTTL, time.Hour)
var trafficAlertMu sync.Mutex

type trafficUsageSnapshot struct {
	Used  int64
	Limit int64
	Type  string
}

type trafficReminderState struct {
	Step  int
	Limit int64
	Type  string
}

type savedTrafficAlert struct {
	Cycle     string `json:"cycle"`
	Step      int    `json:"step"`
	Limit     int64  `json:"limit,omitempty"`
	Type      string `json:"type,omitempty"`
	ExpiresAt int64  `json:"expires_at,omitempty"`
}

func trafficAlertCacheKey(uuid, cycle string) string {
	return "traffic:" + uuid + ":" + cycle
}

func trafficAlertCycle(c models.Client, now time.Time) (string, time.Duration) {
	if _, cycleKey, err := trafficledger.CurrentTrafficCycleFor(c, now); err == nil && cycleKey != "" {
		next := trafficledger.DisplayTrafficSchedule(c).Next(now)
		if !next.IsZero() {
			ttl := next.Sub(now) + time.Minute
			if ttl < time.Minute {
				ttl = time.Minute
			}
			return cycleKey, ttl
		}
		return cycleKey, defaultAlertTTL
	}
	return "agent", defaultAlertTTL
}

// RestoreTrafficAlerts runs once before the scheduler starts. The column is
// read-only on Client so ordinary node edits cannot overwrite the marker.
func RestoreTrafficAlerts() error {
	return restoreTrafficAlerts(dbcore.GetDBInstance(), time.Now())
}

func restoreTrafficAlerts(db *gorm.DB, now time.Time) error {
	trafficAlertMu.Lock()
	defer trafficAlertMu.Unlock()
	var rows []models.Client
	if err := db.Select("uuid", "traffic_alert_state").Where("traffic_alert_state IS NOT NULL AND traffic_alert_state != ''").Find(&rows).Error; err != nil {
		return err
	}
	trafficCache.Flush()
	for _, row := range rows {
		var a savedTrafficAlert
		if json.Unmarshal([]byte(row.TrafficAlertState), &a) != nil || a.Step <= 0 || a.Cycle == "" {
			continue
		}
		ttl := cache.NoExpiration
		if a.ExpiresAt > 0 {
			ttl = time.UnixMilli(a.ExpiresAt).Sub(now)
			if ttl <= 0 {
				continue
			}
		}
		trafficCache.Set(trafficAlertCacheKey(row.UUID, a.Cycle), trafficReminderState{
			Step:  a.Step,
			Limit: a.Limit,
			Type:  a.Type,
		}, ttl)
	}
	return nil
}

// The client row owns its marker, so deletion needs no separate cleanup.
// Only transitions write to SQLite, never periodic checks at the same step.
func saveTrafficAlert(db *gorm.DB, uuid, cycle string, state trafficReminderState, ttl time.Duration) error {
	if db == nil {
		return nil
	}
	var value any
	if state.Step > 0 {
		if ttl == cache.DefaultExpiration {
			ttl = defaultAlertTTL
		}
		marker := savedTrafficAlert{
			Cycle: cycle,
			Step:  state.Step,
			Limit: state.Limit,
			Type:  state.Type,
		}
		if ttl > 0 {
			marker.ExpiresAt = time.Now().Add(ttl).UnixMilli()
		}
		encoded, err := json.Marshal(marker)
		if err != nil {
			return err
		}
		value = string(encoded)
	}
	return db.Table("clients").Where("uuid = ?", uuid).UpdateColumn("traffic_alert_state", value).Error
}

func advanceTrafficAlert(uuid, cycle string, state trafficReminderState, ttl time.Duration) bool {
	trafficAlertMu.Lock()
	defer trafficAlertMu.Unlock()
	key := trafficAlertCacheKey(uuid, cycle)
	raw, found := trafficCache.Get(key)
	prev, _ := raw.(trafficReminderState)
	if state.Step <= 0 {
		if found && prev.Step > 0 {
			trafficCache.Delete(key)
			if err := saveTrafficAlert(dbcore.GetDBInstanceIfInitialized(), uuid, cycle, trafficReminderState{}, 0); err != nil {
				logger.Errorf("notifier", "clear traffic alert for %s: %v", uuid, err)
			}
		}
		return false
	}
	if found && prev.Limit == state.Limit && prev.Type == state.Type && state.Step <= prev.Step {
		return false
	}
	// Reserve this step while delivery is in flight. A restart should only
	// restore alerts that were actually delivered or explicitly suppressed.
	trafficCache.Set(key, state, ttl)
	return true
}

func finishTrafficAlert(db *gorm.DB, uuid, cycle string, state trafficReminderState, ttl time.Duration, delivered bool) {
	trafficAlertMu.Lock()
	defer trafficAlertMu.Unlock()
	key := trafficAlertCacheKey(uuid, cycle)
	raw, ok := trafficCache.Get(key)
	recorded, _ := raw.(trafficReminderState)
	if !ok || recorded != state {
		return // reset or recalibrated while the sender was running
	}
	if !delivered {
		trafficCache.Delete(key)
		return
	}
	if err := saveTrafficAlert(db, uuid, cycle, state, ttl); err != nil {
		logger.Errorf("notifier", "persist traffic alert for %s: %v", uuid, err)
	}
}

// ResetTrafficAlertState clears all cached and persisted threshold steps for one client.
func ResetTrafficAlertState(uuid string) {
	trafficAlertMu.Lock()
	defer trafficAlertMu.Unlock()
	prefix := "traffic:" + uuid + ":"
	for key := range trafficCache.Items() {
		if strings.HasPrefix(key, prefix) {
			trafficCache.Delete(key)
		}
	}
	if err := saveTrafficAlert(dbcore.GetDBInstanceIfInitialized(), uuid, "", trafficReminderState{}, 0); err != nil {
		logger.Errorf("notifier", "clear traffic alert for %s: %v", uuid, err)
	}
}

func currentTrafficUsage(client models.Client, up, down int64, now time.Time) trafficUsageSnapshot {
	limit, typeName := clients.EffectiveTrafficLimit(client, now)
	return trafficUsageSnapshot{
		Used:  computeUsedByType(typeName, up, down),
		Limit: limit,
		Type:  typeName,
	}
}

// CheckTraffic 检查各客户端流量使用情况，并在达到阈值和每+5%时提醒一次；100%时额外提醒一次
// 由外部协程每分钟调用一次
func CheckTraffic() {
	// 获取最新上报与客户端配置
	reports := agent_runtime.GetLatestReport()
	if len(reports) == 0 {
		return
	}
	cfg, err := config.GetAs[float64](config.TrafficLimitPercentageKey, 80.0)
	if err != nil {
		logger.Error("notifier", "failed to get traffic limit percentage", "error", err)
	}

	if cfg <= 0 {
		return
	}

	channels, _, err := messageSender.TrafficDeliveryRoute(messageSender.KindTraffic)
	if err != nil {
		logger.Error("notifier", "failed to read traffic notification route", "error", err)
		return
	}
	if len(channels) == 0 {
		return
	}

	// 起始阈值：例如 80%，非5的倍数则从上取整到最近的5的倍数，例如 83->85
	startThreshold := cfg
	if startThreshold < 0 {
		startThreshold = 0
	}
	baseStep := int(math.Ceil(startThreshold/5.0) * 5.0)
	if baseStep > 100 {
		baseStep = 100
	}

	allClients, err := clients.GetAllClientBasicInfo()
	if err != nil {
		return
	}

	now := time.Now().UTC()
	calibrated, err := trafficledger.CurrentCalibratedCycleUsages(context.Background(), dbcore.GetDBInstance(), now)
	if err != nil {
		logger.Error("notifier", "failed to read calibrated traffic usage", "error", err)
		calibrated = map[string]trafficledger.Usage{}
	}
	for _, c := range allClients {
		r, ok := reports[c.UUID]
		if !ok || r == nil {
			continue
		}

		up, down := r.Network.TotalUp, r.Network.TotalDown
		if value, ok := calibrated[c.UUID]; ok {
			up, down = value.Up, value.Down
		}
		usage := currentTrafficUsage(c, up, down, now)
		if usage.Limit <= 0 {
			continue
		}

		cycle, ttl := trafficAlertCycle(c, now)
		curStep := 0
		if usage.Used > 0 {
			pct := float64(usage.Used) / float64(usage.Limit) * 100.0
			if pct >= startThreshold {
				// 当前所在阈值步进（5%的倍数）
				curStep = int(math.Floor(pct/5.0) * 5.0)
				if curStep < baseStep {
					curStep = baseStep
				}
			}
		}

		nextState := trafficReminderState{Step: curStep, Limit: usage.Limit, Type: usage.Type}
		if advanceTrafficAlert(c.UUID, cycle, nextState, ttl) {
			binary := isBinaryTrafficLimit(usage.Limit)
			msg := fmt.Sprintf("used %d%% (%s / %s), type=%s", curStep, formatTrafficBaseUnit(usage.Used, binary), formatTrafficBaseUnit(usage.Limit, binary), usage.Type)
			err := messageSender.SendEvent(models.EventMessage{
				Kind:    messageSender.KindTraffic,
				Event:   "Traffic",
				Clients: []models.Client{c},
				Time:    time.Now().UTC(),
				Emoji:   "⚠️",
				Message: msg,
			})
			finishTrafficAlert(dbcore.GetDBInstance(), c.UUID, cycle, nextState, ttl, err == nil)
		}
	}
}

func computeUsedByType(t string, up, down int64) int64 {
	return trafficledger.BillableUsage(t, up, down)
}

const (
	gbBytes          int64 = 1_000_000_000
	gibBytes         int64 = 1 << 30
	mibBytes         int64 = 1 << 20
	decimalStepBytes int64 = 10_000_000 // 0.01 GB
)

// isBinaryTrafficLimit matches komari-web's trafficUnitFromLimitBytes so alerts
// and reports use binary GiB for GiB/TiB quotas and decimal GB for GB/TB quotas.
func isBinaryTrafficLimit(limit int64) bool {
	if limit <= 0 {
		return false
	}
	if limit%gibBytes == 0 {
		return true
	}
	if limit%gbBytes == 0 {
		return false
	}
	if limit%mibBytes == 0 && limit%decimalStepBytes != 0 {
		return true
	}
	if limit%decimalStepBytes != 0 {
		rounded := math.Round(float64(limit)/float64(gibBytes)*100) / 100
		if int64(math.Round(rounded*float64(gibBytes))) == limit {
			return true
		}
	}
	return false
}

func formatTrafficBaseUnit(b int64, binary bool) string {
	if b < 0 {
		b = 0
	}
	if binary {
		return fmt.Sprintf("%.2f GiB", float64(b)/float64(gibBytes))
	}
	return fmt.Sprintf("%.2f GB", float64(b)/float64(gbBytes))
}
