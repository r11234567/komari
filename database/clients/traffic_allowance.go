package clients

import (
	"context"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/database/trafficledger"
	"github.com/komari-monitor/komari/pkg/trafficreset"
	logger "github.com/komari-monitor/komari/utils/log"
	"gorm.io/gorm"
)

func normalizeTrafficType(value string) (string, error) {
	if strings.TrimSpace(value) == "" {
		return "", nil
	}
	rule := trafficledger.NormalizedCountingType(value)
	if rule == "" {
		return "", fmt.Errorf("traffic type must be one of sum, max, min, up, or down")
	}
	return rule, nil
}

func currentTrafficCycle(resetDay *int, now time.Time) string {
	return currentTrafficCycleAt(resetDay, "", "", now)
}
func currentTrafficCycleAt(resetDay *int, clock, timezone string, now time.Time) string {
	return trafficreset.FromFields(resetDay, clock, timezone).CycleKey(now)
}

func applyClientDisplayFields(client *models.Client, now time.Time) bool {
	changed := false
	cycle := trafficledger.DisplayTrafficSchedule(*client).CycleKey(now)
	if client.TrafficResetAllowance < 0 || cycle == "" || client.TrafficResetCycle != cycle {
		if client.TrafficResetAllowance != 0 || client.TrafficResetCycle != "" {
			client.TrafficResetAllowance = 0
			client.TrafficResetCycle = ""
			changed = true
		}
	}
	client.EffectiveTrafficLimit = client.TrafficLimit
	client.EffectiveTrafficType = trafficledger.TrafficCountingRule(*client)
	if client.EffectiveTrafficType != "" && client.TrafficResetAllowance > 0 {
		if client.TrafficLimit > math.MaxInt64-client.TrafficResetAllowance {
			client.EffectiveTrafficLimit = math.MaxInt64
		} else {
			client.EffectiveTrafficLimit += client.TrafficResetAllowance
		}
	}
	if client.RegionOverride != "" {
		client.Region = client.RegionOverride
	}
	return changed
}

func applyClientDisplayFieldsAndPersist(db *gorm.DB, clients []models.Client, now time.Time) error {
	expired := make([]string, 0)
	for index := range clients {
		client := &clients[index]
		if client.TrafficPolicyManaged {
			schedule, err := trafficledger.TrafficScheduleAt(context.Background(), db, *client, now)
			if err != nil {
				return err
			}
			client.TrafficResetDay = &schedule.Day
			client.TrafficResetTime = trafficreset.FormatClock(schedule.Hour, schedule.Minute, schedule.Second)
			client.TrafficResetTimezone = schedule.Timezone
			client.TrafficPolicyStart, client.TrafficPolicyEnd = &schedule.StartsAt, &schedule.EndsAt
		}
		if applyClientDisplayFields(&clients[index], now) {
			expired = append(expired, clients[index].UUID)
		}
	}
	if len(expired) == 0 {
		return nil
	}
	return db.Model(&models.Client{}).
		Where("uuid IN ?", expired).
		Updates(map[string]any{
			"traffic_reset_allowance": 0,
			"traffic_reset_cycle":     "",
		}).Error
}

// EffectiveTrafficLimit returns the active quota and counting method for the
// current billing cycle without changing historical traffic measurements.
func EffectiveTrafficLimit(client models.Client, now time.Time) (int64, string) {
	return effectiveTrafficLimitWithDB(dbcore.GetDBInstance(), client, now)
}

func effectiveTrafficLimitWithDB(db *gorm.DB, client models.Client, now time.Time) (int64, string) {
	needsSchedule := client.TrafficPolicyStart == nil ||
		client.TrafficPolicyEnd == nil ||
		!now.Before(*client.TrafficPolicyEnd) ||
		now.Before(*client.TrafficPolicyStart)
	if client.TrafficPolicyManaged && needsSchedule && db != nil {
		if schedule, err := trafficledger.TrafficScheduleAt(context.Background(), db, client, now); err == nil {
			client.TrafficResetDay = &schedule.Day
			client.TrafficResetTime = trafficreset.FormatClock(schedule.Hour, schedule.Minute, schedule.Second)
			client.TrafficResetTimezone = schedule.Timezone
			client.TrafficPolicyStart, client.TrafficPolicyEnd = &schedule.StartsAt, &schedule.EndsAt
		} else {
			logger.Warnf("traffic-allowance", "failed to resolve traffic schedule for client %s: %v", client.UUID, err)
		}
	}
	applyClientDisplayFields(&client, now)
	if client.EffectiveTrafficType == "" {
		return 0, ""
	}
	return client.EffectiveTrafficLimit, client.EffectiveTrafficType
}
