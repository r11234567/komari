package notification

import (
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	"gorm.io/gorm"
)

type PingLatencyRule struct {
	Client string `json:"client"`
	TaskID uint   `json:"task_id"`
	models.PingLatencyConfig
}

func validatePingLatencyConfig(rule models.PingLatencyConfig) error {
	if rule.WindowSeconds < 60 || rule.WindowSeconds > 86400 {
		return fmt.Errorf("latency window must be between 60 and 86400 seconds")
	}
	if rule.MinimumSamples < 1 || rule.MinimumSamples > 100000 {
		return fmt.Errorf("latency minimum samples must be between 1 and 100000")
	}
	if rule.CooldownSeconds < 60 || rule.CooldownSeconds > 604800 {
		return fmt.Errorf("latency cooldown must be between 60 and 604800 seconds")
	}
	switch rule.Mode {
	case models.PingLatencyFixed:
		low, high := rule.Band(0)
		baseline := models.RoundPingLatencyMS(rule.FixedBaselineMS)
		if !(rule.LowerMS >= 0 && rule.LowerMS < rule.FixedBaselineMS && rule.FixedBaselineMS < rule.UpperMS &&
			low < baseline && baseline < high) || math.IsInf(high, 0) {
			return fmt.Errorf("latency thresholds must satisfy 0 <= lower < baseline < upper at 0.01 ms precision")
		}
	case models.PingLatencyAdaptive:
		if !(rule.LowerDeviationPercent > 0 && rule.LowerDeviationPercent < 100 &&
			rule.UpperDeviationPercent > 0 && rule.UpperDeviationPercent <= 1000) {
			return fmt.Errorf("invalid adaptive deviation percentages")
		}
		if rule.BaselineWindowSeconds < max(3600, rule.WindowSeconds) || rule.BaselineWindowSeconds > 30*86400 {
			return fmt.Errorf("baseline window must be between 1 hour and 30 days and at least the latency window")
		}
		if rule.BaselineMinimumSamples < 1 || rule.BaselineMinimumSamples > 1000000 {
			return fmt.Errorf("baseline minimum samples must be between 1 and 1000000")
		}
	default:
		return fmt.Errorf("invalid latency baseline mode")
	}
	return nil
}

func ListPingLatencyNotifications() ([]models.PingLatencyNotification, error) {
	var rules []models.PingLatencyNotification
	err := dbcore.GetDBInstance().Order("id DESC").Find(&rules).Error
	return rules, err
}

func UpsertPingLatencyNotifications(rules []PingLatencyRule) error {
	return upsertPingLatencyNotifications(dbcore.GetDBInstance(), rules, time.Now().UTC())
}

func upsertPingLatencyNotifications(db *gorm.DB, rules []PingLatencyRule, now time.Time) error {
	if len(rules) == 0 {
		return fmt.Errorf("at least one notification is required")
	}
	return db.Transaction(func(tx *gorm.DB) error {
		for _, rule := range rules {
			if err := validatePingLatencyConfig(rule.PingLatencyConfig); err != nil {
				return err
			}
			if err := validatePingLossTarget(tx, models.PingLossNotification{Client: rule.Client, TaskId: rule.TaskID}); err != nil {
				return err
			}

			var current models.PingLatencyNotification
			err := tx.Where("client = ? AND task_id = ?", rule.Client, rule.TaskID).Take(&current).Error
			if errors.Is(err, gorm.ErrRecordNotFound) {
				current = models.PingLatencyNotification{
					Client: rule.Client, TaskID: rule.TaskID, Revision: 1, ProbeSince: now, LearnSince: now,
					PingLatencyConfig: rule.PingLatencyConfig, PingLatencyState: models.NewPingLatencyState(),
				}
				if err := tx.Omit("ClientInfo", "Task").Create(&current).Error; err != nil {
					return err
				}
				continue
			}
			if err != nil {
				return err
			}
			if current.PingLatencyConfig == rule.PingLatencyConfig {
				continue
			}
			previous := current
			current.Revision++
			current.PingLatencyConfig = rule.PingLatencyConfig
			current.PingLatencyState = models.NewPingLatencyState()
			if current.Mode != previous.Mode || current.BaselineWindowSeconds != previous.BaselineWindowSeconds ||
				current.BaselineMinimumSamples != previous.BaselineMinimumSamples {
				current.LearnSince = now
			} else if current.Mode == models.PingLatencyAdaptive {
				current.BaselineMS, current.BaselineStatus = previous.BaselineMS, previous.BaselineStatus
				current.BaselineSamples, current.BaselineUpdatedAt = previous.BaselineSamples, previous.BaselineUpdatedAt
				current.BaselineResumeAt = previous.BaselineResumeAt
				if previous.BaselineStatus == models.PingBaselineFrozen {
					resume := now.Add(time.Duration(current.WindowSeconds) * time.Second)
					current.BaselineStatus, current.BaselineResumeAt = models.PingBaselineHold, &resume
				}
			}
			if err := tx.Omit("ClientInfo", "Task").Save(&current).Error; err != nil {
				return err
			}
		}
		return nil
	})
}

func DeletePingLatencyNotifications(ids []uint) error {
	if len(ids) == 0 {
		return fmt.Errorf("at least one notification ID is required")
	}
	return dbcore.GetDBInstance().Where("id IN ?", ids).Delete(&models.PingLatencyNotification{}).Error
}
