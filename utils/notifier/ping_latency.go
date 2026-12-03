package notifier

import (
	"context"
	"fmt"
	"log"
	"math"
	"strconv"
	"sync"
	"time"

	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/metricstore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/pkg/config"
	"github.com/komari-monitor/komari/pkg/corn"
	"github.com/komari-monitor/komari/pkg/metric"
	"github.com/komari-monitor/komari/utils/messageSender"
	"gorm.io/gorm"
)

var pingLatencyCheckMu sync.Mutex

func InitPingLatencyNotificationSchedule() {
	if err := corn.AddFunc("ping-latency-notification", corn.Every(pingLossCheckInterval), checkPingLatencyNotifications); err != nil {
		log.Printf("Failed to register ping latency notification job: %v", err)
	}
}

func checkPingLatencyNotifications() {
	if !pingLatencyCheckMu.TryLock() {
		return
	}
	defer pingLatencyCheckMu.Unlock()
	enabled, err := config.GetAs[bool](config.NotificationEnabledKey, false)
	if err != nil || !enabled {
		return
	}
	db := dbcore.GetDBInstance()
	var rules []models.PingLatencyNotification
	if err := db.Preload("ClientInfo").Preload("Task").Where("enable = ?", true).Find(&rules).Error; err != nil {
		log.Printf("Failed to load ping latency notifications: %v", err)
		return
	}
	now := time.Now().UTC()
	for _, rule := range rules {
		if rule.ClientInfo.UUID == "" || !rule.Task.AppliesToClient(rule.Client) {
			continue
		}
		if err := checkPingLatencyRule(db, rule, now); err != nil {
			log.Printf("Failed to evaluate ping latency notification %d: %v", rule.ID, err)
		}
	}
}

func checkPingLatencyRule(db *gorm.DB, rule models.PingLatencyNotification, now time.Time) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	windowStart := now.Add(-time.Duration(rule.WindowSeconds) * time.Second)
	previous := rule.PingLatencyState
	stats, err := readPingLatencyWindows(ctx, &rule, windowStart, now)
	if err != nil {
		return err
	}
	next, event := evaluatePingLatency(rule, stats, windowStart, now)
	return applyPingLatencyDecision(db, rule, previous, next, event, now, sendPingLatencyEvent)
}

func applyPingLatencyDecision(
	db *gorm.DB,
	rule models.PingLatencyNotification,
	previous, next models.PingLatencyState,
	event pingLatencyEvent,
	now time.Time,
	send func(models.PingLatencyNotification, models.PingLatencyState, pingLatencyEvent, time.Time) error,
) error {
	scope := db.Model(&models.PingLatencyNotification{}).
		Where("id = ? AND revision = ? AND enable = ?", rule.ID, rule.Revision, true).
		Session(&gorm.Session{})
	if event != "" {
		var current int64
		if err := scope.Count(&current).Error; err != nil || current == 0 {
			return err
		}
		if err := send(rule, next, event, now); err != nil {
			if event == latencyRecovered {
				// Retry recovery if it still qualifies on the next check.
				return err
			}
			if updateErr := scope.Updates(next.UpdateValues()).Error; updateErr != nil {
				return fmt.Errorf("send: %w; persist: %w", err, updateErr)
			}
			return err
		}
		next.LastNotified = &now
	}
	if next == previous {
		return nil
	}
	return scope.Updates(next.UpdateValues()).Error
}

func readPingLatencyWindows(ctx context.Context, rule *models.PingLatencyNotification, start, now time.Time) (metric.PingAlertWindow, error) {
	candidateEnd := start.Add(-time.Nanosecond)
	candidateStart := laterTime(rule.LearnSince, candidateEnd.Add(-time.Duration(rule.BaselineWindowSeconds)*time.Second))
	learning := rule.Mode == models.PingLatencyAdaptive && rule.BaselineMS == nil
	if learning && (!candidateStart.Before(candidateEnd) || (rule.BaselineUpdatedAt != nil && now.Before(rule.BaselineUpdatedAt.Add(time.Minute)))) {
		return metric.PingAlertWindow{}, nil
	}

	store, release, err := metricstore.AcquireStore(ctx)
	if err != nil {
		return metric.PingAlertWindow{}, err
	}
	defer release()
	query := metric.Query{
		EntityID: rule.Client, Start: laterTime(start, rule.ProbeSince), End: now,
		Tags: map[string]string{"task_id": strconv.FormatUint(uint64(rule.TaskID), 10)},
	}
	if learning {
		history := query
		history.Start, history.End = candidateStart, candidateEnd
		candidate, err := store.ReadPingAlertWindow(ctx, history, now, true)
		if err != nil {
			return metric.PingAlertWindow{}, err
		}
		rule.BaselineUpdatedAt = &now
		rule.BaselineSamples = candidate.Successful
		baseline := models.RoundPingLatencyMS(candidate.Baseline)
		if candidate.Successful < int64(rule.BaselineMinimumSamples) || baseline <= 0 {
			return metric.PingAlertWindow{}, nil
		}
		rule.BaselineMS = &baseline
		rule.BaselineStatus = models.PingBaselineReady
	}
	return store.ReadPingAlertWindow(ctx, query, now, false)
}

func laterTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

type pingLatencyEvent string

const (
	latencyHigh      pingLatencyEvent = "延迟过高"
	latencyLow       pingLatencyEvent = "延迟过低"
	latencyStillHigh pingLatencyEvent = "延迟过高仍在持续"
	latencyStillLow  pingLatencyEvent = "延迟过低仍在持续"
	latencyFlipHigh  pingLatencyEvent = "由过低转为过高"
	latencyFlipLow   pingLatencyEvent = "由过高转为过低"
	latencyRecovered pingLatencyEvent = "延迟恢复"
)

// Alert transitions and adaptive learning follow Lite's MIT-licensed
// utils/notifier/ping_latency.go at f39ffc5c.
func evaluatePingLatency(rule models.PingLatencyNotification, stats metric.PingAlertWindow, start, now time.Time) (models.PingLatencyState, pingLatencyEvent) {
	next := rule.PingLatencyState
	adaptive := rule.Mode == models.PingLatencyAdaptive
	if !rule.Enable || (adaptive && next.BaselineMS == nil) || stats.Successful < int64(rule.MinimumSamples) {
		return next, ""
	}
	baseline := rule.FixedBaselineMS
	if adaptive {
		baseline = *next.BaselineMS
	}
	low, high := rule.Band(baseline)
	average := models.RoundPingLatencyMS(stats.Average)
	next.AverageMS, next.SuccessfulSamples, next.LastEvaluated = average, stats.Successful, &now

	direction := models.PingLatencyNormal
	if average > 0 && average >= high {
		direction = models.PingLatencyHigh
	} else if average > 0 && average <= low {
		direction = models.PingLatencyLow
	}
	if direction != models.PingLatencyNormal {
		event := latencyDirectionEvent(next.AlertState, direction, next.LastNotified, now, rule.CooldownSeconds)
		if next.AlertState != direction {
			next.LastNotified = nil
		}
		next.AlertState = direction
		if adaptive {
			next.BaselineStatus = models.PingBaselineFrozen
			next.BaselineResumeAt = nil
		}
		return next, event
	}

	window := time.Duration(rule.WindowSeconds) * time.Second
	covered := pingLatencyWindowCovered(rule, stats, start, now)
	if next.AlertState != models.PingLatencyNormal {
		if !covered {
			return next, ""
		}
		next.AlertState = models.PingLatencyNormal
		next.LastRecovered = &now
		if adaptive {
			resume := now.Add(window)
			next.BaselineStatus, next.BaselineResumeAt = models.PingBaselineHold, &resume
		}
		if next.LastNotified != nil {
			return next, latencyRecovered
		}
		return next, ""
	}
	if !adaptive || !covered || !pingLatencyExtremaInside(stats, low, high) {
		return next, ""
	}
	if next.BaselineResumeAt != nil && now.Before(*next.BaselineResumeAt) {
		return next, ""
	}
	next.BaselineStatus, next.BaselineResumeAt = models.PingBaselineReady, nil
	if next.BaselineUpdatedAt == nil || !now.Before(next.BaselineUpdatedAt.Add(window)) {
		updated := models.RoundPingLatencyMS(0.9*baseline + 0.1*average)
		if updated > 0 {
			next.BaselineMS, next.BaselineUpdatedAt, next.BaselineSamples = &updated, &now, stats.Successful
		}
	}
	return next, ""
}

func latencyDirectionEvent(previous, direction string, notified *time.Time, now time.Time, cooldown int) pingLatencyEvent {
	if previous == direction && notified != nil && now.Before(notified.Add(time.Duration(cooldown)*time.Second)) {
		return ""
	}
	if direction == models.PingLatencyHigh {
		switch {
		case previous == models.PingLatencyLow:
			return latencyFlipHigh
		case previous == direction && notified != nil:
			return latencyStillHigh
		default:
			return latencyHigh
		}
	}
	switch {
	case previous == models.PingLatencyHigh:
		return latencyFlipLow
	case previous == direction && notified != nil:
		return latencyStillLow
	default:
		return latencyLow
	}
}

func pingLatencyWindowCovered(rule models.PingLatencyNotification, stats metric.PingAlertWindow, start, now time.Time) bool {
	required := rule.MinimumSamples
	interval := rule.Task.Interval
	if interval > 0 {
		required = max(required, int(math.Ceil(float64(rule.WindowSeconds/interval)*0.8)))
	}
	tolerance := max(30*time.Second, 2*time.Duration(interval)*time.Second)
	return stats.Successful >= int64(required) && !stats.First.IsZero() && !stats.Last.IsZero() &&
		!stats.First.After(start.Add(tolerance)) && !stats.Last.Before(now.Add(-tolerance)) &&
		!rule.ProbeSince.After(start)
}

func pingLatencyExtremaInside(stats metric.PingAlertWindow, low, high float64) bool {
	minimum, maximum := models.RoundPingLatencyMS(stats.Min), models.RoundPingLatencyMS(stats.Max)
	// A mixed scalar cell reports zero as its minimum even when positive
	// samples were also present. Its positive minimum is unknown.
	return maximum == 0 || (maximum < high && (low <= 0 || minimum > low))
}

func sendPingLatencyEvent(rule models.PingLatencyNotification, state models.PingLatencyState, event pingLatencyEvent, now time.Time) error {
	baseline := rule.FixedBaselineMS
	mode := "固定基线"
	if rule.Mode == models.PingLatencyAdaptive {
		baseline = *state.BaselineMS
		mode = "自适应基线"
	}
	low, high := rule.Band(baseline)
	emoji, title := "⚠️", "延迟异常"
	if event == latencyRecovered {
		emoji, title = "✅", "延迟恢复"
	}
	return messageSender.SendEvent(models.EventMessage{
		Kind: messageSender.KindPingLatency, Event: "延迟监测告警 · " + title,
		Clients: []models.Client{rule.ClientInfo}, Time: now, Emoji: emoji,
		Message: fmt.Sprintf("%s\n检测任务：%s\n检测目标：%s\n基线：%.2f ms（%s）\n正常范围：%.2f–%.2f ms\n最近 %s平均延迟：%.2f ms\n成功样本：%d",
			event, rule.Task.Name, rule.Task.Target, baseline, mode, low, high,
			formatPingLossWindow(rule.WindowSeconds), state.AverageMS, state.SuccessfulSamples),
	})
}
