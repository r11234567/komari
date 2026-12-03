package models

import (
	"math"
	"time"
)

const (
	PingLatencyNormal = "normal"
	PingLatencyHigh   = "high"
	PingLatencyLow    = "low"

	PingLatencyFixed    = "fixed"
	PingLatencyAdaptive = "adaptive"

	PingBaselineWarming = "warming"
	PingBaselineReady   = "ready"
	PingBaselineFrozen  = "frozen"
	PingBaselineHold    = "recovery_hold"
)

// PingLatencyConfig is independent of the packet loss rule for a probe.
type PingLatencyConfig struct {
	Enable                 bool    `json:"enable" gorm:"not null"`
	Mode                   string  `json:"mode" gorm:"size:16;not null"`
	WindowSeconds          int     `json:"window_seconds" gorm:"not null"`
	MinimumSamples         int     `json:"minimum_samples" gorm:"not null"`
	CooldownSeconds        int     `json:"cooldown_seconds" gorm:"not null"`
	FixedBaselineMS        float64 `json:"fixed_baseline_ms" gorm:"not null"`
	LowerMS                float64 `json:"lower_ms" gorm:"not null"`
	UpperMS                float64 `json:"upper_ms" gorm:"not null"`
	LowerDeviationPercent  float64 `json:"lower_deviation_percent" gorm:"not null"`
	UpperDeviationPercent  float64 `json:"upper_deviation_percent" gorm:"not null"`
	BaselineWindowSeconds  int     `json:"baseline_window_seconds" gorm:"not null"`
	BaselineMinimumSamples int     `json:"baseline_minimum_samples" gorm:"not null"`
}

type PingLatencyState struct {
	AlertState        string     `json:"alert_state" gorm:"size:16;not null"`
	LastNotified      *time.Time `json:"last_notified"`
	LastRecovered     *time.Time `json:"-"`
	LastEvaluated     *time.Time `json:"last_evaluated"`
	AverageMS         float64    `json:"average_ms" gorm:"not null"`
	SuccessfulSamples int64      `json:"successful_samples" gorm:"not null"`
	BaselineMS        *float64   `json:"baseline_ms"`
	BaselineStatus    string     `json:"baseline_status" gorm:"size:16;not null"`
	BaselineSamples   int64      `json:"baseline_samples" gorm:"not null"`
	BaselineUpdatedAt *time.Time `json:"-"`
	BaselineResumeAt  *time.Time `json:"-"`
}

type PingLatencyNotification struct {
	ID                uint      `json:"id" gorm:"primaryKey;autoIncrement"`
	Client            string    `json:"client" gorm:"type:varchar(36);not null;uniqueIndex:idx_ping_latency_notification_target"`
	ClientInfo        Client    `json:"-" gorm:"foreignKey:Client;references:UUID;constraint:OnDelete:CASCADE,OnUpdate:CASCADE"`
	TaskID            uint      `json:"task_id" gorm:"not null;uniqueIndex:idx_ping_latency_notification_target;index"`
	Task              PingTask  `json:"-" gorm:"foreignKey:TaskID;references:Id;constraint:OnDelete:CASCADE,OnUpdate:CASCADE"`
	Revision          uint64    `json:"-" gorm:"not null"`
	ProbeSince        time.Time `json:"-" gorm:"not null"`
	LearnSince        time.Time `json:"-" gorm:"not null"`
	PingLatencyConfig `gorm:"embedded"`
	PingLatencyState  `gorm:"embedded"`
}

func NewPingLatencyState() PingLatencyState {
	return PingLatencyState{AlertState: PingLatencyNormal, BaselineStatus: PingBaselineWarming}
}

func (state PingLatencyState) UpdateValues() map[string]any {
	return map[string]any{
		"alert_state": state.AlertState, "last_notified": state.LastNotified, "last_recovered": state.LastRecovered,
		"last_evaluated": state.LastEvaluated, "average_ms": state.AverageMS, "successful_samples": state.SuccessfulSamples,
		"baseline_ms": state.BaselineMS, "baseline_status": state.BaselineStatus, "baseline_samples": state.BaselineSamples,
		"baseline_updated_at": state.BaselineUpdatedAt, "baseline_resume_at": state.BaselineResumeAt,
	}
}

func RoundPingLatencyMS(ms float64) float64 {
	return math.Round(ms*100) / 100
}

func (config PingLatencyConfig) Band(baseline float64) (low, high float64) {
	rawLow, rawHigh := config.LowerMS, config.UpperMS
	if config.Mode == PingLatencyAdaptive {
		rawLow = baseline * (1 - config.LowerDeviationPercent/100)
		rawHigh = baseline * (1 + config.UpperDeviationPercent/100)
	} else {
		baseline = (rawLow + rawHigh) / 2
	}
	low, high = RoundPingLatencyMS(rawLow), RoundPingLatencyMS(rawHigh)
	if rawLow < rawHigh && low == high {
		return RoundPingLatencyMS(baseline - 0.01), RoundPingLatencyMS(baseline + 0.01)
	}
	return low, high
}
