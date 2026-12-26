package qgaalerts

import (
	"context"
	"errors"
	"fmt"
	"github.com/google/uuid"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/utils/messageSender"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"time"
)

var Wake = make(chan struct{}, 1)

func Enqueue(ctx context.Context, db *gorm.DB, node, id, op string, observed, now time.Time) error {
	if _, e := uuid.Parse(node); e != nil {
		return errors.New("invalid node")
	}
	if u, e := uuid.Parse(id); e != nil || u.String() != id {
		return errors.New("invalid event ID")
	}
	if (op != "exec_requested" && op != "exec_status_requested" && op != "file_open_requested" && op != "coverage_limited" && op != "helper_unavailable") || observed.Before(now.Add(-10*time.Minute)) || observed.After(now.Add(time.Minute)) {
		return errors.New("invalid operation or time")
	}
	// Status queries are common after an execution request. Retain them in
	// history without sending a second notification for the same activity.
	row := models.QGAOperation{Node: node, ID: id, Operation: op, Minute: observed.Unix() / 60, ObservedAt: observed, ReceivedAt: now, NextAttempt: now, Completed: op == "exec_status_requested"}
	res := db.WithContext(ctx).Clauses(clause.OnConflict{DoNothing: true}).Create(&row)
	if res.Error == nil && res.RowsAffected > 0 && !row.Completed {
		select {
		case Wake <- struct{}{}:
		default:
		}
	}
	return res.Error
}
func Dispatch(ctx context.Context, db *gorm.DB, now time.Time, send func(models.EventMessage) error) error {
	var rows []models.QGAOperation
	db = db.WithContext(ctx)
	if e := db.Where("completed = ? AND next_attempt <= ?", false, now).Order("next_attempt").Limit(32).Find(&rows).Error; e != nil {
		return e
	}
	for _, r := range rows {
		q := db.Model(&models.QGAOperation{}).Where("node = ? AND id = ? AND completed = ?", r.Node, r.ID, false)
		// Lease before calling an external notification channel. Delivery is at least once.
		lease := q.Where("next_attempt <= ?", now).Updates(map[string]any{"next_attempt": now.Add(time.Minute), "attempts": gorm.Expr("attempts + 1")})
		if lease.Error != nil {
			return lease.Error
		}
		if lease.RowsAffected == 0 {
			continue
		}
		var n models.Client
		err := db.Select("uuid", "name").Where("uuid = ?", r.Node).Take(&n).Error
		if err == nil {
			verb := "requested program execution"
			if r.Operation == "file_open_requested" {
				verb = "requested opening a file"
			}
			event := models.EventMessage{Kind: "qga", Event: "QGA operation observed", Emoji: "⚠️", Clients: []models.Client{n}, Time: r.ObservedAt, Message: fmt.Sprintf("%s (%s): QGA %s · %s UTC · event %s (first report of this operation per minute)", n.Name, r.Node, verb, r.ObservedAt.UTC().Format(time.DateTime), r.ID)}
			if r.Operation == "coverage_limited" || r.Operation == "helper_unavailable" {
				event.Event = "QGA audit coverage limited"
				reason := "A journal entry could not be classified"
				if r.Operation == "helper_unavailable" {
					reason = "The local audit helper or journal connection is unavailable"
				}
				event.Message = fmt.Sprintf("%s (%s): %s · %s UTC. This is a collector health report.", n.Name, r.Node, reason, r.ObservedAt.UTC().Format(time.DateTime))
			}
			err = send(event)
		}
		changes := map[string]any{"completed": true}
		if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			changes = map[string]any{"next_attempt": now.Add(time.Minute << min(r.Attempts, 5))}
		}
		if e := db.Model(&models.QGAOperation{}).Where("node = ? AND id = ?", r.Node, r.ID).Updates(changes).Error; e != nil {
			return e
		}
	}
	return nil
}
func Run(ctx context.Context, db *gorm.DB, warn func(error)) {
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	var cleanup time.Time
	for ctx.Err() == nil {
		now := time.Now().UTC()
		if now.After(cleanup) {
			if e := db.WithContext(ctx).Where("received_at < ?", now.Add(-retention)).Delete(&models.QGAOperation{}).Error; e != nil {
				warn(e)
			}
			cleanup = now.Add(time.Hour)
		}
		if e := Dispatch(ctx, db, now, func(event models.EventMessage) error {
			return messageSender.SendEventContext(ctx, event)
		}); e != nil && ctx.Err() == nil {
			warn(e)
		}
		select {
		case <-ctx.Done():
			return
		case <-Wake:
		case <-tick.C:
		}
	}
}
