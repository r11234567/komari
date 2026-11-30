package models

import "time"

// QGAOperation is an idempotent, bounded-lived outbox record. No raw request is accepted.
type QGAOperation struct {
	Node        string `gorm:"primaryKey;size:36;uniqueIndex:qga_window"`
	ID          string `gorm:"primaryKey;size:36"`
	Operation   string `gorm:"size:32;uniqueIndex:qga_window"`
	Minute      int64  `gorm:"uniqueIndex:qga_window"`
	ObservedAt  time.Time
	ReceivedAt  time.Time `gorm:"index"`
	NextAttempt time.Time `gorm:"index"`
	Completed   bool      `gorm:"index"`
	Attempts    int
}
