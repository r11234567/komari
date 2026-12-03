package qgaalerts

import (
	"context"
	"time"

	"github.com/komari-monitor/komari/database/models"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const retention = 7 * 24 * time.Hour

type Observation struct {
	ID         string    `json:"id"`
	Node       string    `json:"node"`
	NodeName   string    `json:"node_name"`
	Operation  string    `json:"operation"`
	ObservedAt time.Time `json:"observed_at"`
}

func Recent(ctx context.Context, db *gorm.DB) ([]Observation, error) {
	rows := make([]Observation, 0)
	// Use model table names so the join follows the database naming strategy.
	clients := &gorm.Statement{DB: db}
	if err := clients.Parse(&models.Client{}); err != nil {
		return nil, err
	}
	err := db.WithContext(ctx).Model(&models.QGAOperation{}).
		Select("id, node, COALESCE(qga_client.name, '') AS node_name, operation, observed_at").
		Joins("LEFT JOIN ? ON qga_client.uuid = node", clause.Table{Name: clients.Table, Alias: "qga_client"}).
		Where("received_at >= ?", time.Now().UTC().Add(-retention)).
		Order("observed_at DESC, node, id").Limit(100).Scan(&rows).Error
	return rows, err
}
