package dbcore

import (
	"fmt"
	"time"

	"github.com/komari-monitor/komari/database/billing"
	"github.com/komari-monitor/komari/database/models"
	"gorm.io/gorm"
)

func cleanupOrphanedPingLossNotifications(db *gorm.DB) error {
	return db.Where(`
		NOT EXISTS (
			SELECT 1 FROM clients
			WHERE clients.uuid = ping_loss_notifications.client
		)
		OR NOT EXISTS (
			SELECT 1 FROM ping_tasks
			WHERE ping_tasks.id = ping_loss_notifications.task_id
		)`,
	).Delete(&models.PingLossNotification{}).Error
}

func cleanupOrphanedClientData(db *gorm.DB) error {
	return db.Transaction(func(tx *gorm.DB) error {
		if tx.Migrator().HasTable("return_route_tasks") {
			var orphanTaskIDs []uint
			if err := tx.Model(&models.ReturnRouteTask{}).Where(`NOT EXISTS (
				SELECT 1 FROM clients WHERE clients.uuid = return_route_tasks.client
			)`).Pluck("id", &orphanTaskIDs).Error; err != nil {
				return fmt.Errorf("list orphaned return route tasks: %w", err)
			}
			if len(orphanTaskIDs) > 0 {
				if err := tx.Where("task_id IN ?", orphanTaskIDs).Delete(&models.ReturnRouteEvent{}).Error; err != nil {
					return fmt.Errorf("delete orphaned return route events: %w", err)
				}
				if err := tx.Where("task_id IN ?", orphanTaskIDs).Delete(&models.ReturnRouteStatus{}).Error; err != nil {
					return fmt.Errorf("delete orphaned return route states: %w", err)
				}
				if err := tx.Where("id IN ?", orphanTaskIDs).Delete(&models.ReturnRouteTask{}).Error; err != nil {
					return fmt.Errorf("delete orphaned return route tasks: %w", err)
				}
			}
		}
		for label, model := range map[string]any{
			"offline notifications":           &models.OfflineNotification{},
			"traffic report notifications":    &models.TrafficReportNotification{},
			"traffic daily ledger":            &models.TrafficDailyLedger{},
			"traffic calibration adjustments": &models.TrafficCalibrationAdjustment{},
			"traffic cycle first day":         &models.TrafficCycleFirstDay{},
			"telemetry traffic state":         &models.TelemetryTrafficState{},
			"telemetry traffic hours":         &models.TelemetryTrafficSlice{},
			"telemetry traffic cycles":        &models.TelemetryTrafficCycle{},
			"telemetry traffic minutes":       &models.TelemetryTrafficMinute{},
			"telemetry traffic tails":         &models.TelemetryTrafficTail{},
			"telemetry traffic gaps":          &models.TelemetryTrafficGap{},
			"traffic policy versions":         &models.TrafficPolicyVersion{},
			"traffic calibration cutoffs":     &models.TrafficCalibrationCutoff{},
		} {
			if !tx.Migrator().HasTable(model) {
				continue
			}
			if err := tx.Where(`NOT EXISTS (
				SELECT 1 FROM clients WHERE clients.uuid = client
			)`).Delete(model).Error; err != nil {
				return fmt.Errorf("delete orphaned %s: %w", label, err)
			}
		}
		if err := cleanupOrphanedPingLossNotifications(tx); err != nil {
			return err
		}
		if tx.Migrator().HasTable(&models.PingLatencyNotification{}) {
			if err := tx.Where(`
				NOT EXISTS (SELECT 1 FROM clients WHERE clients.uuid = ping_latency_notifications.client)
				OR NOT EXISTS (SELECT 1 FROM ping_tasks WHERE ping_tasks.id = ping_latency_notifications.task_id)
			`).Delete(&models.PingLatencyNotification{}).Error; err != nil {
				return fmt.Errorf("delete orphaned ping latency rules: %w", err)
			}
		}
		if err := tx.Where(`
			NOT EXISTS (SELECT 1 FROM clients WHERE clients.uuid = task_results.client)
			OR NOT EXISTS (SELECT 1 FROM tasks WHERE tasks.task_id = task_results.task_id)
		`).Delete(&models.TaskResult{}).Error; err != nil {
			return fmt.Errorf("delete orphaned task results: %w", err)
		}

		var clients []models.Client
		if err := tx.Select("uuid").Find(&clients).Error; err != nil {
			return fmt.Errorf("list clients for orphan cleanup: %w", err)
		}
		validClients := make(map[string]struct{}, len(clients))
		for _, client := range clients {
			validClients[client.UUID] = struct{}{}
		}

		var pingTasks []models.PingTask
		if err := tx.Select("id", "clients").Find(&pingTasks).Error; err != nil {
			return fmt.Errorf("list ping tasks for orphan cleanup: %w", err)
		}
		for _, task := range pingTasks {
			remaining, changed := keepKnownClients(task.Clients, validClients)
			if changed {
				if err := tx.Model(&models.PingTask{}).Where("id = ?", task.Id).Update("clients", remaining).Error; err != nil {
					return fmt.Errorf("clean ping task %d clients: %w", task.Id, err)
				}
			}
		}

		var loadNotifications []models.LoadNotification
		if err := tx.Select("id", "clients").Find(&loadNotifications).Error; err != nil {
			return fmt.Errorf("list load notifications for orphan cleanup: %w", err)
		}
		for _, notification := range loadNotifications {
			remaining, changed := keepKnownClients(notification.Clients, validClients)
			if len(remaining) == 0 {
				if err := tx.Delete(&models.LoadNotification{}, notification.Id).Error; err != nil {
					return fmt.Errorf("delete empty load notification %d: %w", notification.Id, err)
				}
				continue
			}
			if !changed {
				continue
			}
			if err := tx.Model(&models.LoadNotification{}).Where("id = ?", notification.Id).Update("clients", remaining).Error; err != nil {
				return fmt.Errorf("clean load notification %d clients: %w", notification.Id, err)
			}
		}

		var commandTasks []models.Task
		if err := tx.Select("task_id", "clients").Find(&commandTasks).Error; err != nil {
			return fmt.Errorf("list command tasks for orphan cleanup: %w", err)
		}
		for _, task := range commandTasks {
			remaining, changed := keepKnownClients(task.Clients, validClients)
			if len(remaining) == 0 {
				if err := tx.Where("task_id = ?", task.TaskId).Delete(&models.TaskResult{}).Error; err != nil {
					return fmt.Errorf("delete empty command task %s results: %w", task.TaskId, err)
				}
				if err := tx.Where("task_id = ?", task.TaskId).Delete(&models.Task{}).Error; err != nil {
					return fmt.Errorf("delete empty command task %s: %w", task.TaskId, err)
				}
				continue
			}
			if !changed {
				continue
			}
			if err := tx.Model(&models.Task{}).Where("task_id = ?", task.TaskId).Update("clients", remaining).Error; err != nil {
				return fmt.Errorf("clean command task %s clients: %w", task.TaskId, err)
			}
		}

		if err := billing.CloseOrphanedPriceVersions(tx, time.Now().UTC()); err != nil {
			return fmt.Errorf("close orphaned billing versions: %w", err)
		}

		for _, table := range []string{"records", "records_long_term", "gpu_records", "ping_records"} {
			if !tx.Migrator().HasTable(table) {
				continue
			}
			predicate := fmt.Sprintf(`NOT EXISTS (
				SELECT 1 FROM clients WHERE clients.uuid = %s.client
			)`, table)
			if table == "ping_records" {
				predicate += ` OR NOT EXISTS (
					SELECT 1 FROM ping_tasks WHERE ping_tasks.id = ping_records.task_id
				)`
			}
			query := "DELETE FROM " + table + " WHERE " + predicate
			if err := tx.Exec(query).Error; err != nil {
				return fmt.Errorf("delete orphaned rows from legacy table %s: %w", table, err)
			}
		}
		return nil
	})
}

func keepKnownClients(clients models.StringArray, valid map[string]struct{}) (models.StringArray, bool) {
	remaining := make(models.StringArray, 0, len(clients))
	changed := false
	for _, client := range clients {
		if _, ok := valid[client]; !ok {
			changed = true
			continue
		}
		remaining = append(remaining, client)
	}
	return remaining, changed
}
