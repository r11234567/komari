package notification

import (
	"strings"

	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/utils/notifier"
	"gorm.io/gorm"
)

func normalizeLoadNotificationClients(clients models.StringArray) models.StringArray {
	if clients == nil {
		return models.StringArray{}
	}
	return clients
}

func AddLoadNotification(clients []string, name string, metric string, threshold float32, ratio float32, interval int) (uint, error) {
	cleanClients, err := normalizeNotificationUUIDs(clients)
	if err != nil {
		return 0, err
	}
	db := dbcore.GetDBInstance()
	if err := EnsureClientsExist(db, cleanClients); err != nil {
		return 0, err
	}
	notification := models.LoadNotification{
		Clients:   models.StringArray(cleanClients),
		Name:      name,
		Metric:    strings.TrimSpace(metric),
		Threshold: threshold,
		Ratio:     ratio,
		Interval:  interval,
	}
	// GORM substitutes gorm:"default:80.00" on struct Create when Threshold == 0;
	// force the explicit zero value inside the same transaction so all DB drivers store 0.
	if err := db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(&notification).Error; err != nil {
			return err
		}
		if threshold == 0 {
			if err := tx.Model(&notification).Update("threshold", float32(0)).Error; err != nil {
				return err
			}
			notification.Threshold = 0
		}
		return nil
	}); err != nil {
		return 0, err
	}

	return notification.Id, ReloadLoadNotificationSchedule()
}
func DeleteLoadNotification(id []uint) error {
	db := dbcore.GetDBInstance()
	result := db.Where("id IN ?", id).Delete(&models.LoadNotification{})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected == 0 {
		return gorm.ErrRecordNotFound
	}
	return ReloadLoadNotificationSchedule()
}

func EditLoadNotification(notifications []*models.LoadNotification) error {
	if err := editLoadNotifications(dbcore.GetDBInstance(), notifications); err != nil {
		return err
	}
	return ReloadLoadNotificationSchedule()
}

func editLoadNotifications(db *gorm.DB, notifications []*models.LoadNotification) error {
	return db.Transaction(func(tx *gorm.DB) error {
		for _, notification := range notifications {
			if notification == nil || notification.Id == 0 {
				return gorm.ErrRecordNotFound
			}
			cleanClients, err := normalizeNotificationUUIDs(notification.Clients)
			if err != nil {
				return err
			}
			if err := EnsureClientsExist(tx, cleanClients); err != nil {
				return err
			}
			var existing models.LoadNotification
			if err := tx.Take(&existing, notification.Id).Error; err != nil {
				return err
			}
			// Explicit map update preserves intentional zero values (name="", threshold=0).
			updates := map[string]any{
				"name":      notification.Name,
				"clients":   models.StringArray(cleanClients),
				"metric":    strings.TrimSpace(notification.Metric),
				"threshold": notification.Threshold,
				"ratio":     notification.Ratio,
				"interval":  notification.Interval,
			}
			if err := tx.Model(&existing).Updates(updates).Error; err != nil {
				return err
			}
		}
		return nil
	})
}

func GetAllLoadNotifications() ([]models.LoadNotification, error) {
	db := dbcore.GetDBInstance()
	var notifications []models.LoadNotification
	if err := db.Find(&notifications).Error; err != nil {
		return nil, err
	}
	return notifications, nil
}

func SaveLoadNotification(record models.LoadNotification) error {
	db := dbcore.GetDBInstance()
	return db.Create(&record).Error
}

func ReloadLoadNotificationSchedule() error {
	db := dbcore.GetDBInstance()
	var loadNotifications []models.LoadNotification
	if err := db.Find(&loadNotifications).Error; err != nil {
		return err
	}
	return notifier.ReloadLoadNotificationSchedule(loadNotifications)
}
