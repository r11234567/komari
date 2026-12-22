package migrations

import (
	"fmt"
	"math"

	"github.com/komari-monitor/komari/database/models"
	appconfig "github.com/komari-monitor/komari/pkg/config"
	logger "github.com/komari-monitor/komari/utils/log"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	trafficQuotaBinaryMigratedKey = "traffic_quota_binary_migrated_v1"
	decimalGBBytes                = int64(1_000_000_000)
	binaryGiBBytes                = int64(1 << 30)
)

// MigrateDecimalTrafficQuotasToBinary converts legacy exact decimal GB quotas
// (N * 1,000,000,000) in clients.traffic_limit and traffic_reset_allowance to
// binary GiB (N * 1,073,741,824) exactly once so existing configured quotas
// match VPS panels after unifying billing displays to binary units.
func MigrateDecimalTrafficQuotasToBinary(db *gorm.DB) error {
	if db == nil {
		return fmt.Errorf("migration database is nil")
	}
	var marker appconfig.ConfigItem
	if err := db.Where("key = ?", trafficQuotaBinaryMigratedKey).First(&marker).Error; err == nil && marker.Value == "true" {
		return nil
	}

	var updated int
	err := db.Transaction(func(tx *gorm.DB) error {
		var rows []models.Client
		if err := tx.Select("uuid", "traffic_limit", "traffic_reset_allowance").
			Where("traffic_limit > 0 OR traffic_reset_allowance > 0").
			Find(&rows).Error; err != nil {
			return err
		}
		for _, row := range rows {
			changes := make(map[string]any, 2)
			if next, ok := convertExactDecimalGBToBinaryGiB(row.TrafficLimit); ok {
				changes["traffic_limit"] = next
			}
			if next, ok := convertExactDecimalGBToBinaryGiB(row.TrafficResetAllowance); ok {
				changes["traffic_reset_allowance"] = next
			}
			if len(changes) == 0 {
				continue
			}
			if err := tx.Model(&models.Client{}).Where("uuid = ?", row.UUID).Updates(changes).Error; err != nil {
				return err
			}
			updated++
		}
		item := appconfig.ConfigItem{
			Key:   trafficQuotaBinaryMigratedKey,
			Value: "true",
		}
		return tx.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "key"}},
			DoUpdates: clause.AssignmentColumns([]string{"value"}),
		}).Create(&item).Error
	})
	if err != nil {
		return fmt.Errorf("migrate decimal traffic quotas to binary GiB: %w", err)
	}
	appconfig.InvalidateCache()
	if updated > 0 {
		logger.Infof("migrations", "migrated %d client traffic quotas from decimal GB to binary GiB", updated)
	}
	return nil
}

func convertExactDecimalGBToBinaryGiB(bytes int64) (int64, bool) {
	if bytes <= 0 || bytes%decimalGBBytes != 0 || bytes%binaryGiBBytes == 0 {
		return bytes, false
	}
	count := bytes / decimalGBBytes
	if count > math.MaxInt64/binaryGiBBytes {
		return bytes, false
	}
	return count * binaryGiBBytes, true
}
