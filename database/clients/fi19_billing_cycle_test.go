package clients

import (
	"fmt"
	"testing"
	"time"

	"github.com/komari-monitor/komari/database/billing"
	"github.com/komari-monitor/komari/database/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func TestFI19SaveClientBillingCycleUpperBound(t *testing.T) {
	dsn := fmt.Sprintf("file:fi19-client-%d?mode=memory&cache=shared", time.Now().UnixNano())
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&models.Client{}, &models.BillingPriceVersion{}, &models.BillingFXSnapshot{}, &models.BillingEntry{}))
	sqlDB, err := db.DB()
	require.NoError(t, err)
	t.Cleanup(func() { _ = sqlDB.Close() })

	require.NoError(t, db.Create(&models.Client{UUID: "fi19-node", Token: "tok", Name: "N", Price: 10, BillingCycle: 30, Currency: "USD"}).Error)

	for _, bad := range []any{billing.MaxBillingCycleDays + 1, 106752, 200000} {
		err := saveClient(db, map[string]any{"uuid": "fi19-node", "billing_cycle": bad})
		require.ErrorIs(t, err, ErrInvalidClientUpdate, "cycle=%v must be rejected", bad)
	}

	require.NoError(t, saveClient(db, map[string]any{"uuid": "fi19-node", "billing_cycle": billing.MaxBillingCycleDays}))
	var stored models.Client
	require.NoError(t, db.First(&stored, "uuid = ?", "fi19-node").Error)
	assert.Equal(t, billing.MaxBillingCycleDays, stored.BillingCycle)

	require.NoError(t, saveClient(db, map[string]any{"uuid": "fi19-node", "billing_cycle": -1}))
	require.NoError(t, db.First(&stored, "uuid = ?", "fi19-node").Error)
	assert.Equal(t, -1, stored.BillingCycle)
}
