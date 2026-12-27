package clients

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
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

func newFI01ClientTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	dsn := fmt.Sprintf("file:fi01-client-%d?mode=memory&cache=shared", time.Now().UnixNano())
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&models.Client{}, &models.BillingPriceVersion{}))
	return db
}

func TestSaveClientEnforcesEditableAllowlist(t *testing.T) {
	db := newFI01ClientTestDB(t)
	createdAt := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	require.NoError(t, db.Create(&models.Client{
		UUID:                   "node-fi01",
		Token:                  "ORIGINAL_TOKEN",
		Name:                   "Original",
		TrafficPolicyManaged:   true,
		ConfigBaselineEligible: true,
		RemoteControlProtected: true,
		TrafficResetCycle:      "2026-12",
		CreatedAt:              createdAt,
	}).Error)

	// Only disallowed fields must be rejected with ErrInvalidClientUpdate.
	err := saveClient(db, map[string]any{
		"uuid":                     "node-fi01",
		"token":                    "OVERWRITTEN_TOKEN",
		"traffic_policy_managed":   false,
		"config_baseline_eligible": false,
		"remote_control_protected": false,
		"traffic_reset_cycle":      "2099-01",
		"created_at":               time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC),
	})
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrInvalidClientUpdate), "got %v", err)

	// Mixed payload updates allowed fields while silently dropping disallowed fields.
	require.NoError(t, saveClient(db, map[string]any{
		"uuid":                     "node-fi01",
		"name":                     "Renamed",
		"token":                    "OVERWRITTEN_TOKEN",
		"traffic_policy_managed":   false,
		"config_baseline_eligible": false,
		"remote_control_protected": false,
		"traffic_reset_cycle":      "2099-01",
		"price":                    float64(0),
		"billing_cycle":            float64(0),
	}))

	var got models.Client
	require.NoError(t, db.First(&got, "uuid = ?", "node-fi01").Error)
	assert.Equal(t, "Renamed", got.Name)
	assert.Equal(t, "ORIGINAL_TOKEN", got.Token)
	assert.True(t, got.TrafficPolicyManaged)
	assert.True(t, got.ConfigBaselineEligible)
	assert.True(t, got.RemoteControlProtected)
	assert.Equal(t, "2026-12", got.TrafficResetCycle)
	assert.Equal(t, createdAt, got.CreatedAt.UTC())
	assert.Equal(t, float64(0), got.Price)
	assert.Equal(t, 0, got.BillingCycle)
}

func TestSaveClientValidatesPriceAndBillingCycleBounds(t *testing.T) {
	db := newFI01ClientTestDB(t)
	require.NoError(t, db.Create(&models.Client{
		UUID:         "node-price",
		Token:        "TOK",
		Name:         "PriceNode",
		Price:        12.5,
		BillingCycle: 30,
		Currency:     "USD",
	}).Error)

	for _, bad := range []map[string]any{
		{"uuid": "node-price", "price": -99.5},
		{"uuid": "node-price", "price": -0.01},
		{"uuid": "node-price", "price": math.NaN()},
		{"uuid": "node-price", "price": math.Inf(1)},
		{"uuid": "node-price", "price": "10"},
		{"uuid": "node-price", "billing_cycle": -5},
		{"uuid": "node-price", "billing_cycle": -2},
		{"uuid": "node-price", "billing_cycle": 30.5},
		{"uuid": "node-price", "billing_cycle": json.Number("30.5")},
		{"uuid": "node-price", "billing_cycle": "30"},
	} {
		err := saveClient(db, bad)
		require.Error(t, err, "payload %v must fail", bad)
		assert.True(t, errors.Is(err, ErrInvalidClientUpdate), "payload %v got %v", bad, err)
	}

	var got models.Client
	require.NoError(t, db.First(&got, "uuid = ?", "node-price").Error)
	assert.Equal(t, 12.5, got.Price)
	assert.Equal(t, 30, got.BillingCycle)

	var pvCount int64
	require.NoError(t, db.Model(&models.BillingPriceVersion{}).Count(&pvCount).Error)
	assert.Zero(t, pvCount)

	// Valid sentinels: -1 and 0 must succeed.
	require.NoError(t, saveClient(db, map[string]any{"uuid": "node-price", "price": -1, "billing_cycle": -1}))
	require.NoError(t, db.First(&got, "uuid = ?", "node-price").Error)
	assert.Equal(t, float64(-1), got.Price)
	assert.Equal(t, -1, got.BillingCycle)

	// Renewal-only _match_expired_at must be ignored on normal client edits.
	future := time.Now().UTC().Add(24 * time.Hour).Truncate(time.Second)
	require.NoError(t, saveClientWithSource(db, map[string]any{
		"uuid":              "node-price",
		"expired_at":        future,
		"_match_expired_at": time.Date(1999, 1, 1, 0, 0, 0, 0, time.UTC),
	}, billing.PriceSourceClientEdit))
}
