package clients

import (
	"math"
	"testing"
	"time"

	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/database/trafficledger"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func trafficDay(day int) *int { return &day }

type legacyTrafficClient struct {
	UUID             string `gorm:"type:varchar(36);primaryKey"`
	Token            string `gorm:"type:varchar(64);not null"`
	Name             string
	Region           string
	TrafficLimit     int64
	TrafficLimitType string `gorm:"type:varchar(10);default:'max'"`
	TrafficResetDay  *int
}

func (legacyTrafficClient) TableName() string { return "clients" }

func TestCurrentTrafficCycleUsesMostRecentBeijingResetDay(t *testing.T) {
	assert.Equal(t, "2026-07-26", currentTrafficCycle(trafficDay(26), time.Date(2026, 8, 1, 2, 0, 0, 0, time.UTC)))
	assert.Equal(t, "2026-08-01", currentTrafficCycle(trafficDay(1), time.Date(2026, 8, 1, 2, 0, 0, 0, time.UTC)))
	assert.Equal(t, "2026-02-28", currentTrafficCycle(trafficDay(31), time.Date(2026, 3, 1, 2, 0, 0, 0, time.UTC)))
	assert.Empty(t, currentTrafficCycle(trafficDay(0), time.Now()))
}

func TestApplyClientDisplayFieldsAddsCurrentCycleResetTraffic(t *testing.T) {
	client := models.Client{
		Region: "🇺🇸", RegionOverride: "🇸🇬",
		TrafficLimit: 100, TrafficLimitType: "max", TrafficResetDay: trafficDay(26),
		TrafficResetAllowance: 50, TrafficResetCycle: "2026-07-26",
	}
	changed := applyClientDisplayFields(&client, time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC))
	assert.False(t, changed)
	assert.Equal(t, "🇸🇬", client.Region)
	assert.Equal(t, int64(150), client.EffectiveTrafficLimit)
	assert.Equal(t, "max", client.EffectiveTrafficType)
}

func TestApplyClientDisplayFieldsExpiresPreviousCycleResetTraffic(t *testing.T) {
	client := models.Client{
		TrafficLimit: 100, TrafficLimitType: "max", TrafficResetDay: trafficDay(1),
		TrafficResetAllowance: 50, TrafficResetCycle: "2026-07-01",
	}
	changed := applyClientDisplayFields(&client, time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC))
	assert.True(t, changed)
	assert.Zero(t, client.TrafficResetAllowance)
	assert.Empty(t, client.TrafficResetCycle)
	assert.Equal(t, int64(100), client.EffectiveTrafficLimit)
	assert.Equal(t, "max", client.EffectiveTrafficType)
}

func TestSaveClientNormalizesRegionAndBindsResetTrafficToCycle(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:traffic-allowance-save?mode=memory&cache=shared"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&models.Client{}))
	day := 26
	require.NoError(t, db.Create(&models.Client{UUID: "node-a", Token: "token-a", TrafficLimit: 100, TrafficResetDay: &day}).Error)

	require.NoError(t, saveClient(db, map[string]interface{}{
		"uuid": "node-a", "region_override": "sg", "traffic_reset_allowance": float64(50),
	}))
	var client models.Client
	require.NoError(t, db.First(&client, "uuid = ?", "node-a").Error)
	assert.Equal(t, "🇸🇬", client.RegionOverride)
	assert.Equal(t, int64(50), client.TrafficResetAllowance)
	assert.NotEmpty(t, client.TrafficResetCycle)
}

func TestSaveClientRebindsAllowanceWhenResetDayChanges(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:traffic-allowance-rebind?mode=memory&cache=shared"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&models.Client{}))
	oldDay := 26
	require.NoError(t, db.Create(&models.Client{
		UUID: "node-a", Token: "token-a", TrafficLimit: 100,
		TrafficResetDay: &oldDay, TrafficResetAllowance: 50, TrafficResetCycle: "2026-07-26",
	}).Error)

	require.NoError(t, saveClient(db, map[string]interface{}{
		"uuid": "node-a", "traffic_reset_day": float64(1),
	}))
	var client models.Client
	require.NoError(t, db.First(&client, "uuid = ?", "node-a").Error)
	assert.Equal(t, int64(50), client.TrafficResetAllowance)
	assert.Equal(t, currentTrafficCycle(trafficDay(1), time.Now().UTC()), client.TrafficResetCycle)
}

func TestSaveClientClearsAllowanceWhenResetDayIsDisabled(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:traffic-allowance-disable?mode=memory&cache=shared"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&models.Client{}))
	day := 26
	require.NoError(t, db.Create(&models.Client{
		UUID: "node-a", Token: "token-a", TrafficLimit: 100,
		TrafficResetDay: &day, TrafficResetAllowance: 50, TrafficResetCycle: "2026-07-26",
	}).Error)

	require.NoError(t, saveClient(db, map[string]interface{}{
		"uuid": "node-a", "traffic_reset_day": float64(0),
	}))
	var client models.Client
	require.NoError(t, db.First(&client, "uuid = ?", "node-a").Error)
	assert.Zero(t, client.TrafficResetAllowance)
	assert.Empty(t, client.TrafficResetCycle)
}

func TestToInt64RejectsFloatOutsideInt64Range(t *testing.T) {
	_, ok := toInt64(math.Exp2(63))
	assert.False(t, ok)
	_, ok = toInt64(math.Inf(1))
	assert.False(t, ok)
}

func TestLegacyClientTableMigratesResetAllowanceAndRegionOverride(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:traffic-allowance-legacy?mode=memory&cache=shared"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&legacyTrafficClient{}))
	day := 15
	require.NoError(t, db.Create(&legacyTrafficClient{
		UUID: "legacy-node", Token: "legacy-token", Name: "Legacy", Region: "US",
		TrafficLimit: 1024, TrafficLimitType: "max", TrafficResetDay: &day,
	}).Error)
	require.NoError(t, db.Create(&legacyTrafficClient{UUID: "no-quota", Token: "no-quota-token"}).Error)

	require.NoError(t, db.AutoMigrate(&models.Client{}))
	var migrated models.Client
	require.NoError(t, db.First(&migrated, "uuid = ?", "legacy-node").Error)
	assert.Equal(t, "Legacy", migrated.Name)
	assert.Equal(t, int64(1024), migrated.TrafficLimit)
	assert.Equal(t, "max", trafficledger.TrafficCountingRule(migrated))
	assert.Empty(t, migrated.RegionOverride)
	assert.Zero(t, migrated.TrafficResetAllowance)
	assert.Empty(t, migrated.TrafficResetCycle)

	var unlimited models.Client
	require.NoError(t, db.First(&unlimited, "uuid = ?", "no-quota").Error)
	assert.Equal(t, "max", unlimited.TrafficLimitType)
	assert.Empty(t, trafficledger.TrafficCountingRule(unlimited))

	require.NoError(t, db.Exec("INSERT INTO clients (uuid, token) VALUES (?, ?)", "new-node", "new-token").Error)
	var fresh models.Client
	require.NoError(t, db.First(&fresh, "uuid = ?", "new-node").Error)
	assert.Empty(t, fresh.TrafficLimitType)
}

func TestEffectiveTrafficLimitRefreshesExpiredPolicyWindow(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:traffic-allowance-expired-policy?mode=memory&cache=shared"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(&models.Client{}, &models.TrafficPolicyVersion{}))

	oldStart := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	oldEnd := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	oldDay := 1
	newDay := 15
	client := models.Client{
		UUID:                 "managed-node",
		Token:                "tok",
		TrafficLimit:         1000,
		TrafficLimitType:     "max",
		TrafficResetDay:      &oldDay,
		TrafficResetTime:     "00:00:00",
		TrafficResetTimezone: "UTC",
		TrafficPolicyManaged: true,
		TrafficPolicyStart:   &oldStart,
		TrafficPolicyEnd:     &oldEnd,
		// Allowance belongs to old cycle (2026-01-01); should NOT apply to refreshed cycle.
		TrafficResetAllowance: 500,
		TrafficResetCycle:     "2026-01-01",
	}
	require.NoError(t, db.Create(&client).Error)
	require.NoError(t, db.Create(&models.TrafficPolicyVersion{
		Client:    client.UUID,
		Effective: oldEnd.UnixNano(),
		Day:       newDay,
		Clock:     "00:00:00",
		Timezone:  "UTC",
	}).Error)

	// now is past oldEnd, so stale client.TrafficPolicyStart/End must trigger refresh.
	now := time.Date(2026, 2, 20, 12, 0, 0, 0, time.UTC)
	limit, kind := effectiveTrafficLimitWithDB(db, client, now)
	assert.Equal(t, int64(1000), limit)
	assert.Equal(t, "max", kind)

	// Verify with allowance matching the NEW cycle (UTC midnight RFC3339 key) that refresh picked up newDay=15.
	client.TrafficResetAllowance = 250
	client.TrafficResetCycle = "2026-02-15T00:00:00Z"
	limit, kind = effectiveTrafficLimitWithDB(db, client, now)
	assert.Equal(t, int64(1250), limit)
	assert.Equal(t, "max", kind)
}
