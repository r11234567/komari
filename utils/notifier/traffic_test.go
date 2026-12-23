package notifier

import (
	"testing"
	"time"

	"github.com/komari-monitor/komari/database/models"
	cache "github.com/patrickmn/go-cache"
	"github.com/stretchr/testify/assert"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func intPointer(value int) *int {
	return &value
}

func TestCurrentTrafficUsageIncludesCurrentCycleResetAllowance(t *testing.T) {
	const gib = int64(1024 * 1024 * 1024)
	client := models.Client{
		TrafficLimit:          100 * gib,
		TrafficLimitType:      "sum",
		TrafficResetDay:       intPointer(26),
		TrafficResetAllowance: 50 * gib,
		TrafficResetCycle:     "2026-07-26",
	}

	usage := currentTrafficUsage(
		client,
		70*gib,
		50*gib,
		time.Date(2026, time.August, 1, 0, 0, 0, 0, time.UTC),
	)

	assert.Equal(t, int64(120*gib), usage.Used)
	assert.Equal(t, int64(150*gib), usage.Limit)
	assert.Equal(t, "sum", usage.Type)
	assert.Equal(t, 80.0, float64(usage.Used)/float64(usage.Limit)*100)
}

func TestCurrentTrafficUsageDropsExpiredResetAllowance(t *testing.T) {
	client := models.Client{
		TrafficLimit:          100,
		TrafficLimitType:      "max",
		TrafficResetDay:       intPointer(26),
		TrafficResetAllowance: 50,
		TrafficResetCycle:     "2026-07-26",
	}

	usage := currentTrafficUsage(
		client,
		40,
		60,
		time.Date(2026, time.August, 26, 0, 0, 0, 0, time.UTC),
	)

	assert.Equal(t, int64(60), usage.Used)
	assert.Equal(t, int64(100), usage.Limit)
	assert.Equal(t, "max", usage.Type)
}

func TestCurrentTrafficUsageUsesConfiguredCountingMethod(t *testing.T) {
	tests := []struct {
		name     string
		typeName string
		want     int64
	}{
		{name: "sum", typeName: "sum", want: 100},
		{name: "maximum", typeName: "max", want: 70},
		{name: "minimum", typeName: "min", want: 30},
		{name: "upload", typeName: "up", want: 30},
		{name: "download", typeName: "down", want: 70},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			usage := currentTrafficUsage(
				models.Client{TrafficLimit: 200, TrafficLimitType: tt.typeName},
				30,
				70,
				time.Date(2026, time.August, 1, 0, 0, 0, 0, time.UTC),
			)
			assert.Equal(t, tt.want, usage.Used)
			assert.Equal(t, int64(200), usage.Limit)
			assert.Equal(t, tt.typeName, usage.Type)
		})
	}
}

func TestCurrentTrafficUsageSkipsInactiveQuota(t *testing.T) {
	now := time.Date(2026, time.August, 1, 0, 0, 0, 0, time.UTC)
	for _, client := range []models.Client{
		{TrafficLimit: 100, TrafficLimitType: "legacy"},
		{TrafficLimit: 100},
		{TrafficLimitType: "max", TrafficResetAllowance: 50, TrafficResetDay: intPointer(26), TrafficResetCycle: "2026-07-26"},
	} {
		assert.Empty(t, currentTrafficUsage(client, 50, 60, now))
	}
}

func TestTrafficAlertRestart(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	sqlDB.SetMaxOpenConns(1)
	t.Cleanup(func() {
		_ = sqlDB.Close()
		trafficCache.Flush()
	})
	if err := db.AutoMigrate(&models.Client{}); err != nil {
		t.Fatal(err)
	}
	const uuid = "restart-node"
	c := models.Client{UUID: uuid, Token: "test"}
	if err := db.Create(&c).Error; err != nil {
		t.Fatal(err)
	}
	step80 := trafficReminderState{Step: 80, Limit: 100, Type: "sum"}
	step85 := trafficReminderState{Step: 85, Limit: 100, Type: "sum"}
	step90 := trafficReminderState{Step: 90, Limit: 100, Type: "sum"}

	if !advanceTrafficAlert(uuid, "agent", step85, time.Hour) || advanceTrafficAlert(uuid, "agent", step85, time.Hour) {
		t.Fatal("expected a single in-flight notification")
	}
	finishTrafficAlert(db, uuid, "agent", step85, time.Hour, false)
	if !advanceTrafficAlert(uuid, "agent", step85, time.Hour) {
		t.Fatal("failed notification should be retried")
	}
	finishTrafficAlert(db, uuid, "agent", step85, time.Hour, true)
	now := time.Now()
	if err := restoreTrafficAlerts(db, now); err != nil {
		t.Fatal(err)
	}
	if advanceTrafficAlert(uuid, "agent", step85, time.Hour) {
		t.Fatal("duplicate alert after restart")
	}
	if advanceTrafficAlert(uuid, "agent", step80, time.Hour) || advanceTrafficAlert(uuid, "agent", step85, time.Hour) {
		t.Fatal("step rollback with same limit and type must not re-alert")
	}
	if !advanceTrafficAlert(uuid, "agent", step90, time.Hour) {
		t.Fatal("higher threshold suppressed")
	}
	if advanceTrafficAlert(uuid, "agent", trafficReminderState{}, time.Hour) || !advanceTrafficAlert(uuid, "agent", step90, time.Hour) {
		t.Fatal("reset must rearm alerts")
	}
	if !advanceTrafficAlert(uuid, "new-cycle", step90, time.Hour) {
		t.Fatal("new cycle must rearm alerts")
	}
	if err := restoreTrafficAlerts(db, now.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if !advanceTrafficAlert(uuid, "agent", step85, time.Hour) {
		t.Fatal("expired marker retained")
	}
	if err := saveTrafficAlert(db, uuid, "manual", step90, cache.NoExpiration); err != nil {
		t.Fatal(err)
	}
	if err := restoreTrafficAlerts(db, now.Add(100*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if advanceTrafficAlert(uuid, "manual", step90, cache.NoExpiration) {
		t.Fatal("manual cycle expired")
	}
	if err := saveTrafficAlert(db, uuid, "", trafficReminderState{}, 0); err != nil {
		t.Fatal(err)
	}
	if err := restoreTrafficAlerts(db, now); err != nil {
		t.Fatal(err)
	}
	if trafficCache.ItemCount() != 0 {
		t.Fatal("reset persisted across restart")
	}
	trafficCache.Set(trafficAlertCacheKey(uuid, "agent"), step85, time.Hour)
	ResetTrafficAlertState(uuid)
	if trafficCache.ItemCount() != 0 {
		t.Fatal("ResetTrafficAlertState left cached entry")
	}
}

func TestTrafficUnitDetectionAndBaseUnitFormatting(t *testing.T) {
	assert.False(t, isBinaryTrafficLimit(0))
	assert.False(t, isBinaryTrafficLimit(550_000_000_000))
	assert.False(t, isBinaryTrafficLimit(1_000_000_000_000))
	assert.False(t, isBinaryTrafficLimit(1_024_000_000_000))
	assert.True(t, isBinaryTrafficLimit(590_558_003_200))
	assert.True(t, isBinaryTrafficLimit(1_099_511_627_776))
	assert.True(t, isBinaryTrafficLimit(536_870_912))
	assert.True(t, isBinaryTrafficLimit(1_288_490_189))
	assert.False(t, isBinaryTrafficLimit(123_456_789_123))

	assert.Equal(t, "1000.00 GB", formatTrafficBaseUnit(1_000_000_000_000, false))
	assert.Equal(t, "1024.00 GiB", formatTrafficBaseUnit(1_099_511_627_776, true))
	assert.Equal(t, "550.00 GB", formatTrafficBaseUnit(550_000_000_000, false))
	assert.Equal(t, "550.00 GiB", formatTrafficBaseUnit(590_558_003_200, true))
}
