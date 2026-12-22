package migrations

import (
	"testing"

	"github.com/komari-monitor/komari/database/models"
	appconfig "github.com/komari-monitor/komari/pkg/config"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestMigrateDecimalTrafficQuotasToBinary(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&models.Client{}, &appconfig.ConfigItem{}); err != nil {
		t.Fatal(err)
	}

	const gib = int64(1 << 30)
	seeds := []models.Client{
		{UUID: "node-sjc", Token: "t1", TrafficLimit: 855_000_000_000, TrafficResetAllowance: 100_000_000_000},
		{UUID: "node-fra", Token: "t2", TrafficLimit: 400_000_000_000},
		{UUID: "node-bin", Token: "t3", TrafficLimit: 550 * gib},
		{UUID: "node-raw", Token: "t4", TrafficLimit: 123_456_789},
		{UUID: "node-zero", Token: "t5", TrafficLimit: 0},
	}
	if err := db.Create(&seeds).Error; err != nil {
		t.Fatal(err)
	}

	if err := MigrateDecimalTrafficQuotasToBinary(db); err != nil {
		t.Fatal(err)
	}

	check := func(uuid string, wantLimit, wantAllow int64) {
		t.Helper()
		var got models.Client
		if err := db.Where("uuid = ?", uuid).First(&got).Error; err != nil {
			t.Fatal(err)
		}
		if got.TrafficLimit != wantLimit || got.TrafficResetAllowance != wantAllow {
			t.Fatalf("%s: limit=%d allow=%d, want limit=%d allow=%d",
				uuid, got.TrafficLimit, got.TrafficResetAllowance, wantLimit, wantAllow)
		}
	}
	check("node-sjc", 855*gib, 100*gib)
	check("node-fra", 400*gib, 0)
	check("node-bin", 550*gib, 0)
	check("node-raw", 123_456_789, 0)
	check("node-zero", 0, 0)

	// Second run must be a no-op even if a decimal-looking row is inserted later.
	if err := db.Create(&models.Client{UUID: "node-later", Token: "t6", TrafficLimit: 500_000_000_000}).Error; err != nil {
		t.Fatal(err)
	}
	if err := MigrateDecimalTrafficQuotasToBinary(db); err != nil {
		t.Fatal(err)
	}
	check("node-later", 500_000_000_000, 0)
}
