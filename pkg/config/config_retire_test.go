package config

import (
	"path/filepath"
	"testing"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func TestSetDbRetiresLegacyAdminKeyAndExcludesFromReadsAndWrites(t *testing.T) {
	prevDB := db
	t.Cleanup(func() { db = prevDB })

	dbPath := filepath.Join(t.TempDir(), "config-retire.db")
	gdb, err := gorm.Open(sqlite.Open(dbPath), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := gdb.DB()
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()

	if err := gdb.AutoMigrate(&ConfigItem{}); err != nil {
		t.Fatal(err)
	}
	if err := gdb.Create(&ConfigItem{Key: RetiredAdminKey, Value: `"legacy-secret-value-123456"`}).Error; err != nil {
		t.Fatal(err)
	}
	if err := gdb.Create(&ConfigItem{Key: SitenameKey, Value: `"Komari"`}).Error; err != nil {
		t.Fatal(err)
	}

	SetDb(gdb)

	var count int64
	if err := gdb.Model(&ConfigItem{}).Where("key = ?", RetiredAdminKey).Count(&count).Error; err != nil || count != 0 {
		t.Fatalf("SetDb did not delete retired api_key row: count=%d err=%v", count, err)
	}

	if err := Set(RetiredAdminKey, "attempted-write"); err == nil {
		t.Fatal("Set allowed writing retired api_key")
	}
	if err := SetMany(map[string]any{RetiredAdminKey: "attempted-write"}); err == nil {
		t.Fatal("SetMany allowed writing retired api_key")
	}

	many, err := GetMany(map[string]any{RetiredAdminKey: "fallback-default", SitenameKey: "Default"})
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := many[RetiredAdminKey]; exists {
		t.Fatalf("GetMany returned retired api_key: %+v", many)
	}
	if err := gdb.Model(&ConfigItem{}).Where("key = ?", RetiredAdminKey).Count(&count).Error; err != nil || count != 0 {
		t.Fatalf("GetMany inserted default retired api_key row: count=%d err=%v", count, err)
	}

	all, err := GetAll()
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := all[RetiredAdminKey]; exists {
		t.Fatalf("GetAll exposed retired api_key: %+v", all)
	}
}

func TestRetiredCompatibilitySettingsCannotReappear(t *testing.T) {
	prevDB := db
	t.Cleanup(func() { db = prevDB })
	gdb, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "compat.db")), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	sqlDB, err := gdb.DB()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	SetDb(gdb)
	if _, err := GetManyAs[Settings](); err != nil {
		t.Fatal(err)
	}
	keys := []string{"auto_discovery_key", "nezha_compat_enabled", "nezha_compat_listen"}
	for _, key := range keys {
		if err := Set(key, "retired"); err == nil {
			t.Fatalf("Set accepted %s", key)
		}
		if err := SetMany(map[string]any{key: "retired", SitenameKey: "must not write"}); err == nil {
			t.Fatalf("SetMany accepted %s", key)
		}
		if _, err := GetAs[string](key, "retired"); err == nil {
			t.Fatalf("GetAs default accepted %s", key)
		}
		items, err := GetMany(map[string]any{key: "retired"})
		if err != nil || len(items) != 0 {
			t.Fatalf("GetMany returned %s: %v, %v", key, items, err)
		}
	}
	cfg, err := GetAll()
	if err != nil || cfg[SitenameKey] != "Komari Monitor" {
		t.Fatalf("ordinary setting changed: %v, %v", cfg[SitenameKey], err)
	}
	var count int64
	if err := gdb.Model(&ConfigItem{}).Where("key IN ?", keys).Count(&count).Error; err != nil || count != 0 {
		t.Fatalf("retired settings reappeared: count=%d err=%v", count, err)
	}
}
