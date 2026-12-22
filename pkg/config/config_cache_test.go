package config

import (
	"errors"
	"fmt"
	"sync"
	"testing"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func openTestConfigDB(t *testing.T) *gorm.DB {
	t.Helper()
	gdb, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	SetDb(gdb)
	return gdb
}

func TestConfigWriteThroughCache(t *testing.T) {
	gdb := openTestConfigDB(t)

	if _, err := GetAs[string]("missing"); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("missing key err = %v, want ErrRecordNotFound", err)
	}

	if err := Set("sitename", "Komari"); err != nil {
		t.Fatal(err)
	}
	gen := CacheGeneration()
	got, err := GetAs[string]("sitename")
	if err != nil || got != "Komari" {
		t.Fatalf("GetAs(sitename) = %q, %v", got, err)
	}
	if CacheGeneration() != gen {
		t.Fatal("cached read mutated generation")
	}

	// Raw SQL write stays invisible until InvalidateCache.
	if err := gdb.Exec(`UPDATE configs SET value = ? WHERE key = ?`, `"Updated"`, "sitename").Error; err != nil {
		t.Fatal(err)
	}
	if got, _ := GetAs[string]("sitename"); got != "Komari" {
		t.Fatalf("expected cached value Komari, got %q", got)
	}
	InvalidateCache()
	if got, _ := GetAs[string]("sitename"); got != "Updated" {
		t.Fatalf("expected reloaded value Updated, got %q", got)
	}

	// Direct GORM model update invalidates the cache via ConfigItem hooks.
	if err := gdb.Model(&ConfigItem{}).Where("key = ?", "sitename").Update("value", `"HookUpdated"`).Error; err != nil {
		t.Fatal(err)
	}
	if got, _ := GetAs[string]("sitename"); got != "HookUpdated" {
		t.Fatalf("expected hook-invalidated value HookUpdated, got %q", got)
	}

	if err := SetMany(map[string]any{"k1": "v1", "k2": 42}); err != nil {
		t.Fatal(err)
	}
	many, err := GetMany(map[string]any{"k1": nil, "k2": nil, "k3": "default-v3"})
	if err != nil {
		t.Fatal(err)
	}
	if many["k1"] != "v1" || many["k2"] != float64(42) || many["k3"] != "default-v3" {
		t.Fatalf("unexpected GetMany result: %#v", many)
	}
	if got, err := GetAs[string]("k3"); err != nil || got != "default-v3" {
		t.Fatalf("default k3 not cached: %q, %v", got, err)
	}

	if err := Delete("k1"); err != nil {
		t.Fatal(err)
	}
	if _, err := GetAs[string]("k1"); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("deleted key err = %v, want ErrRecordNotFound", err)
	}

	// Switching databases resets the cache cleanly.
	openTestConfigDB(t)
	if _, err := GetAs[string]("sitename"); !errors.Is(err, gorm.ErrRecordNotFound) {
		t.Fatalf("fresh DB leaked cached key: %v", err)
	}
}

func TestConfigWriteThroughConcurrentSetConsistency(t *testing.T) {
	gdb := openTestConfigDB(t)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				if err := Set("concurrent_key", fmt.Sprintf("w%d-%d", worker, j)); err != nil {
					t.Errorf("Set failed: %v", err)
					return
				}
			}
		}(i)
	}
	wg.Wait()

	cachedVal, err := GetAs[string]("concurrent_key")
	if err != nil {
		t.Fatalf("GetAs failed: %v", err)
	}
	var item ConfigItem
	if err := gdb.First(&item, "key = ?", "concurrent_key").Error; err != nil {
		t.Fatalf("DB lookup failed: %v", err)
	}
	want := fmt.Sprintf("%q", cachedVal)
	if item.Value != want {
		t.Fatalf("cache/DB diverged: cache=%s db=%s", want, item.Value)
	}
}
