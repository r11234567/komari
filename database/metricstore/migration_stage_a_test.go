package metricstore

import (
	"path/filepath"
	"testing"

	"github.com/komari-monitor/komari/internal/datadir"
)

func TestSameMetricTargetSQLiteCanonicalization(t *testing.T) {
	dir := t.TempDir()
	datadir.SetDataDirForTest(dir)

	rel := TargetFingerprint(&MetricStoreConfig{Driver: "sqlite", DSN: "./data/metrics.db"})
	absPath, err := filepath.Abs(datadir.Resolve("./data/metrics.db"))
	if err != nil {
		t.Fatal(err)
	}
	abs := TargetFingerprint(&MetricStoreConfig{Driver: "sqlite", DSN: absPath})
	if !sameMetricTarget(rel, abs) {
		t.Fatalf("expected relative %q and absolute %q SQLite paths to match", rel, abs)
	}

	other := TargetFingerprint(&MetricStoreConfig{Driver: "sqlite", DSN: filepath.Join(dir, "other.db")})
	if sameMetricTarget(rel, other) {
		t.Fatalf("expected different SQLite paths %q and %q not to match", rel, other)
	}

	if sameMetricTarget("sqlite|:memory:", "sqlite|:memory:") != true {
		t.Fatal("identical memory targets should match")
	}
	if sameMetricTarget("sqlite|:memory:", abs) {
		t.Fatal("memory target must not match file target")
	}
	if sameMetricTarget("postgres|postgres://a", "sqlite|./data/metrics.db") {
		t.Fatal("different drivers must not match")
	}
}
