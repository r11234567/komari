package trafficledger

import (
	"context"
	"testing"
	"time"

	"github.com/komari-monitor/komari/database/models"
	"github.com/stretchr/testify/require"
)

func TestPruneTelemetrySlicesPreservesUnallocatedGap(t *testing.T) {
	db := openLedgerTestDB(t, "telemetry-gc-unallocated")
	require.NoError(t, db.AutoMigrate(TelemetryModels()...))
	prior := telemetryMetadata.Load()
	ConfigureTelemetry(db)
	defer telemetryMetadata.Store(prior)

	end := time.Now().UTC().Add(-40 * 24 * time.Hour).Truncate(time.Minute)
	require.NoError(t, db.Create(&models.TelemetryTrafficGap{
		Client: "c1", Start: end.Add(-time.Minute).UnixNano(), End: end.UnixNano(), Kind: "offline",
	}).Error)
	unallocEnd := end.Add(-time.Minute)
	require.NoError(t, db.Create(&models.TelemetryTrafficGap{
		Client: "c1", Start: unallocEnd.Add(-time.Minute).UnixNano(), End: unallocEnd.UnixNano(), Kind: "unallocated",
	}).Error)

	deleted, err := PruneTelemetrySlices(context.Background(), time.Now().UTC(), 64)
	require.NoError(t, err)
	require.Equal(t, 1, deleted)

	var remaining []models.TelemetryTrafficGap
	require.NoError(t, db.Find(&remaining).Error)
	require.Len(t, remaining, 1)
	require.Equal(t, "unallocated", remaining[0].Kind)
}
