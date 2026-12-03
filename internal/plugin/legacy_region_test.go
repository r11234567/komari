package plugin

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/database/clients"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/stretchr/testify/require"
)

func TestOriginalV1RegionOverrideUsesNodePresentation(t *testing.T) {
	dir := os.Getenv("KOMARI_TEST_MARKET_DIR")
	if dir == "" {
		t.Skip("set KOMARI_TEST_MARKET_DIR to the audited market release fixtures")
	}
	withTempDataDir(t)
	Init(gin.New())
	db := dbcore.GetDBInstance()
	nodes := []models.Client{
		{UUID: "legacy-region-a", Token: "legacy-region-token-a", Name: "Tokyo Edge", Region: "🇬🇧"},
		{UUID: "legacy-region-b", Token: "legacy-region-token-b", Name: "Tokyo Edge Backup", Region: "🇬🇧"},
		{UUID: "legacy-region-c", Token: "legacy-region-token-c", Name: "Tokyo Edge Manual", Region: "🇬🇧", RegionOverride: "🇦🇺"},
	}
	ids := []string{nodes[0].UUID, nodes[1].UUID, nodes[2].UUID}
	require.NoError(t, db.Create(&nodes).Error)
	t.Cleanup(func() {
		_ = db.Delete(&models.Client{}, "uuid IN ?", ids).Error
		_ = db.Delete(&models.PluginConfiguration{}, "short = ?", legacyRegionPlugin).Error
	})
	staged, err := InstallOrStageZip(filepath.Join(dir, legacyRegionPlugin+".zip"), "market fixture", legacyRegionPlugin, "1.1.5", "test")
	require.NoError(t, err)
	require.NoError(t, SaveConfiguration(legacyRegionPlugin, map[string]any{
		"match_mode": "name", "rules_text": "Tokyo=SG\nTokyo Edge Backup=US\nTokyo Edge=JP\ninvalid=abcd",
	}))
	require.NoError(t, DecidePackage(staged.Short, staged.Digest, "", "activate", "test", func(PackageReview) error { return nil }))
	require.Empty(t, global.hooks)

	assertRegions := func(expected map[string]string) {
		projected, err := clients.GetClientBasicInfoByUUIDs(ids)
		require.NoError(t, err)
		actual := make(map[string]string, len(projected))
		for _, node := range projected {
			actual[node.UUID] = node.Region
		}
		require.Equal(t, expected, actual)
	}
	assertRegions(map[string]string{ids[0]: "🇯🇵", ids[1]: "🇺🇸", ids[2]: "🇦🇺"})
	require.NoError(t, SaveConfiguration(legacyRegionPlugin, map[string]any{
		"match_mode": "按 UUID 匹配", "rules_text": ids[0] + "=SG\nTokyo Edge Backup=US",
	}))
	assertRegions(map[string]string{ids[0]: "🇸🇬", ids[1]: "🇬🇧", ids[2]: "🇦🇺"})
	require.NoError(t, SetEnabled(legacyRegionPlugin, false, false))
	assertRegions(map[string]string{ids[0]: "🇬🇧", ids[1]: "🇬🇧", ids[2]: "🇦🇺"})

	var stored []models.Client
	require.NoError(t, db.Where("uuid IN ?", ids).Find(&stored).Error)
	require.Len(t, stored, 3)
	for _, node := range stored {
		require.Equal(t, "🇬🇧", node.Region)
	}
}
