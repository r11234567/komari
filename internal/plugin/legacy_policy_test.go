package plugin

import (
	"archive/zip"
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/pkg/config"
	"github.com/komari-monitor/komari/pkg/rpc"
	"github.com/stretchr/testify/require"
)

func TestV1HostOperationsApplyAcrossPackageIdentitiesAndVersions(t *testing.T) {
	withTempDataDir(t)
	Init(gin.New())
	db := dbcore.GetDBInstance()
	for _, node := range []models.Client{
		{UUID: "legacy-visible", Name: "Visible fixture", Token: "legacy-fixture-node-credential", Remark: "private remark"},
		{UUID: "legacy-hidden", Name: "Hidden fixture", Token: "legacy-hidden-fixture-token", Hidden: true},
	} {
		require.NoError(t, db.Create(&node).Error)
		t.Cleanup(func() { _ = db.Delete(&models.Client{}, "uuid = ?", node.UUID).Error })
	}
	require.NoError(t, config.Set(config.PrivateSiteKey, false))
	t.Cleanup(func() { _ = config.Delete(config.PrivateSiteKey) })

	run := func(short, version, current string) string {
		source := "const version = " + version + "; function load() {}"
		archive := writePluginZip(t, map[string]string{
			manifestFile: `{"name":"V1 fixture","short":"` + short + `","version":"` + version + `","permissions":{"allowSystemRPC":true}}`,
			defaultEntry: source,
		})
		staged, err := InstallOrStageZip(archive, "fixture", short, version, "test")
		require.NoError(t, err)
		if staged.RequiresApproval {
			require.NoError(t, DecidePackage(short, staged.Digest, current, "activate", "test", func(PackageReview) error { return nil }))
		}
		actual, err := os.ReadFile(filepath.Join(DataDir, short, defaultEntry))
		require.NoError(t, err)
		require.Equal(t, source, string(actual))
		inst := global.instanceFor(short)
		require.NotNil(t, inst)
		require.Empty(t, PluginJobTasks(short, staged.Digest))
		_, _, _, err = PluginJobTargets(short)
		require.ErrorIs(t, err, ErrPluginJobPackage)

		result, failure := global.callPluginHost(context.Background(), inst, "admin:listClients", nil)
		require.Nil(t, failure)
		encoded, err := json.Marshal(result)
		require.NoError(t, err)
		require.Contains(t, string(encoded), "legacy-visible")
		for _, secret := range []string{"legacy-hidden", "legacy-fixture-node-credential", "private remark"} {
			require.NotContains(t, string(encoded), secret)
		}
		_, failure = global.callPluginHost(context.Background(), inst, "admin:listClients", map[string]any{"include_hidden": true})
		require.Equal(t, rpc.InvalidParams, failure.Code)
		_, failure = global.callPluginHost(context.Background(), inst, "admin:sendNotification", map[string]any{"event": "Login"})
		require.Equal(t, rpc.PermissionDenied, failure.Code)
		_, failure = global.callPluginHost(context.Background(), inst, "admin:sendNotification", map[string]any{
			"event": "Traffic", "clients": []any{map[string]any{"uuid": "legacy-visible", "name": "Display label"}},
		})
		require.Nil(t, failure)
		for _, ids := range [][]string{{"legacy-hidden"}, {"legacy-visible", "legacy-visible"}} {
			nodes := make([]map[string]string, 0, len(ids))
			for _, id := range ids {
				nodes = append(nodes, map[string]string{"uuid": id, "name": "Display label"})
			}
			_, failure = global.callPluginHost(context.Background(), inst, "admin:sendNotification", map[string]any{
				"event": "Traffic", "clients": nodes,
			})
			require.Equal(t, rpc.InvalidParams, failure.Code)
		}
		_, failure = global.callPluginHost(context.Background(), inst, "admin:exec", map[string]any{"command": legacyCPUCommand, "clients": []string{"legacy-visible"}})
		require.Equal(t, rpc.PermissionDenied, failure.Code)
		_, failure = global.callPluginHost(context.Background(), inst, "admin:exec", map[string]any{"command": "unrecognized", "clients": []string{"legacy-visible"}})
		require.Equal(t, rpc.PermissionDenied, failure.Code)
		return staged.Digest
	}

	first := run("fixture-one", "1", "")
	run("fixture-one", "2", first)
	run("fixture-two", "1", "")
	require.NoError(t, config.Set(config.PrivateSiteKey, true))
	_, failure := global.callPluginHost(context.Background(), global.instanceFor("fixture-two"), "admin:listClients", nil)
	require.Equal(t, rpc.PermissionDenied, failure.Code)
}

func TestV1NotificationDiscardsUnusedClientFields(t *testing.T) {
	event, err := bindPluginNotification(rpc.NewRequest(nil, "admin:sendNotification", map[string]any{
		"event": map[string]any{
			"event": "Traffic", "clients": []any{map[string]any{
				"uuid": "legacy-visible", "name": "Display label", "token": "injected",
				"roles": []string{"admin"},
			}},
		},
	}))
	require.NoError(t, err)
	require.Equal(t, []models.Client{{UUID: "legacy-visible"}}, event.Clients)
	_, err = bindPluginNotification(rpc.NewRequest(nil, "admin:sendNotification", map[string]any{
		"event": "Traffic", "token": "unexpected outer field",
	}))
	require.Error(t, err)
}

func TestV1PrivateMonitoringAndPublicAddressesAreIndependent(t *testing.T) {
	withTempDataDir(t)
	Init(gin.New())
	db := dbcore.GetDBInstance()
	for _, node := range []models.Client{
		{UUID: "data-visible", Token: "data-visible-token", IPv4: "8.8.4.4", IPv6: "fd00::1"},
		{UUID: "data-hidden", Token: "data-hidden-token", IPv4: "8.8.8.8", Hidden: true},
	} {
		require.NoError(t, db.Create(&node).Error)
		t.Cleanup(func() { _ = db.Delete(&models.Client{}, "uuid = ?", node.UUID).Error })
	}
	require.NoError(t, config.Set(config.PrivateSiteKey, true))
	t.Cleanup(func() { _ = config.Delete(config.PrivateSiteKey) })
	stage := func(version string) string {
		zip := writePluginZip(t, map[string]string{
			manifestFile: `{"name":"Read fixture","short":"data-fixture","version":"` + version + `","permissions":{"allowSystemRPC":true}}`,
			defaultEntry: "function load() {}",
		})
		item, err := InstallOrStageZip(zip, "test", "", "", "test")
		require.NoError(t, err)
		if item.RequiresApproval {
			require.NoError(t, DecidePackage(item.Short, item.Digest, receiptDigest(item.Short), "activate", "test", func(PackageReview) error { return nil }))
		}
		return item.Digest
	}
	digest := stage("1")
	const short = "data-fixture"
	inst := global.instanceFor(short)
	call := func() (any, *rpc.JsonRpcError) {
		return global.callPluginHost(context.Background(), global.instanceFor(short), "admin:listClients", nil)
	}
	_, failure := call()
	require.Equal(t, rpc.PermissionDenied, failure.Code)
	var approvals int
	approve := func() error { approvals++; return nil }
	require.NoError(t, SetLegacyPluginDataAccess(short, digest, LegacyDataAccess{PublicAddresses: true}, approve))
	_, failure = call()
	require.Equal(t, rpc.PermissionDenied, failure.Code)
	require.NoError(t, SetLegacyPluginDataAccess(short, digest, LegacyDataAccess{Revision: 1, PrivateMonitoring: true, PublicAddresses: true}, approve))
	value, failure := call()
	require.Nil(t, failure)
	encoded, err := json.Marshal(value)
	require.NoError(t, err)
	require.Contains(t, string(encoded), "8.8.4.4")
	for _, hidden := range []string{"data-hidden", "8.8.8.8", "fd00::1", "data-visible-token"} {
		require.NotContains(t, string(encoded), hidden)
	}
	projected, failure := legacyNodeAddresses(context.Background(), models.Client{UUID: "data-visible", IPv4: "8.*.*.*"}, true)
	require.Nil(t, failure)
	require.Equal(t, "8.8.4.4", projected.(models.Client).IPv4)
	require.NoError(t, SetLegacyPluginDataAccess(short, digest, LegacyDataAccess{Revision: 2, PrivateMonitoring: true}, approve))
	_, failure = call()
	require.Nil(t, failure)
	require.False(t, inst.legacyDataAccess().PublicAddresses)
	require.Equal(t, 2, approvals)
	require.ErrorIs(t, SetLegacyPluginDataAccess(short, digest, LegacyDataAccess{Revision: 2}, approve), ErrLegacyDataConflict)
	require.NotEqual(t, digest, stage("2"))
	_, failure = call()
	require.Equal(t, rpc.PermissionDenied, failure.Code)
	require.Equal(t, LegacyDataAccess{}, inst.legacyDataAccess())
}

func TestV1MarketPackageDenialsRejectOriginalAndRenamedArchives(t *testing.T) {
	directory := os.Getenv("KOMARI_TEST_MARKET_DIR")
	if directory == "" {
		t.Skip("set KOMARI_TEST_MARKET_DIR to the audited market release fixtures")
	}
	withTempDataDir(t)
	for _, short := range []string{"admin-path", "cloudflare-ddns", "cloudflare-tunnel", "github-proxy", "komari-gfw",
		"komari-otp-login", "komari-passkey", "onebox-bridge", "tailscale-status", "fix-1-5-0-theme-404"} {
		t.Run(short, func(t *testing.T) {
			original := filepath.Join(directory, short+".zip")
			_, err := StageZip(original, "fixture", short, "")
			require.ErrorIs(t, err, errPluginPolicy)
			reader, err := zip.OpenReader(original)
			require.NoError(t, err)
			t.Cleanup(func() { _ = reader.Close() })
			raw, err := fs.ReadFile(&reader.Reader, manifestFile)
			require.NoError(t, err)
			var manifest models.Plugin
			require.NoError(t, json.Unmarshal(raw, &manifest))
			if manifest.Entry == "" {
				manifest.Entry = defaultEntry
			}
			source, err := fs.ReadFile(&reader.Reader, manifest.Entry)
			require.NoError(t, err)
			renamed := writePluginZip(t, map[string]string{
				manifestFile: `{"name":"Renamed fixture","short":"different-name","version":"1"}`,
				defaultEntry: string(source),
			})
			_, err = StageZip(renamed, "manual upload", "", "")
			require.ErrorIs(t, err, errPluginPolicy)
		})
	}
}
