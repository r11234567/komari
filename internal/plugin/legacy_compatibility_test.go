package plugin

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/pkg/config"
	"github.com/komari-monitor/komari/pkg/rpc"
	"github.com/stretchr/testify/require"
)

func legacyTestAdapter(t *testing.T, short string) *legacyAdapter {
	t.Helper()
	for key, adapter := range legacyCompatibility.byRelease {
		if key.short == short {
			return adapter
		}
	}
	t.Fatalf("missing legacy adapter for %s", short)
	return nil
}

func legacyTestEntry(t *testing.T, adapter *legacyAdapter, source []byte) string {
	t.Helper()
	result, err := adapter.transformEntry(string(source))
	require.NoError(t, err)
	return result
}

func TestV1CompatibilityAdapterVersions(t *testing.T) {
	store := newLegacyAdapterRegistry()
	const short = "independent-plugin"
	one, two := []byte("entry one"), []byte("entry two")
	digestOne, digestTwo := scriptSHA256([]byte("archive one")), scriptSHA256([]byte("archive two"))
	store.register(legacyAdapter{short: short, zip: digestOne, entry: scriptSHA256(one)})
	store.register(legacyAdapter{short: short, zip: digestTwo, entry: scriptSHA256(two)})
	info := models.Plugin{Short: short}
	for _, tc := range []struct {
		zip, receipt string
		entry        []byte
		matches      bool
	}{{digestOne, digestOne, one, true}, {digestTwo, digestTwo, two, true},
		{digestOne, digestTwo, one, false}, {digestOne, digestOne, two, false},
	} {
		adapter, err := store.match(info, tc.zip, tc.receipt, tc.entry)
		require.NoError(t, err)
		require.Equal(t, tc.matches, adapter != nil)
	}
	info.APIVersion = 2
	adapter, err := store.match(info, digestOne, digestOne, one)
	require.NoError(t, err)
	require.Nil(t, adapter)
}

func TestUnregisteredV1PackageUsesSafeHostTranslation(t *testing.T) {
	withTempDataDir(t)
	Init(gin.New())
	t.Cleanup(func() { _ = CloseAll() })
	const short = "independent-v1"
	require.NoError(t, rpc.Register("public:getVersion", func(ctx context.Context, _ *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
		meta := rpc.MetaFromContext(ctx)
		if meta == nil || meta.Principal == nil || meta.Principal.Type != rpc.PrincipalAnonymous || meta.User != nil {
			return nil, rpc.MakeError(rpc.PermissionDenied, "guest projection required", nil)
		}
		return "shared V1 projection", nil
	}))
	rpc.Allow("public:getVersion", rpc.RoleGuest)
	t.Cleanup(func() { rpc.Unregister("public:getVersion") })
	require.NoError(t, rpc.Register("common:getNodes", func(context.Context, *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
		return "guest monitoring projection", nil
	}))
	rpc.Allow("common:getNodes", rpc.RoleGuest)
	t.Cleanup(func() { rpc.Unregister("common:getNodes") })
	manifest, err := json.Marshal(models.Plugin{Short: short, Name: short, Version: "1.0.0",
		Permissions: models.PluginPermissions{AllowSystemRPC: true}})
	require.NoError(t, err)
	zip := writePluginZip(t, map[string]string{
		"komari-plugin.json": string(manifest), "script.js": `function load() {}`,
	})
	review, err := InstallOrStageZip(zip, "test", short, "1.0.0", "test")
	require.NoError(t, err)
	require.NoError(t, DecidePackage(short, review.Digest, "", "activate", "test", func(PackageReview) error { return nil }))
	inst := global.instanceFor(short)
	require.NotNil(t, inst)
	require.Nil(t, inst.legacy)
	value, failure := global.callPluginHost(t.Context(), inst, "public:getVersion", nil)
	require.Nil(t, failure)
	require.Equal(t, "shared V1 projection", value)
	db := dbcore.GetDBInstance()
	var previous config.ConfigItem
	hadSetting := db.First(&previous, "key = ?", config.PrivateSiteKey).Error == nil
	t.Cleanup(func() {
		_ = db.Delete(&config.ConfigItem{}, "key = ?", config.PrivateSiteKey).Error
		if hadSetting {
			_ = db.Create(&previous).Error
		}
	})
	require.NoError(t, config.Set(config.PrivateSiteKey, false))
	value, failure = global.callPluginHost(t.Context(), inst, "common:getNodes", nil)
	require.Nil(t, failure)
	require.Equal(t, "guest monitoring projection", value)
	require.NoError(t, config.Set(config.PrivateSiteKey, true))
	_, failure = global.callPluginHost(t.Context(), inst, "common:getNodes", nil)
	require.NotNil(t, failure)
	require.Equal(t, rpc.PermissionDenied, failure.Code)
	_, failure = global.callPluginHost(t.Context(), inst, "public:getVersion", nil)
	require.Nil(t, failure)
	require.NoError(t, rpc.Register("admin:compatForbidden", func(context.Context, *rpc.JsonRpcRequest) (any, *rpc.JsonRpcError) {
		return "must stay unreachable", nil
	}))
	t.Cleanup(func() { rpc.Unregister("admin:compatForbidden") })
	_, failure = global.callPluginHost(t.Context(), inst, "admin:compatForbidden", nil)
	require.NotNil(t, failure)
	require.Equal(t, rpc.PermissionDenied, failure.Code)
}
