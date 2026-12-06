package plugin

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/database/models"
	"github.com/stretchr/testify/require"
)

func TestReceiptDigestReadBoundary(t *testing.T) {
	withTempDataDir(t)
	const short = "receipt-fixture"
	dir := filepath.Join(DataDir, short)
	require.NoError(t, os.Mkdir(dir, 0700))
	path := filepath.Join(dir, packageReceipt)
	digest := strings.Repeat("a", 64)
	require.NoError(t, writeReceipt(dir, digest))
	require.Equal(t, digest, receiptDigest(short))

	t.Run("oversized receipt", func(t *testing.T) {
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		data = append(data, strings.Repeat(" ", 1025-len(data))...)
		require.NoError(t, os.WriteFile(path, data, 0600))
		require.Empty(t, receiptDigest(short))
	})
	t.Run("receipt outside the plugin directory", func(t *testing.T) {
		sibling := filepath.Join(DataDir, "another-plugin")
		require.NoError(t, os.Mkdir(sibling, 0700))
		require.NoError(t, writeReceipt(sibling, digest))
		require.NoError(t, os.Remove(path))
		target := filepath.Join("..", "another-plugin", packageReceipt)
		err := os.Symlink(target, path)
		if runtime.GOOS == "windows" && err != nil {
			t.Skipf("cannot create a symbolic link: %v", err)
		}
		require.NoError(t, err)
		require.Empty(t, receiptDigest(short))
	})
}

func stageReviewFixture(t *testing.T, version, script string) PackageReview {
	t.Helper()
	path := writePluginZip(t, map[string]string{
		"komari-plugin.json": fmt.Sprintf(`{"short":"review","name":"Review fixture","version":%q,"permissions":{"allowRoutes":true,"allowHTMLInject":true,"timeout":5}}`, version),
		"script.js":          script,
	})
	_, err := StageZip(path, "Synthetic upload", "review", version)
	require.NoError(t, err)
	digest, err := digestFile(path)
	require.NoError(t, err)
	rows, err := ListPackages()
	require.NoError(t, err)
	for _, row := range rows {
		if row.Digest == digest {
			return row
		}
	}
	t.Fatal("staged package missing")
	return PackageReview{}
}
func reviewScript(value string) string {
	return fmt.Sprintf(`const server=require("server"); function load(){server.route("GET","/review-fixture",(req,res)=>res.end(%q));server.injectHTML("","<span>approved fixture</span>");}`, value)
}
func decideFixture(t *testing.T, p PackageReview, action string) {
	t.Helper()
	require.NoError(t, DecidePackage("review", p.Digest, receiptDigest("review"), action, "synthetic-human", func(actual PackageReview) error {
		require.Equal(t, p.Digest, actual.Digest)
		require.Equal(t, p.PermissionsHash, actual.PermissionsHash)
		require.Equal(t, p.Plugin.Version, actual.Plugin.Version)
		return nil
	}))
}

func TestV1PackageWithHistoricalApprovalNeedsFreshReview(t *testing.T) {
	withTempDataDir(t)
	Init(gin.New())
	staged, err := InstallOrStageZip(writePluginZip(t, map[string]string{
		manifestFile: `{"name":"History fixture","short":"history-fixture","version":"1","permissions":{"allowSystemRPC":true}}`,
		defaultEntry: `function load() {}`,
	}), "fixture", "", "", "test")
	require.NoError(t, err)
	decide := func(verify func(PackageReview) error) error {
		return DecidePackage(staged.Short, staged.Digest, receiptDigest(staged.Short), "activate", "test", verify)
	}
	require.NoError(t, decide(func(PackageReview) error { return nil }))
	review, err := readPackage(staged.Digest)
	require.NoError(t, err)
	review.EntrySHA256, review.LegacyAgentTasks = "", nil
	require.NoError(t, savePackage(review))
	require.ErrorContains(t, Reload(staged.Short), "Approve the package again")
	require.Equal(t, []string{staged.Short}, LegacyReviewRequiredPlugins())
	rows, err := ListPackages()
	require.NoError(t, err)
	require.Len(t, rows, 1)
	require.Equal(t, "installed", rows[0].Status)
	require.True(t, rows[0].RequiresApproval)
	denied := errors.New("fresh review required")
	require.ErrorIs(t, decide(func(review PackageReview) error {
		require.True(t, review.RequiresApproval)
		return denied
	}), denied)
	require.NoError(t, decide(func(review PackageReview) error {
		require.True(t, review.RequiresApproval)
		return nil
	}))
	require.NotNil(t, global.instanceFor(staged.Short))
	require.Empty(t, LegacyReviewRequiredPlugins())
	require.NoError(t, os.WriteFile(filepath.Join(DataDir, staged.Short, defaultEntry), []byte("function load() { return 1; }"), 0600))
	require.ErrorContains(t, Reload(staged.Short), "entry differs from the reviewed package")
}
func assertReviewRoute(t *testing.T, engine *gin.Engine, status int, body string) {
	t.Helper()
	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, httptest.NewRequest("GET", "/review-fixture", nil))
	require.Equal(t, status, rec.Code, rec.Body.String())
	if body != "" {
		require.Equal(t, body, rec.Body.String())
	}
}

func TestPackageAdmissionKeepsOldVersionUntilExplicitUpdateWithReusableGrant(t *testing.T) {
	withTempDataDir(t)
	engine := gin.New()
	Init(engine)
	old := stageReviewFixture(t, "1.0.0", reviewScript("old"))
	require.Empty(t, List())
	require.NoError(t, LoadAll())
	assertReviewRoute(t, engine, 404, "")
	decideFixture(t, old, "activate")
	assertReviewRoute(t, engine, 200, "old")
	require.NoError(t, os.WriteFile(filepath.Join(StorageDir, "review", "keep.txt"), []byte("persistent"), 0600))
	require.NoError(t, SaveConfiguration("review", map[string]any{"kept": "configuration"}))
	require.NoError(t, os.WriteFile(filepath.Join(DataDir, "review", "runtime-generated.json"), []byte(`{"compatible":true}`), 0600))
	require.NoError(t, Reload("review"))
	assertReviewRoute(t, engine, 200, "old")
	// Staging stays non-executing; a same-permission update can reuse the grant.
	next := stageReviewFixture(t, "1.0.0", reviewScript("new"))
	require.NotEqual(t, old.Digest, next.Digest)
	require.Equal(t, old.PermissionsHash, next.PermissionsHash)
	require.False(t, next.RequiresApproval)
	require.Equal(t, "ready", next.Status)
	assertReviewRoute(t, engine, 200, "old")
	denied := errors.New("fresh 2FA missing")
	require.ErrorIs(t, DecidePackage("review", next.Digest, old.Digest, "activate", "human", func(PackageReview) error { return denied }), denied)
	assertReviewRoute(t, engine, 200, "old")
	decideFixture(t, next, "activate")
	assertReviewRoute(t, engine, 200, "new")
	data, err := os.ReadFile(filepath.Join(StorageDir, "review", "keep.txt"))
	require.NoError(t, err)
	require.Equal(t, "persistent", string(data))
	config, err := GetConfiguration("review")
	require.NoError(t, err)
	require.Equal(t, "configuration", config["kept"])
	// Rollback also checks the current grant against exact retained bytes.
	decideFixture(t, old, "activate")
	assertReviewRoute(t, engine, 200, "old")
	decideFixture(t, old, "revoke")
	assertReviewRoute(t, engine, 404, "")
	require.NoError(t, LoadAll())
	require.ErrorIs(t, SetEnabled("review", true, false), ErrPermissionApprovalRequired)
	assertReviewRoute(t, engine, 404, "")
	rows, err := ListPackages()
	require.NoError(t, err)
	for _, row := range rows {
		if row.Digest == old.Digest {
			require.True(t, row.Revoked)
			require.Equal(t, "revoked", row.Status)
		}
	}
}

func TestPackageHumanUpdateReusesGrantAndPreservesDisabledState(t *testing.T) {
	withTempDataDir(t)
	engine := gin.New()
	Init(engine)
	old := stageReviewFixture(t, "1", reviewScript("old"))
	decideFixture(t, old, "activate")
	require.NoError(t, SetEnabled("review", false, false))
	require.NoError(t, SetEnabled("review", true, false))
	assertReviewRoute(t, engine, 200, "old")
	archives := map[string]string{}
	update := func(version string) PackageInstallResult {
		path := archives[version]
		if path == "" {
			path = writePluginZip(t, map[string]string{
				"komari-plugin.json": fmt.Sprintf(`{"short":"review","name":"Update fixture","version":%q,"permissions":{"allowRoutes":true,"allowHTMLInject":true,"node":true,"timeout":30}}`, version),
				"script.js":          reviewScript(version),
			})
			archives[version] = path
		}
		result, err := InstallOrStageZip(path, "human upload", "review", version, "human")
		require.NoError(t, err)
		require.False(t, result.RequiresApproval)
		return result
	}
	first := update("2")
	assertReviewRoute(t, engine, 200, "2")
	require.Equal(t, first.Digest, receiptDigest("review"))
	require.NoError(t, SetEnabled("review", false, false))
	second := update("3")
	require.False(t, global.stateStore().get("review").Enabled)
	require.Nil(t, global.instanceFor("review"))
	update("3") // Identical-archive retries must not enable a disabled plugin.
	require.False(t, global.stateStore().get("review").Enabled)
	require.NoError(t, SetEnabled("review", true, false))
	assertReviewRoute(t, engine, 200, "3")
	require.NoError(t, CloseAll())
	require.NoError(t, LoadAll())
	assertReviewRoute(t, engine, 200, "3")
	require.Equal(t, second.Digest, receiptDigest("review"))
}

func TestPackageCatalogUpdateRetainsSelectedGrants(t *testing.T) {
	withTempDataDir(t)
	Init(gin.New())
	const short = "catalog-grants"
	const source = "https://catalog.example/plugins.json"
	install := func(version, catalog string) PackageInstallResult {
		t.Helper()
		path := writePluginZip(t, map[string]string{
			manifestFile: fmt.Sprintf(`{"short":%q,"name":"Grant fixture","version":%q,"permissions":{"allowSystemRPC":true}}`, short, version),
			defaultEntry: "function load() {}",
		})
		result, err := InstallOrStageZip(path, catalog+"\nhttps://downloads.example/"+version+".zip", short, version, "admin")
		require.NoError(t, err)
		return result
	}
	first := install("1", source)
	require.True(t, first.RequiresApproval)
	data := LegacyDataAccess{PrivateMonitoring: true, PublicAddresses: true}
	require.NoError(t, DecidePackageWithActivation(short, first.Digest, "", "activate", "admin",
		&PackageActivation{DataAccess: &data}, func(review PackageReview) error {
			require.True(t, review.RequiresApproval)
			require.Equal(t, []string{"false", "0", "true", "true"}, review.Targets()[5:])
			return nil
		}))
	require.False(t, global.stateStore().get(short).Enabled)
	grant := EgressGrant{Endpoint: "gotify.lan:8080", IP: "192.168.1.21"}
	require.NoError(t, SetPluginEgress(short, first.Digest, 0, []EgressGrant{grant}, false, func() error { return nil }))

	update := install("2", source)
	require.False(t, update.RequiresApproval)
	access, ok := LegacyPluginDataAccess(short, update.Digest)
	require.True(t, ok)
	require.Equal(t, LegacyDataAccess{PrivateMonitoring: true, PublicAddresses: true, Revision: 1}, access)
	digest, grants, _, _, err := PluginEgress(short)
	require.NoError(t, err)
	require.Equal(t, update.Digest, digest)
	require.Equal(t, []EgressGrant{grant}, grants)
	require.False(t, global.stateStore().get(short).Enabled)

	different := install("3", "https://other.example/plugins.json")
	require.True(t, different.RequiresApproval)
	require.Equal(t, update.Digest, receiptDigest(short))
	require.NoError(t, DecidePackageWithActivation(short, different.Digest, update.Digest, "activate", "admin",
		&PackageActivation{}, func(PackageReview) error { return nil }))
	access, ok = LegacyPluginDataAccess(short, different.Digest)
	require.True(t, ok)
	require.False(t, access.PrivateMonitoring || access.PublicAddresses)
	_, grants, draft, _, err := PluginEgress(short)
	require.NoError(t, err)
	require.Empty(t, grants)
	require.Equal(t, []EgressGrant{grant}, draft)
}

func TestPackageBatchDiscardProtectsInstalledPackage(t *testing.T) {
	withTempDataDir(t)
	Init(gin.New())
	first := stageReviewFixture(t, "1", reviewScript("first"))
	decideFixture(t, first, "activate")
	second := stageReviewFixture(t, "2", reviewScript("second"))
	decideFixture(t, second, "activate")
	third := stageReviewFixture(t, "3", reviewScript("third"))
	decideFixture(t, third, "activate")
	require.Error(t, DiscardPluginPackages([]string{first.Digest, third.Digest}))
	_, err := readPackage(first.Digest)
	require.NoError(t, err)
	require.NoError(t, DiscardPluginPackages([]string{first.Digest, second.Digest}))
	for _, digest := range []string{first.Digest, second.Digest} {
		_, err := readPackage(digest)
		require.True(t, os.IsNotExist(err))
	}
	require.Equal(t, third.Digest, receiptDigest("review"))
}

func TestPackageUninstallCanKeepConfigurationAndStorage(t *testing.T) {
	for _, keep := range []bool{false, true} {
		t.Run(fmt.Sprintf("keep=%t", keep), func(t *testing.T) {
			withTempDataDir(t)
			Init(gin.New())
			pkg := stageReviewFixture(t, "1", reviewScript("active"))
			decideFixture(t, pkg, "activate")
			require.NoError(t, SaveConfiguration("review", map[string]any{"name": "saved"}))
			file := filepath.Join(StorageDir, "review", "data.txt")
			require.NoError(t, os.WriteFile(file, []byte("stored"), 0600))
			require.NotEmpty(t, GetLogs("review"))
			require.NoError(t, ClearLogs("review"))
			require.Empty(t, GetLogs("review"))
			require.NoError(t, Uninstall("review", keep))
			require.Empty(t, List())
			require.Empty(t, global.stateStore().get("review").ApprovedPackageDigest)
			require.Empty(t, GetLogs("review"))
			configuration, err := savedConfiguration("review")
			require.NoError(t, err)
			if keep {
				require.Equal(t, "saved", configuration["name"])
				require.FileExists(t, file)
			} else {
				require.Empty(t, configuration)
				require.NoFileExists(t, file)
			}
		})
	}
}

func TestPackageUpdateExpansionRevocationAndFirstInstallStillRequire2FA(t *testing.T) {
	withTempDataDir(t)
	engine := gin.New()
	Init(engine)
	archive := func(permissions string, version string) string {
		return writePluginZip(t, map[string]string{
			"komari-plugin.json": fmt.Sprintf(`{"short":"review","name":"Grant fixture","version":%q,"permissions":%s}`, version, permissions),
			"script.js":          "function load(){}",
		})
	}
	path := archive(`{}`, "1")
	_, err := InstallOrStageZip(path, "upload", "", "", "")
	require.Error(t, err)
	first, err := InstallOrStageZip(path, "upload", "", "", "human")
	require.NoError(t, err)
	require.True(t, first.RequiresApproval)
	require.Nil(t, global.instanceFor("review"))
	rows, err := ListPackages()
	require.NoError(t, err)
	decideFixture(t, rows[0], "activate")
	expanded, err := InstallOrStageZip(archive(`{"allowRoutes":true}`, "2"), "upload", "", "", "human")
	require.NoError(t, err)
	require.True(t, expanded.RequiresApproval)
	require.Equal(t, first.Digest, receiptDigest("review"))
	active, err := readPackage(first.Digest)
	require.NoError(t, err)
	decideFixture(t, active, "revoke")
	reinstalled, err := InstallOrStageZip(path, "upload", "", "", "human")
	require.NoError(t, err)
	require.True(t, reinstalled.RequiresApproval)
	require.Nil(t, global.instanceFor("review"))
}

func TestPermissionReuseCoversEverySpecialCapabilityAndIgnoresRuntimeSettings(t *testing.T) {
	permissions := []func(*models.PluginPermissions){
		func(p *models.PluginPermissions) { p.AllowSystemRPC = true },
		func(p *models.PluginPermissions) { p.AllowRoutes = true },
		func(p *models.PluginPermissions) { p.AllowHooks = true },
		func(p *models.PluginPermissions) { p.AllowHTMLInject = true },
		func(p *models.PluginPermissions) { p.AllowExec = true },
		func(p *models.PluginPermissions) { p.AllowListen = true },
		func(p *models.PluginPermissions) { p.AllowAllFileAccess = true },
	}
	for _, grant := range permissions {
		before := models.PluginPermissions{}
		after := before
		grant(&after)
		require.True(t, permissionsExpand(before, after))
		require.False(t, permissionsExpand(after, after))
		require.False(t, permissionsExpand(after, before))
	}
	require.False(t, permissionsExpand(models.PluginPermissions{}, models.PluginPermissions{Node: true, TimeoutSeconds: 60, MaxHTTPBodyBytes: 1000, MaxChildOutputBytes: 500}))
}

func TestPackageFailedActivationRestoresApprovedRuntimeAndData(t *testing.T) {
	withTempDataDir(t)
	engine := gin.New()
	Init(engine)
	old := stageReviewFixture(t, "1", reviewScript("old"))
	decideFixture(t, old, "activate")
	bad := stageReviewFixture(t, "2", `throw new Error("synthetic startup failure");`)
	err := DecidePackage("review", bad.Digest, old.Digest, "activate", "human", func(PackageReview) error { return nil })
	require.Error(t, err)
	require.Contains(t, err.Error(), "synthetic startup failure")
	assertReviewRoute(t, engine, 200, "old")
	require.Equal(t, old.Digest, receiptDigest("review"))
	require.True(t, global.stateStore().get("review").Enabled)
	_, err = os.Stat(journalPath("review"))
	require.True(t, os.IsNotExist(err))
}

func TestPackageTamperingAndStaleRevisionNeverConsumeProofOrExecute(t *testing.T) {
	withTempDataDir(t)
	engine := gin.New()
	Init(engine)
	old := stageReviewFixture(t, "1", reviewScript("old"))
	decideFixture(t, old, "activate")
	next := stageReviewFixture(t, "2", reviewScript("new"))
	verified := false
	verify := func(PackageReview) error { verified = true; return nil }
	require.Error(t, DecidePackage("review", next.Digest, "stale", "activate", "human", verify))
	require.False(t, verified)
	f, err := os.OpenFile(packagePath(next.Digest, ".zip"), os.O_APPEND|os.O_WRONLY, 0600)
	require.NoError(t, err)
	_, err = f.Write([]byte("changed"))
	require.NoError(t, err)
	require.NoError(t, f.Close())
	require.Error(t, DecidePackage("review", next.Digest, old.Digest, "activate", "human", verify))
	require.False(t, verified)
	assertReviewRoute(t, engine, 200, "old")
}

func TestPackageRevocationStillWorksWhenRetainedArchiveIsMissing(t *testing.T) {
	withTempDataDir(t)
	engine := gin.New()
	Init(engine)
	p := stageReviewFixture(t, "1", reviewScript("old"))
	decideFixture(t, p, "activate")
	require.NoError(t, os.Remove(packagePath(p.Digest, ".zip")))
	decideFixture(t, p, "revoke")
	assertReviewRoute(t, engine, 404, "")
	require.Empty(t, global.stateStore().get("review").ApprovedPackageDigest)
}

func TestPackageRecoveryRestoresOldRevisionBeforeStartupLoadsAnyCode(t *testing.T) {
	withTempDataDir(t)
	engine := gin.New()
	Init(engine)
	old := stageReviewFixture(t, "1", reviewScript("old"))
	decideFixture(t, old, "activate")
	next := stageReviewFixture(t, "2", reviewScript("new"))
	oldState := global.stateStore().get("review")
	_, prepared, err := unpackPackage(packagePath(next.Digest, ".zip"))
	require.NoError(t, err)
	require.NoError(t, writeReceipt(prepared, next.Digest))
	backup, err := os.MkdirTemp(DataDir, ".rollback-")
	require.NoError(t, err)
	require.NoError(t, os.Remove(backup))
	j := packageJournal{Short: "review", Prepared: filepath.Base(prepared), Backup: filepath.Base(backup), Digest: next.Digest, Old: oldState, HadOld: true}
	b, err := json.Marshal(j)
	require.NoError(t, err)
	require.NoError(t, atomicPackageFile(journalPath("review"), b))
	require.NoError(t, global.unload("review"))
	require.NoError(t, os.Rename(filepath.Join(DataDir, "review"), backup))
	require.NoError(t, os.Rename(prepared, filepath.Join(DataDir, "review")))
	partial := oldState
	partial.ApprovedPackageDigest = next.Digest
	require.NoError(t, global.stateStore().set("review", partial))
	require.NoError(t, LoadAll())
	require.Equal(t, old.Digest, receiptDigest("review"))
	assertReviewRoute(t, engine, 200, "old")
}

func TestPackageApprovalStateWriteFailureFailsClosed(t *testing.T) {
	withTempDataDir(t)
	engine := gin.New()
	Init(engine)
	next := stageReviewFixture(t, "1", reviewScript("must not run"))
	require.NoError(t, os.Mkdir(filepath.Join(DataDir, stateFileName), 0700))
	require.Error(t, DecidePackage("review", next.Digest, "", "activate", "human", func(PackageReview) error { return nil }))
	assertReviewRoute(t, engine, 404, "")
	require.False(t, global.stateStore().get("review").Enabled)
}

func TestPackageCatalogMismatchAndReservedReceiptRejectedBeforeInstallation(t *testing.T) {
	withTempDataDir(t)
	path := writePluginZip(t, map[string]string{"komari-plugin.json": `{"name":"test","short":"review","version":"1"}`, "script.js": "function load(){}"})
	_, err := StageZip(path, "catalog", "different", "1")
	require.Error(t, err)
	require.Empty(t, List())
	reserved := writePluginZip(t, map[string]string{"komari-plugin.json": `{"name":"test","short":"review","version":"1"}`, "script.js": "function load(){}", packageReceipt: `{"digest":"forged"}`})
	_, err = StageZip(reserved, "upload", "", "")
	require.Error(t, err)
	rows, err := ListPackages()
	require.NoError(t, err)
	require.Empty(t, rows)
}

func TestPackageLegacyPermissionOnlyStateCannotAutoStart(t *testing.T) {
	withTempDataDir(t)
	Init(gin.New())
	path := writePluginZip(t, map[string]string{"komari-plugin.json": `{"name":"test","short":"review","version":"1"}`, "script.js": "function load(){}"})
	_, err := InstallZip(path)
	require.NoError(t, err)
	require.NoError(t, global.stateStore().set("review", PluginState{Enabled: true}))
	require.Error(t, LoadAll())
	require.Nil(t, global.instanceFor("review"))
	rows, err := ListPackages()
	require.NoError(t, err)
	require.Len(t, rows, 1)
	again, err := ListPackages()
	require.NoError(t, err)
	require.Len(t, again, 1)
	require.Equal(t, rows[0].Digest, again[0].Digest)
	decideFixture(t, rows[0], "activate")
	require.NotNil(t, global.instanceFor("review"))
}
