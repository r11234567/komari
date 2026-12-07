package connectapi

import (
	"archive/zip"
	"context"
	"github.com/komari-monitor/komari/database/accounts"
	"os"
	"path/filepath"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/komari-monitor/komari/cmd/flags"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/internal/credentialaction"
	pluginapp "github.com/komari-monitor/komari/internal/plugin"
	"github.com/komari-monitor/komari/internal/plugingateway"
	credential "github.com/komari-monitor/komari/internal/trustedcredential"
	"github.com/komari-monitor/komari/pkg/rpc"
	commonv1 "github.com/r11234567/komari-proto/gen/go/komari/common/v1"
	pluginv1 "github.com/r11234567/komari-proto/gen/go/komari/plugin/v1"
	"github.com/stretchr/testify/require"
)

func pluginApprovalFixture(t *testing.T, permissions ...string) pluginapp.PackageReview {
	t.Helper()
	grant := "{}"
	if len(permissions) != 0 {
		grant = permissions[0]
	}
	return pluginManifestFixture(t, `{"short":"proof","name":"2FA fixture","version":"1","permissions":`+grant+`,"configuration":{"type":"managed","data":[{"key":"fixture","type":"string","default":"manifest-default-sentinel"}]}}`)
}

func pluginManifestFixture(t *testing.T, manifest string) pluginapp.PackageReview {
	t.Helper()
	require.NoError(t, pluginapp.CloseAll())
	oldDir, oldStorage := pluginapp.DataDir, pluginapp.StorageDir
	pluginapp.DataDir = t.TempDir()
	pluginapp.StorageDir = t.TempDir()
	pluginapp.Init(gin.New())
	t.Cleanup(func() { _ = pluginapp.CloseAll(); pluginapp.DataDir = oldDir; pluginapp.StorageDir = oldStorage })
	path := filepath.Join(t.TempDir(), "plugin.zip")
	f, err := os.Create(path)
	require.NoError(t, err)
	w := zip.NewWriter(f)
	for name, body := range map[string]string{"komari-plugin.json": manifest, "script.js": "function load(){}"} {
		entry, err := w.Create(name)
		require.NoError(t, err)
		_, err = entry.Write([]byte(body))
		require.NoError(t, err)
	}
	require.NoError(t, w.Close())
	require.NoError(t, f.Close())
	_, err = pluginapp.StageZip(path, "Synthetic upload", "proof", "1")
	require.NoError(t, err)
	rows, err := pluginapp.ListPackages()
	require.NoError(t, err)
	require.Len(t, rows, 1)
	return rows[0]
}

func TestLegacyPluginDataAccessRequiresScopedAdministratorProof(t *testing.T) {
	ctx, _, _ := actionFixture(t)
	row := pluginApprovalFixture(t, `{"allowSystemRPC":true}`)
	require.NoError(t, pluginapp.DecidePackage("proof", row.Digest, "", "activate", "test-setup", func(pluginapp.PackageReview) error { return nil }))
	service := &pluginService{}
	request := &pluginv1.SetLegacyPluginDataAccessRequest{
		ShortName: "proof", Digest: row.Digest, Access: &pluginv1.LegacyPluginDataAccess{PrivateMonitoring: true},
	}
	_, err := service.SetLegacyPluginDataAccess(ctx, connect.NewRequest(request))
	require.Equal(t, connect.CodePermissionDenied, connect.CodeOf(err))
	targets := pluginapp.LegacyDataAccess{PrivateMonitoring: true}.Targets(request.ShortName, request.Digest)
	token := actionAuthorization(t, ctx, credential.SensitiveOperation, credentialaction.ScopedResource("plugin-data:set-access", targets...))
	request.TwoFactor = &commonv1.TwoFactorProof{AuthorizationToken: token}
	request.Access.PublicAddresses = true
	_, err = service.SetLegacyPluginDataAccess(ctx, connect.NewRequest(request))
	require.Equal(t, connect.CodePermissionDenied, connect.CodeOf(err))

	witness, _, _ := actionFixture(t)
	request.Access.PublicAddresses = false
	request.TwoFactor.AuthorizationToken = actionAuthorization(t, witness, credential.SensitiveOperation, credentialaction.ScopedResource("plugin-data:set-access", targets...))
	_, err = service.SetLegacyPluginDataAccess(witness, connect.NewRequest(request))
	require.NoError(t, err)
	reviews, err := service.ListPluginPackages(witness, connect.NewRequest(&pluginv1.ListPluginPackagesRequest{}))
	require.NoError(t, err)
	require.Len(t, reviews.Msg.Packages, 1)
	require.True(t, reviews.Msg.Packages[0].LegacyDataAccess.PrivateMonitoring)
	require.False(t, reviews.Msg.Packages[0].LegacyDataAccess.PublicAddresses)
	_, err = service.SetLegacyPluginDataAccess(witness, connect.NewRequest(request))
	require.Equal(t, connect.CodeAborted, connect.CodeOf(err))
	request.Access = &pluginv1.LegacyPluginDataAccess{Revision: 1}
	request.TwoFactor = nil
	_, err = service.SetLegacyPluginDataAccess(witness, connect.NewRequest(request))
	require.NoError(t, err)
}

func TestPluginPackageApprovalRequiresFreshScoped2FA(t *testing.T) {
	for _, scenario := range []string{"missing", "not-configured", "raw-code-only", "wrong-package", "wrong-permissions", "wrong-action", "wrong-session", "success-and-replay"} {
		t.Run(scenario, func(t *testing.T) {
			ctx, owner, _ := actionFixture(t)
			row := pluginApprovalFixture(t)
			req := &pluginv1.DecidePluginPackageRequest{ShortName: "proof", Digest: row.Digest, ExpectedCurrentDigest: row.CurrentDigest, Action: "activate"}
			if scenario == "raw-code-only" {
				req.TwoFactor = &commonv1.TwoFactorProof{Code: "123456"}
			} else if scenario != "missing" && scenario != "not-configured" {
				targets := row.Targets()
				action := "plugin-package:activate"
				if scenario == "wrong-package" {
					targets[1] = "different-digest"
				}
				if scenario == "wrong-permissions" {
					targets[3] = "different-permissions"
				}
				if scenario == "wrong-action" {
					action = "plugin-package:revoke"
				}
				req.TwoFactor = &commonv1.TwoFactorProof{AuthorizationToken: actionAuthorization(t, ctx, credential.SensitiveOperation, credentialaction.ScopedResource(action, targets...))}
			}
			if scenario == "wrong-session" {
				meta := *rpc.MetaFromContext(ctx)
				meta.SessionToken = "other-session-" + uuid.NewString()
				require.NoError(t, dbcore.GetDBInstance().Create(&models.Session{UUID: owner, Session: accounts.SessionIDForCookie(meta.SessionToken), Expires: time.Now().UTC().Add(time.Hour)}).Error)
				ctx = rpc.NewContextWithMeta(ctx, &meta)
			}
			if scenario == "not-configured" {
				require.NoError(t, dbcore.GetDBInstance().Model(&models.User{}).Where("uuid = ?", owner).Update("two_factor", "").Error)
			}
			service := &pluginService{}
			_, err := service.DecidePluginPackage(ctx, connect.NewRequest(req))
			if scenario != "success-and-replay" {
				require.Error(t, err)
				require.Empty(t, pluginapp.List())
				return
			}
			require.NoError(t, err)
			installed := pluginapp.List()
			require.Len(t, installed, 1)
			require.True(t, installed[0].Running)
			_, err = service.DecidePluginPackage(ctx, connect.NewRequest(req))
			require.Error(t, err)
		})
	}
}

func TestPluginPackageApprovalRejectsTokenAgentAndPluginPrincipals(t *testing.T) {
	for _, principal := range []*rpc.Principal{rpc.NewAnonymousPrincipal(), rpc.NewAgentPrincipal("node"), rpc.NewAPITokenPrincipal(rpc.APITokenPolicy{}), rpc.PrincipalFromRole(rpc.RoleAdmin), rpc.NewUserPrincipal("no-session")} {
		ctx := rpc.NewContextWithMeta(context.Background(), &rpc.ContextMeta{Principal: principal})
		service := &pluginService{}
		_, err := service.ListPluginPackages(ctx, connect.NewRequest(&pluginv1.ListPluginPackagesRequest{}))
		require.Equal(t, connect.CodePermissionDenied, connect.CodeOf(err))
		_, err = service.DecidePluginPackage(ctx, connect.NewRequest(&pluginv1.DecidePluginPackageRequest{Action: "activate", TwoFactor: &commonv1.TwoFactorProof{AuthorizationToken: "not-an-approval"}}))
		require.Equal(t, connect.CodePermissionDenied, connect.CodeOf(err))
	}
}

func TestPluginPackageCombinedApprovalBindsDataAndStart(t *testing.T) {
	for _, scenario := range []string{"enable", "approve-only", "changed-start", "changed-access"} {
		t.Run(scenario, func(t *testing.T) {
			ctx, _, _ := actionFixture(t)
			row := pluginApprovalFixture(t, `{"allowSystemRPC":true}`)
			service := &pluginService{}
			response, err := service.ListPluginPackages(ctx, connect.NewRequest(&pluginv1.ListPluginPackagesRequest{}))
			require.NoError(t, err)
			require.NotNil(t, response.Msg.Packages[0].GetActivationDataAccess())
			enabled := scenario != "approve-only"
			row.Activation = &pluginapp.PackageActivation{
				Enable: enabled, DataAccess: &pluginapp.LegacyDataAccess{PrivateMonitoring: true},
			}
			token := actionAuthorization(t, ctx, credential.SensitiveOperation, credentialaction.ScopedResource("plugin-package:activate", row.Targets()...))
			request := &pluginv1.DecidePluginPackageRequest{
				ShortName: "proof", Digest: row.Digest, Action: "activate",
				TwoFactor: &commonv1.TwoFactorProof{AuthorizationToken: token},
				Activation: &pluginv1.PluginPackageActivation{
					Enable: enabled, LegacyDataAccess: &pluginv1.LegacyPluginDataAccess{PrivateMonitoring: true},
				},
			}
			if scenario == "changed-start" {
				request.Activation.Enable = !enabled
			}
			if scenario == "changed-access" {
				request.Activation.LegacyDataAccess.PublicAddresses = true
			}
			_, err = service.DecidePluginPackage(ctx, connect.NewRequest(request))
			if scenario == "changed-start" || scenario == "changed-access" {
				require.Error(t, err)
				require.Empty(t, pluginapp.List())
				return
			}
			require.NoError(t, err)
			require.Equal(t, enabled, pluginapp.List()[0].Running)
			access, ok := pluginapp.LegacyPluginDataAccess("proof", row.Digest)
			require.True(t, ok)
			require.True(t, access.PrivateMonitoring)
			require.False(t, access.PublicAddresses)
		})
	}
}

func TestPluginPackageReductionsDoNotNeedConfigured2FA(t *testing.T) {
	for _, action := range []string{"revoke", "discard"} {
		t.Run(action, func(t *testing.T) {
			ctx, owner, _ := actionFixture(t)
			row := pluginApprovalFixture(t)
			if action == "revoke" {
				require.NoError(t, pluginapp.DecidePackage("proof", row.Digest, "", "activate", "test-setup", func(pluginapp.PackageReview) error { return nil }))
				row.CurrentDigest = row.Digest
			}
			require.NoError(t, dbcore.GetDBInstance().Model(&models.User{}).Where("uuid = ?", owner).Update("two_factor", "").Error)
			service := &pluginService{}
			_, err := service.DecidePluginPackage(ctx, connect.NewRequest(&pluginv1.DecidePluginPackageRequest{ShortName: "proof", Digest: row.Digest, ExpectedCurrentDigest: row.CurrentDigest, Action: action}))
			require.NoError(t, err)
			rows, err := pluginapp.ListPackages()
			require.NoError(t, err)
			if action == "discard" {
				require.Empty(t, rows)
				return
			}
			require.False(t, pluginapp.List()[0].Running)
			require.Error(t, plugingateway.SetEnabled(ctx, "proof", true))
			_, err = service.DecidePluginPackage(ctx, connect.NewRequest(&pluginv1.DecidePluginPackageRequest{ShortName: "proof", Digest: row.Digest, ExpectedCurrentDigest: row.Digest, Action: "activate"}))
			require.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err))
		})
	}
}

func TestPluginPackageExistingGrantAllowsSwitchAndUpdateButNotExpansion(t *testing.T) {
	ctx, _, _ := actionFixture(t)
	row := pluginApprovalFixture(t)
	service := &pluginService{}
	// Initial grants are covered by the fresh-2FA matrix above. Prepare one
	// here so expansion uses the first native TOTP, without defeating replay
	// protection by reusing the same code twice within a 30-second window.
	err := pluginapp.DecidePackage("proof", row.Digest, "", "activate", "test-setup", func(pluginapp.PackageReview) error { return nil })
	require.NoError(t, err)
	stop := connect.NewRequest(&pluginv1.SetPluginEnabledRequest{ShortName: "proof", Enabled: false})
	roleOnly := rpc.NewContextWithMeta(context.Background(), &rpc.ContextMeta{Principal: rpc.PrincipalFromRole(rpc.RoleAdmin)})
	_, err = service.SetPluginEnabled(roleOnly, stop)
	require.Equal(t, connect.CodePermissionDenied, connect.CodeOf(err))
	noSession := rpc.NewContextWithMeta(context.Background(), &rpc.ContextMeta{Principal: rpc.NewUserPrincipal("no-session")})
	_, err = service.SetPluginEnabled(noSession, stop)
	require.Equal(t, connect.CodePermissionDenied, connect.CodeOf(err))
	_, err = service.SetPluginEnabled(ctx, stop)
	require.NoError(t, err)
	require.False(t, pluginapp.List()[0].Enabled)
	require.False(t, pluginapp.List()[0].Running)
	_, err = service.SetPluginEnabled(ctx, stop)
	require.NoError(t, err)

	actor, _, _ := actionFixture(t)
	start := connect.NewRequest(&pluginv1.SetPluginEnabledRequest{ShortName: "proof", Enabled: true, PermissionsApproved: true})
	_, err = service.SetPluginEnabled(actor, start)
	require.Equal(t, connect.CodePermissionDenied, connect.CodeOf(err))
	start.Header().Set(credentialaction.Header, actionAuthorization(t, actor, credential.SensitiveOperation,
		credentialaction.ScopedResource("plugin:set-enabled", "proof", "true")))
	_, err = service.SetPluginEnabled(actor, start)
	require.NoError(t, err)
	require.True(t, pluginapp.List()[0].Running)
	_, err = service.SetPluginEnabled(actor, start)
	require.Equal(t, connect.CodePermissionDenied, connect.CodeOf(err))
	stage := func(version, permissions string) pluginapp.PackageReview {
		path := filepath.Join(t.TempDir(), "update.zip")
		f, err := os.Create(path)
		require.NoError(t, err)
		w := zip.NewWriter(f)
		for name, body := range map[string]string{"komari-plugin.json": `{"short":"proof","name":"Update fixture","version":"` + version + `","permissions":` + permissions + `}`, "script.js": "function load(){}"} {
			entry, err := w.Create(name)
			require.NoError(t, err)
			_, err = entry.Write([]byte(body))
			require.NoError(t, err)
		}
		require.NoError(t, w.Close())
		require.NoError(t, f.Close())
		_, err = pluginapp.StageZip(path, "Synthetic update", "proof", version)
		require.NoError(t, err)
		rows, err := pluginapp.ListPackages()
		require.NoError(t, err)
		for _, candidate := range rows {
			if candidate.Plugin.Version == version {
				return candidate
			}
		}
		t.Fatal("update review missing")
		return pluginapp.PackageReview{}
	}
	next := stage("2", `{"node":true,"timeout":30}`)
	require.False(t, next.RequiresApproval)
	_, err = service.DecidePluginPackage(ctx, connect.NewRequest(&pluginv1.DecidePluginPackageRequest{ShortName: "proof", Digest: next.Digest, ExpectedCurrentDigest: next.CurrentDigest, Action: "activate"}))
	require.NoError(t, err)
	require.Equal(t, "2", pluginapp.List()[0].Version)
	expanded := stage("3", `{"allowRoutes":true}`)
	require.True(t, expanded.RequiresApproval)
	request := &pluginv1.DecidePluginPackageRequest{ShortName: "proof", Digest: expanded.Digest, ExpectedCurrentDigest: expanded.CurrentDigest, Action: "activate"}
	_, err = service.DecidePluginPackage(ctx, connect.NewRequest(request))
	require.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err))
	require.Equal(t, "2", pluginapp.List()[0].Version)
	request.TwoFactor = &commonv1.TwoFactorProof{AuthorizationToken: actionAuthorization(t, ctx, credential.SensitiveOperation, credentialaction.ScopedResource("plugin-package:activate", expanded.Targets()...))}
	_, err = service.DecidePluginPackage(ctx, connect.NewRequest(request))
	require.NoError(t, err)
	require.Equal(t, "3", pluginapp.List()[0].Version)
}

func TestPluginPackageApprovalPreservesExistingConfigurationCapability(t *testing.T) {
	ctx, _, _ := actionFixture(t)
	row := pluginApprovalFixture(t)
	proof := actionAuthorization(t, ctx, credential.SensitiveOperation, credentialaction.ScopedResource("plugin-package:activate", row.Targets()...))
	_, err := (&pluginService{}).DecidePluginPackage(ctx, connect.NewRequest(&pluginv1.DecidePluginPackageRequest{ShortName: "proof", Digest: row.Digest, Action: "activate", TwoFactor: &commonv1.TwoFactorProof{AuthorizationToken: proof}}))
	require.NoError(t, err)
	// The runtime checks allowSystemRPC before supplying this role-only
	// context. Keep configuration access compatible without giving it a grant.
	pluginCtx := rpc.NewContextWithMeta(context.Background(), &rpc.ContextMeta{Principal: rpc.PrincipalFromRole(rpc.RoleAdmin)})
	require.NoError(t, plugingateway.SaveConfiguration(pluginCtx, "proof", map[string]any{"fixture": "saved"}))
	values, err := pluginapp.GetConfiguration("proof")
	require.NoError(t, err)
	require.Equal(t, "saved", values["fixture"])
	require.ErrorIs(t, plugingateway.SetEnabled(pluginCtx, "proof", true), plugingateway.ErrPermissionDenied)
	require.Len(t, pluginapp.List(), 1)
	require.True(t, pluginapp.List()[0].Running)
}

func TestPluginPackageApprovalConsumesProofWhenRevisionDoesNotChange(t *testing.T) {
	ctx, _, _ := actionFixture(t)
	row := pluginApprovalFixture(t)
	// Prepare an already-approved runtime using a trusted Go test fixture.
	// Both real service calls below then have identical targets/current digest,
	// so a stale-revision check alone cannot make the replay assertion pass.
	require.NoError(t, pluginapp.DecidePackage("proof", row.Digest, "", "activate", "test-setup", func(pluginapp.PackageReview) error { return nil }))
	row.CurrentDigest = row.Digest
	proof := actionAuthorization(t, ctx, credential.SensitiveOperation, credentialaction.ScopedResource("plugin-package:activate", row.Targets()...))
	req := &pluginv1.DecidePluginPackageRequest{ShortName: "proof", Digest: row.Digest, ExpectedCurrentDigest: row.Digest, Action: "activate", TwoFactor: &commonv1.TwoFactorProof{AuthorizationToken: proof}}
	generation := pluginapp.RuntimeGeneration("proof")
	_, err := (&pluginService{}).DecidePluginPackage(ctx, connect.NewRequest(req))
	require.NoError(t, err)
	_, err = (&pluginService{}).DecidePluginPackage(ctx, connect.NewRequest(req))
	require.Error(t, err)
	require.Equal(t, generation, pluginapp.RuntimeGeneration("proof"))
}

func TestPluginPackageReviewDoesNotExpandUnapprovedConfigurationOrPages(t *testing.T) {
	ctx, _, _ := actionFixture(t)
	row := pluginApprovalFixture(t)
	response, err := (&pluginService{}).ListPluginPackages(ctx, connect.NewRequest(&pluginv1.ListPluginPackagesRequest{}))
	require.NoError(t, err)
	require.Len(t, response.Msg.Packages, 1)
	view := response.Msg.Packages[0]
	require.Equal(t, row.Digest, view.Digest)
	require.Equal(t, row.PermissionsHash, view.PermissionsHash)
	require.Equal(t, "proof", view.Plugin.ShortName)
	require.Empty(t, view.Plugin.Configuration.Items)
	require.Empty(t, view.Plugin.Pages)
	require.Equal(t, "no-store", response.Header().Get("Cache-Control"))
}

func TestPluginPackageReviewPopulatesAgentFieldsAndSplitOrigin(t *testing.T) {
	origPanelListen := flags.PanelListen
	origStored := flags.StoredDashboardIsolation
	t.Cleanup(func() {
		flags.PanelListen = origPanelListen
		flags.StoredDashboardIsolation = origStored
	})
	flags.PanelListen = ""
	flags.StoredDashboardIsolation = flags.DashboardIsolation{}

	ctx, _, _ := actionFixture(t)
	pluginManifestFixture(t, `{"short":"proof","name":"Review fixture","version":"1","apiVersion":2,"agentTasks":["http.probe","export.read"],"agentExports":["ipqa-archive"],"permissions":{"allowRoutes":true}}`)
	response, err := (&pluginService{}).ListPluginPackages(ctx, connect.NewRequest(&pluginv1.ListPluginPackagesRequest{}))
	require.NoError(t, err)
	require.Len(t, response.Msg.Packages, 1)
	pluginMsg := response.Msg.Packages[0].Plugin
	require.Equal(t, []string{"http.probe", "export.read"}, pluginMsg.AgentTasks)
	require.Equal(t, []string{"ipqa-archive"}, pluginMsg.AgentExports)
	require.True(t, pluginMsg.RequiresSplitPublicOrigin)
	require.Equal(t, []string{"allowRoutes"}, pluginMsg.SplitOriginCapabilities)

	flags.PanelListen = "127.0.0.1:25775"
	response, err = (&pluginService{}).ListPluginPackages(ctx, connect.NewRequest(&pluginv1.ListPluginPackagesRequest{}))
	require.NoError(t, err)
	require.Len(t, response.Msg.Packages, 1)
	require.False(t, response.Msg.Packages[0].Plugin.RequiresSplitPublicOrigin)
	require.Equal(t, []string{"allowRoutes"}, response.Msg.Packages[0].Plugin.SplitOriginCapabilities)

	flags.PanelListen = ""
	pluginManifestFixture(t, `{"short":"proof","name":"Legacy fixture","version":"1","permissions":{"allowSystemRPC":true,"allowRoutes":true,"allowHooks":true,"allowHTMLInject":true}}`)
	response, err = (&pluginService{}).ListPluginPackages(ctx, connect.NewRequest(&pluginv1.ListPluginPackagesRequest{}))
	require.NoError(t, err)
	require.Len(t, response.Msg.Packages, 1)
	require.True(t, response.Msg.Packages[0].Plugin.RequiresSplitPublicOrigin)
	require.Equal(t, []string{"allowRoutes", "allowHooks", "allowHTMLInject"}, response.Msg.Packages[0].Plugin.SplitOriginCapabilities)

	roProto := pluginInfoToProto(pluginapp.Info{
		Plugin:               models.Plugin{Short: "ro-plugin", Permissions: models.PluginPermissions{AllowRoutes: true}},
		RouteScopeChecked:    true,
		HasSplitOriginRoutes: false,
	})
	require.False(t, roProto.RequiresSplitPublicOrigin)
	require.Empty(t, roProto.SplitOriginCapabilities)
}
