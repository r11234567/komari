package connectapi

import (
	"context"
	"errors"
	"strings"

	"connectrpc.com/connect"
	"github.com/komari-monitor/komari/database/auditlog"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/internal/credentialaction"
	"github.com/komari-monitor/komari/internal/credentialgateway"
	pluginapp "github.com/komari-monitor/komari/internal/plugin"
	credential "github.com/komari-monitor/komari/internal/trustedcredential"
	"github.com/komari-monitor/komari/pkg/rpc"
	pluginv1 "github.com/r11234567/komari-proto/gen/go/komari/plugin/v1"
)

func pluginHuman(ctx context.Context) (string, error) {
	return requireInteractiveAdministrator(ctx)
}

func requireInteractiveAdministrator(ctx context.Context) (string, error) {
	meta := rpc.MetaFromContext(ctx)
	user, err := requireAdminUser(meta)
	if err != nil {
		return "", err
	}
	if meta.SessionToken == "" || meta.Principal.IsAPIKey || !meta.Principal.HasRole(rpc.RoleAdmin) {
		return "", connect.NewError(connect.CodePermissionDenied, errors.New("interactive administrator session required"))
	}
	return user, nil
}

func (s *pluginService) ListPluginPackages(ctx context.Context, _ *connect.Request[pluginv1.ListPluginPackagesRequest]) (*connect.Response[pluginv1.ListPluginPackagesResponse], error) {
	if _, err := pluginHuman(ctx); err != nil {
		return nil, err
	}
	rows, err := pluginapp.ListPackages()
	if err != nil {
		return nil, pluginGatewayConnectError(err)
	}
	response := &pluginv1.ListPluginPackagesResponse{}
	for _, row := range rows {
		// Review needs identity and permissions, not arbitrary configuration,
		// pages or localized metadata from every unapproved package. Keep the
		// bounded 64-package response small even for 1 MiB manifests.
		summary := models.Plugin{
			Short:        row.Plugin.Short,
			Version:      row.Plugin.Version,
			APIVersion:   row.Plugin.APIVersion,
			AgentTasks:   row.Plugin.AgentTasks,
			AgentExports: row.Plugin.AgentExports,
			Permissions:  row.Plugin.Permissions,
		}
		item := &pluginv1.PluginPackage{
			Plugin:                   pluginInfoToProto(pluginapp.Info{Plugin: summary, LegacyAgentTasks: row.LegacyAgentTasks}),
			Digest:                   row.Digest,
			Source:                   row.Source,
			PermissionsHash:          row.PermissionsHash,
			CreatedAtUnix:            row.CreatedAt.Unix(),
			ApprovedBy:               row.ApprovedBy,
			Revoked:                  row.Revoked,
			Status:                   row.Status,
			CurrentDigest:            row.CurrentDigest,
			RecommendedExecutionTier: pluginv1.ExecutionTier(row.RecommendedExecutionTier),
			ApprovedExecutionTier:    pluginv1.ExecutionTier(row.ApprovedExecutionTier),
		}
		if row.ApprovedAt != nil {
			item.ApprovedAtUnix = row.ApprovedAt.Unix()
		}
		if access, ok := pluginapp.LegacyPluginDataAccess(row.Plugin.Short, row.Digest); ok {
			item.LegacyDataAccess = &pluginv1.LegacyPluginDataAccess{PrivateMonitoring: access.PrivateMonitoring, PublicAddresses: access.PublicAddresses, Revision: access.Revision}
		}
		if row.Activation != nil && row.Activation.DataAccess != nil {
			item.ActivationDataAccess = &pluginv1.LegacyPluginDataAccess{Revision: row.Activation.DataAccess.Revision}
		}
		response.Packages = append(response.Packages, item)
	}
	result := connect.NewResponse(response)
	result.Header().Set("Cache-Control", "no-store")
	return result, nil
}

func (s *pluginService) DiscardPluginPackages(ctx context.Context, req *connect.Request[pluginv1.DiscardPluginPackagesRequest]) (*connect.Response[pluginv1.DiscardPluginPackagesResponse], error) {
	owner, err := pluginHuman(ctx)
	if err != nil {
		return nil, err
	}
	if err := pluginapp.DiscardPluginPackages(req.Msg.Digests); err != nil {
		auditlog.Log(rpc.MetaFromContext(ctx).RemoteIP, owner, "failed to discard selected plugin packages", "warn")
		return nil, connect.NewError(connect.CodeFailedPrecondition, err)
	}
	auditlog.Log(rpc.MetaFromContext(ctx).RemoteIP, owner, "discard plugin packages:"+strings.Join(req.Msg.Digests, ","), "info")
	return connect.NewResponse(&pluginv1.DiscardPluginPackagesResponse{}), nil
}

func (s *pluginService) SetLegacyPluginDataAccess(ctx context.Context, req *connect.Request[pluginv1.SetLegacyPluginDataAccessRequest]) (*connect.Response[pluginv1.SetLegacyPluginDataAccessResponse], error) {
	owner, err := pluginHuman(ctx)
	if err != nil {
		return nil, err
	}
	input := req.Msg
	if input.Access == nil {
		return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("plugin data access is required"))
	}
	access := pluginapp.LegacyDataAccess{PrivateMonitoring: input.Access.PrivateMonitoring, PublicAddresses: input.Access.PublicAddresses, Revision: input.Access.Revision}
	err = pluginapp.SetLegacyPluginDataAccess(input.ShortName, input.Digest, access, func() error {
		proofCtx := credentialaction.WithToken(ctx, input.TwoFactor.GetAuthorizationToken())
		if err := credentialaction.RequireAction(proofCtx, "plugin-data:set-access", access.Targets(input.ShortName, input.Digest)...); err != nil {
			return connect.NewError(connect.CodePermissionDenied, err)
		}
		return nil
	})
	if err != nil {
		var ce *connect.Error
		if errors.As(err, &ce) {
			return nil, ce
		}
		if errors.Is(err, pluginapp.ErrLegacyDataConflict) {
			return nil, connect.NewError(connect.CodeAborted, err)
		}
		return nil, connect.NewError(connect.CodeFailedPrecondition, err)
	}
	auditlog.Log(rpc.MetaFromContext(ctx).RemoteIP, owner, "update plugin data access:"+strings.Join(access.Targets(input.ShortName, input.Digest), ":"), "info")
	return connect.NewResponse(&pluginv1.SetLegacyPluginDataAccessResponse{}), nil
}

func (s *pluginService) DecidePluginPackage(ctx context.Context, req *connect.Request[pluginv1.DecidePluginPackageRequest]) (*connect.Response[pluginv1.DecidePluginPackageResponse], error) {
	owner, err := pluginHuman(ctx)
	if err != nil {
		return nil, err
	}
	// The package transaction decides whether the current grant covers this
	// activation. Fresh grants always need scoped 2FA, including zero-capability
	// first installs. Reuse is checked against authoritative bytes under lock.
	token := req.Msg.TwoFactor.GetAuthorizationToken()
	var activation *pluginapp.PackageActivation
	if options := req.Msg.Activation; options != nil {
		activation = &pluginapp.PackageActivation{
			Enable:                options.Enable,
			ExecutionTier:         uint32(options.ExecutionTier),
			EnableAllReadyTargets: options.EnableAllReadyTargets,
		}
		if options.ExecutionTier != pluginv1.ExecutionTier_EXECUTION_TIER_UNSPECIFIED &&
			(options.ExecutionTier < pluginv1.ExecutionTier_EXECUTION_TIER_SANDBOX_OFFLINE ||
				options.ExecutionTier > pluginv1.ExecutionTier_EXECUTION_TIER_HOST_UNSANDBOXED) {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("invalid execution tier"))
		}
		if access := options.LegacyDataAccess; access != nil {
			activation.DataAccess = &pluginapp.LegacyDataAccess{
				PrivateMonitoring: access.PrivateMonitoring, PublicAddresses: access.PublicAddresses, Revision: access.Revision,
			}
		}
	}
	authorized := false
	err = pluginapp.DecidePackageWithActivation(req.Msg.ShortName, req.Msg.Digest, req.Msg.ExpectedCurrentDigest, req.Msg.Action, owner, activation, func(review pluginapp.PackageReview) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if req.Msg.Action == "revoke" || req.Msg.Action == "discard" {
			authorized = true
			auditlog.Log(rpc.MetaFromContext(ctx).RemoteIP, owner, "authorize plugin reduction:"+req.Msg.Action+":"+review.Plugin.Short+":"+review.Digest, "info")
			return nil
		}
		if token == "" {
			if review.RequiresApproval {
				return connect.NewError(connect.CodeUnauthenticated, errors.New("fresh scoped 2FA authorization is required for a new or expanded grant"))
			}
			authorized = true
			auditlog.Log(rpc.MetaFromContext(ctx).RemoteIP, owner, "reuse plugin grant:"+review.Plugin.Short+":"+review.Digest+" previous:"+review.CurrentDigest, "info")
			return nil
		}
		_, err := credentialgateway.Default.Consume(ctx, token, credential.SensitiveOperation, credentialaction.ScopedResource("plugin-package:"+req.Msg.Action, review.Targets()...))
		if err != nil {
			return credentialConnectError(err)
		}
		authorized = true
		// Persist an audit of the authorization attempt before code can execute;
		// package state also retains the approving user/time for successful grants.
		auditlog.Log(rpc.MetaFromContext(ctx).RemoteIP, owner, "authorize plugin package:"+req.Msg.Action+":"+strings.Join(review.Targets(), ":"), "warn")
		return nil
	})
	if err != nil {
		if authorized {
			auditlog.Log(rpc.MetaFromContext(ctx).RemoteIP, owner, "failed plugin package:"+req.Msg.Action+":"+req.Msg.ShortName+":"+req.Msg.Digest, "warn")
		}
		var ce *connect.Error
		if errors.As(err, &ce) {
			return nil, ce
		}
		return nil, connect.NewError(connect.CodeFailedPrecondition, err)
	}
	auditlog.Log(rpc.MetaFromContext(ctx).RemoteIP, owner, "complete plugin package:"+req.Msg.Action+":"+req.Msg.ShortName+":"+req.Msg.Digest, "info")
	return connect.NewResponse(&pluginv1.DecidePluginPackageResponse{}), nil
}
