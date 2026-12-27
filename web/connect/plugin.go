package connectapi

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"connectrpc.com/connect"
	"github.com/komari-monitor/komari/cmd/flags"
	"github.com/komari-monitor/komari/database/auditlog"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/internal/credentialaction"
	pluginapp "github.com/komari-monitor/komari/internal/plugin"
	"github.com/komari-monitor/komari/internal/plugingateway"
	"github.com/komari-monitor/komari/pkg/rpc"
	pluginv1 "github.com/r11234567/komari-proto/gen/go/komari/plugin/v1"
	pluginv1connect "github.com/r11234567/komari-proto/gen/go/komari/plugin/v1/pluginv1connect"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/structpb"
)

type pluginService struct {
	pluginv1connect.UnimplementedPluginServiceHandler
}

func (s *pluginService) ListPlugins(ctx context.Context, _ *connect.Request[pluginv1.ListPluginsRequest]) (*connect.Response[pluginv1.ListPluginsResponse], error) {
	items, err := plugingateway.List(ctx)
	if err != nil {
		return nil, pluginGatewayConnectError(err)
	}
	plugins := make([]*pluginv1.Plugin, 0, len(items))
	for _, item := range items {
		plugins = append(plugins, pluginInfoToProto(item))
	}
	return connect.NewResponse(&pluginv1.ListPluginsResponse{Plugins: plugins}), nil
}

func (s *pluginService) SetPluginEnabled(ctx context.Context, req *connect.Request[pluginv1.SetPluginEnabledRequest]) (*connect.Response[pluginv1.SetPluginEnabledResponse], error) {
	short, err := requiredPluginShort(req.Msg.ShortName)
	if err != nil {
		return nil, err
	}
	ctx = credentialaction.WithToken(ctx, req.Header().Get(credentialaction.Header))
	err = plugingateway.SetEnabled(ctx, short, req.Msg.Enabled)
	if errors.Is(err, pluginapp.ErrPermissionApprovalRequired) {
		return connect.NewResponse(&pluginv1.SetPluginEnabledResponse{RequiresPermissionApproval: true}), nil
	}
	if err != nil {
		return nil, pluginGatewayConnectError(err)
	}
	return connect.NewResponse(&pluginv1.SetPluginEnabledResponse{}), nil
}

func (s *pluginService) GetPluginLogs(ctx context.Context, req *connect.Request[pluginv1.GetPluginLogsRequest]) (*connect.Response[pluginv1.GetPluginLogsResponse], error) {
	short, err := requiredPluginShort(req.Msg.ShortName)
	if err != nil {
		return nil, err
	}
	logs, err := plugingateway.Logs(ctx, short)
	if err != nil {
		return nil, pluginGatewayConnectError(err)
	}
	response := connect.NewResponse(&pluginv1.GetPluginLogsResponse{Logs: logs})
	response.Header().Set("Cache-Control", "no-store")
	return response, nil
}

func (s *pluginService) ClearPluginLogs(ctx context.Context, req *connect.Request[pluginv1.ClearPluginLogsRequest]) (*connect.Response[pluginv1.ClearPluginLogsResponse], error) {
	owner, err := pluginHuman(ctx)
	if err != nil {
		return nil, err
	}
	short, err := requiredPluginShort(req.Msg.ShortName)
	if err != nil {
		return nil, err
	}
	if err := pluginapp.ClearLogs(short); err != nil {
		return nil, pluginGatewayConnectError(err)
	}
	auditlog.Log(rpc.MetaFromContext(ctx).RemoteIP, owner, "clear plugin logs:"+short, "info")
	return connect.NewResponse(&pluginv1.ClearPluginLogsResponse{}), nil
}

func (s *pluginService) DeletePlugin(ctx context.Context, req *connect.Request[pluginv1.DeletePluginRequest]) (*connect.Response[pluginv1.DeletePluginResponse], error) {
	short, err := requiredPluginShort(req.Msg.ShortName)
	if err != nil {
		return nil, err
	}
	if err := plugingateway.Uninstall(ctx, short, req.Msg.KeepConfigurationAndStorage); err != nil {
		if errors.Is(err, pluginapp.ErrNotInstalled) {
			return nil, connectError(connect.CodeNotFound, err)
		}
		return nil, pluginGatewayConnectError(err)
	}
	return connect.NewResponse(&pluginv1.DeletePluginResponse{}), nil
}

func (s *pluginService) GetPluginConfiguration(ctx context.Context, req *connect.Request[pluginv1.GetPluginConfigurationRequest]) (*connect.Response[pluginv1.GetPluginConfigurationResponse], error) {
	short, err := requiredPluginShort(req.Msg.ShortName)
	if err != nil {
		return nil, err
	}
	configuration, values, err := plugingateway.Configuration(ctx, short)
	if err != nil {
		return nil, pluginGatewayConnectError(err)
	}
	// Managed selectors resolve to typed slices. Use the JSON representation
	// of the configuration so both those slices and nested lists retain their
	// array shape at the protobuf boundary.
	raw, err := json.Marshal(values)
	if err != nil {
		return nil, pluginGatewayConnectError(err)
	}
	encoded := &structpb.Struct{}
	if err := protojson.Unmarshal(raw, encoded); err != nil {
		return nil, pluginGatewayConnectError(err)
	}
	return connect.NewResponse(&pluginv1.GetPluginConfigurationResponse{
		Configuration: pluginConfigurationToProto(configuration),
		Values:        encoded,
	}), nil
}

func (s *pluginService) SetPluginConfiguration(ctx context.Context, req *connect.Request[pluginv1.SetPluginConfigurationRequest]) (*connect.Response[pluginv1.SetPluginConfigurationResponse], error) {
	short, err := requiredPluginShort(req.Msg.ShortName)
	if err != nil {
		return nil, err
	}
	values := map[string]any{}
	if req.Msg.Values != nil {
		values = req.Msg.Values.AsMap()
	}
	if err := plugingateway.SaveConfiguration(ctx, short, values); err != nil {
		return nil, pluginGatewayConnectError(err)
	}
	return connect.NewResponse(&pluginv1.SetPluginConfigurationResponse{}), nil
}

func requiredPluginShort(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", connectError(connect.CodeInvalidArgument, errors.New("plugin short name is required"))
	}
	if !pluginapp.ValidShort(value) {
		return "", connectError(connect.CodeInvalidArgument, plugingateway.ErrInvalidShort)
	}
	return value, nil
}

func pluginInfoToProto(info pluginapp.Info) *pluginv1.Plugin {
	pages := make([]*pluginv1.PluginPage, 0, len(info.Pages))
	for _, page := range info.Pages {
		pages = append(pages, &pluginv1.PluginPage{
			File:       page.File,
			Title:      localizedTextToProto(page.Title),
			Icon:       page.Icon,
			Type:       string(page.Type),
			Url:        page.URL,
			Visibility: string(page.Visibility),
		})
	}
	permissions := info.Permissions
	splitCaps := pluginSplitOriginCapabilities(info)
	return &pluginv1.Plugin{
		ApiVersion:                info.APIVersion,
		SupportsAgentJobs:         info.SupportsAgentJobs,
		AgentTasks:                append([]string(nil), info.AgentTasks...),
		AgentExports:              append([]string(nil), info.AgentExports...),
		LegacyAgentTasks:          append([]string(nil), info.LegacyAgentTasks...),
		ExecutionTier:             pluginv1.ExecutionTier(info.ExecutionTier),
		RequiresSplitPublicOrigin: !flags.SplitPanelEnabled() && len(splitCaps) > 0,
		SplitOriginCapabilities:   splitCaps,
		ShortName:                 info.Short,
		Name:                      localizedTextToProto(info.Name),
		Description:               localizedTextToProto(info.Description),
		Author:                    localizedTextToProto(info.Author),
		Version:                   info.Version,
		Url:                       info.URL,
		Icon:                      info.Icon,
		KomariVersionConstraint:   info.Komari,
		Entry:                     info.Entry,
		Permissions: &pluginv1.PluginPermissions{
			Node:                permissions.Node,
			AllowSystemRpc:      permissions.AllowSystemRPC,
			AllowRoutes:         permissions.AllowRoutes,
			AllowHooks:          permissions.AllowHooks,
			AllowHtmlInject:     permissions.AllowHTMLInject,
			AllowExec:           permissions.AllowExec,
			AllowListen:         permissions.AllowListen,
			AllowAllFileAccess:  permissions.AllowAllFileAccess,
			MaxHttpBodyBytes:    permissions.MaxHTTPBodyBytes,
			MaxChildOutputBytes: int64(permissions.MaxChildOutputBytes),
			TimeoutSeconds:      uint32(max(permissions.TimeoutSeconds, 0)),
		},
		Configuration: pluginConfigurationToProto(info.Configuration),
		Pages:         pages,
		Enabled:       info.Enabled,
		Running:       info.Running,
		LastError:     info.LastError,
	}
}

func pluginSplitOriginCapabilities(info pluginapp.Info) []string {
	p := info.Permissions
	var caps []string
	if p.AllowRoutes && (!info.RouteScopeChecked || info.HasSplitOriginRoutes) {
		caps = append(caps, "allowRoutes")
	}
	if p.AllowHooks {
		caps = append(caps, "allowHooks")
	}
	if p.AllowHTMLInject {
		caps = append(caps, "allowHTMLInject")
	}
	return caps
}

func localizedTextToProto(value any) *pluginv1.LocalizedText {
	result := &pluginv1.LocalizedText{}
	switch value := value.(type) {
	case string:
		result.Fallback = value
	case map[string]string:
		result.Translations = value
	case map[string]any:
		result.Translations = make(map[string]string, len(value))
		for key, item := range value {
			if text, ok := item.(string); ok {
				result.Translations[key] = text
			}
		}
	}
	return result
}

func pluginConfigurationToProto(configuration models.Configuration) *pluginv1.PluginConfiguration {
	result := &pluginv1.PluginConfiguration{
		Type: configuration.Type,
		Icon: configuration.Icon,
		Name: localizedTextToProto(configuration.Name),
	}
	raw, err := json.Marshal(configuration.Data)
	if err != nil {
		return result
	}
	var items []models.ManagedThemeConfigurationItem
	if err := json.Unmarshal(raw, &items); err != nil {
		return result
	}
	for _, item := range items {
		defaultValue, err := structpb.NewValue(item.Default)
		if err != nil {
			defaultValue = structpb.NewNullValue()
		}
		result.Items = append(result.Items, &pluginv1.PluginConfigurationItem{
			Key:          item.Key,
			Name:         localizedTextToProto(item.Name),
			Required:     item.Required,
			Type:         item.Type,
			Options:      item.Options,
			DefaultValue: defaultValue,
			Help:         localizedTextToProto(item.Help),
		})
	}
	return result
}

func pluginGatewayConnectError(err error) error {
	code := connect.CodeInternal
	switch {
	case errors.Is(err, plugingateway.ErrPermissionDenied):
		code = connect.CodePermissionDenied
	case errors.Is(err, plugingateway.ErrShortRequired), errors.Is(err, plugingateway.ErrInvalidShort):
		code = connect.CodeInvalidArgument
	case errors.Is(err, pluginapp.ErrNotInstalled), errors.Is(err, plugingateway.ErrManifestLookup):
		code = connect.CodeNotFound
	case errors.Is(err, context.Canceled):
		code = connect.CodeCanceled
	case errors.Is(err, context.DeadlineExceeded):
		code = connect.CodeDeadlineExceeded
	}
	return connectError(code, err)
}
