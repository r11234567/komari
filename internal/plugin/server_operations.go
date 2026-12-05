package plugin

import (
	"context"
	"fmt"
	"strings"

	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/pkg/rpc"
)

// pluginServerOperations is the host side of require("server"). The runtime
// supplies callback handles without passing JS values to the panel.
type pluginServerOperations struct {
	Context      context.Context
	Route        func(string, string, pluginRouteCallback) error
	Static       func(string, string, bool) error
	Call         func(context.Context, string, any) (any, *rpc.JsonRpcError)
	Hook         func(hookKind, string, pluginHookCallback) error
	Presence     func(hookKind, pluginEventCallback) bool
	Inject       func(string, string) error
	Cron         func(string, pluginEventCallback) error
	RPC          func(string, pluginCallback) error
	Notification func(string, models.Configuration, pluginCallback) error
	Config       func() (map[string]any, error)
}

func (m *Manager) serverOperations(inst *Instance) pluginServerOperations {
	return pluginServerOperations{
		Context: inst.ctx,
		Route: func(method, path string, callback pluginRouteCallback) error {
			if !inst.info.Permissions.AllowRoutes || callback == nil || method == "" || !strings.HasPrefix(path, "/") {
				return fmt.Errorf("plugin route is outside its granted capability")
			}
			return m.registerRoute(inst, method, path, callback)
		},
		Static: func(mount, dir string, spa bool) error {
			if !inst.info.Permissions.AllowRoutes || !strings.HasPrefix(mount, "/") || mount == "/" {
				return fmt.Errorf("plugin static mount is outside its granted capability")
			}
			return m.registerStatic(inst, mount, dir, spa)
		},
		Call: func(ctx context.Context, method string, params any) (any, *rpc.JsonRpcError) {
			return m.callPluginHost(ctx, inst, method, params)
		},
		Hook: func(kind hookKind, pattern string, callback pluginHookCallback) error {
			if !inst.info.Permissions.AllowHooks || callback == nil {
				return fmt.Errorf("plugin hook is outside its granted capability")
			}
			switch kind {
			case hookRequest, hookResponse, hookWSConnect, hookWSMessage, hookWSSend, hookWSClose:
			default:
				return fmt.Errorf("invalid plugin hook kind")
			}
			var matcher *hookMatcher
			if pattern != "" {
				parsed, err := parseHookMatcher(pattern)
				if err != nil {
					return err
				}
				if isWSHookKind(string(kind)) && parsed.method != "" {
					return fmt.Errorf("WebSocket hooks require a path matcher")
				}
				matcher = parsed
			}
			return m.registerHook(inst, kind, callback, matcher)
		},
		Presence: func(kind hookKind, callback pluginEventCallback) bool {
			return inst.info.APIVersion < 2 && inst.info.Permissions.AllowHooks && callback != nil &&
				inst.ctx.Err() == nil && bindLegacyPresence(inst, kind, callback)
		},
		Inject: func(head, body string) error {
			if !inst.info.Permissions.AllowHTMLInject {
				return fmt.Errorf("plugin HTML injection is outside its granted capability")
			}
			return m.registerInject(inst, head, body)
		},
		Cron: func(spec string, callback pluginEventCallback) error {
			return m.registerCron(inst, spec, callback)
		},
		RPC: func(method string, callback pluginCallback) error {
			return m.registerRPC(inst, method, callback)
		},
		Notification: func(id string, config models.Configuration, callback pluginCallback) error {
			return m.registerNotificationChannel(inst, id, config, callback)
		},
		Config: func() (map[string]any, error) {
			if current := m.instanceFor(inst.info.Short); current != nil && current != inst {
				return nil, errNotLoaded
			}
			return GetConfiguration(inst.info.Short)
		},
	}
}
