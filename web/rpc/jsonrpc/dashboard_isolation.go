package jsonrpc

import (
	"context"
	"errors"

	"github.com/komari-monitor/komari/cmd/flags"
	"github.com/komari-monitor/komari/database/auditlog"
	"github.com/komari-monitor/komari/internal/agentsetup"
	"github.com/komari-monitor/komari/pkg/config"
	"github.com/komari-monitor/komari/pkg/rpc"
	"github.com/komari-monitor/komari/utils/httpsserver"
	"github.com/komari-monitor/komari/utils/tcplisten"
)

func parseDashboardIsolation(raw any) (flags.DashboardIsolation, error) {
	fields, ok := raw.(map[string]any)
	panelListen, listenOK := fields["panel_listen"].(string)
	panelOrigin, panelOK := fields["panel_origin"].(string)
	publicOrigin, publicOK := fields["public_origin"].(string)
	if !ok || len(fields) != 3 || !listenOK || !panelOK || !publicOK ||
		len(panelListen) > 512 || len(panelOrigin) > 512 || len(publicOrigin) > 512 {
		return flags.DashboardIsolation{}, errors.New("invalid dashboard isolation settings")
	}
	return flags.DashboardIsolation{
		PanelListen: panelListen, PanelOrigin: panelOrigin, PublicOrigin: publicOrigin,
	}, nil
}

func saveDashboardIsolation(ctx context.Context, raw any) (any, *rpc.JsonRpcError) {
	settings, err := parseDashboardIsolation(raw)
	if err == nil {
		settings, err = flags.NormalizeStoredDashboardIsolation(settings)
	}
	if err != nil {
		return nil, rpc.MakeError(rpc.InvalidParams, err.Error(), nil)
	}

	if addr := settings.PanelListen; addr != "" {
		https, err := httpsserver.LoadSettings()
		if err != nil {
			return nil, rpc.MakeError(rpc.InternalError, "failed to load HTTPS settings: "+err.Error(), nil)
		}
		if flags.ListenerAddressesOverlap(addr, agentsetup.DedicatedAddress()) ||
			(https.Enabled && flags.ListenerAddressesOverlap(addr, https.Listen)) {
			return nil, rpc.MakeError(rpc.InvalidParams, "the management listener conflicts with a configured HTTPS or Agent listener", nil)
		}
		if addr != flags.EffectivePanelListen() {
			listener, err := tcplisten.ListenContext(ctx, "tcp", addr)
			if err != nil {
				return nil, rpc.MakeError(rpc.InvalidParams, "the management listener address cannot be bound: "+err.Error(), nil)
			}
			_ = listener.Close()
		}
	}
	if err := config.Set(config.DashboardIsolationKey, settings); err != nil {
		return nil, rpc.MakeError(rpc.InternalError, "failed to save dashboard isolation settings: "+err.Error(), nil)
	}
	actor, ip := auditActor(ctx)
	auditlog.Log(ip, actor, "update dashboard listener isolation (applies after restart)", "warn")
	return nil, nil
}
