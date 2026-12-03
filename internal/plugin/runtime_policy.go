package plugin

import (
	"errors"
	"strings"

	"github.com/komari-monitor/komari/database/models"
)

// MarketRestriction describes published plugins whose required behavior the
// fork cannot grant. Capability checks still apply to manually uploaded ZIPs.
func MarketRestriction(short string) string {
	switch strings.ToLower(strings.TrimSpace(short)) {
	case "admin-path", "cloudflare-tunnel", "github-proxy", "komari-gfw",
		"komari-otp-login", "komari-passkey", "onebox-bridge", "tailscale-status":
		return "blocked"
	case "fix-1-5-0-theme-404":
		return "not_applicable"
	default:
		return ""
	}
}

func checkPluginRuntimePolicy(info models.Plugin) error {
	if IsRetiredPlugin(info.Short) {
		return errors.New("legacy Passkey plugin is retired; configure native Passkey instead")
	}
	switch MarketRestriction(info.Short) {
	case "blocked":
		return errors.New("plugin requires a protected host or control-plane capability")
	case "not_applicable":
		return errors.New("historical theme patch does not apply to this fork")
	}
	if info.Permissions.AllowExec || info.Permissions.AllowListen || info.Permissions.AllowAllFileAccess {
		return errors.New("host execution, listener sockets and unrestricted file access are prohibited for plugins")
	}
	return nil
}
