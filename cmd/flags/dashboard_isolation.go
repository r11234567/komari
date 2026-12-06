package flags

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/komari-monitor/komari/pkg/requestmeta"
)

// DashboardIsolation is saved as one setting so the two origins and their
// listener are always applied together on startup. An empty value uses the
// combined listener.
type DashboardIsolation struct {
	PanelListen  string `json:"panel_listen"`
	PanelOrigin  string `json:"panel_origin"`
	PublicOrigin string `json:"public_origin"`
}

// StoredDashboardIsolation is set during bootstrap, before serving requests.
var StoredDashboardIsolation DashboardIsolation

func StartupDashboardIsolation() DashboardIsolation {
	return DashboardIsolation{
		PanelListen:  firstNonEmptyTrimmed(PanelListen, os.Getenv("KOMARI_PANEL_LISTEN")),
		PanelOrigin:  firstNonEmptyTrimmed(PanelOrigin, os.Getenv("KOMARI_PANEL_ORIGIN")),
		PublicOrigin: firstNonEmptyTrimmed(PublicOrigin, os.Getenv("KOMARI_PUBLIC_ORIGIN")),
	}
}

func effectiveDashboardIsolation() DashboardIsolation {
	startup := StartupDashboardIsolation()
	if startup.PanelListen != "" {
		return startup
	}
	return DashboardIsolation{
		PanelListen:  StoredDashboardIsolation.PanelListen,
		PanelOrigin:  firstNonEmptyTrimmed(startup.PanelOrigin, StoredDashboardIsolation.PanelOrigin),
		PublicOrigin: firstNonEmptyTrimmed(startup.PublicOrigin, StoredDashboardIsolation.PublicOrigin),
	}
}

// NormalizeStoredDashboardIsolation validates a Web-managed configuration.
// Explicit startup origins are reused when they are already configured.
func NormalizeStoredDashboardIsolation(settings DashboardIsolation) (DashboardIsolation, error) {
	startup := StartupDashboardIsolation()
	if startup.PanelListen != "" {
		return DashboardIsolation{}, errors.New("the management listener is configured by server startup settings")
	}
	if settings == (DashboardIsolation{}) {
		return settings, nil
	}
	host, port, err := net.SplitHostPort(strings.TrimSpace(settings.PanelListen))
	if err != nil {
		return DashboardIsolation{}, errors.New("enter a management listener address, for example 127.0.0.1:25775")
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return DashboardIsolation{}, errors.New("management listener port must be between 1 and 65535")
	}
	settings.PanelListen = net.JoinHostPort(host, strconv.FormatUint(n, 10))
	for _, entry := range []struct {
		label   string
		value   *string
		startup string
	}{
		{"management", &settings.PanelOrigin, startup.PanelOrigin},
		{"public dashboard", &settings.PublicOrigin, startup.PublicOrigin},
	} {
		origin, err := requestmeta.NormalizeOrigin(strings.TrimSuffix(firstNonEmptyTrimmed(entry.startup, *entry.value), "/"))
		if err != nil {
			return DashboardIsolation{}, fmt.Errorf("invalid %s origin: %w", entry.label, err)
		}
		*entry.value = origin
	}
	if err := validateSplitListeners(settings); err != nil {
		return DashboardIsolation{}, err
	}
	return settings, nil
}

// ListenerAddressesOverlap checks fixed TCP port conflicts, including a
// wildcard listener that already covers the other address.
func ListenerAddressesOverlap(first, second string) bool {
	firstHost, firstPort, firstErr := net.SplitHostPort(first)
	secondHost, secondPort, secondErr := net.SplitHostPort(second)
	if firstErr != nil || secondErr != nil {
		return false
	}
	a, aErr := strconv.ParseUint(firstPort, 10, 16)
	b, bErr := strconv.ParseUint(secondPort, 10, 16)
	if aErr != nil || bErr != nil || a == 0 || a != b {
		return false
	}
	firstHost, secondHost = canonicalListenHost(firstHost), canonicalListenHost(secondHost)
	return firstHost == secondHost || firstHost == "*" || secondHost == "*"
}
