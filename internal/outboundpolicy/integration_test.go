package outboundpolicy

import (
	"testing"

	"github.com/komari-monitor/komari/cmd/flags"
	"github.com/stretchr/testify/require"
)

func TestIntegrationDestinations(t *testing.T) {
	previous := flags.Listen
	flags.Listen = ":35938"
	t.Cleanup(func() { flags.Listen = previous })
	t.Setenv("KOMARI_PANEL_ORIGIN", "https://panel.example")
	t.Setenv("KOMARI_AGENT_PQ_LISTEN", "127.0.0.1:8282")

	for _, allowed := range []string{
		"172.18.0.9:80", "100.70.0.2:80", "[fd00::2]:443", "127.0.0.1:8383", "1.1.1.1:443",
	} {
		require.NoError(t, CheckIntegrationDestination("gotify:80", allowed), allowed)
	}
	for _, blocked := range []string{
		"169.254.169.254:80", "[fd00:ec2::254]:80", "168.63.129.16:80",
		"100.100.100.100:80", "[fd7a:115c:a1e0::53]:80", "127.0.0.1:35938", "127.0.0.1:8282",
	} {
		require.ErrorIs(t, CheckIntegrationDestination("service:80", blocked), ErrIntegrationDestination, blocked)
	}
	require.ErrorIs(t, CheckIntegrationDestination("panel.example.:443", "172.18.0.3:443"), ErrIntegrationDestination)
}
