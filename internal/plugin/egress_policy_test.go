package plugin

import (
	"errors"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/cmd/flags"
	"github.com/stretchr/testify/require"
)

func TestPluginEgressValidatesExactAddress(t *testing.T) {
	grant, err := ValidateEgressGrant(EgressGrant{Endpoint: "GOTIFY.LAN.:08080", IP: "::ffff:192.168.1.20"})
	require.NoError(t, err)
	require.Equal(t, EgressGrant{Endpoint: "gotify.lan:8080", IP: "192.168.1.20"}, grant)
	for _, invalid := range []EgressGrant{
		{Endpoint: "*.lan:8080", IP: "192.168.1.20"},
		{Endpoint: "192.168.1.21:8080", IP: "192.168.1.20"},
		{Endpoint: "gotify.lan:0", IP: "192.168.1.20"},
		{Endpoint: "gotify.lan:8080", IP: "8.8.8.8"},
		{Endpoint: "gotify.lan:8080", IP: "169.254.169.254"},
		{Endpoint: "gotify.lan:8080", IP: "fd00:ec2::254"},
		{Endpoint: "gotify.lan:8080", IP: "fe80::1%eth0"},
	} {
		_, err := ValidateEgressGrant(invalid)
		require.Error(t, err, "%+v", invalid)
	}
}

func TestPluginEgressCannotGrantLocalKomariListeners(t *testing.T) {
	previous := flags.Listen
	flags.Listen = ":35938"
	t.Cleanup(func() { flags.Listen = previous })
	t.Setenv("KOMARI_PANEL_LISTEN", "127.0.0.1:8282")
	t.Setenv("KOMARI_PANEL_ORIGIN", "https://panel.lan")
	for _, endpoint := range []string{"127.0.0.1:35938", "loopback.lan:8282", "panel.lan:443"} {
		_, err := ValidateEgressGrant(EgressGrant{Endpoint: endpoint, IP: "127.0.0.1"})
		require.ErrorContains(t, err, "local Komari listener")
	}
	_, err := ValidateEgressGrant(EgressGrant{Endpoint: "127.0.0.1:8383", IP: "127.0.0.1"})
	require.NoError(t, err)
}

func TestPluginEgressBindsAuthorizationToPackageAndRevision(t *testing.T) {
	withTempDataDir(t)
	Init(gin.New())
	initial := stageReviewFixture(t, "1.0", reviewScript("first"))
	_, _, _, err := PluginEgress("review")
	require.ErrorIs(t, err, ErrEgressConflict)
	decideFixture(t, initial, "activate")
	digest, grants, revision, err := PluginEgress("review")
	require.NoError(t, err)
	require.Equal(t, initial.Digest, digest)
	require.Empty(t, grants)
	grant := EgressGrant{Endpoint: "gotify.lan:8080", IP: "192.168.1.20"}
	denied := errors.New("missing 2FA")
	require.ErrorIs(t, SetPluginEgress("review", digest, revision, grant, false, func() error { return denied }), denied)
	require.NoError(t, SetPluginEgress("review", digest, revision, grant, false, func() error { return nil }))
	_, grants, updated, err := PluginEgress("review")
	require.NoError(t, err)
	require.Equal(t, []EgressGrant{grant}, grants)
	require.Equal(t, revision+1, updated)
	require.ErrorIs(t, SetPluginEgress("review", digest, revision, grant, true, nil), ErrEgressConflict)
	require.NoError(t, SetPluginEgress("review", digest, updated, grant, true, nil))
	require.NoError(t, SetPluginEgress("review", digest, updated+1, grant, false, func() error { return nil }))
	next := stageReviewFixture(t, "1.1", reviewScript("updated"))
	decideFixture(t, next, "activate")
	digest, grants, _, err = PluginEgress("review")
	require.NoError(t, err)
	require.Equal(t, next.Digest, digest)
	require.Empty(t, grants)
}
