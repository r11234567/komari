package plugin

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestWorkerEgressPrivateGrantAndRevocation(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	upstream, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer upstream.Close()
	endpoint := upstream.Addr().String()
	grant := EgressGrant{Endpoint: endpoint, IP: "127.0.0.1"}
	var enabled atomic.Bool
	broker, err := startWorkerEgress(ctx, dir, func(endpoint string, ip netip.Addr) (EgressGrant, bool, bool) {
		allowed := enabled.Load() && endpoint == grant.Endpoint
		return grant, allowed && grant.matchesIP(ip), allowed
	})
	require.NoError(t, err)
	defer broker.Close()
	_, err = dialWorkerEgress(ctx, broker.path, "tcp4", endpoint)
	require.ErrorIs(t, err, errWorkerEgressPolicy)

	enabled.Store(true)
	_, port, _ := net.SplitHostPort(endpoint)
	_, err = dialWorkerEgress(ctx, broker.path, "tcp4", net.JoinHostPort("127.0.0.2", port))
	require.ErrorIs(t, err, errWorkerEgressPolicy)
	client, err := dialWorkerEgress(ctx, broker.path, "tcp4", endpoint)
	require.NoError(t, err)
	defer client.Close()
	server, err := upstream.Accept()
	require.NoError(t, err)
	defer server.Close()
	deadline, _ := ctx.Deadline()
	require.NoError(t, client.SetDeadline(deadline))
	require.NoError(t, server.SetDeadline(deadline))
	_, err = server.Write([]byte("ready"))
	require.NoError(t, err)
	var data [5]byte
	_, err = io.ReadFull(client, data[:])
	require.NoError(t, err)
	require.Equal(t, "ready", string(data[:]))

	workerEgressPolicyMu.Lock()
	enabled.Store(false)
	broker.revoke(grant)
	workerEgressPolicyMu.Unlock()
	_, err = client.Read(data[:])
	require.ErrorIs(t, err, io.EOF)
	_, err = server.Read(data[:])
	require.True(t, errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed), "upstream remained open: %v", err)
	_, err = dialWorkerEgress(ctx, broker.path, "tcp4", endpoint)
	require.ErrorIs(t, err, errWorkerEgressPolicy)
}

func TestWorkerEgressChecksEveryResolvedAddressForPrivatePolicy(t *testing.T) {
	grant := EgressGrant{Endpoint: "gotify:80", CIDR: "172.18.0.0/24"}
	broker := &workerEgress{allowed: func(endpoint string, ip netip.Addr) (EgressGrant, bool, bool) {
		return grant, grant.Endpoint == endpoint && grant.matchesIP(ip), grant.Endpoint == endpoint
	}}
	for _, address := range []string{"172.18.0.5:80", "172.18.0.9:80"} {
		got, private, err := broker.checkDestination("tcp4", grant.Endpoint, address, nil)
		require.NoError(t, err)
		require.True(t, private)
		require.Equal(t, grant, got)
	}
	for _, address := range []string{"172.18.1.9:80", "1.1.1.1:80", "100.100.100.100:80", "169.254.169.254:80"} {
		_, _, err := broker.checkDestination("tcp4", grant.Endpoint, address, nil)
		require.ErrorIs(t, err, errWorkerEgressPolicy)
	}
}
