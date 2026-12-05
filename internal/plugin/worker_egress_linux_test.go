package plugin

import (
	"context"
	"errors"
	"io"
	"net"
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
	broker, err := startWorkerEgress(ctx, dir, func(candidate EgressGrant) bool {
		return enabled.Load() && candidate == grant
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
