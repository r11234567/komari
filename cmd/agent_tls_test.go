package cmd

import (
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/komari-monitor/komari/internal/testagenttls"
	"github.com/r11234567/komari-proto/agenttransport"
	"github.com/stretchr/testify/require"
)

func TestPostQuantumListenerRotatesCertificateOnNewConnections(t *testing.T) {
	cert, key, ca := testagenttls.Make(t)
	nextCert, nextKey, nextCA := testagenttls.Make(t)
	read := func(path string) []byte {
		t.Helper()
		value, err := os.ReadFile(path)
		require.NoError(t, err)
		return value
	}
	roots := filepath.Join(t.TempDir(), "roots.pem")
	require.NoError(t, os.WriteFile(roots, append(read(ca), read(nextCA)...), 0o600))
	cfg, err := agentTLSConfig(cert, key, 0)
	require.NoError(t, err)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := newAgentTLSServer(listener.Addr().String(), http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ready")
	}), cfg)
	done := make(chan error, 1)
	go func() { done <- server.ServeTLS(listener, "", "") }()
	t.Cleanup(func() {
		require.NoError(t, server.Close())
		require.ErrorIs(t, <-done, http.ErrServerClosed)
	})
	origin := "https://" + listener.Addr().String()
	client := func() *http.Client {
		t.Helper()
		value, err := agenttransport.NewClient(nil, origin, roots)
		require.NoError(t, err)
		t.Cleanup(value.CloseIdleConnections)
		return value
	}
	get := func(c *http.Client) []byte {
		t.Helper()
		response, err := c.Get(origin)
		require.NoError(t, err)
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		require.NoError(t, err)
		require.Equal(t, "ready", string(body))
		return response.TLS.PeerCertificates[0].Raw
	}
	first := client()
	original := get(first)
	require.NoError(t, os.WriteFile(cert, read(nextCert), 0o600))
	require.Equal(t, original, get(client()), "an incomplete replacement should retain the original certificate")
	require.NoError(t, os.WriteFile(key, read(nextKey), 0o600))
	require.NotEqual(t, original, get(client()), "a new connection should use the renewed certificate")
	require.Equal(t, original, get(first), "the original connection should stay open")
}
