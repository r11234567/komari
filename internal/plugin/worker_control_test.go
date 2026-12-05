package plugin

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestWorkerControlClosesStalledWriter(t *testing.T) {
	input, remoteOutput := io.Pipe()
	remoteInput, output := io.Pipe()
	defer remoteOutput.Close()
	defer remoteInput.Close()
	peer := startWorkerControlWithTimeout(t.Context(), input, output, nil, 50*time.Millisecond)
	result := make(chan error, 1)
	go func() { result <- peer.call(t.Context(), "test.ping", nil, nil) }()
	select {
	case err := <-result:
		require.ErrorIs(t, err, errPluginCallbackUnavailable)
	case <-time.After(2 * time.Second):
		t.Fatal("control writer did not cancel the peer")
	}
	require.ErrorIs(t, context.Cause(peer.ctx), errWorkerControlWriteTimeout)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	closed := make(chan error, 1)
	go func() { _, err := remoteOutput.Write([]byte("closed")); closed <- err }()
	select {
	case err := <-closed:
		require.ErrorIs(t, err, io.ErrClosedPipe)
	case <-ctx.Done():
		t.Fatal("control reader was not closed")
	}
	go func() { _, err := remoteInput.Read(make([]byte, 1)); closed <- err }()
	select {
	case err := <-closed:
		require.ErrorIs(t, err, io.EOF)
	case <-ctx.Done():
		t.Fatal("control writer was not closed")
	}
}
