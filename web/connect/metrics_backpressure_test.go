package connectapi

import (
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/require"
)

func TestMetricWriteBusyDistinctFromMetricReadBusy(t *testing.T) {
	writeErr := metricWriteBusy(2 * time.Second)
	readErr := metricReadBusy(2 * time.Second)

	var wce, rce *connect.Error
	require.ErrorAs(t, writeErr, &wce)
	require.ErrorAs(t, readErr, &rce)

	require.Equal(t, connect.CodeResourceExhausted, wce.Code())
	require.Equal(t, "2", wce.Meta().Get("Retry-After"))
	require.Contains(t, wce.Message(), "ingestion spool is full")
	require.NotEqual(t, rce.Message(), wce.Message())
}
