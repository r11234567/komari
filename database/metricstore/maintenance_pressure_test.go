package metricstore

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestOptionalMaintenanceBusyPingBacklogThreshold(t *testing.T) {
	pingWrites.Lock()
	orig := pingWrites.pending
	pingWrites.pending = make([]pingWrite, optionalMaintenancePingBacklogLimit-1)
	pingWrites.Unlock()
	t.Cleanup(func() {
		pingWrites.Lock()
		pingWrites.pending = orig
		pingWrites.Unlock()
	})

	now := time.Now()
	if !OptionalHostMaintenanceBusy(now) {
		require.False(t, OptionalMaintenanceBusy(now), "small ping backlog below threshold should not block maintenance")
	}

	pingWrites.Lock()
	pingWrites.pending = make([]pingWrite, optionalMaintenancePingBacklogLimit)
	pingWrites.Unlock()

	require.True(t, OptionalMaintenanceBusy(now), "heavy ping backlog at threshold should pause maintenance")
}
