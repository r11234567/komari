package trafficevidence

import (
	"github.com/stretchr/testify/require"
	"path/filepath"
	"testing"
	"time"
)

func TestDeliveryRetriesOnlyFailedChannelAfterReopen(t *testing.T) {
	ctx := t.Context()
	at := time.Now()
	path := filepath.Join(t.TempDir(), "store.db")
	s, err := Open(path)
	require.NoError(t, err)
	put := func() {
		_, e := s.PutWithDelivery(ctx, "node", Incident, "usage", at, at, at, at, []byte("summary"), nil, true, at, "good", "retry")
		require.NoError(t, e)
	}
	put()
	seen := map[string]bool{}
	for range 2 {
		d, e := s.ClaimDelivery(ctx, at)
		require.NoError(t, e)
		require.NotNil(t, d)
		seen[d.Channel] = true
		require.NoError(t, s.FinishDelivery(ctx, d, at, d.Channel == "retry"))
	}
	require.Len(t, seen, 2)
	require.NoError(t, s.Close())
	s, err = Open(path)
	require.NoError(t, err)
	defer s.Close()
	put()
	d, err := s.ClaimDelivery(ctx, at)
	require.NoError(t, err)
	require.Nil(t, d)
	d, err = s.ClaimDelivery(ctx, at.Add(time.Minute))
	require.NoError(t, err)
	require.Equal(t, "retry", d.Channel)
	require.NoError(t, s.DeleteAgent(ctx, "node"))
	d, err = s.ClaimDelivery(ctx, at.Add(time.Hour))
	require.NoError(t, err)
	require.Nil(t, d)
}
