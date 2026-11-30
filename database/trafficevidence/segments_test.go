package trafficevidence

import (
	"path/filepath"
	"testing"
	"time"

	metrics "github.com/r11234567/komari-proto/gen/go/komari/metrics/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestTrafficEvidenceSegmentsRestartRetryAndDeletion(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "evidence.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	ctx := t.Context()
	now := time.Now().UTC()
	hour := now.Truncate(time.Hour).Add(-time.Hour)
	put := func(id string, from, end time.Duration, bytes uint64) error {
		stamp := hour.Add(end)
		row := &metrics.TrafficEvidenceHour{
			SegmentId: id, HourUtc: timestamppb.New(hour), Through: timestamppb.New(stamp),
			Coverage: &metrics.TrafficEvidenceCoverage{
				ObservedSince: timestamppb.New(hour.Add(from)), CoveredSeconds: uint32((end - from) / time.Second),
				ObservationScope: "interface_counters", Sampler: "classic_tc", InterfaceName: "eth0",
			},
			Observed: &metrics.TrafficEvidenceBytes{RxBytes: bytes},
			LocalExchanges: []*metrics.TrafficLocalExchange{{
				SourceWorkload: "init.scope", TargetWorkload: "rescue.service",
				Transport: "unix", Bytes: 1000 * bytes,
			}},
		}
		raw, err := proto.Marshal(row)
		require.NoError(t, err)
		return s.Put(ctx, "node", Hour, id, stamp, hour, time.Time{}, now, raw, nil, false)
	}
	require.NoError(t, put("before", 0, time.Minute, 10))
	require.NoError(t, put("before", 0, 2*time.Minute, 20))
	require.NoError(t, put("before", 0, time.Minute, 10)) // out-of-order retry
	require.NoError(t, put("after", 3*time.Minute, 4*time.Minute, 7))
	require.NoError(t, put("after", 3*time.Minute, 5*time.Minute, 9))
	require.NoError(t, put("after", 3*time.Minute, 5*time.Minute, 9)) // identical upload retry
	require.ErrorIs(t, put("overlap", time.Minute, 4*time.Minute, 100), ErrSegmentConflict)
	require.ErrorIs(t, put("after", 3*time.Minute, 6*time.Minute, 8), ErrSegmentConflict)
	hours, err := s.HourWindow(ctx, "node", now, 3)
	require.NoError(t, err)
	require.Len(t, hours, 1)
	result := new(metrics.TrafficEvidenceHour)
	require.NoError(t, proto.Unmarshal(hours[0].Summary, result))
	require.EqualValues(t, 29, result.Observed.RxBytes)
	require.Zero(t, result.Observed.TxBytes)
	require.Len(t, result.LocalExchanges, 1)
	require.EqualValues(t, 29000, result.LocalExchanges[0].Bytes)
	require.EqualValues(t, 240, result.Coverage.CoveredSeconds)
	require.Equal(t, hour.Add(5*time.Minute), result.Through.AsTime())
	var rows int
	require.NoError(t, s.db.QueryRowContext(ctx, "SELECT count(*) FROM evidence WHERE agent_id='node'").Scan(&rows))
	require.Equal(t, 2, rows)
	require.NoError(t, s.DeleteAgent(ctx, "node"))
	require.NoError(t, put("late", 6*time.Minute, 7*time.Minute, 20))
	hours, err = s.HourWindow(ctx, "node", now, 3)
	require.NoError(t, err)
	require.Empty(t, hours)
}
