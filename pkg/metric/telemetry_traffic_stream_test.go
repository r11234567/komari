package metric

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestMeasuredTrafficHandlesHostRebootEvenWhenCountersGrew(t *testing.T) {
	before := time.Now().UTC().Add(-time.Minute)
	prior := TrafficSample{Observed: before.UnixNano(), BootID: "boot1", Interfaces: map[string]TrafficCounters{"eth0": {Sent: 100, Received: 15}}}
	sample := TrafficSample{Observed: before.Add(time.Minute).UnixNano(), BootID: "boot2", Booted: before.Add(time.Second).UnixNano(), Interfaces: map[string]TrafficCounters{"eth0": {Sent: 250, Received: 50}, "eth1": {Sent: 900}}}
	result, err := measuredTraffic(prior, &sample, true)
	require.NoError(t, err)
	require.EqualValues(t, 250, result.DeltaUp)
	require.EqualValues(t, 50, result.DeltaDown)
	require.Equal(t, sample.Booted, result.Start)
	require.Equal(t, prior.Observed, result.GapStart)
	sample.BootID = prior.BootID
	result, err = measuredTraffic(prior, &sample, true)
	require.NoError(t, err)
	require.EqualValues(t, 150, result.DeltaUp)
	require.EqualValues(t, 35, result.DeltaDown)
	require.Zero(t, result.GapStart)
}

func TestMeasuredTrafficDoesNotBookWindowsWakeCountersAsNewBytes(t *testing.T) {
	before := time.Date(2026, 11, 30, 15, 45, 49, 0, time.UTC)
	wake := time.Date(2026, 12, 1, 4, 7, 28, 0, time.UTC)
	const wifi = "Wi-Fi"
	const tx, rx = 2502356977, 3133434223
	prior := TrafficSample{Observed: before.UnixNano(), Interfaces: map[string]TrafficCounters{wifi: {Sent: tx, Received: rx}, "Ethernet": {Sent: 1, Received: 2}}}
	for _, row := range []struct {
		at          time.Time
		wifi, wired TrafficCounters
		up, down    int64
		gap         bool
	}{
		{wake, TrafficCounters{}, TrafficCounters{Sent: 1, Received: 2}, 0, 0, true},
		{wake.Add(2 * time.Second), TrafficCounters{}, TrafficCounters{Sent: 1, Received: 4}, 0, 2, true},
		{wake.Add(6 * time.Second), TrafficCounters{Sent: tx, Received: rx}, TrafficCounters{Sent: 2, Received: 7}, 1, 3, true},
		{wake.Add(28 * time.Second), TrafficCounters{Sent: tx + 64184, Received: rx + 64061}, TrafficCounters{Sent: 2, Received: 7}, 64184, 64061, false},
		{wake.Add(34 * time.Second), TrafficCounters{Sent: tx + 64184 + 5_000_000_000, Received: rx + 64061}, TrafficCounters{Sent: 2, Received: 7}, 5_000_000_000, 0, false},
	} {
		sample := TrafficSample{Observed: row.at.UnixNano(), Interfaces: map[string]TrafficCounters{wifi: row.wifi, "Ethernet": row.wired}}
		result, err := measuredTraffic(prior, &sample, true)
		require.NoError(t, err)
		require.Equal(t, row.up, result.DeltaUp, row.at)
		require.Equal(t, row.down, result.DeltaDown, row.at)
		require.Equal(t, row.gap, result.GapStart != 0, row.at)
		// Match prepareTraffic's persistence across reports and server restarts.
		payload, err := json.Marshal(sample)
		require.NoError(t, err)
		prior = TrafficSample{}
		require.NoError(t, json.Unmarshal(payload, &prior))
	}
}

func TestMeasuredTrafficKeepsFreshZeroAndWorkingDirection(t *testing.T) {
	before := time.Now().UTC().Add(-time.Minute)
	prior := TrafficSample{Observed: before.UnixNano(), Interfaces: map[string]TrafficCounters{"a": {Sent: 0, Received: 500}, "b": {Sent: 900}}}
	sample := TrafficSample{Observed: before.Add(5 * time.Second).UnixNano(), Interfaces: map[string]TrafficCounters{"a": {Sent: 11, Received: 0}}}
	result, err := measuredTraffic(prior, &sample, true)
	require.NoError(t, err)
	require.EqualValues(t, 11, result.DeltaUp)
	require.Zero(t, result.DeltaDown)
	require.Equal(t, map[string]uint8{"a": zeroReceived}, sample.ZeroBaselines)
	after := TrafficSample{Observed: before.Add(10 * time.Second).UnixNano(), Interfaces: map[string]TrafficCounters{"a": {Sent: 13, Received: 20}, "b": {Sent: 950}}}
	result, err = measuredTraffic(sample, &after, true)
	require.NoError(t, err)
	require.EqualValues(t, 2, result.DeltaUp)
	require.Zero(t, result.DeltaDown)
	require.Empty(t, after.ZeroBaselines)
}
