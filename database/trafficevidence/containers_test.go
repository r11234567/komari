package trafficevidence

import (
	"fmt"
	metrics "github.com/r11234567/komari-proto/gen/go/komari/metrics/v1"
	"testing"
)

func TestMergeContainerPathsWithRepeatedName(t *testing.T) {
	a, b := &metrics.TrafficEvidenceHour{ContainerPathState: "healthy"}, &metrics.TrafficEvidenceHour{ContainerPathState: "partial"}
	for i := range 64 {
		h := a
		if i >= 32 {
			h = b
		}
		h.ContainerPaths = append(h.ContainerPaths, &metrics.TrafficContainerPath{ContainerId: fmt.Sprintf("%064x", i), DisplayName: "web", Path: "uplink", Bytes: &metrics.TrafficEvidenceBytes{RxBytes: 1, TxBytes: uint64(i)}})
	}
	mergeContainers(a, b)
	rx, tx := a.OtherContainerPaths.GetRxBytes(), a.OtherContainerPaths.GetTxBytes()
	for _, r := range a.ContainerPaths {
		rx += r.Bytes.RxBytes
		tx += r.Bytes.TxBytes
	}
	if rx != 64 || tx != 2016 || len(a.ContainerPaths) != 32 || a.ContainerPathState != "partial" {
		t.Fatal(a)
	}
}
