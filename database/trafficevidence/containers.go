package trafficevidence

import (
	"cmp"
	metrics "github.com/r11234567/komari-proto/gen/go/komari/metrics/v1"
	"slices"
)

func mergeContainers(a, b *metrics.TrafficEvidenceHour) {
	if a.ContainerPathState != b.ContainerPathState {
		a.ContainerPathState = "partial"
	}
	by := map[[3]string]*metrics.TrafficContainerPath{}
	for _, r := range append(a.ContainerPaths, b.ContainerPaths...) {
		k := [3]string{r.ContainerId, r.Path, r.PeerWorkload}
		prev := by[k]
		name := prev.GetDisplayName()
		if name == "" {
			name = r.DisplayName
		}
		by[k] = &metrics.TrafficContainerPath{ContainerId: r.ContainerId, DisplayName: name, Path: r.Path, PeerWorkload: r.PeerWorkload, Bytes: addCounts(prev.GetBytes(), r.Bytes)}
	}
	a.ContainerPaths = nil
	for _, r := range by {
		a.ContainerPaths = append(a.ContainerPaths, r)
	}
	slices.SortFunc(a.ContainerPaths, func(x, y *metrics.TrafficContainerPath) int {
		return cmp.Or(cmp.Compare(addOctets(y.Bytes.GetRxBytes(), y.Bytes.GetTxBytes()), addOctets(x.Bytes.GetRxBytes(), x.Bytes.GetTxBytes())), cmp.Compare(x.ContainerId, y.ContainerId), cmp.Compare(x.Path, y.Path), cmp.Compare(x.PeerWorkload, y.PeerWorkload))
	})
	if b.OtherContainerPaths != nil {
		a.OtherContainerPaths = addCounts(a.OtherContainerPaths, b.OtherContainerPaths)
	}
	if len(a.ContainerPaths) > 32 {
		for _, r := range a.ContainerPaths[32:] {
			a.OtherContainerPaths = addCounts(a.OtherContainerPaths, r.Bytes)
		}
		a.ContainerPaths = a.ContainerPaths[:32]
	}
}
