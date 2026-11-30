package trafficevidence

import (
	"cmp"
	metrics "github.com/r11234567/komari-proto/gen/go/komari/metrics/v1"
	"slices"
)

func mergePrograms(a, b *metrics.TrafficEvidenceHour) {
	if a.SocketProgramState == "" && b.SocketProgramState == "" {
		return
	}
	if a.SocketProgramState != b.SocketProgramState {
		a.SocketProgramState = "partial"
	}
	by := map[[2]string]*metrics.TrafficEvidenceBytes{}
	for _, r := range append(a.SocketPrograms, b.SocketPrograms...) {
		k := [2]string{r.Workload, r.Comm}
		by[k] = addCounts(by[k], r.Bytes)
	}
	a.SocketPrograms = nil
	for k, n := range by {
		a.SocketPrograms = append(a.SocketPrograms, &metrics.TrafficSocketProgram{Workload: k[0], Comm: k[1], Bytes: n})
	}
	slices.SortFunc(a.SocketPrograms, func(x, y *metrics.TrafficSocketProgram) int {
		return cmp.Or(cmp.Compare(addOctets(y.Bytes.RxBytes, y.Bytes.TxBytes), addOctets(x.Bytes.RxBytes, x.Bytes.TxBytes)), cmp.Compare(x.Workload, y.Workload), cmp.Compare(x.Comm, y.Comm))
	})
	if b.OtherSocketPrograms != nil {
		a.OtherSocketPrograms = addCounts(a.OtherSocketPrograms, b.OtherSocketPrograms)
	}
	if len(a.SocketPrograms) > 16 {
		for _, r := range a.SocketPrograms[16:] {
			a.OtherSocketPrograms = addCounts(a.OtherSocketPrograms, r.Bytes)
		}
		a.SocketPrograms = a.SocketPrograms[:16]
	}
}
