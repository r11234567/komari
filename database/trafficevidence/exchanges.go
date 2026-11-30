package trafficevidence

import (
	"cmp"
	metrics "github.com/r11234567/komari-proto/gen/go/komari/metrics/v1"
	"slices"
)

func mergeExchanges(a, b *metrics.TrafficEvidenceHour) {
	if a.LocalTcpState != b.LocalTcpState {
		a.LocalTcpState = "partial"
	}
	if a.LocalUnixState != b.LocalUnixState {
		a.LocalUnixState = "partial"
	}
	sums := map[[3]string]uint64{}
	for _, r := range append(a.LocalExchanges, b.LocalExchanges...) {
		k := [3]string{r.SourceWorkload, r.TargetWorkload, r.Transport}
		sums[k] = addOctets(sums[k], r.Bytes)
	}
	a.LocalExchanges = nil
	for k, n := range sums {
		a.LocalExchanges = append(a.LocalExchanges, &metrics.TrafficLocalExchange{SourceWorkload: k[0], TargetWorkload: k[1], Transport: k[2], Bytes: n})
	}
	slices.SortFunc(a.LocalExchanges, func(x, y *metrics.TrafficLocalExchange) int {
		return cmp.Or(cmp.Compare(y.Bytes, x.Bytes), cmp.Compare(x.SourceWorkload, y.SourceWorkload), cmp.Compare(x.TargetWorkload, y.TargetWorkload), cmp.Compare(x.Transport, y.Transport))
	})
	a.OtherLocalExchangeBytes = addOctets(a.OtherLocalExchangeBytes, b.OtherLocalExchangeBytes)
	if len(a.LocalExchanges) > 32 {
		for _, r := range a.LocalExchanges[32:] {
			a.OtherLocalExchangeBytes = addOctets(a.OtherLocalExchangeBytes, r.Bytes)
		}
		a.LocalExchanges = a.LocalExchanges[:32]
	}
}
