package trafficevidence

import (
	metrics "github.com/r11234567/komari-proto/gen/go/komari/metrics/v1"
	"strconv"
	"testing"
)

func TestBoundLocalExchangeSegments(t *testing.T) {
	a, b := &metrics.TrafficEvidenceHour{LocalTcpState: "healthy"}, &metrics.TrafficEvidenceHour{LocalTcpState: "partial"}
	for i := range 64 {
		r := &metrics.TrafficLocalExchange{SourceWorkload: strconv.Itoa(i), TargetWorkload: "proxy.service", Transport: "tcp", Bytes: uint64(i + 1)}
		if i < 32 {
			a.LocalExchanges = append(a.LocalExchanges, r)
		} else {
			b.LocalExchanges = append(b.LocalExchanges, r)
		}
	}
	mergeExchanges(a, b)
	sum := a.OtherLocalExchangeBytes
	for _, r := range a.LocalExchanges {
		sum += r.Bytes
	}
	if sum != 2080 || len(a.LocalExchanges) != 32 || a.LocalTcpState != "partial" {
		t.Fatal(a)
	}
}
