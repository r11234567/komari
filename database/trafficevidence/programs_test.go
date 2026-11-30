package trafficevidence

import (
	"fmt"
	metrics "github.com/r11234567/komari-proto/gen/go/komari/metrics/v1"
	"testing"
)

func TestProgramSegmentLimitPreservesBothDirections(t *testing.T) {
	a := &metrics.TrafficEvidenceHour{SocketProgramState: "healthy"}
	b := &metrics.TrafficEvidenceHour{SocketProgramState: "partial"}
	for i := range 32 {
		h := a
		if i >= 16 {
			h = b
		}
		h.SocketPrograms = append(h.SocketPrograms, &metrics.TrafficSocketProgram{Workload: "root-cgroup", Comm: fmt.Sprint(i), Bytes: &metrics.TrafficEvidenceBytes{RxBytes: 1, TxBytes: uint64(i)}})
	}
	mergePrograms(a, b)
	rx, tx := a.OtherSocketPrograms.GetRxBytes(), a.OtherSocketPrograms.GetTxBytes()
	for _, r := range a.SocketPrograms {
		rx += r.Bytes.RxBytes
		tx += r.Bytes.TxBytes
	}
	if len(a.SocketPrograms) != 16 || rx != 32 || tx != 496 || a.SocketProgramState != "partial" {
		t.Fatal(a)
	}
}
