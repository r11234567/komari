package connectapi

import (
	metrics "github.com/r11234567/komari-proto/gen/go/komari/metrics/v1"
	"testing"
)

func TestValidateSocketDetails(t *testing.T) {
	h := &metrics.TrafficEvidenceHour{}
	if !validPrograms(h) {
		t.Fatal("old agent rejected")
	}
	r := &metrics.TrafficSocketProgram{Workload: "session-33.scope", Comm: "curl", Bytes: &metrics.TrafficEvidenceBytes{RxBytes: 100}}
	h.SocketProgramState = "healthy"
	h.SocketPrograms = []*metrics.TrafficSocketProgram{r}
	if validPrograms(h) {
		t.Fatal("legacy hour with new dimensions accepted")
	}
	h.SegmentId = "s"
	if !validPrograms(h) {
		t.Fatal("valid segment rejected")
	}
	h.SocketPrograms = append(h.SocketPrograms, r)
	if validPrograms(h) {
		t.Fatal("duplicate accepted")
	}
	h.SocketPrograms = h.SocketPrograms[:1]
	r.Comm = "/proc/1/exe"
	if validPrograms(h) {
		t.Fatal("raw path accepted")
	}
}
