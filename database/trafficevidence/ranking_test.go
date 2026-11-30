package trafficevidence

import (
	"fmt"
	metrics "github.com/r11234567/komari-proto/gen/go/komari/metrics/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
	"testing"
	"time"
)

func TestRankAfterAllSegments(t *testing.T) {
	stamp := timestamppb.New(time.Now().UTC().Truncate(time.Hour))
	var rows []CurrentHour
	for i := range 3 {
		h := &metrics.TrafficEvidenceHour{HourUtc: stamp, SocketProgramState: "healthy"}
		if i != 1 {
			h.SocketPrograms = append(h.SocketPrograms, &metrics.TrafficSocketProgram{Workload: "session", Comm: "curl", Bytes: &metrics.TrafficEvidenceBytes{RxBytes: 8}})
		}
		for j := range 15 {
			h.SocketPrograms = append(h.SocketPrograms, &metrics.TrafficSocketProgram{Workload: "session", Comm: fmt.Sprintf("%d-%d", i, j), Bytes: &metrics.TrafficEvidenceBytes{RxBytes: 10}})
		}
		raw, _ := proto.Marshal(h)
		rows = append(rows, CurrentHour{Summary: raw})
	}
	got, err := combineHourRows(rows)
	if err != nil || len(got) != 1 {
		t.Fatal(got, err)
	}
	h := new(metrics.TrafficEvidenceHour)
	if err := proto.Unmarshal(got[0].Summary, h); err != nil {
		t.Fatal(err)
	}
	if h.SocketPrograms[0].Comm != "curl" || h.SocketPrograms[0].Bytes.RxBytes != 16 || h.OtherSocketPrograms.GetRxBytes() != 300 {
		t.Fatal(h.SocketPrograms, h.OtherSocketPrograms)
	}
}
