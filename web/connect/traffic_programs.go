package connectapi

import (
	metrics "github.com/r11234567/komari-proto/gen/go/komari/metrics/v1"
	"regexp"
)

var commLabel = regexp.MustCompile(`^[a-zA-Z0-9_.@:-]{1,16}$`)

func validPrograms(h *metrics.TrafficEvidenceHour) bool {
	switch h.SocketProgramState {
	case "":
		return len(h.SocketPrograms) == 0 && h.OtherSocketPrograms == nil
	case "partial", "healthy", "unavailable":
	default:
		return false
	}
	if h.SegmentId == "" || len(h.SocketPrograms) > 16 {
		return false
	}
	keys := map[[2]string]bool{}
	for _, row := range h.SocketPrograms {
		if row == nil || row.Bytes == nil || !workloadLabel.MatchString(row.Workload) || !commLabel.MatchString(row.Comm) {
			return false
		}
		key := [2]string{row.Workload, row.Comm}
		if keys[key] {
			return false
		}
		keys[key] = true
	}
	return true
}
func cleanPrograms(rows []*metrics.TrafficSocketProgram) []*metrics.TrafficSocketProgram {
	var out []*metrics.TrafficSocketProgram
	for _, r := range rows {
		out = append(out, &metrics.TrafficSocketProgram{Workload: r.Workload, Comm: r.Comm, Bytes: cleanEvidenceBytes(r.Bytes)})
	}
	return out
}
func optionalCounts(v *metrics.TrafficEvidenceBytes) *metrics.TrafficEvidenceBytes {
	if v == nil {
		return nil
	}
	return cleanEvidenceBytes(v)
}
