package connectapi

import metrics "github.com/r11234567/komari-proto/gen/go/komari/metrics/v1"

func detailState(s string) bool { return s == "healthy" || s == "partial" || s == "unavailable" }
func validExchanges(h *metrics.TrafficEvidenceHour) bool {
	if h.LocalTcpState == "" && h.LocalUnixState == "" {
		return len(h.LocalExchanges) == 0 && h.OtherLocalExchangeBytes == 0 && h.SystemExchangeTotals == nil
	}
	if h.SegmentId == "" || len(h.LocalExchanges) > 32 || !detailState(h.LocalTcpState) || !detailState(h.LocalUnixState) {
		return false
	}
	if s := h.SystemExchangeTotals; s != nil && (s.External == nil || (!s.Incomplete && (h.LocalTcpState != "healthy" || h.LocalUnixState != "healthy"))) {
		return false
	}
	seen := map[[3]string]bool{}
	for _, r := range h.LocalExchanges {
		if r == nil || !workloadLabel.MatchString(r.SourceWorkload) || !workloadLabel.MatchString(r.TargetWorkload) || r.SourceWorkload == r.TargetWorkload || r.Bytes == 0 || (r.Transport != "tcp" && r.Transport != "unix") {
			return false
		}
		k := [3]string{r.SourceWorkload, r.TargetWorkload, r.Transport}
		if seen[k] {
			return false
		}
		seen[k] = true
	}
	return true
}

func cleanSystemExchanges(s *metrics.TrafficSystemExchangeTotals) *metrics.TrafficSystemExchangeTotals {
	if s == nil {
		return nil
	}
	return &metrics.TrafficSystemExchangeTotals{External: cleanEvidenceBytes(s.External), InternalBytes: s.InternalBytes, Incomplete: s.Incomplete}
}
func cleanExchanges(rows []*metrics.TrafficLocalExchange) []*metrics.TrafficLocalExchange {
	var out []*metrics.TrafficLocalExchange
	for _, r := range rows {
		out = append(out, &metrics.TrafficLocalExchange{SourceWorkload: r.SourceWorkload, TargetWorkload: r.TargetWorkload, Transport: r.Transport, Bytes: r.Bytes})
	}
	return out
}
