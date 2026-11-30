package connectapi

import (
	metrics "github.com/r11234567/komari-proto/gen/go/komari/metrics/v1"
	"regexp"
)

var pathContainerID = regexp.MustCompile(`^[a-f0-9]{64}$`)
var pathContainerName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$`)

func validContainers(h *metrics.TrafficEvidenceHour) bool {
	if h.ContainerPathState == "" {
		return len(h.ContainerPaths) == 0 && h.OtherContainerPaths == nil
	}
	if h.SegmentId == "" || len(h.ContainerPaths) > 32 || !detailState(h.ContainerPathState) {
		return false
	}
	seen := map[[3]string]bool{}
	for _, r := range h.ContainerPaths {
		if r == nil || r.Bytes == nil || !pathContainerID.MatchString(r.ContainerId) || r.DisplayName != "" && !pathContainerName.MatchString(r.DisplayName) {
			return false
		}
		switch r.Path {
		case "container_peer":
			if !pathContainerID.MatchString(r.PeerWorkload) {
				return false
			}
		case "host_service":
			if !workloadLabel.MatchString(r.PeerWorkload) {
				return false
			}
		case "uplink", "vpn", "unknown":
			if r.PeerWorkload != "" {
				return false
			}
		default:
			return false
		}
		k := [3]string{r.ContainerId, r.Path, r.PeerWorkload}
		if seen[k] {
			return false
		}
		seen[k] = true
	}
	return true
}
func cleanContainers(rows []*metrics.TrafficContainerPath) []*metrics.TrafficContainerPath {
	var out []*metrics.TrafficContainerPath
	for _, r := range rows {
		out = append(out, &metrics.TrafficContainerPath{ContainerId: r.ContainerId, DisplayName: r.DisplayName, Path: r.Path, PeerWorkload: r.PeerWorkload, Bytes: cleanEvidenceBytes(r.Bytes)})
	}
	return out
}
