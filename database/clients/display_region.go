package clients

import "sync/atomic"

type regionProjection func(uuid, name string) string

var displayRegionProjection atomic.Pointer[regionProjection]

// SetDisplayRegionProjection registers a presentation-only region lookup.
// Manually configured per-node regions have priority over the projection.
func SetDisplayRegionProjection(resolve func(uuid, name string) string) {
	projection := regionProjection(resolve)
	displayRegionProjection.Store(&projection)
}

func projectedRegion(uuid, name string) string {
	projection := displayRegionProjection.Load()
	if projection == nil {
		return ""
	}
	region, _ := normalizeRegionOverride((*projection)(uuid, name))
	return region
}
