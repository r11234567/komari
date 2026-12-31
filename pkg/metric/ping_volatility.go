package metric

import "math"

// PingVolatility normalizes the tail spread by the median clamped to 10–50 ms.
// A zero median is a valid result for low-latency probes.
func PingVolatility(valid int, p50, p99 float64) float64 {
	if valid <= 0 || p50 < 0 || p99 <= p50 {
		return 0
	}
	return (p99 - p50) / math.Max(math.Min(p50, 50), 10)
}
