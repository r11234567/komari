package trafficevidence

import (
	"context"
	"database/sql"
	"errors"
	"math"
	"slices"
	"time"

	metrics "github.com/r11234567/komari-proto/gen/go/komari/metrics/v1"
	"google.golang.org/protobuf/proto"
)

var ErrSegmentConflict = errors.New("traffic observation segment conflicts with a stored revision")

func checkHourRevision(ctx context.Context, tx *sql.Tx, agent, id string, hour, through time.Time, summary []byte) (bool, error) {
	next := new(metrics.TrafficEvidenceHour)
	_ = proto.Unmarshal(summary, next)
	rows, err := tx.QueryContext(ctx, `SELECT record_id, revision, summary FROM evidence
		WHERE agent_id=? AND kind='hour' AND captured_at=?`, agent, hour.UnixNano())
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var rid string
		var revision int64
		var raw []byte
		if err := rows.Scan(&rid, &revision, &raw); err != nil {
			return false, err
		}
		if rid == id {
			if revision >= through.UnixNano() {
				if next.SegmentId != "" && revision == through.UnixNano() {
					var previous metrics.TrafficEvidenceHour
					if proto.Unmarshal(raw, &previous) != nil || !proto.Equal(&previous, next) {
						return false, ErrSegmentConflict
					}
				}
				return false, nil
			}
			if !cumulativeHour(raw, summary) {
				if next.SegmentId != "" {
					return false, ErrSegmentConflict
				}
				return false, nil
			}
			continue
		}
		previous := new(metrics.TrafficEvidenceHour)
		if proto.Unmarshal(raw, previous) != nil || (next.SegmentId == "" && previous.SegmentId == "") {
			continue
		}
		// A legacy cumulative record owns its prefix in the same way as a segment.
		if through.After(hourObservationStart(previous, hour)) &&
			hourObservationStart(next, hour).Before(time.Unix(0, revision)) {
			return false, ErrSegmentConflict
		}
	}
	return true, rows.Err()
}

func hourObservationStart(row *metrics.TrafficEvidenceHour, hour time.Time) time.Time {
	if start := row.GetCoverage().GetObservedSince(); start != nil {
		return start.AsTime()
	}
	return hour
}

// HourWindow reads newest first. A segment update replaces its preceding
// revision at write time; disjoint rows in the same hour can safely be summed.
func combineHourRows(rows []CurrentHour) ([]CurrentHour, error) {
	var result []CurrentHour
	for i := 0; i < len(rows); {
		merged := new(metrics.TrafficEvidenceHour)
		if err := proto.Unmarshal(rows[i].Summary, merged); err != nil || merged.HourUtc == nil {
			// Keep compatibility with stores of opaque legacy records.
			result = append(result, rows[i])
			i++
			continue
		}
		group := rows[i]
		j := i + 1
		for ; j < len(rows); j++ {
			part := new(metrics.TrafficEvidenceHour)
			if proto.Unmarshal(rows[j].Summary, part) != nil || !proto.Equal(merged.HourUtc, part.HourUtc) {
				break
			}
			if rows[j].Received.After(group.Received) {
				group.Received = rows[j].Received
			}
			mergeMeasuredDetails(merged, part)
			// Accumulate each bounded segment before ranking: a recurring small
			// entry may be a top consumer over the whole hour.
			merged.SocketPrograms = append(merged.SocketPrograms, part.SocketPrograms...)
			merged.LocalExchanges = append(merged.LocalExchanges, part.LocalExchanges...)
			merged.ContainerPaths = append(merged.ContainerPaths, part.ContainerPaths...)
			if part.OtherSocketPrograms != nil {
				merged.OtherSocketPrograms = addCounts(merged.OtherSocketPrograms, part.OtherSocketPrograms)
			}
			if part.OtherContainerPaths != nil {
				merged.OtherContainerPaths = addCounts(merged.OtherContainerPaths, part.OtherContainerPaths)
			}
			merged.OtherLocalExchangeBytes = addOctets(merged.OtherLocalExchangeBytes, part.OtherLocalExchangeBytes)
			if merged.SocketProgramState != part.SocketProgramState {
				merged.SocketProgramState = "partial"
			}
			if merged.LocalTcpState != part.LocalTcpState {
				merged.LocalTcpState = "partial"
			}
			if merged.LocalUnixState != part.LocalUnixState {
				merged.LocalUnixState = "partial"
			}
			if merged.ContainerPathState != part.ContainerPathState {
				merged.ContainerPathState = "partial"
			}
			mergeHour(merged, part)
		}
		if j-i > 1 {
			states := &metrics.TrafficEvidenceHour{SocketProgramState: merged.SocketProgramState, LocalTcpState: merged.LocalTcpState, LocalUnixState: merged.LocalUnixState, ContainerPathState: merged.ContainerPathState}
			mergePrograms(merged, states)
			mergeContainers(merged, states)
			mergeExchanges(merged, states)
			merged.SegmentId = ""
			body, err := proto.Marshal(merged)
			if err != nil {
				return nil, err
			}
			group.Summary = body
		}
		result = append(result, group)
		i = j
	}
	return result, nil
}

func mergeMeasuredDetails(dst, src *metrics.TrafficEvidenceHour) {
	if b := src.SocketProgramCoverage; b != nil {
		a := dst.SocketProgramCoverage
		dst.SocketProgramCoverage = &metrics.TrafficSocketProgramCoverage{
			Identified: addCounts(a.GetIdentified(), b.Identified), Unidentified: addCounts(a.GetUnidentified(), b.Unidentified),
			LostPackets: addOctets(a.GetLostPackets(), b.LostPackets),
		}
	}
	if dst.SystemExchangeTotals != nil || src.SystemExchangeTotals != nil {
		a, b := reportedSystemExchanges(dst), reportedSystemExchanges(src)
		dst.SystemExchangeTotals = &metrics.TrafficSystemExchangeTotals{
			External: addCounts(a.External, b.External), InternalBytes: addOctets(a.InternalBytes, b.InternalBytes),
			Incomplete: a.Incomplete || b.Incomplete,
		}
	}
}

func reportedSystemExchanges(hour *metrics.TrafficEvidenceHour) *metrics.TrafficSystemExchangeTotals {
	if hour.SystemExchangeTotals != nil {
		return hour.SystemExchangeTotals
	}
	system := func(name string) bool {
		switch name {
		case "init.scope", "systemd-journald.service", "dbus.service", "dbus-broker.service", "systemd-logind.service":
			return true
		}
		return false
	}
	r := &metrics.TrafficSystemExchangeTotals{External: &metrics.TrafficEvidenceBytes{}, Incomplete: true}
	for _, edge := range hour.LocalExchanges {
		from, to := system(edge.GetSourceWorkload()), system(edge.GetTargetWorkload())
		switch {
		case from && to:
			r.InternalBytes = addOctets(r.InternalBytes, edge.Bytes)
		case from:
			r.External.TxBytes = addOctets(r.External.TxBytes, edge.Bytes)
		case to:
			r.External.RxBytes = addOctets(r.External.RxBytes, edge.Bytes)
		}
	}
	return r
}

func mergeHour(dst, src *metrics.TrafficEvidenceHour) {
	dst.Observed = addCounts(dst.Observed, src.Observed)
	dst.Unexplained = addCounts(dst.Unexplained, src.Unexplained)
	dst.Services = addCounterMaps(dst.Services, src.Services)
	dst.AttributedServices = addCounterMaps(dst.AttributedServices, src.AttributedServices)
	dst.Workloads = addCounterMaps(dst.Workloads, src.Workloads)
	dst.Partial = dst.Partial || src.Partial
	a, b := dst.Coverage, src.Coverage
	if a == nil || b == nil {
		dst.Partial = true
		return
	}
	if a.Sampler != b.Sampler || a.InterfaceName != b.InterfaceName || a.ObservationScope != b.ObservationScope {
		a.ObservationScope = "mixed"
		dst.Partial = true
	}
	if a.WorkloadState != b.WorkloadState {
		a.WorkloadState = "partial"
	}
	if b.ObservedSince.AsTime().Before(a.ObservedSince.AsTime()) {
		a.ObservedSince = b.ObservedSince
	}
	a.CoveredSeconds = min(3600, a.CoveredSeconds+b.CoveredSeconds)
	a.UnmatchedIpBytes = addOctets(a.UnmatchedIpBytes, b.UnmatchedIpBytes)
	a.InvalidIpBytes = addOctets(a.InvalidIpBytes, b.InvalidIpBytes)
	for _, issue := range b.Issues {
		if !slices.Contains(a.Issues, issue) {
			a.Issues = append(a.Issues, issue)
		}
	}
}

func addOctets(a, b uint64) uint64 { return a + min(b, math.MaxUint64-a) }
func addCounts(a, b *metrics.TrafficEvidenceBytes) *metrics.TrafficEvidenceBytes {
	return &metrics.TrafficEvidenceBytes{RxBytes: addOctets(a.GetRxBytes(), b.GetRxBytes()), TxBytes: addOctets(a.GetTxBytes(), b.GetTxBytes())}
}

func addCounterMaps(dst, src map[string]*metrics.TrafficEvidenceBytes) map[string]*metrics.TrafficEvidenceBytes {
	if len(src) > 0 && dst == nil {
		dst = make(map[string]*metrics.TrafficEvidenceBytes, len(src))
	}
	for name, count := range src {
		dst[name] = addCounts(dst[name], count)
	}
	return dst
}

func (s *Store) DeleteAgent(ctx context.Context, agent string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, stmt := range []string{
		"INSERT OR IGNORE INTO evidence_deleted_agents(agent_id) VALUES(?)",
		"DELETE FROM evidence_read WHERE agent_id=?",
		"DELETE FROM evidence WHERE agent_id=?",
	} {
		if _, err := tx.ExecContext(ctx, stmt, agent); err != nil {
			return err
		}
	}
	return tx.Commit()
}
