package plugin

import (
	"errors"
	"strconv"
)

var ErrLegacyDataConflict = errors.New("plugin package or data access revision changed")

type LegacyDataAccess struct {
	PrivateMonitoring bool   `json:"private_monitoring"`
	PublicAddresses   bool   `json:"public_addresses"`
	Revision          uint64 `json:"revision"`
}

func legacyDataEligible(review PackageReview) bool {
	return review.Plugin.APIVersion < 2 && review.Plugin.Permissions.AllowSystemRPC &&
		review.ApprovedAt != nil && !review.Revoked && !legacyReviewRequired(review)
}

func (access LegacyDataAccess) Targets(short, digest string) []string {
	return []string{short, digest, strconv.FormatUint(access.Revision, 10),
		strconv.FormatBool(access.PrivateMonitoring), strconv.FormatBool(access.PublicAddresses)}
}

func (access LegacyDataAccess) cleared() LegacyDataAccess {
	revision := access.Revision
	if revision != ^uint64(0) {
		revision++
	}
	return LegacyDataAccess{Revision: revision}
}

func LegacyPluginDataAccess(short, digest string) (LegacyDataAccess, bool) {
	if !validShort(short) {
		return LegacyDataAccess{}, false
	}
	state := global.stateStore().get(short)
	if state.ApprovedPackageDigest != digest || !packageApproved(short, state) {
		return LegacyDataAccess{}, false
	}
	review, err := readPackage(digest)
	if err != nil || review.Plugin.Short != short || !legacyDataEligible(review) {
		return LegacyDataAccess{}, false
	}
	return state.LegacyDataAccess, true
}

func SetLegacyPluginDataAccess(short, digest string, next LegacyDataAccess, authorize func() error) error {
	packageMu.Lock()
	defer packageMu.Unlock()
	current, ok := LegacyPluginDataAccess(short, digest)
	if !ok || current.Revision != next.Revision || current.Revision == ^uint64(0) {
		return ErrLegacyDataConflict
	}
	if current == next {
		return nil
	}
	if (next.PrivateMonitoring && !current.PrivateMonitoring) || (next.PublicAddresses && !current.PublicAddresses) {
		if err := authorize(); err != nil {
			return err
		}
	}
	state := global.stateStore().get(short)
	next.Revision++
	state.LegacyDataAccess = next
	return global.stateStore().set(short, state)
}

func (inst *Instance) legacyDataAccess() LegacyDataAccess {
	if inst.packageDigest == "" || inst.ctx.Err() != nil {
		return LegacyDataAccess{}
	}
	access, _ := LegacyPluginDataAccess(inst.info.Short, inst.packageDigest)
	return access
}
