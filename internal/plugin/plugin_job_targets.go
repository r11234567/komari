package plugin

import (
	"errors"
	"slices"

	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
)

var ErrPluginJobPackage = errors.New("plugin task support requires an approved compatible package")
var ErrPluginJobTargetConflict = errors.New("package or target selection changed")

const cpuStealPluginID = "cpu-steal-monitor"
const cpuStealPackageSHA256 = "efc52ba54e6c94564f05d529511dc19bd8d8c7af0ff11783a15285db85773e1e"
const cpuStealTask = "cpuSteal.sample"

func supportsPluginJobs(short, digest string) bool {
	if len(short) > 64 {
		return false
	}
	if short == cpuStealPluginID && digest == cpuStealPackageSHA256 {
		return true
	}
	review, err := readPackage(digest)
	return err == nil && !review.Revoked && review.ApprovedAt != nil && review.Plugin.Short == short &&
		review.Plugin.APIVersion == 2 && validDigest(review.EntrySHA256) && slices.Contains(review.Plugin.AgentTasks, cpuStealTask)
}

func PluginJobTargets(short string) (digest string, targets []string, revision uint64, err error) {
	if !validShort(short) {
		return "", nil, 0, ErrPluginJobPackage
	}
	state := global.stateStore().get(short)
	digest = state.ApprovedPackageDigest
	if !supportsPluginJobs(short, digest) || !packageApproved(short, state) {
		return "", nil, 0, ErrPluginJobPackage
	}
	if state.PluginJobPackageDigest == digest {
		targets = slices.Clone(state.PluginJobTargets)
	}
	return digest, targets, state.PluginJobTargetRevision, nil
}

func SetPluginJobTargets(short, digest string, targets []string, expectedRevision uint64, authorize func() error) error {
	packageMu.Lock()
	defer packageMu.Unlock()
	current, currentTargets, revision, err := PluginJobTargets(short)
	if err != nil {
		return err
	}
	if digest != current || expectedRevision != revision || revision == ^uint64(0) {
		return ErrPluginJobTargetConflict
	}
	if len(targets) > MaxPluginJobTargets {
		return errors.New("too many plugin targets")
	}
	if slices.Equal(targets, currentTargets) {
		return nil
	}
	for _, node := range targets {
		if !slices.Contains(currentTargets, node) {
			if err := authorize(); err != nil {
				return err
			}
			break
		}
	}
	state := global.stateStore().get(short)
	state.PluginJobPackageDigest = current
	state.PluginJobTargets = slices.Clone(targets)
	state.PluginJobTargetRevision++
	if err := global.stateStore().set(short, state); err != nil {
		return err
	}
	PluginJobs.cancelDeselected(short, digest, targets)
	return nil
}

func pluginJobStillAuthorized(lease *pluginjobv1.PluginLease) bool {
	short := lease.Grant.PluginId
	inst := global.instanceFor(short)
	if inst == nil || inst.generation != lease.RuntimeGeneration || inst.ctx.Err() != nil {
		return false
	}
	digest, targets, _, err := PluginJobTargets(short)
	return err == nil && digest == lease.Grant.PackageSha256 && slices.Contains(targets, lease.AgentId)
}
