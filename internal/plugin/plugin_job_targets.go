package plugin

import (
	"errors"
	"slices"

	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"github.com/r11234567/komari-proto/pluginjob"
)

var ErrPluginJobPackage = errors.New("plugin task support requires an approved compatible package")
var ErrPluginJobTargetConflict = errors.New("package or target selection changed")

func supportsPluginJobs(short, digest string) bool {
	return len(PluginJobTasks(short, digest)) != 0
}

func PluginJobTasks(short, digest string) []pluginjob.Task {
	if len(short) > 64 {
		return nil
	}
	if adapter := legacyCompatibility.byRelease[legacyAdapterKey{short, digest}]; adapter != nil && adapter.agent != nil {
		tasks := make([]pluginjob.Task, 0, len(adapter.agent.tasks))
		for _, id := range adapter.agent.tasks {
			if task, known := pluginjob.ByID(id); known {
				tasks = append(tasks, task)
			}
		}
		return tasks
	}
	review, err := readPackage(digest)
	if err != nil || review.Revoked || review.ApprovedAt == nil || review.Plugin.Short != short ||
		review.Plugin.APIVersion != 2 || !validDigest(review.EntrySHA256) {
		return nil
	}
	tasks, _ := manifestPluginTasks(review.Plugin.AgentTasks)
	return tasks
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
	return err == nil && digest == lease.Grant.PackageSha256 && slices.Contains(targets, lease.AgentId) &&
		slices.ContainsFunc(PluginJobTasks(short, digest), func(task pluginjob.Task) bool { return task.ID == lease.Grant.Task })
}
