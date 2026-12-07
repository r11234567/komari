package plugin

import (
	"errors"
	"slices"

	pluginjobv1 "github.com/r11234567/komari-proto/gen/go/komari/pluginjob/v1"
	"github.com/r11234567/komari-proto/pluginjob"
)

var ErrPluginJobPackage = errors.New("plugin task support requires an approved compatible package")
var ErrPluginJobTargetConflict = errors.New("package or target selection changed")
var ErrPluginJobTargetUnavailable = errors.New("Agent is no longer eligible for this plugin")

func PluginJobExports(digest string) []string {
	review, err := readPackage(digest)
	if err != nil {
		return nil
	}
	return review.Plugin.AgentExports
}

func supportsPluginJobs(short, digest string) bool {
	return len(PluginJobTasks(short, digest)) != 0
}

func PluginJobTasks(short, digest string) []pluginjob.Task {
	if len(short) > 64 {
		return nil
	}
	review, err := readPackage(digest)
	if err != nil || review.Revoked || review.ApprovedAt == nil || review.Plugin.Short != short ||
		checkPluginRuntimePolicy(review.Plugin) != nil || !validDigest(review.EntrySHA256) ||
		checkPluginEntryPolicy(review.EntrySHA256) != nil {
		return nil
	}
	names := review.Plugin.AgentTasks
	if review.Plugin.APIVersion < 2 {
		if !review.Plugin.Permissions.AllowSystemRPC || legacyReviewRequired(review) {
			return nil
		}
		names = append([]string(nil), review.LegacyAgentTasks...)
		if genericKey, ok := executionTierGenericTask(review.ApprovedExecutionTier); ok {
			if !slices.Contains(names, genericKey.Name) {
				names = append(names, genericKey.Name)
			}
		}
	}
	tasks, _ := manifestPluginTasks(names)
	return tasks
}

func PluginExecutionTier(short, digest string) uint32 {
	review, err := readPackage(digest)
	if err != nil || review.Revoked || review.ApprovedAt == nil || review.Plugin.Short != short {
		return 0
	}
	if review.ApprovedExecutionTier != 0 {
		return review.ApprovedExecutionTier
	}
	if review.Plugin.APIVersion >= 2 {
		return manifestExecutionTier(review.Plugin.AgentTasks)
	}
	return 0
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

// SetPluginJobTargets validates live capabilities on administrative writes.
// Previously selected nodes remain removable even after they go offline.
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
	additions := slices.DeleteFunc(slices.Clone(targets), func(node string) bool {
		return slices.Contains(currentTargets, node)
	})
	if len(additions) != 0 {
		tasks := PluginJobTasks(short, digest)
		exports := PluginJobExports(digest)
		checkAdditions := func() error {
			for _, node := range additions {
				if !PluginJobs.CanEnable(node, short, digest, tasks, exports) {
					return ErrPluginJobTargetUnavailable
				}
			}
			return nil
		}
		if err := checkAdditions(); err != nil {
			return err
		}
		if err := authorize(); err != nil {
			return err
		}
		if err := checkAdditions(); err != nil {
			return err
		}
	}
	state := global.stateStore().get(short)
	state.PluginJobPackageDigest = current
	state.PluginJobTargets = slices.Clone(targets)
	state.PluginJobTargetDraft = nil
	state.PluginJobTargetRevision++
	if err := global.stateStore().set(short, state); err != nil {
		return err
	}
	PluginJobs.cancelDeselected(short, digest, targets)
	return nil
}

func PluginJobTargetDraft(short, digest string) []string {
	current, _, _, err := PluginJobTargets(short)
	if err != nil || current != digest {
		return nil
	}
	state := global.stateStore().get(short)
	if state.ApprovedPackageDigest != digest {
		return nil
	}
	return slices.Clone(state.PluginJobTargetDraft)
}

func pluginJobStillAuthorized(lease *pluginjobv1.PluginLease) bool {
	short := lease.Grant.PluginId
	inst := global.instanceFor(short)
	if inst == nil || inst.generation != lease.RuntimeGeneration || inst.ctx.Err() != nil {
		return false
	}
	digest, targets, _, err := PluginJobTargets(short)
	key, valid, _ := pluginGrantKey(lease.Grant)
	return err == nil && digest == lease.Grant.PackageSha256 && slices.Contains(targets, lease.AgentId) &&
		valid && slices.ContainsFunc(PluginJobTasks(short, digest), func(task pluginjob.Task) bool { return task.Key() == key })
}
