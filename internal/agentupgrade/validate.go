package agentupgrade

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var (
	nonLinuxOSRe    = regexp.MustCompile(`(?i)(windows|win32|win64|darwin|macos|mac os|freebsd|openbsd|netbsd)`)
	containerVirtRe = regexp.MustCompile(`(?i)^(docker|podman|containerd|cri-o)$`)
	snapshotTagRe   = regexp.MustCompile(`(?i)^Snapshot-(\d{8,})$`)
)

// NodeInfo captures the client fields needed to validate panel-triggered upgrades.
type NodeInfo struct {
	UUID           string
	OS             string
	Virtualization string
	Version        string
}

type parsedSemver struct {
	major int
	minor int
	patch int
	pre   []string
}

func parseSemver(raw string) (parsedSemver, error) {
	s := NormalizeVersion(raw)
	if s == "" {
		return parsedSemver{}, errors.New("empty version")
	}
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		s = s[:idx]
	}
	var prePart string
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		prePart = s[idx+1:]
		s = s[:idx]
		if prePart == "" {
			return parsedSemver{}, fmt.Errorf("invalid semver prerelease in %q", raw)
		}
	}
	core := strings.Split(s, ".")
	if len(core) != 3 {
		return parsedSemver{}, fmt.Errorf("invalid semver %q", raw)
	}
	nums := make([]int, 3)
	for i, part := range core {
		if part == "" || (len(part) > 1 && part[0] == '0') {
			return parsedSemver{}, fmt.Errorf("invalid semver component in %q", raw)
		}
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 {
			return parsedSemver{}, fmt.Errorf("invalid semver component in %q", raw)
		}
		nums[i] = n
	}
	var pre []string
	if prePart != "" {
		pre = strings.Split(prePart, ".")
		for _, id := range pre {
			if id == "" {
				return parsedSemver{}, fmt.Errorf("invalid semver prerelease identifier in %q", raw)
			}
		}
	}
	return parsedSemver{major: nums[0], minor: nums[1], patch: nums[2], pre: pre}, nil
}

func compareSemver(a, b string) (int, error) {
	va, err := parseSemver(a)
	if err != nil {
		return 0, err
	}
	vb, err := parseSemver(b)
	if err != nil {
		return 0, err
	}
	if va.major != vb.major {
		if va.major < vb.major {
			return -1, nil
		}
		return 1, nil
	}
	if va.minor != vb.minor {
		if va.minor < vb.minor {
			return -1, nil
		}
		return 1, nil
	}
	if va.patch != vb.patch {
		if va.patch < vb.patch {
			return -1, nil
		}
		return 1, nil
	}
	if len(va.pre) == 0 && len(vb.pre) == 0 {
		return 0, nil
	}
	if len(va.pre) == 0 {
		return 1, nil
	}
	if len(vb.pre) == 0 {
		return -1, nil
	}
	limit := len(va.pre)
	if len(vb.pre) < limit {
		limit = len(vb.pre)
	}
	for i := 0; i < limit; i++ {
		if va.pre[i] == vb.pre[i] {
			continue
		}
		na, errA := strconv.Atoi(va.pre[i])
		nb, errB := strconv.Atoi(vb.pre[i])
		switch {
		case errA == nil && errB == nil:
			if na < nb {
				return -1, nil
			}
			return 1, nil
		case errA == nil:
			return -1, nil
		case errB == nil:
			return 1, nil
		default:
			if va.pre[i] < vb.pre[i] {
				return -1, nil
			}
			return 1, nil
		}
	}
	if len(va.pre) < len(vb.pre) {
		return -1, nil
	}
	if len(va.pre) > len(vb.pre) {
		return 1, nil
	}
	return 0, nil
}

func parseSnapshotTimestamp(raw string) (uint64, bool) {
	match := snapshotTagRe.FindStringSubmatch(strings.TrimSpace(raw))
	if len(match) != 2 {
		return 0, false
	}
	v, err := strconv.ParseUint(match[1], 10, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func parseSnapshotTime(raw string) (time.Time, bool) {
	match := snapshotTagRe.FindStringSubmatch(strings.TrimSpace(raw))
	if len(match) != 2 {
		return time.Time{}, false
	}
	digits := match[1]
	var layout string
	switch len(digits) {
	case 10:
		layout = "0601021504"
	case 12:
		layout = "200601021504"
	case 14:
		layout = "20060102150405"
	default:
		return time.Time{}, false
	}
	parsed, err := time.ParseInLocation(layout, digits, time.UTC)
	if err != nil {
		return time.Time{}, false
	}
	return parsed.UTC(), true
}

func isLegacySemver(version string) bool {
	parsed, err := parseSemver(version)
	if err != nil {
		return false
	}
	if parsed.major != 1 {
		return parsed.major < 1
	}
	if parsed.minor != 2 {
		return parsed.minor < 2
	}
	return parsed.patch <= 100
}

// ValidateTargetTagFormat requires a valid release tag matching either a
// three-part SemVer release newer than 1.2.100 or a Snapshot-<timestamp> tag.
func ValidateTargetTagFormat(targetVersion string) error {
	target := strings.TrimSpace(targetVersion)
	if err := ValidateReleaseTag(target); err != nil {
		return err
	}
	if _, err := parseSemver(target); err == nil {
		if isLegacySemver(target) {
			return fmt.Errorf("target release version %q is too old for panel-managed upgrades (requires > 1.2.100)", target)
		}
		return nil
	}
	if _, ok := parseSnapshotTimestamp(target); ok {
		return nil
	}
	return fmt.Errorf("invalid target release version %q: must be a semver tag or Snapshot-<timestamp>", target)
}

// ValidateNodeSupport enforces Linux non-container and minimum-version support
// on the backend so direct API callers cannot schedule unsupported nodes.
func ValidateNodeSupport(node NodeInfo) error {
	if osName := strings.TrimSpace(node.OS); osName != "" && nonLinuxOSRe.MatchString(osName) {
		return fmt.Errorf("agent %s runs unsupported OS %q; panel upgrades require Linux", node.UUID, osName)
	}
	if virt := strings.TrimSpace(node.Virtualization); virt != "" && containerVirtRe.MatchString(virt) {
		return fmt.Errorf("agent %s runs in unsupported container runtime %q", node.UUID, virt)
	}
	if ver := strings.TrimSpace(node.Version); ver != "" && isLegacySemver(ver) {
		return fmt.Errorf("agent %s version %q is too old for panel-triggered upgrades (requires > 1.2.100)", node.UUID, ver)
	}
	return nil
}

// ValidateTargetForNode checks target tag format, platform eligibility, and
// monotonic upgrade ordering. Panel-managed upgrades never permit downgrades;
// downgrading requires running komari-host --allow-downgrade over local SSH.
func ValidateTargetForNode(node NodeInfo, targetVersion string) error {
	return ValidateTargetForNodeWithReleaseTimes(node, targetVersion, nil)
}

// ValidateTargetForNodeWithReleaseTimes compares a stable SemVer node against a
// Snapshot target chronologically when the stable release publication timestamp
// is known, allowing newer Snapshots while rejecting older ones as downgrades.
func ValidateTargetForNodeWithReleaseTimes(node NodeInfo, targetVersion string, releaseTimes map[string]time.Time) error {
	target := strings.TrimSpace(targetVersion)
	if err := ValidateTargetTagFormat(target); err != nil {
		return err
	}
	if err := ValidateNodeSupport(node); err != nil {
		return err
	}
	current := strings.TrimSpace(node.Version)
	if current == "" {
		return nil
	}
	if NormalizeVersion(target) == NormalizeVersion(current) {
		return fmt.Errorf("agent %s is already running version %s", node.UUID, current)
	}
	_, targetSemverErr := parseSemver(target)
	_, currentSemverErr := parseSemver(current)
	targetSnap, targetIsSnap := parseSnapshotTimestamp(target)
	currentSnap, currentIsSnap := parseSnapshotTimestamp(current)

	if targetSemverErr == nil && currentSemverErr == nil {
		cmp, err := compareSemver(target, current)
		if err != nil {
			return err
		}
		if cmp == 0 {
			return fmt.Errorf("agent %s is already running version %s", node.UUID, current)
		}
		if cmp < 0 {
			return fmt.Errorf("refusing to downgrade agent %s from %s to %s; run komari-host sync-panel-upgrade --allow-downgrade on the host instead", node.UUID, current, target)
		}
		return nil
	}
	if targetIsSnap && currentIsSnap {
		if targetSnap <= currentSnap {
			return fmt.Errorf("refusing to downgrade or reinstall snapshot on agent %s from %s to %s", node.UUID, current, target)
		}
		return nil
	}
	if currentSemverErr == nil && targetIsSnap {
		if targetSnapTime, ok := parseSnapshotTime(target); ok && releaseTimes != nil {
			if publishedAt, hasPublished := releaseTimes[NormalizeVersion(current)]; hasPublished && !publishedAt.IsZero() {
				if targetSnapTime.After(publishedAt) {
					return nil
				}
				return fmt.Errorf("refusing to downgrade agent %s from %s (published %s) to older snapshot %s", node.UUID, current, publishedAt.UTC().Format(time.RFC3339), target)
			}
		}
		return fmt.Errorf("refusing to switch agent %s from stable version %s to snapshot %s", node.UUID, current, target)
	}
	if currentSemverErr != nil && targetSemverErr == nil {
		return nil
	}
	return fmt.Errorf("cannot verify monotonic upgrade for agent %s from %q to %q", node.UUID, current, target)
}
