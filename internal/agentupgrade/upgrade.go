package agentupgrade

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/komari-monitor/komari/database/enrollment"
	"github.com/komari-monitor/komari/pkg/config"
	logger "github.com/komari-monitor/komari/utils/log"
	securityv1 "github.com/r11234567/komari-proto/gen/go/komari/security/v1"
	"github.com/r11234567/komari-proto/signatures"
)

const (
	ConfigKey               = "agent_upgrade_intents"
	CorruptIntentsBackupKey = "agent_upgrade_intents_corrupt_backup"
	maxCorruptBackupBytes   = 64 << 10
	IntentSchema            = "komari-agent-upgrade-v1"
	IntentTTL               = 24 * time.Hour
	latestCacheTTL          = 10 * time.Minute
	latestErrorCacheTTL     = 1 * time.Minute
	latestStableReleaseEP   = "https://api.github.com/repos/r11234567/komari-agent/releases/latest"
	latestReleaseEP         = "https://api.github.com/repos/r11234567/komari-agent/releases?per_page=10"
)

var (
	latestReleaseMaxBytes  int64 = 16 << 20
	latestStableReleaseURL       = latestStableReleaseEP
	latestReleaseURL             = latestReleaseEP
	latestReleaseClient          = http.DefaultClient
)

// SignedUpgradeIntent matches komari-agent's hostcmd.PanelUpgradeIntent JSON contract.
type SignedUpgradeIntent struct {
	AgentID       string `json:"agent_id"`
	TargetVersion string `json:"target_version"`
	Nonce         string `json:"nonce"`
	IssuedAt      string `json:"issued_at"`
	ExpiresAt     string `json:"expires_at"`
	KeyID         string `json:"key_id"`
	Algorithm     string `json:"algorithm"`
	Signature     string `json:"signature"`
}

// SigningBytes computes the deterministic JSON tuple signed by the panel key.
func SigningBytes(intent SignedUpgradeIntent) ([]byte, error) {
	tuple := []string{
		IntentSchema,
		intent.AgentID,
		intent.TargetVersion,
		intent.Nonce,
		intent.IssuedAt,
		intent.ExpiresAt,
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(tuple); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// ValidateReleaseTag enforces the exact same tag policy as komari-host.
func ValidateReleaseTag(version string) error {
	if version == "" || len(version) > 100 || strings.Contains(version, "..") {
		return errors.New("an exact release tag is required")
	}
	for _, r := range version {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("._-+", r)) {
			return errors.New("invalid release tag")
		}
	}
	if version == "latest" || version == "." {
		return errors.New("an exact release tag is required")
	}
	return nil
}

// NormalizeVersion compares versions consistently with or without a leading "v".
func NormalizeVersion(version string) string {
	return strings.TrimPrefix(strings.TrimSpace(version), "v")
}

func algorithmName(alg int32) (string, error) {
	switch securityv1.SignatureAlgorithm(alg) {
	case signatures.MLDSA65:
		return "ML-DSA-65", nil
	case signatures.Ed25519:
		return "Ed25519", nil
	default:
		return "", fmt.Errorf("unsupported signing algorithm %d", alg)
	}
}

func randomNonce() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}

var storeMu sync.Mutex

// SignIntent builds and signs a 24-hour upgrade intent for one agent using the
// provided signer function.
func SignIntent(agentID, targetVersion string, now time.Time, signer func(agentID string, payload []byte) (string, int32, []byte, error)) (SignedUpgradeIntent, error) {
	agentID = strings.TrimSpace(agentID)
	targetVersion = strings.TrimSpace(targetVersion)
	if agentID == "" {
		return SignedUpgradeIntent{}, errors.New("agent_id is required")
	}
	if err := ValidateReleaseTag(targetVersion); err != nil {
		return SignedUpgradeIntent{}, err
	}
	nonce, err := randomNonce()
	if err != nil {
		return SignedUpgradeIntent{}, err
	}
	intent := SignedUpgradeIntent{
		AgentID:       agentID,
		TargetVersion: targetVersion,
		Nonce:         nonce,
		IssuedAt:      now.UTC().Format(time.RFC3339),
		ExpiresAt:     now.UTC().Add(IntentTTL).Format(time.RFC3339),
	}
	payload, err := SigningBytes(intent)
	if err != nil {
		return SignedUpgradeIntent{}, err
	}
	keyID, alg, sig, err := signer(agentID, payload)
	if err != nil {
		return SignedUpgradeIntent{}, err
	}
	name, err := algorithmName(alg)
	if err != nil {
		return SignedUpgradeIntent{}, err
	}
	intent.KeyID = keyID
	intent.Algorithm = name
	intent.Signature = base64.StdEncoding.EncodeToString(sig)
	return intent, nil
}

func truncateCorruptBackup(raw string) string {
	if len(raw) <= maxCorruptBackupBytes {
		return raw
	}
	return raw[:maxCorruptBackupBytes]
}

func isConfigJSONDecodeError(err error) bool {
	if err == nil {
		return false
	}
	var syntaxErr *json.SyntaxError
	var typeErr *json.UnmarshalTypeError
	return errors.As(err, &syntaxErr) || errors.As(err, &typeErr)
}

func loadIntentsLocked() (map[string]SignedUpgradeIntent, error) {
	raw, err := config.GetAs[string](ConfigKey, "")
	if err != nil {
		if isConfigJSONDecodeError(err) {
			corruptRaw, _, _ := config.GetRaw(ConfigKey)
			logger.Warnf("agent-upgrade", "corrupt outer %s config (%d bytes); quarantining and resetting to empty map: %v", ConfigKey, len(corruptRaw), err)
			_ = config.Set(CorruptIntentsBackupKey, truncateCorruptBackup(corruptRaw))
			_ = saveIntentsLocked(make(map[string]SignedUpgradeIntent))
			return make(map[string]SignedUpgradeIntent), nil
		}
		return nil, err
	}
	if strings.TrimSpace(raw) == "" {
		return make(map[string]SignedUpgradeIntent), nil
	}
	var out map[string]SignedUpgradeIntent
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		logger.Warnf("agent-upgrade", "corrupt %s config (%d bytes); quarantining and resetting to empty map: %v", ConfigKey, len(raw), err)
		_ = config.Set(CorruptIntentsBackupKey, truncateCorruptBackup(raw))
		_ = saveIntentsLocked(make(map[string]SignedUpgradeIntent))
		return make(map[string]SignedUpgradeIntent), nil
	}
	if out == nil {
		out = make(map[string]SignedUpgradeIntent)
	}
	return out, nil
}

func saveIntentsLocked(intents map[string]SignedUpgradeIntent) error {
	encoded, err := json.Marshal(intents)
	if err != nil {
		return err
	}
	return config.Set(ConfigKey, string(encoded))
}

func isExpired(intent SignedUpgradeIntent, now time.Time) bool {
	exp, err := time.Parse(time.RFC3339, intent.ExpiresAt)
	if err != nil {
		return true
	}
	return !now.Before(exp)
}

// Schedule creates and persists signed upgrade intents for the given agents.
func Schedule(agentIDs []string, targetVersion string) ([]SignedUpgradeIntent, error) {
	targetVersion = strings.TrimSpace(targetVersion)
	if err := ValidateTargetTagFormat(targetVersion); err != nil {
		return nil, err
	}
	if len(agentIDs) == 0 {
		return nil, errors.New("at least one agent_id is required")
	}
	now := time.Now().UTC()
	created := make([]SignedUpgradeIntent, 0, len(agentIDs))
	storeMu.Lock()
	defer storeMu.Unlock()
	intents, err := loadIntentsLocked()
	if err != nil {
		return nil, err
	}
	for id, item := range intents {
		if isExpired(item, now) {
			delete(intents, id)
		}
	}
	for _, id := range agentIDs {
		intent, err := SignIntent(id, targetVersion, now, enrollment.SignForAgent)
		if err != nil {
			return nil, err
		}
		intents[intent.AgentID] = intent
		created = append(created, intent)
	}
	if err := saveIntentsLocked(intents); err != nil {
		return nil, err
	}
	for _, intent := range created {
		recordScheduledNonce(intent.AgentID, intent.Nonce, intent.TargetVersion, now.Add(IntentTTL))
	}
	return created, nil
}

// Get returns the active (non-expired) signed intent for agentID, if any.
func Get(agentID string) (*SignedUpgradeIntent, error) {
	agentID = strings.TrimSpace(agentID)
	if agentID == "" {
		return nil, nil
	}
	now := time.Now().UTC()
	storeMu.Lock()
	defer storeMu.Unlock()
	intents, err := loadIntentsLocked()
	if err != nil {
		return nil, err
	}
	item, ok := intents[agentID]
	if !ok {
		return nil, nil
	}
	if isExpired(item, now) {
		delete(intents, agentID)
		_ = saveIntentsLocked(intents)
		return nil, nil
	}
	copyItem := item
	recordPoll(agentID, copyItem.Nonce, now)
	return &copyItem, nil
}

// Cancel deletes a pending intent for agentID.
func Cancel(agentID string) error {
	agentID = strings.TrimSpace(agentID)
	if agentID == "" {
		return errors.New("agent_id is required")
	}
	storeMu.Lock()
	defer storeMu.Unlock()
	intents, err := loadIntentsLocked()
	if err != nil {
		return err
	}
	if _, ok := intents[agentID]; !ok {
		clearAgentStatus(agentID)
		clearPoll(agentID)
		return nil
	}
	delete(intents, agentID)
	clearAgentStatus(agentID)
	clearPoll(agentID)
	return saveIntentsLocked(intents)
}

// ListActive returns all non-expired intents, pruning expired entries and any
// agent whose reported version already matches target_version.
func ListActive(reportedVersions map[string]string) ([]SignedUpgradeIntent, error) {
	now := time.Now().UTC()
	storeMu.Lock()
	defer storeMu.Unlock()
	intents, err := loadIntentsLocked()
	if err != nil {
		return nil, err
	}
	dirty := false
	result := make([]SignedUpgradeIntent, 0, len(intents))
	for id, item := range intents {
		if isExpired(item, now) {
			delete(intents, id)
			clearPoll(id)
			dirty = true
			continue
		}
		if cur, ok := reportedVersions[id]; ok && cur != "" && NormalizeVersion(cur) == NormalizeVersion(item.TargetVersion) {
			delete(intents, id)
			clearPoll(id)
			dirty = true
			continue
		}
		result = append(result, item)
	}
	if dirty {
		_ = saveIntentsLocked(intents)
	}
	return result, nil
}

var latestCache struct {
	mu          sync.Mutex
	tag         string
	snapshotTag string
	checkedAt   time.Time
	lastSuccess bool
}

func parseThreePartSemver(version string) ([3]int, bool) {
	v := NormalizeVersion(version)
	if idx := strings.IndexAny(v, "-+"); idx >= 0 {
		v = v[:idx]
	}
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return [3]int{}, false
	}
	var out [3]int
	for i, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 {
			return [3]int{}, false
		}
		out[i] = n
	}
	return out, true
}

func compareSemverTuple(a, b [3]int) int {
	for i := 0; i < 3; i++ {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

func selectFallbackAgentVersion(reportedVersions map[string]string) string {
	if envVer := strings.TrimSpace(os.Getenv("KOMARI_AGENT_DEFAULT_VERSION")); envVer != "" && ValidateReleaseTag(envVer) == nil && !isLegacySemver(envVer) {
		return envVer
	}
	var best string
	var bestTuple [3]int
	for _, ver := range reportedVersions {
		ver = strings.TrimSpace(ver)
		if ver == "" || ValidateReleaseTag(ver) != nil || isLegacySemver(ver) {
			continue
		}
		tuple, ok := parseThreePartSemver(ver)
		if !ok {
			continue
		}
		if best == "" || compareSemverTuple(tuple, bestTuple) > 0 {
			best = ver
			bestTuple = tuple
		}
	}
	return best
}

func selectFallbackSnapshotVersion(reportedVersions map[string]string) string {
	var best string
	var bestTS uint64
	for _, ver := range reportedVersions {
		ver = strings.TrimSpace(ver)
		if ver == "" || ValidateReleaseTag(ver) != nil {
			continue
		}
		ts, ok := parseSnapshotTimestamp(ver)
		if !ok {
			continue
		}
		if best == "" || ts > bestTS {
			best = ver
			bestTS = ts
		}
	}
	return best
}

type githubReleaseItem struct {
	TagName    string `json:"tag_name"`
	Draft      bool   `json:"draft"`
	Prerelease bool   `json:"prerelease"`
}

func selectLatestReleases(items []githubReleaseItem) (latestStable, latestSnapshot string) {
	var bestSnapTS uint64
	for _, item := range items {
		if item.Draft {
			continue
		}
		tag := strings.TrimSpace(item.TagName)
		if tag == "" || ValidateReleaseTag(tag) != nil {
			continue
		}
		if ts, ok := parseSnapshotTimestamp(tag); ok {
			if latestSnapshot == "" || ts > bestSnapTS {
				latestSnapshot = tag
				bestSnapTS = ts
			}
			continue
		}
		if item.Prerelease {
			continue
		}
		if _, err := parseSemver(tag); err != nil || isLegacySemver(tag) {
			continue
		}
		if latestStable == "" {
			latestStable = tag
			continue
		}
		if cmp, err := compareSemver(tag, latestStable); err == nil && cmp > 0 {
			latestStable = tag
		}
	}
	return latestStable, latestSnapshot
}

func fetchStableRelease(ctx context.Context, endpoint string) (tag string, ok bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		logger.Warnf("agent-upgrade", "failed to build stable release request (%s): %v", endpoint, err)
		return "", false
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "komari-panel")
	resp, err := latestReleaseClient.Do(req)
	if err != nil {
		logger.Warnf("agent-upgrade", "failed to fetch stable release (%s): %v", endpoint, err)
		return "", false
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return "", false
	}
	if resp.StatusCode != http.StatusOK {
		logger.Warnf("agent-upgrade", "stable release endpoint (%s) returned HTTP %d", endpoint, resp.StatusCode)
		return "", false
	}
	var item githubReleaseItem
	if err := json.NewDecoder(io.LimitReader(resp.Body, latestReleaseMaxBytes)).Decode(&item); err != nil {
		logger.Warnf("agent-upgrade", "failed to decode stable release (%s): %v", endpoint, err)
		return "", false
	}
	if item.Draft || item.Prerelease {
		return "", true
	}
	candidate := strings.TrimSpace(item.TagName)
	if candidate == "" || ValidateReleaseTag(candidate) != nil {
		return "", false
	}
	if _, err := parseSemver(candidate); err != nil {
		return "", false
	}
	if isLegacySemver(candidate) {
		return "", true
	}
	return candidate, true
}

func fetchReleaseList(ctx context.Context, endpoint string) (stable, snapshot string, ok bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		logger.Warnf("agent-upgrade", "failed to build release list request (%s): %v", endpoint, err)
		return "", "", false
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "komari-panel")
	resp, err := latestReleaseClient.Do(req)
	if err != nil {
		logger.Warnf("agent-upgrade", "failed to fetch release list (%s): %v", endpoint, err)
		return "", "", false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		logger.Warnf("agent-upgrade", "release list endpoint (%s) returned HTTP %d", endpoint, resp.StatusCode)
		return "", "", false
	}
	// Stream-decode one release object at a time so huge asset arrays are
	// discarded immediately instead of blowing memory or discarding item #0 on EOF.
	dec := json.NewDecoder(io.LimitReader(resp.Body, latestReleaseMaxBytes))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('[') {
		logger.Warnf("agent-upgrade", "release list (%s) did not start with JSON array: %v", endpoint, err)
		return "", "", false
	}
	var items []githubReleaseItem
	truncated := false
	for dec.More() {
		var item githubReleaseItem
		if err := dec.Decode(&item); err != nil {
			truncated = true
			logger.Warnf("agent-upgrade", "release list (%s) truncated after %d item(s): %v", endpoint, len(items), err)
			break
		}
		items = append(items, item)
	}
	if len(items) == 0 && truncated {
		return "", "", false
	}
	s, snap := selectLatestReleases(items)
	return s, snap, true
}

func fetchLatestReleaseCatalog(ctx context.Context) (stable, snapshot string, checkedAt time.Time, ok bool) {
	latestCache.mu.Lock()
	ttl := latestCacheTTL
	if !latestCache.lastSuccess {
		ttl = latestErrorCacheTTL
	}
	if !latestCache.checkedAt.IsZero() && time.Since(latestCache.checkedAt) < ttl {
		s, snap, at, lastOK := latestCache.tag, latestCache.snapshotTag, latestCache.checkedAt, latestCache.lastSuccess
		latestCache.mu.Unlock()
		return s, snap, at, lastOK
	}
	latestCache.mu.Unlock()

	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	var (
		wg               sync.WaitGroup
		stableFromLatest string
		stableOK         bool
		stableFromList   string
		snapFromList     string
		listOK           bool
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		stableFromLatest, stableOK = fetchStableRelease(reqCtx, latestStableReleaseURL)
	}()
	go func() {
		defer wg.Done()
		stableFromList, snapFromList, listOK = fetchReleaseList(reqCtx, latestReleaseURL)
	}()
	wg.Wait()

	now := time.Now().UTC()
	nextStable := stableFromLatest
	if nextStable == "" {
		nextStable = stableFromList
	}
	nextSnap := snapFromList

	latestCache.mu.Lock()
	if (stableOK || listOK) && (nextStable != "" || nextSnap != "") {
		if stableOK || nextStable != "" {
			latestCache.tag = nextStable
		}
		if listOK || nextSnap != "" {
			latestCache.snapshotTag = nextSnap
		}
		latestCache.lastSuccess = true
	} else {
		latestCache.lastSuccess = false
	}
	latestCache.checkedAt = now
	s, snap, lastOK := latestCache.tag, latestCache.snapshotTag, latestCache.lastSuccess
	latestCache.mu.Unlock()
	return s, snap, now, lastOK
}

// ReleaseCatalog separates remote GitHub versions (including cached values)
// from local fleet fallback versions so unreachable GitHub is never masked as "cache".
type ReleaseCatalog struct {
	LatestVersion           string
	LatestSnapshotVersion   string
	Source                  string
	FallbackVersion         string
	FallbackSnapshotVersion string
	CheckedAt               time.Time
}

// GetReleaseCatalog returns both upstream release channels and explicit local
// fallback versions with accurate source attribution.
func GetReleaseCatalog(ctx context.Context, reportedVersions map[string]string) ReleaseCatalog {
	remoteStable, remoteSnapshot, checkedAt, ok := fetchLatestReleaseCatalog(ctx)
	fallbackStable := selectFallbackAgentVersion(reportedVersions)
	fallbackSnapshot := selectFallbackSnapshotVersion(reportedVersions)
	hasRemote := remoteStable != "" || remoteSnapshot != ""
	var source string
	switch {
	case hasRemote && ok:
		source = "github"
	case hasRemote:
		source = "cache"
	case fallbackStable != "" || fallbackSnapshot != "":
		source = "fallback"
	default:
		source = "unavailable"
	}
	return ReleaseCatalog{
		LatestVersion:           remoteStable,
		LatestSnapshotVersion:   remoteSnapshot,
		Source:                  source,
		FallbackVersion:         fallbackStable,
		FallbackSnapshotVersion: fallbackSnapshot,
		CheckedAt:               checkedAt,
	}
}

// LatestReleaseCatalog returns both stable SemVer and Snapshot release tags
// alongside source metadata and a local fallback version.
func LatestReleaseCatalog(ctx context.Context, reportedVersions map[string]string) (latestStable, latestSnapshot, source, fallback string, checkedAt time.Time) {
	cat := GetReleaseCatalog(ctx, reportedVersions)
	return cat.LatestVersion, cat.LatestSnapshotVersion, cat.Source, cat.FallbackVersion, cat.CheckedAt
}

// LatestReleaseInfo returns the latest release tag alongside source metadata
// and a local fallback version when GitHub Releases cannot be reached.
func LatestReleaseInfo(ctx context.Context, reportedVersions map[string]string) (latest, source, fallback string, checkedAt time.Time) {
	latest, _, source, fallback, checkedAt = LatestReleaseCatalog(ctx, reportedVersions)
	return latest, source, fallback, checkedAt
}

// LatestAgentRelease returns the cached latest stable release tag from GitHub.
// Failures are non-fatal and return the previous cached value (or empty string).
func LatestAgentRelease(ctx context.Context) (string, time.Time) {
	stable, _, checkedAt, _ := fetchLatestReleaseCatalog(ctx)
	return stable, checkedAt
}
