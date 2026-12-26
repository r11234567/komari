package agentupgrade

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/komari-monitor/komari/database/enrollment"
	"github.com/komari-monitor/komari/pkg/config"
	logger "github.com/komari-monitor/komari/utils/log"
	securityv1 "github.com/r11234567/komari-proto/gen/go/komari/security/v1"
	"github.com/r11234567/komari-proto/signatures"
	"gorm.io/gorm"
)

const (
	StatusSchema             = "komari-agent-upgrade-status-v1"
	StatusConfigKey          = "agent_upgrade_statuses"
	CorruptStatusesBackupKey = "agent_upgrade_statuses_corrupt_backup"
	statusTTL                = 24 * time.Hour
	maxStatusMessageLen      = 512
	maxStatusSkew            = 15 * time.Minute
	maxStoredStatusCount     = 4096
)

var allowedStatusPhases = map[string]bool{
	"checking":    true,
	"downloading": true,
	"verifying":   true,
	"applying":    true,
	"completed":   true,
	"failed":      true,
	"rolled_back": true,
}

func isTerminalPhase(phase string) bool {
	return phase == "completed" || phase == "failed" || phase == "rolled_back"
}

func statusTransitionAllowed(prev UpgradeStatus, nextNonce, nextPhase string) bool {
	if prev.Nonce == "" || prev.Nonce != nextNonce {
		return true
	}
	if prev.Phase == "completed" {
		return false
	}
	if isTerminalPhase(prev.Phase) && !isTerminalPhase(nextPhase) {
		return false
	}
	return true
}

// UpgradeStatusReport matches komari-agent's hostcmd.PanelUpgradeStatusReport.
type UpgradeStatusReport struct {
	AgentID       string `json:"agent_id"`
	Nonce         string `json:"nonce"`
	TargetVersion string `json:"target_version"`
	Phase         string `json:"phase"`
	Message       string `json:"message"`
	ReportedAt    string `json:"reported_at"`
	Algorithm     string `json:"algorithm"`
	Signature     string `json:"signature"`
}

// UpgradeStatus is the verified status stored for display in the admin UI.
type UpgradeStatus struct {
	AgentID       string `json:"agent_id"`
	Nonce         string `json:"nonce"`
	TargetVersion string `json:"target_version"`
	Phase         string `json:"phase"`
	Message       string `json:"message"`
	ReportedAt    string `json:"reported_at"`
}

type statusEntry struct {
	status    UpgradeStatus
	expiresAt time.Time
}

type persistedStatusEntry struct {
	Status    UpgradeStatus `json:"status"`
	ExpiresAt time.Time     `json:"expires_at"`
}

type scheduledNonceEntry struct {
	nonce         string
	targetVersion string
	expiresAt     time.Time
}

var statusStore = struct {
	mu      sync.Mutex
	loaded  bool
	entries map[string]statusEntry
	nonces  map[string]scheduledNonceEntry
}{
	entries: make(map[string]statusEntry),
	nonces:  make(map[string]scheduledNonceEntry),
}

func resetStatusStoreForTest() {
	statusStore.mu.Lock()
	defer statusStore.mu.Unlock()
	statusStore.loaded = false
	statusStore.entries = make(map[string]statusEntry)
	statusStore.nonces = make(map[string]scheduledNonceEntry)
}

func ensureStatusesLoadedLocked(now time.Time) {
	if statusStore.loaded {
		return
	}
	raw, err := config.GetAs[string](StatusConfigKey, "")
	if errors.Is(err, gorm.ErrRecordNotFound) {
		// Database is not initialized yet (e.g., pure unit tests).
		return
	}
	if err != nil {
		if isConfigJSONDecodeError(err) {
			corruptRaw, _, _ := config.GetRaw(StatusConfigKey)
			logger.Warnf("agent-upgrade", "corrupt outer %s config (%d bytes); quarantining and resetting to empty map: %v", StatusConfigKey, len(corruptRaw), err)
			_ = config.Set(CorruptStatusesBackupKey, truncateCorruptBackup(corruptRaw))
			_ = config.Set(StatusConfigKey, "{}")
			statusStore.loaded = true
			return
		}
		logger.Warnf("agent-upgrade", "failed to load %s config: %v", StatusConfigKey, err)
		return
	}
	statusStore.loaded = true
	if strings.TrimSpace(raw) == "" {
		return
	}
	var stored map[string]persistedStatusEntry
	if err := json.Unmarshal([]byte(raw), &stored); err != nil {
		logger.Warnf("agent-upgrade", "corrupt %s config (%d bytes); quarantining and resetting to empty map: %v", StatusConfigKey, len(raw), err)
		_ = config.Set(CorruptStatusesBackupKey, truncateCorruptBackup(raw))
		_ = config.Set(StatusConfigKey, "{}")
		return
	}
	for id, item := range stored {
		if !item.ExpiresAt.After(now) {
			continue
		}
		if _, exists := statusStore.entries[id]; !exists {
			statusStore.entries[id] = statusEntry{status: item.Status, expiresAt: item.ExpiresAt}
		}
	}
}

func persistStatusesLocked() {
	encodedMap := make(map[string]persistedStatusEntry, len(statusStore.entries))
	for id, entry := range statusStore.entries {
		encodedMap[id] = persistedStatusEntry{Status: entry.status, ExpiresAt: entry.expiresAt}
	}
	encoded, err := json.Marshal(encodedMap)
	if err != nil {
		logger.Warnf("agent-upgrade", "failed to marshal %s: %v", StatusConfigKey, err)
		return
	}
	if err := config.Set(StatusConfigKey, string(encoded)); err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		logger.Warnf("agent-upgrade", "failed to persist %s: %v", StatusConfigKey, err)
	}
}

// StatusSigningBytes returns the deterministic JSON tuple signed by the Agent.
func StatusSigningBytes(report UpgradeStatusReport) ([]byte, error) {
	tuple := []string{
		StatusSchema,
		report.AgentID,
		report.Nonce,
		report.TargetVersion,
		report.Phase,
		report.Message,
		report.ReportedAt,
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(tuple); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func parseAlgorithmName(name string) (securityv1.SignatureAlgorithm, error) {
	switch name {
	case "ML-DSA-65":
		return signatures.MLDSA65, nil
	case "Ed25519":
		return signatures.Ed25519, nil
	default:
		return securityv1.SignatureAlgorithm_SIGNATURE_ALGORITHM_UNSPECIFIED, fmt.Errorf("unsupported algorithm %q", name)
	}
}

func recordScheduledNonce(agentID, nonce, targetVersion string, expiresAt time.Time) {
	now := time.Now().UTC()
	statusStore.mu.Lock()
	defer statusStore.mu.Unlock()
	ensureStatusesLoadedLocked(now)
	statusStore.nonces[agentID] = scheduledNonceEntry{
		nonce:         nonce,
		targetVersion: targetVersion,
		expiresAt:     expiresAt,
	}
	delete(statusStore.entries, agentID)
	persistStatusesLocked()
}

func clearAgentStatus(agentID string) {
	now := time.Now().UTC()
	statusStore.mu.Lock()
	defer statusStore.mu.Unlock()
	ensureStatusesLoadedLocked(now)
	_, hadEntry := statusStore.entries[agentID]
	delete(statusStore.entries, agentID)
	delete(statusStore.nonces, agentID)
	if hadEntry {
		persistStatusesLocked()
	}
}

func sweepStatusesLocked(now time.Time) bool {
	removed := false
	for id, entry := range statusStore.entries {
		if !entry.expiresAt.After(now) {
			delete(statusStore.entries, id)
			removed = true
		}
	}
	for id, entry := range statusStore.nonces {
		if !entry.expiresAt.After(now) {
			delete(statusStore.nonces, id)
		}
	}
	return removed
}

// VerifyAndRecordStatus verifies a signed upgrade status report against the
// Agent's registered public key, expected intent nonce, and target version, then stores it.
func VerifyAndRecordStatus(
	report UpgradeStatusReport,
	now time.Time,
	resolvePubKey func(agentID string) ([]byte, int32, error),
	expectedIntent func(agentID string) (nonce string, targetVersion string, ok bool),
) error {
	report.AgentID = strings.TrimSpace(report.AgentID)
	report.Nonce = strings.TrimSpace(report.Nonce)
	report.TargetVersion = strings.TrimSpace(report.TargetVersion)
	report.Phase = strings.TrimSpace(report.Phase)
	report.ReportedAt = strings.TrimSpace(report.ReportedAt)
	if report.AgentID == "" || report.Nonce == "" {
		return errors.New("agent_id and nonce are required")
	}
	if !allowedStatusPhases[report.Phase] {
		return fmt.Errorf("invalid upgrade phase %q", report.Phase)
	}
	if err := ValidateReleaseTag(report.TargetVersion); err != nil {
		return err
	}
	if len(report.Message) > maxStatusMessageLen {
		return errors.New("status message exceeds maximum length")
	}
	reportedAt, err := time.Parse(time.RFC3339, report.ReportedAt)
	if err != nil {
		return fmt.Errorf("invalid reported_at: %w", err)
	}
	if reportedAt.Before(now.Add(-maxStatusSkew)) || reportedAt.After(now.Add(maxStatusSkew)) {
		return errors.New("reported_at is outside the allowed clock skew window")
	}

	alg, err := parseAlgorithmName(report.Algorithm)
	if err != nil {
		return err
	}
	sig, err := base64.StdEncoding.DecodeString(report.Signature)
	if err != nil || len(sig) == 0 {
		return errors.New("invalid status signature encoding")
	}
	pub, credAlg, err := resolvePubKey(report.AgentID)
	if err != nil {
		return fmt.Errorf("resolve agent key: %w", err)
	}
	if securityv1.SignatureAlgorithm(credAlg) != alg {
		return errors.New("status signature algorithm does not match enrolled agent key")
	}
	payload, err := StatusSigningBytes(report)
	if err != nil {
		return err
	}
	if !signatures.Verify(alg, pub, payload, sig) {
		return errors.New("invalid status signature")
	}

	// Ensure both nonce and target_version match the active intent or recently scheduled nonce.
	nonceMatched := false
	versionMatched := false
	if expectedIntent != nil {
		if wantNonce, wantVersion, ok := expectedIntent(report.AgentID); ok && wantNonce == report.Nonce {
			nonceMatched = true
			versionMatched = NormalizeVersion(report.TargetVersion) == NormalizeVersion(wantVersion)
		}
	}
	statusStore.mu.Lock()
	ensureStatusesLoadedLocked(now)
	swept := sweepStatusesLocked(now)
	if !nonceMatched {
		if recent, ok := statusStore.nonces[report.AgentID]; ok && recent.nonce == report.Nonce && recent.expiresAt.After(now) {
			nonceMatched = true
			versionMatched = NormalizeVersion(report.TargetVersion) == NormalizeVersion(recent.targetVersion)
		}
	}
	if !nonceMatched {
		if swept {
			persistStatusesLocked()
		}
		statusStore.mu.Unlock()
		return errors.New("upgrade status nonce does not match an active intent")
	}
	if !versionMatched {
		if swept {
			persistStatusesLocked()
		}
		statusStore.mu.Unlock()
		return errors.New("upgrade status target_version does not match the active intent")
	}
	if existing, ok := statusStore.entries[report.AgentID]; ok && !statusTransitionAllowed(existing.status, report.Nonce, report.Phase) {
		if swept {
			persistStatusesLocked()
		}
		statusStore.mu.Unlock()
		return nil
	}
	if len(statusStore.entries) >= maxStoredStatusCount {
		for id := range statusStore.entries {
			delete(statusStore.entries, id)
			break
		}
	}
	statusStore.entries[report.AgentID] = statusEntry{
		status: UpgradeStatus{
			AgentID:       report.AgentID,
			Nonce:         report.Nonce,
			TargetVersion: report.TargetVersion,
			Phase:         report.Phase,
			Message:       strings.TrimSpace(report.Message),
			ReportedAt:    reportedAt.UTC().Format(time.RFC3339),
		},
		expiresAt: now.Add(statusTTL),
	}
	if isTerminalPhase(report.Phase) {
		delete(statusStore.nonces, report.AgentID)
	}
	persistStatusesLocked()
	statusStore.mu.Unlock()
	return nil
}

// RecordStatus verifies report against the enrolled Agent database and stores it.
func RecordStatus(report UpgradeStatusReport) error {
	now := time.Now().UTC()
	err := VerifyAndRecordStatus(
		report,
		now,
		func(agentID string) ([]byte, int32, error) {
			cred, err := enrollment.GetCredential(agentID)
			if err != nil {
				return nil, 0, err
			}
			pub, err := enrollment.CredentialPublicKey(cred)
			if err != nil {
				return nil, 0, err
			}
			return pub, cred.KeyAlgorithm, nil
		},
		func(agentID string) (string, string, bool) {
			intent, err := Get(agentID)
			if err != nil || intent == nil {
				return "", "", false
			}
			return intent.Nonce, intent.TargetVersion, true
		},
	)
	if err != nil {
		return err
	}
	if isTerminalPhase(strings.TrimSpace(report.Phase)) {
		if cancelErr := CancelKeepStatusForNonce(report.AgentID, strings.TrimSpace(report.Nonce)); cancelErr != nil {
			logger.Warnf("agent-upgrade", "failed to clear terminal upgrade intent for %s: %v", report.AgentID, cancelErr)
		}
	}
	return nil
}

// CancelKeepStatus removes the active intent without clearing the recorded status.
func CancelKeepStatus(agentID string) error {
	return CancelKeepStatusForNonce(agentID, "")
}

// CancelKeepStatusForNonce removes the active intent without clearing the
// recorded status. When nonce is non-empty, it only removes a matching intent so
// a late terminal report cannot clear a newly scheduled upgrade.
func CancelKeepStatusForNonce(agentID, nonce string) error {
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
	item, ok := intents[agentID]
	if !ok {
		return nil
	}
	if nonce != "" && item.Nonce != nonce {
		return nil
	}
	delete(intents, agentID)
	clearPoll(agentID)
	return saveIntentsLocked(intents)
}

// ListStatuses returns all non-expired upgrade statuses keyed by agent ID.
func ListStatuses() map[string]UpgradeStatus {
	now := time.Now().UTC()
	statusStore.mu.Lock()
	defer statusStore.mu.Unlock()
	ensureStatusesLoadedLocked(now)
	if sweepStatusesLocked(now) {
		persistStatusesLocked()
	}
	out := make(map[string]UpgradeStatus, len(statusStore.entries))
	for id, entry := range statusStore.entries {
		out[id] = entry.status
	}
	return out
}
