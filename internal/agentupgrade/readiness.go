package agentupgrade

import (
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/komari-monitor/komari/pkg/config"
	logger "github.com/komari-monitor/komari/utils/log"
	reportv1 "github.com/r11234567/komari-proto/gen/go/komari/report/v1"
	"gorm.io/gorm"
)

const (
	PollStallThreshold    = 5 * time.Minute
	PollNoStatusThreshold = 2 * time.Minute
	PollRestartGrace      = 2 * time.Minute
	PollConfigKey         = "agent_upgrade_polls"
	CorruptPollsBackupKey = "agent_upgrade_polls_corrupt_backup"
)

var processStartedAt = time.Now().UTC()

// NodeReadiness summarizes whether a node can currently accept and execute a
// panel-triggered upgrade without silently hanging.
type NodeReadiness struct {
	Ready           bool   `json:"ready"`
	Reason          string `json:"reason"`
	Online          bool   `json:"online"`
	HostToolPresent bool   `json:"host_tool_present"`
	TrustConfigured bool   `json:"trust_configured"`
	TimerInstalled  bool   `json:"timer_installed"`
	TimerActive     bool   `json:"timer_active"`
	ServiceManifest string `json:"service_manifest,omitempty"`
	ServiceName     string `json:"service_name,omitempty"`
	Observed        bool   `json:"observed"`
}

// IntentView extends SignedUpgradeIntent with live poll diagnostics for the admin UI.
type IntentView struct {
	SignedUpgradeIntent
	LastPolledAt    string `json:"last_polled_at,omitempty"`
	PollStalled     bool   `json:"poll_stalled,omitempty"`
	PollStallReason string `json:"poll_stall_reason,omitempty"`
}

// EvaluateNodeReadiness merges live online presence, the Agent's reported
// InstallationObservation.PanelUpgrade, and static platform/version checks.
func EvaluateNodeReadiness(node NodeInfo, online bool, obs *reportv1.InstallationObservation) NodeReadiness {
	res := NodeReadiness{
		Online: online,
	}
	if obs != nil {
		res.ServiceManifest = obs.GetServiceManifest()
		res.ServiceName = obs.GetServiceName()
	}
	if !online {
		res.Ready = false
		res.Reason = "offline"
		if obs != nil && obs.GetPanelUpgrade() != nil {
			pu := obs.GetPanelUpgrade()
			res.Observed = true
			res.HostToolPresent = pu.GetHostToolPresent()
			res.TrustConfigured = pu.GetTrustConfigured()
			res.TimerInstalled = pu.GetTimerInstalled()
			res.TimerActive = pu.GetTimerActive()
		}
		return res
	}
	if obs != nil && obs.GetPanelUpgrade() != nil {
		pu := obs.GetPanelUpgrade()
		res.Observed = true
		res.HostToolPresent = pu.GetHostToolPresent()
		res.TrustConfigured = pu.GetTrustConfigured()
		res.TimerInstalled = pu.GetTimerInstalled()
		res.TimerActive = pu.GetTimerActive()
		res.Ready = pu.GetReady()
		res.Reason = pu.GetReason()
		if res.Reason == "" {
			if res.Ready {
				res.Reason = "ok"
			} else {
				res.Reason = "not_ready"
			}
		}
		return res
	}
	// Older agent builds do not send PanelUpgradeReadiness yet. Fall back to
	// static OS/container/version checks without falsely locking out 1.2.101+ nodes.
	if err := ValidateNodeSupport(node); err != nil {
		res.Ready = false
		switch {
		case nonLinuxOSRe.MatchString(node.OS):
			res.Reason = "non_linux"
		case containerVirtRe.MatchString(node.Virtualization):
			res.Reason = "container"
		case isLegacySemver(node.Version):
			res.Reason = "legacy_version"
		default:
			res.Reason = "unsupported"
		}
		return res
	}
	res.Ready = true
	res.Reason = "unobserved"
	return res
}

type pollRecord struct {
	Nonce         string    `json:"nonce"`
	FirstPolledAt time.Time `json:"first_polled_at"`
	LastPolledAt  time.Time `json:"last_polled_at"`
	PollCount     int       `json:"poll_count"`
}

var pollStore = struct {
	mu      sync.Mutex
	loaded  bool
	byAgent map[string]pollRecord
}{
	byAgent: make(map[string]pollRecord),
}

func resetPollStoreForTest() {
	pollStore.mu.Lock()
	defer pollStore.mu.Unlock()
	pollStore.loaded = false
	pollStore.byAgent = make(map[string]pollRecord)
}

func ensurePollsLoadedLocked() {
	if pollStore.loaded {
		return
	}
	raw, err := config.GetAs[string](PollConfigKey, "")
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return
	}
	if err != nil {
		if isConfigJSONDecodeError(err) {
			corruptRaw, _, _ := config.GetRaw(PollConfigKey)
			logger.Warnf("agent-upgrade", "corrupt outer %s config (%d bytes); quarantining and resetting to empty map: %v", PollConfigKey, len(corruptRaw), err)
			_ = config.Set(CorruptPollsBackupKey, truncateCorruptBackup(corruptRaw))
			_ = config.Set(PollConfigKey, "{}")
			pollStore.loaded = true
			return
		}
		logger.Warnf("agent-upgrade", "failed to load %s config: %v", PollConfigKey, err)
		return
	}
	pollStore.loaded = true
	if strings.TrimSpace(raw) == "" {
		return
	}
	var stored map[string]pollRecord
	if err := json.Unmarshal([]byte(raw), &stored); err != nil {
		logger.Warnf("agent-upgrade", "corrupt %s config (%d bytes); quarantining and resetting to empty map: %v", PollConfigKey, len(raw), err)
		_ = config.Set(CorruptPollsBackupKey, truncateCorruptBackup(raw))
		_ = config.Set(PollConfigKey, "{}")
		return
	}
	for id, rec := range stored {
		if _, exists := pollStore.byAgent[id]; !exists {
			pollStore.byAgent[id] = rec
		}
	}
}

func persistPollsLocked() {
	encoded, err := json.Marshal(pollStore.byAgent)
	if err != nil {
		return
	}
	if err := config.Set(PollConfigKey, string(encoded)); err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		logger.Warnf("agent-upgrade", "failed to persist %s config: %v", PollConfigKey, err)
	}
}

func recordPoll(agentID, nonce string, at time.Time) {
	if agentID == "" || nonce == "" {
		return
	}
	ts := at.UTC()
	pollStore.mu.Lock()
	defer pollStore.mu.Unlock()
	ensurePollsLoadedLocked()
	if cur, ok := pollStore.byAgent[agentID]; ok && cur.Nonce == nonce {
		cur.LastPolledAt = ts
		cur.PollCount++
		pollStore.byAgent[agentID] = cur
		// Persist on PollCount == 2 so repeated polls survive restart without
		// rewriting SQLite on every subsequent 2-minute tick.
		if cur.PollCount == 2 {
			persistPollsLocked()
		}
		return
	}
	pollStore.byAgent[agentID] = pollRecord{
		Nonce:         nonce,
		FirstPolledAt: ts,
		LastPolledAt:  ts,
		PollCount:     1,
	}
	persistPollsLocked()
}

func clearPoll(agentID string) {
	pollStore.mu.Lock()
	defer pollStore.mu.Unlock()
	ensurePollsLoadedLocked()
	if _, ok := pollStore.byAgent[agentID]; ok {
		delete(pollStore.byAgent, agentID)
		persistPollsLocked()
	}
}

func lookupPollRecord(agentID, nonce string) (pollRecord, bool) {
	pollStore.mu.Lock()
	defer pollStore.mu.Unlock()
	ensurePollsLoadedLocked()
	rec, ok := pollStore.byAgent[agentID]
	if !ok || rec.Nonce != nonce {
		return pollRecord{}, false
	}
	return rec, true
}

// EnrichIntent attaches poll timestamp and stalled diagnosis to an active intent.
func EnrichIntent(intent SignedUpgradeIntent, status *UpgradeStatus, now time.Time) IntentView {
	view := IntentView{SignedUpgradeIntent: intent}
	rec, found := lookupPollRecord(intent.AgentID, intent.Nonce)
	if found && !rec.LastPolledAt.IsZero() {
		view.LastPolledAt = rec.LastPolledAt.UTC().Format(time.RFC3339)
	}
	hasMatchingStatus := status != nil && (status.Nonce == "" || status.Nonce == intent.Nonce)
	if hasMatchingStatus {
		return view
	}
	if found && !rec.FirstPolledAt.IsZero() {
		if rec.PollCount >= 2 || now.Sub(rec.FirstPolledAt) >= PollNoStatusThreshold {
			view.PollStalled = true
			view.PollStallReason = "polled_no_status"
		}
		return view
	}
	if issuedAt, err := time.Parse(time.RFC3339, intent.IssuedAt); err == nil {
		if now.Sub(issuedAt) >= PollStallThreshold {
			if now.After(processStartedAt) && now.Sub(processStartedAt) < PollRestartGrace {
				return view
			}
			view.PollStalled = true
			view.PollStallReason = "never_polled"
		}
	}
	return view
}
