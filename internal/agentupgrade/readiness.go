package agentupgrade

import (
	"sync"
	"time"

	reportv1 "github.com/r11234567/komari-proto/gen/go/komari/report/v1"
)

const PollStallThreshold = 5 * time.Minute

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
	LastPolledAt string `json:"last_polled_at,omitempty"`
	PollStalled  bool   `json:"poll_stalled,omitempty"`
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
	nonce    string
	polledAt time.Time
}

var pollStore = struct {
	mu      sync.Mutex
	byAgent map[string]pollRecord
}{
	byAgent: make(map[string]pollRecord),
}

func resetPollStoreForTest() {
	pollStore.mu.Lock()
	defer pollStore.mu.Unlock()
	pollStore.byAgent = make(map[string]pollRecord)
}

func recordPoll(agentID, nonce string, at time.Time) {
	if agentID == "" || nonce == "" {
		return
	}
	pollStore.mu.Lock()
	pollStore.byAgent[agentID] = pollRecord{nonce: nonce, polledAt: at.UTC()}
	pollStore.mu.Unlock()
}

func clearPoll(agentID string) {
	pollStore.mu.Lock()
	delete(pollStore.byAgent, agentID)
	pollStore.mu.Unlock()
}

func lookupPoll(agentID, nonce string) time.Time {
	pollStore.mu.Lock()
	defer pollStore.mu.Unlock()
	rec, ok := pollStore.byAgent[agentID]
	if !ok || rec.nonce != nonce {
		return time.Time{}
	}
	return rec.polledAt
}

// EnrichIntent attaches poll timestamp and stalled diagnosis to an active intent.
func EnrichIntent(intent SignedUpgradeIntent, status *UpgradeStatus, now time.Time) IntentView {
	view := IntentView{SignedUpgradeIntent: intent}
	polledAt := lookupPoll(intent.AgentID, intent.Nonce)
	if !polledAt.IsZero() {
		view.LastPolledAt = polledAt.UTC().Format(time.RFC3339)
	}
	hasMatchingStatus := status != nil && (status.Nonce == "" || status.Nonce == intent.Nonce)
	if !hasMatchingStatus && polledAt.IsZero() {
		if issuedAt, err := time.Parse(time.RFC3339, intent.IssuedAt); err == nil {
			if now.Sub(issuedAt) >= PollStallThreshold {
				view.PollStalled = true
			}
		}
	}
	return view
}
