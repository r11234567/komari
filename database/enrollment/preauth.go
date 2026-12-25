package enrollment

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"sync"
	"time"
)

const (
	// PreauthTTL is how long a /bind pre-authorized install command stays valid.
	PreauthTTL = 15 * time.Minute
	// MaxPreauthUses is the maximum number of enrollments allowed per preauth token.
	MaxPreauthUses   = 32
	maxPreauthUses   = MaxPreauthUses
	maxActivePreauth = 256
)

// PreauthEnrolledNode records a node auto-approved via a preauth token.
type PreauthEnrolledNode struct {
	AgentID    string    `json:"agent_id"`
	Name       string    `json:"name"`
	EnrolledAt time.Time `json:"enrolled_at"`
}

// PreauthStatus reports the live state of an administrator's active preauth token.
type PreauthStatus struct {
	Active        bool                  `json:"active"`
	ExpiresAt     time.Time             `json:"expires_at"`
	UsedCount     int                   `json:"used_count"`
	RemainingUses int                   `json:"remaining_uses"`
	MaxUses       int                   `json:"max_uses"`
	EnrolledNodes []PreauthEnrolledNode `json:"enrolled_nodes"`
}

type preauthEntry struct {
	adminUUID     string
	epoch         uint64
	expiresAt     time.Time
	usedCount     int
	remainingUses int
	maxUses       int
	enrolledNodes []PreauthEnrolledNode
}

var preauthStore = struct {
	mu      sync.Mutex
	entries map[[32]byte]preauthEntry
	now     func() time.Time
}{
	entries: make(map[[32]byte]preauthEntry),
	now:     time.Now,
}

func sweepPreauthLocked(now time.Time) {
	for hash, entry := range preauthStore.entries {
		if !entry.expiresAt.After(now) {
			delete(preauthStore.entries, hash)
		}
	}
}

// IssuePreauth mints a 15-minute pre-authorization token tied to adminUUID and
// security epoch, atomically revoking any previous active tokens for adminUUID.
// Only its SHA-256 hash is stored in memory.
func IssuePreauth(adminUUID string, epoch uint64) (string, time.Time, error) {
	adminUUID = strings.TrimSpace(adminUUID)
	if adminUUID == "" {
		return "", time.Time{}, errors.New("administrator identity is required")
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", time.Time{}, err
	}
	token := base64.RawURLEncoding.EncodeToString(raw[:])
	hash := sha256.Sum256([]byte(token))

	preauthStore.mu.Lock()
	defer preauthStore.mu.Unlock()
	now := preauthStore.now().UTC()
	sweepPreauthLocked(now)
	// Revoke all previous tokens belonging to this administrator so regeneration
	// immediately invalidates the old command.
	for existingHash, existing := range preauthStore.entries {
		if existing.adminUUID == adminUUID {
			delete(preauthStore.entries, existingHash)
		}
	}
	if len(preauthStore.entries) >= maxActivePreauth {
		var oldestHash [32]byte
		var oldestExp time.Time
		first := true
		for h, e := range preauthStore.entries {
			if first || e.expiresAt.Before(oldestExp) {
				oldestHash, oldestExp, first = h, e.expiresAt, false
			}
		}
		if !first {
			delete(preauthStore.entries, oldestHash)
		}
	}
	expiresAt := now.Add(PreauthTTL)
	preauthStore.entries[hash] = preauthEntry{
		adminUUID:     adminUUID,
		epoch:         epoch,
		expiresAt:     expiresAt,
		usedCount:     0,
		remainingUses: MaxPreauthUses,
		maxUses:       MaxPreauthUses,
	}
	return token, expiresAt, nil
}

// ValidatePreauth checks whether token is valid and has remaining uses without
// decrementing its quota.
func ValidatePreauth(token string, epoch uint64) (string, bool) {
	token = strings.TrimSpace(token)
	if token == "" {
		return "", false
	}
	hash := sha256.Sum256([]byte(token))

	preauthStore.mu.Lock()
	defer preauthStore.mu.Unlock()
	now := preauthStore.now().UTC()
	entry, ok := preauthStore.entries[hash]
	if !ok {
		return "", false
	}
	if !entry.expiresAt.After(now) || entry.epoch != epoch {
		delete(preauthStore.entries, hash)
		return "", false
	}
	if entry.remainingUses <= 0 {
		return "", false
	}
	return entry.adminUUID, true
}

// RefundPreauth restores one consumed slot on token when auto-approval fails.
func RefundPreauth(token string) {
	token = strings.TrimSpace(token)
	if token == "" {
		return
	}
	hash := sha256.Sum256([]byte(token))

	preauthStore.mu.Lock()
	defer preauthStore.mu.Unlock()
	entry, ok := preauthStore.entries[hash]
	if !ok {
		return
	}
	if entry.usedCount > 0 {
		entry.usedCount--
	}
	if entry.remainingUses < entry.maxUses {
		entry.remainingUses++
	}
	preauthStore.entries[hash] = entry
}

// ConsumePreauth validates and decrements a pre-authorization token.
func ConsumePreauth(token string, epoch uint64) (string, bool) {
	token = strings.TrimSpace(token)
	if token == "" {
		return "", false
	}
	hash := sha256.Sum256([]byte(token))

	preauthStore.mu.Lock()
	defer preauthStore.mu.Unlock()
	now := preauthStore.now().UTC()
	entry, ok := preauthStore.entries[hash]
	if !ok {
		return "", false
	}
	if !entry.expiresAt.After(now) || entry.epoch != epoch {
		delete(preauthStore.entries, hash)
		return "", false
	}
	if entry.remainingUses <= 0 {
		return "", false
	}
	entry.remainingUses--
	entry.usedCount++
	preauthStore.entries[hash] = entry
	return entry.adminUUID, true
}

// RecordPreauthNode records an enrolled node against the pre-authorization token
// used to approve it so the /bind UI can show live feedback.
func RecordPreauthNode(token, agentID, name string) {
	token = strings.TrimSpace(token)
	if token == "" || agentID == "" {
		return
	}
	hash := sha256.Sum256([]byte(token))

	preauthStore.mu.Lock()
	defer preauthStore.mu.Unlock()
	entry, ok := preauthStore.entries[hash]
	if !ok {
		return
	}
	if len(entry.enrolledNodes) < MaxPreauthUses {
		entry.enrolledNodes = append(entry.enrolledNodes, PreauthEnrolledNode{
			AgentID:    agentID,
			Name:       name,
			EnrolledAt: preauthStore.now().UTC(),
		})
		preauthStore.entries[hash] = entry
	}
}

// GetActivePreauthStatus returns status for adminUUID's active preauth token.
func GetActivePreauthStatus(adminUUID string, epoch uint64) (PreauthStatus, bool) {
	adminUUID = strings.TrimSpace(adminUUID)
	if adminUUID == "" {
		return PreauthStatus{}, false
	}
	preauthStore.mu.Lock()
	defer preauthStore.mu.Unlock()
	now := preauthStore.now().UTC()
	sweepPreauthLocked(now)
	for _, entry := range preauthStore.entries {
		if entry.adminUUID == adminUUID && entry.epoch == epoch && entry.expiresAt.After(now) {
			nodes := make([]PreauthEnrolledNode, len(entry.enrolledNodes))
			copy(nodes, entry.enrolledNodes)
			return PreauthStatus{
				Active:        entry.remainingUses > 0,
				ExpiresAt:     entry.expiresAt,
				UsedCount:     entry.usedCount,
				RemainingUses: entry.remainingUses,
				MaxUses:       entry.maxUses,
				EnrolledNodes: nodes,
			}, true
		}
	}
	return PreauthStatus{}, false
}

// RevokePreauthByAdmin deletes every active pre-authorization token issued by adminUUID.
func RevokePreauthByAdmin(adminUUID string) {
	adminUUID = strings.TrimSpace(adminUUID)
	preauthStore.mu.Lock()
	defer preauthStore.mu.Unlock()
	for hash, entry := range preauthStore.entries {
		if entry.adminUUID == adminUUID {
			delete(preauthStore.entries, hash)
		}
	}
}

// RevokePreauthToken deletes one specific pre-authorization token.
func RevokePreauthToken(token string) {
	token = strings.TrimSpace(token)
	if token == "" {
		return
	}
	hash := sha256.Sum256([]byte(token))
	preauthStore.mu.Lock()
	defer preauthStore.mu.Unlock()
	delete(preauthStore.entries, hash)
}
