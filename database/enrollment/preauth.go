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
	PreauthTTL       = 15 * time.Minute
	maxPreauthUses   = 32
	maxActivePreauth = 256
)

type preauthEntry struct {
	adminUUID     string
	epoch         uint64
	expiresAt     time.Time
	remainingUses int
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
		if !entry.expiresAt.After(now) || entry.remainingUses <= 0 {
			delete(preauthStore.entries, hash)
		}
	}
}

// IssuePreauth mints a 15-minute pre-authorization token tied to adminUUID and
// security epoch. Only its SHA-256 hash is stored in memory.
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
		remainingUses: maxPreauthUses,
	}
	return token, expiresAt, nil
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
	if !entry.expiresAt.After(now) || entry.epoch != epoch || entry.remainingUses <= 0 {
		delete(preauthStore.entries, hash)
		return "", false
	}
	entry.remainingUses--
	if entry.remainingUses <= 0 {
		delete(preauthStore.entries, hash)
	} else {
		preauthStore.entries[hash] = entry
	}
	return entry.adminUUID, true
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
