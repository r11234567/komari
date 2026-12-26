package enrollment

import (
	"bytes"
	"errors"
	"sync"
	"time"

	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	"gorm.io/gorm"
)

const (
	authCacheMaxEntries = 4096
	authCacheTTL        = 30 * time.Second
)

var (
	// Domain sentinel errors returned for invalid/expired/revoked credentials
	// so callers can distinguish them from storage availability failures (503).
	ErrTokenRequired       = errors.New("an access token is required")
	ErrTokenExpired        = errors.New("the access token has expired")
	ErrTokenHandoffExpired = errors.New("the access token handoff has expired")
	ErrTokenRevoked        = errors.New("these credentials were revoked")
	ErrEnrollmentExpired   = errors.New("machine authorization expired; administrator reapproval required")
	ErrInvalidPublicKey    = errors.New("invalid agent public key")
)

// IsStorageError reports whether err represents a database or storage outage
// rather than a missing, invalid, expired, revoked, or epoch-mismatched
// credential. Callers should map storage errors to HTTP 503 with Retry-After
// instead of HTTP 401 so Agents do not drop healthy credentials during brief
// SQLite contention or restarts.
func IsStorageError(err error) bool {
	if err == nil {
		return false
	}
	switch {
	case errors.Is(err, gorm.ErrRecordNotFound),
		errors.Is(err, ErrTokenRequired),
		errors.Is(err, ErrTokenExpired),
		errors.Is(err, ErrTokenHandoffExpired),
		errors.Is(err, ErrTokenRevoked),
		errors.Is(err, ErrEnrollmentExpired),
		errors.Is(err, ErrInvalidPublicKey),
		errors.Is(err, ErrEpochMismatch),
		errors.Is(err, ErrCredentialRejected),
		errors.Is(err, ErrRefreshConflict),
		errors.Is(err, ErrRefreshReuse),
		errors.Is(err, ErrRefreshRecoveryRequired),
		errors.Is(err, ErrRefreshSigningUnavailable),
		errors.Is(err, ErrSlowDown),
		errors.Is(err, ErrEnrollmentCapacity):
		return false
	default:
		return true
	}
}

type cachedTokenEntry struct {
	pool                  gorm.ConnPool
	clientUUID            string
	accessExpiresAt       time.Time
	previousAccessExpires *time.Time
	enrollmentExpiresAt   *time.Time
	refreshExpiresAt      time.Time
	lifecycleVersion      int
	isPrevious            bool
	securityEpoch         uint64
	cachedAt              time.Time
}

type cachedProofKeyEntry struct {
	pool            gorm.ConnPool
	pubKey          []byte
	dpopJWTRequired bool
	securityEpoch   uint64
	cachedAt        time.Time
}

type agentAuthCache struct {
	mu        sync.RWMutex
	tokens    map[string]cachedTokenEntry
	proofKeys map[string]cachedProofKeyEntry
}

var authCache = &agentAuthCache{
	tokens:    make(map[string]cachedTokenEntry),
	proofKeys: make(map[string]cachedProofKeyEntry),
}

func init() {
	dbcore.RegisterAuthCacheInvalidator(InvalidateAllAuthCaches)
	models.RegisterAgentCredentialChangeHook(func(clientUUID string) {
		if clientUUID != "" {
			InvalidateAgentAuthCache(clientUUID)
		} else {
			InvalidateAllAuthCaches()
		}
	})
}

func dbConnPool(db *gorm.DB) gorm.ConnPool {
	if db == nil || db.Config == nil {
		return nil
	}
	return db.Config.ConnPool
}

func cloneTimePtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	v := *t
	return &v
}

// InvalidateAgentAuthCache immediately drops cached access token and proof key
// entries for clientUUID.
func InvalidateAgentAuthCache(clientUUID string) {
	if clientUUID == "" {
		return
	}
	authCache.mu.Lock()
	for digest, entry := range authCache.tokens {
		if entry.clientUUID == clientUUID {
			delete(authCache.tokens, digest)
		}
	}
	delete(authCache.proofKeys, clientUUID)
	authCache.mu.Unlock()
}

// InvalidateAllAuthCaches clears all cached Agent access token and proof key entries.
func InvalidateAllAuthCaches() {
	authCache.mu.Lock()
	clear(authCache.tokens)
	clear(authCache.proofKeys)
	authCache.mu.Unlock()
}

func (c *agentAuthCache) pruneTokensLocked(now time.Time) {
	for k, e := range c.tokens {
		if now.Sub(e.cachedAt) >= authCacheTTL || !now.Before(e.accessExpiresAt) {
			delete(c.tokens, k)
		}
	}
	if len(c.tokens) >= authCacheMaxEntries {
		// Evict oldest entries by falling back to clearing if still saturated.
		clear(c.tokens)
	}
}

func (c *agentAuthCache) pruneProofKeysLocked(now time.Time) {
	for k, e := range c.proofKeys {
		if now.Sub(e.cachedAt) >= authCacheTTL {
			delete(c.proofKeys, k)
		}
	}
	if len(c.proofKeys) >= authCacheMaxEntries {
		clear(c.proofKeys)
	}
}

func (c *agentAuthCache) getToken(pool gorm.ConnPool, digest string, now time.Time) (string, bool, error, bool) {
	if pool == nil || digest == "" {
		return "", false, nil, false
	}
	c.mu.RLock()
	entry, ok := c.tokens[digest]
	c.mu.RUnlock()
	if !ok || entry.pool != pool || now.Sub(entry.cachedAt) >= authCacheTTL {
		if ok {
			c.mu.Lock()
			delete(c.tokens, digest)
			c.mu.Unlock()
		}
		return "", false, nil, false
	}
	if entry.isPrevious && (entry.previousAccessExpires == nil || !now.Before(*entry.previousAccessExpires)) {
		c.mu.Lock()
		delete(c.tokens, digest)
		c.mu.Unlock()
		return "", true, ErrTokenHandoffExpired, true
	}
	if (entry.enrollmentExpiresAt != nil && !now.Before(*entry.enrollmentExpiresAt)) || (entry.lifecycleVersion > 0 && !now.Before(entry.refreshExpiresAt)) {
		c.mu.Lock()
		delete(c.tokens, digest)
		c.mu.Unlock()
		return "", true, ErrEnrollmentExpired, true
	}
	if !now.Before(entry.accessExpiresAt) {
		c.mu.Lock()
		delete(c.tokens, digest)
		c.mu.Unlock()
		return "", true, ErrTokenExpired, true
	}
	if curEpoch := dbcore.CurrentSecurityEpoch(); curEpoch > 1 && entry.securityEpoch < curEpoch {
		c.mu.Lock()
		delete(c.tokens, digest)
		c.mu.Unlock()
		return "", true, ErrEpochMismatch, true
	}
	return entry.clientUUID, true, nil, true
}

func (c *agentAuthCache) putToken(pool gorm.ConnPool, digest string, entry cachedTokenEntry) {
	if pool == nil || digest == "" {
		return
	}
	entry.pool = pool
	entry.previousAccessExpires = cloneTimePtr(entry.previousAccessExpires)
	entry.enrollmentExpiresAt = cloneTimePtr(entry.enrollmentExpiresAt)
	c.mu.Lock()
	if len(c.tokens) >= authCacheMaxEntries {
		c.pruneTokensLocked(entry.cachedAt)
	}
	c.tokens[digest] = entry
	c.mu.Unlock()
}

func (c *agentAuthCache) deleteToken(digest string) {
	if digest == "" {
		return
	}
	c.mu.Lock()
	delete(c.tokens, digest)
	c.mu.Unlock()
}

func (c *agentAuthCache) getProofKey(pool gorm.ConnPool, clientUUID string, now time.Time) ([]byte, bool, bool) {
	if pool == nil || clientUUID == "" {
		return nil, false, false
	}
	c.mu.RLock()
	entry, ok := c.proofKeys[clientUUID]
	c.mu.RUnlock()
	if !ok || entry.pool != pool || now.Sub(entry.cachedAt) >= authCacheTTL {
		if ok {
			c.mu.Lock()
			delete(c.proofKeys, clientUUID)
			c.mu.Unlock()
		}
		return nil, false, false
	}
	if curEpoch := dbcore.CurrentSecurityEpoch(); curEpoch > 1 && entry.securityEpoch < curEpoch {
		c.mu.Lock()
		delete(c.proofKeys, clientUUID)
		c.mu.Unlock()
		return nil, false, false
	}
	return bytes.Clone(entry.pubKey), entry.dpopJWTRequired, true
}

func (c *agentAuthCache) putProofKey(pool gorm.ConnPool, clientUUID string, pubKey []byte, jwtRequired bool, epoch uint64, now time.Time) {
	if pool == nil || clientUUID == "" {
		return
	}
	c.mu.Lock()
	if len(c.proofKeys) >= authCacheMaxEntries {
		c.pruneProofKeysLocked(now)
	}
	c.proofKeys[clientUUID] = cachedProofKeyEntry{
		pool:            pool,
		pubKey:          bytes.Clone(pubKey),
		dpopJWTRequired: jwtRequired,
		securityEpoch:   epoch,
		cachedAt:        now,
	}
	c.mu.Unlock()
}
