package enrollment

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func TestIsStorageErrorClassification(t *testing.T) {
	require.False(t, IsStorageError(nil))
	for _, err := range []error{
		gorm.ErrRecordNotFound,
		ErrTokenRequired,
		ErrTokenExpired,
		ErrTokenHandoffExpired,
		ErrTokenRevoked,
		ErrEnrollmentExpired,
		ErrInvalidPublicKey,
		ErrEpochMismatch,
		ErrCredentialRejected,
		ErrRefreshConflict,
		ErrRefreshReuse,
		ErrRefreshRecoveryRequired,
		ErrRefreshSigningUnavailable,
		ErrSlowDown,
		ErrEnrollmentCapacity,
	} {
		require.False(t, IsStorageError(err), "expected domain error not to be classified as storage error: %v", err)
	}
	require.True(t, IsStorageError(errors.New("sqlite: database is locked")))
	require.True(t, IsStorageError(errors.New("sql: database is closed")))
	require.True(t, IsStorageError(context.DeadlineExceeded))
}

func TestAuthCacheHitAndImmediateInvalidation(t *testing.T) {
	t.Cleanup(func() {
		dbcore.SetCurrentSecurityEpoch(1)
		InvalidateAllAuthCaches()
	})
	db, token, record, now := rotationFixture(t)

	// Issue a valid epoch-1 token pair.
	issued1, err := rotateVerifiedDB(context.Background(), db, record, token, uuid.NewString(), nil, 2, func() time.Time { return now })
	require.NoError(t, err)

	// Warm the token cache.
	id, known, err := lookupAccessTokenDB(db, issued1.AccessToken, now.Add(time.Second))
	require.NoError(t, err)
	require.True(t, known)
	require.Equal(t, record.Client, id)

	// Raw SQL bypasses GORM model hooks, proving the cached hit serves without querying SQLite.
	require.NoError(t, db.Exec("DELETE FROM agent_credentials WHERE client = ?", record.Client).Error)
	id, known, err = lookupAccessTokenDB(db, issued1.AccessToken, now.Add(2*time.Second))
	require.NoError(t, err)
	require.True(t, known)
	require.Equal(t, record.Client, id)

	// Explicit invalidation immediately evicts the cached entry.
	InvalidateAgentAuthCache(record.Client)
	_, known, err = lookupAccessTokenDB(db, issued1.AccessToken, now.Add(3*time.Second))
	require.ErrorIs(t, err, gorm.ErrRecordNotFound)
	require.False(t, known)

	// Verify GORM model update hook immediately invalidates the cache on revocation.
	reseed, token2, record2, now2 := rotationFixture(t)
	issued2, err := rotateVerifiedDB(context.Background(), reseed, record2, token2, uuid.NewString(), nil, 2, func() time.Time { return now2 })
	require.NoError(t, err)
	id, _, err = lookupAccessTokenDB(reseed, issued2.AccessToken, now2.Add(time.Second))
	require.NoError(t, err)
	require.Equal(t, record2.Client, id)

	require.NoError(t, reseed.Model(&models.AgentCredential{}).Where("client = ?", record2.Client).Update("revoked_at", now2).Error)
	_, known, err = lookupAccessTokenDB(reseed, issued2.AccessToken, now2.Add(2*time.Second))
	require.ErrorIs(t, err, ErrTokenRevoked)
	require.True(t, known)

	// Verify SetCurrentSecurityEpoch invalidates the cache.
	reseed3, token3, record3, now3 := rotationFixture(t)
	issued3, err := rotateVerifiedDB(context.Background(), reseed3, record3, token3, uuid.NewString(), nil, 2, func() time.Time { return now3 })
	require.NoError(t, err)
	id, _, err = lookupAccessTokenDB(reseed3, issued3.AccessToken, now3.Add(time.Second))
	require.NoError(t, err)
	require.Equal(t, record3.Client, id)

	dbcore.SetCurrentSecurityEpoch(2)
	_, _, err = lookupAccessTokenDB(reseed3, issued3.AccessToken, now3.Add(2*time.Second))
	require.ErrorIs(t, err, ErrEpochMismatch)
}
