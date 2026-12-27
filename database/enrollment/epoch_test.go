package enrollment

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/stretchr/testify/require"
)

func TestEpochMismatchRejectedUntilSignedRefreshUpgrades(t *testing.T) {
	t.Cleanup(func() { dbcore.SetCurrentSecurityEpoch(1) })
	db, token, record, now := rotationFixture(t)

	// Issue a valid epoch-1 pair first.
	issued1, err := rotateVerifiedDB(context.Background(), db, record, token, uuid.NewString(), nil, 2, func() time.Time { return now })
	require.NoError(t, err)

	clientID, _, err := lookupAccessTokenDB(db, issued1.AccessToken, time.Now().UTC())
	require.NoError(t, err)
	require.Equal(t, record.Client, clientID)

	// Simulate panel security epoch advance after backup restore.
	dbcore.SetCurrentSecurityEpoch(2)
	_, _, err = lookupAccessTokenDB(db, issued1.AccessToken, time.Now().UTC())
	require.ErrorIs(t, err, ErrEpochMismatch)

	// Valid non-revoked agent refreshes with its RT/key proof and advances to epoch 2.
	gen1 := issued1.Generation
	issued2, err := rotateVerifiedDB(context.Background(), db, record, issued1.RefreshToken, uuid.NewString(), &gen1, 2, func() time.Time { return now.Add(time.Minute) })
	require.NoError(t, err)
	clientID, _, err = lookupAccessTokenDB(db, issued2.AccessToken, time.Now().UTC())
	require.NoError(t, err)
	require.Equal(t, record.Client, clientID)

	var current models.AgentCredential
	require.NoError(t, db.First(&current, "client = ?", record.Client).Error)
	require.Equal(t, uint64(2), current.SecurityEpoch)
}

func TestRescueWatchEnrollmentWithdrawnChecksSecurityEpoch(t *testing.T) {
	t.Cleanup(func() { dbcore.SetCurrentSecurityEpoch(1) })
	db, _, record, _ := rotationFixture(t)
	restore := dbcore.SetDBInstanceForTest(db)
	t.Cleanup(restore)

	withdrawn, err := RescueWatchEnrollmentWithdrawn(context.Background(), record.Client, record.AgentKeyID)
	require.NoError(t, err)
	require.False(t, withdrawn)

	dbcore.SetCurrentSecurityEpoch(2)
	withdrawn, err = RescueWatchEnrollmentWithdrawn(context.Background(), record.Client, record.AgentKeyID)
	require.NoError(t, err)
	require.True(t, withdrawn)
}
