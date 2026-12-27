package clients

import (
	"fmt"
	"testing"
	"time"

	"github.com/komari-monitor/komari/database/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func TestDeleteClientCascadesRescuePrivilegedAndRefreshTables(t *testing.T) {
	dsn := fmt.Sprintf("file:dc04-delete-%d?mode=memory&cache=shared", time.Now().UnixNano())
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	require.NoError(t, err)
	require.NoError(t, db.AutoMigrate(
		&models.Client{},
		&models.PingTask{},
		&models.LoadNotification{},
		&models.Task{},
		&models.ClientRescueHelper{},
		&models.RescueSession{},
		&models.RescueEvent{},
		&models.ClientPrivilegedRevision{},
		&models.ClientPrivilegedState{},
		&models.ClientHostOperation{},
		&models.ClientPrivilegedReceipt{},
		&models.AgentRefreshUse{},
	))

	now := time.Now().UTC()
	const target = "client-target"
	const sibling = "client-sibling"
	require.NoError(t, db.Create(&[]models.Client{
		{UUID: target, Token: "tok-target", Name: "Target"},
		{UUID: sibling, Token: "tok-sibling", Name: "Sibling"},
	}).Error)

	require.NoError(t, db.Create(&[]models.ClientRescueHelper{
		{Client: target, Installed: true},
		{Client: sibling, Installed: true},
	}).Error)
	require.NoError(t, db.Create(&[]models.RescueSession{
		{ID: "sess-target", Client: target, Action: 1, Arguments: "{}", State: 1, TimeoutSeconds: 60},
		{ID: "sess-sibling", Client: sibling, Action: 1, Arguments: "{}", State: 1, TimeoutSeconds: 60},
	}).Error)
	require.NoError(t, db.Create(&[]models.RescueEvent{
		{Session: "sess-target", Sequence: 1, OccurredAt: now, State: 1, Stream: 1},
		{Session: "sess-sibling", Sequence: 1, OccurredAt: now, State: 1, Stream: 1},
	}).Error)
	require.NoError(t, db.Create(&[]models.ClientPrivilegedRevision{
		{Client: target, Revision: 1, Config: "{}"},
		{Client: sibling, Revision: 1, Config: "{}"},
	}).Error)
	require.NoError(t, db.Create(&[]models.ClientPrivilegedState{
		{Client: target, DesiredRevision: 1},
		{Client: sibling, DesiredRevision: 1},
	}).Error)
	require.NoError(t, db.Create(&[]models.ClientHostOperation{
		{Client: target, OperationID: "op-t", Revision: 1, ApprovalGeneration: 1, Authorization: []byte("a"), Phase: 1, LeaseExpiresAt: now},
		{Client: sibling, OperationID: "op-s", Revision: 1, ApprovalGeneration: 1, Authorization: []byte("b"), Phase: 1, LeaseExpiresAt: now},
	}).Error)
	require.NoError(t, db.Create(&[]models.ClientPrivilegedReceipt{
		{Client: target, ReceiptID: "rcpt-t", PayloadHash: "h1", CreatedAt: now},
		{Client: sibling, ReceiptID: "rcpt-s", PayloadHash: "h2", CreatedAt: now},
	}).Error)
	require.NoError(t, db.Create(&[]models.AgentRefreshUse{
		{TokenHash: "hash-t", Client: target, ConsumedAt: now, ExpiresAt: now.Add(time.Hour)},
		{TokenHash: "hash-s", Client: sibling, ConsumedAt: now, ExpiresAt: now.Add(time.Hour)},
	}).Error)

	_, err = deleteClient(db, target)
	require.NoError(t, err)

	for name, q := range map[string]struct {
		model any
		where string
		arg   string
	}{
		"rescue helper":       {&models.ClientRescueHelper{}, "client = ?", target},
		"rescue session":      {&models.RescueSession{}, "client = ?", target},
		"rescue event":        {&models.RescueEvent{}, "session = ?", "sess-target"},
		"privileged revision": {&models.ClientPrivilegedRevision{}, "client = ?", target},
		"privileged state":    {&models.ClientPrivilegedState{}, "client = ?", target},
		"host operation":      {&models.ClientHostOperation{}, "client = ?", target},
		"privileged receipt":  {&models.ClientPrivilegedReceipt{}, "client = ?", target},
		"agent refresh use":   {&models.AgentRefreshUse{}, "client = ?", target},
	} {
		var count int64
		require.NoError(t, db.Model(q.model).Where(q.where, q.arg).Count(&count).Error, name)
		assert.Zero(t, count, "%s must be deleted for target client", name)
	}

	for name, q := range map[string]struct {
		model any
		where string
		arg   string
	}{
		"rescue helper":       {&models.ClientRescueHelper{}, "client = ?", sibling},
		"rescue session":      {&models.RescueSession{}, "client = ?", sibling},
		"rescue event":        {&models.RescueEvent{}, "session = ?", "sess-sibling"},
		"privileged revision": {&models.ClientPrivilegedRevision{}, "client = ?", sibling},
		"privileged state":    {&models.ClientPrivilegedState{}, "client = ?", sibling},
		"host operation":      {&models.ClientHostOperation{}, "client = ?", sibling},
		"privileged receipt":  {&models.ClientPrivilegedReceipt{}, "client = ?", sibling},
		"agent refresh use":   {&models.AgentRefreshUse{}, "client = ?", sibling},
	} {
		var count int64
		require.NoError(t, db.Model(q.model).Where(q.where, q.arg).Count(&count).Error, name)
		assert.Equal(t, int64(1), count, "%s must remain for sibling client", name)
	}
}
