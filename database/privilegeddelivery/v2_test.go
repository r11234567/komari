package privilegeddelivery

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/komari-monitor/komari/database/clients"
	"github.com/komari-monitor/komari/database/models"
	hostv1 "github.com/r11234567/komari-proto/gen/go/komari/host/v1"
	reportv1 "github.com/r11234567/komari-proto/gen/go/komari/report/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func fixtureV2(t *testing.T) (*gorm.DB, string) {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "state.db")+"?_busy_timeout=5000"), &gorm.Config{Logger: logger.Default.LogMode(logger.Silent)})
	require.NoError(t, err)
	sql, err := db.DB()
	require.NoError(t, err)
	sql.SetMaxOpenConns(1)
	t.Cleanup(func() { sql.Close() })
	require.NoError(t, db.AutoMigrate(&models.Client{}, &models.ClientDeploymentProfile{}, &models.ClientPrivilegedState{}, &models.ClientPrivilegedRevision{}, &models.ClientPrivilegedState{}, &models.ClientHostOperation{}, &models.ClientPrivilegedReceipt{}))
	id := "node"
	require.NoError(t, db.Create(&models.Client{UUID: id, Name: id}).Error)
	require.NoError(t, db.Create(&models.ClientDeploymentProfile{Client: id, Config: `{"platform":"linux","runtime_identity":"service-account","remote_control_enabled":false}`}).Error)
	_, err = Negotiate(db, id, "custom.service", "boot-before", 2, []int32{1, 2, 3})
	require.NoError(t, err)
	return db, id
}
func saveConfirm(t *testing.T, db *gorm.DB, id string, s Settings) (Revision, Revision) {
	t.Helper()
	snap, err := GetStateWithDB(db, id)
	require.NoError(t, err)
	saved, err := SaveWithDB(db, id, s, snap.State.DesiredRevision, "")
	require.NoError(t, err)
	require.Empty(t, saved.Nonce)
	approved, err := ConfirmWithDB(db, id, saved.Revision, "admin")
	require.NoError(t, err)
	return saved, approved
}
func observation(r Revision) *hostv1.DaemonObservation {
	cap := func(v bool) *reportv1.CapabilityState { return &reportv1.CapabilityState{Available: v} }
	return &hostv1.DaemonObservation{Revision: r.Revision, ConfigHash: r.ConfigHash, ApprovalGeneration: r.ApprovalGeneration, ServiceId: "custom.service", StartupId: "boot-after", PrivilegeMode: reportv1.PrivilegeMode(r.ToPrivilegeMode), ObservedAt: timestamppb.Now(), EffectiveCapabilities: &reportv1.AgentCapabilities{PrivilegeMode: reportv1.PrivilegeMode(r.ToPrivilegeMode), RemoteControl: cap(r.Settings.RemoteControlEnabled), Webssh: cap(r.Settings.RemoteControlEnabled && r.Settings.WebSSHEnabled), Execution: cap(r.Settings.RemoteControlEnabled && r.Settings.ExecutionEnabled)}}
}
func prepare(t *testing.T, db *gorm.DB, id string, r Revision) *hostv1.PrepareHostOperationRequest {
	t.Helper()
	request := &hostv1.PrepareHostOperationRequest{AgentId: id, OperationId: "operation", Revision: r.Revision, ApprovalGeneration: r.ApprovalGeneration, ConfigHash: r.ConfigHash, Nonce: r.Nonce}
	_, err := PrepareOperation(db, request)
	require.NoError(t, err)
	return request
}
func localSuccess(t *testing.T, db *gorm.DB, id string) {
	t.Helper()
	_, err := ReportOperation(db, &hostv1.ReportHostOperationRequest{AgentId: id, OperationId: "operation", ReceiptId: "host-success", Phase: hostv1.HostOperationPhase_HOST_OPERATION_PHASE_LOCAL_APPLIED, LocalAuthentication: "pam", Operator: "admin"})
	require.NoError(t, err)
}

func TestV2ReceiptNeverApprovesAndConfirmationIsIdempotent(t *testing.T) {
	db, id := fixtureV2(t)
	saved, err := SaveWithDB(db, id, Settings{RequiredPrivilegeMode: 1}, 0, "")
	require.NoError(t, err)
	got, err := ReportWithDB(db, id, saved.Revision, StateNeedsManualAuthorization, 1, "")
	require.NoError(t, err)
	require.Equal(t, StateNeedsConfirmation, got.State)
	require.Nil(t, got.ConfirmedAt)
	require.NotNil(t, got.ReceivedAt)
	approved, err := ConfirmWithDB(db, id, 1, "admin")
	require.NoError(t, err)
	require.NotEmpty(t, approved.Nonce)
	again, err := ConfirmWithDB(db, id, 1, "admin")
	require.NoError(t, err)
	require.Equal(t, approved.Nonce, again.Nonce)
	require.Equal(t, approved.ApprovalGeneration, again.ApprovalGeneration)
	require.Equal(t, approved.NonceExpires, again.NonceExpires)
	_, err = ReportWithDB(db, id, 1, StateDelivered, 1, "")
	require.Error(t, err)
}
func TestV2CASIncludesZeroAndConcurrentSavesHaveOneWinner(t *testing.T) {
	db, id := fixtureV2(t)
	var wg sync.WaitGroup
	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); _, err := SaveWithDB(db, id, Settings{}, 0, ""); results <- err }()
	}
	wg.Wait()
	close(results)
	success := 0
	for err := range results {
		if err == nil {
			success++
		}
	}
	require.Equal(t, 1, success)
	_, err := SaveWithDB(db, id, Settings{}, 0, "")
	require.Error(t, err)
}
func TestV2SupersededAndUnapprovedTasksCannotExecute(t *testing.T) {
	db, id := fixtureV2(t)
	_, approved := saveConfirm(t, db, id, Settings{RequiredPrivilegeMode: 1})
	_, err := SaveWithDB(db, id, Settings{RequiredPrivilegeMode: 2}, 1, "")
	require.NoError(t, err)
	_, err = PrepareOperation(db, &hostv1.PrepareHostOperationRequest{AgentId: id, OperationId: "stale", Revision: 1, ApprovalGeneration: approved.ApprovalGeneration, ConfigHash: approved.ConfigHash, Nonce: approved.Nonce})
	require.Error(t, err)
	_, err = ConfirmWithDB(db, id, 1, "admin")
	require.Error(t, err)
	_, err = Observe(db, id, "unapproved", observation(Revision{Revision: 2, ToPrivilegeMode: 2}))
	require.Error(t, err)
}
func TestV2HostSuccessRequiresRestartedDaemonBeforeApplied(t *testing.T) {
	db, id := fixtureV2(t)
	_, r := saveConfirm(t, db, id, Settings{RemoteControlEnabled: true, WebSSHEnabled: true, RequiredPrivilegeMode: 1})
	req := prepare(t, db, id, r)
	first, err := GetOperation(db, id, req.OperationId)
	require.NoError(t, err)
	again, err := PrepareOperation(db, req)
	require.NoError(t, err)
	require.True(t, proto.Equal(first, again))
	second := proto.Clone(req).(*hostv1.PrepareHostOperationRequest)
	second.OperationId = "replay"
	_, err = PrepareOperation(db, second)
	require.Error(t, err)
	o := observation(r)
	o.OperationId = "operation"
	_, err = Observe(db, id, "before-host", o)
	require.Error(t, err)
	localSuccess(t, db, id)
	snap, err := GetStateWithDB(db, id)
	require.NoError(t, err)
	require.Zero(t, snap.State.AppliedRevision)
	o.StartupId = "boot-before"
	_, err = Observe(db, id, "no-restart", o)
	require.Error(t, err)
	o.StartupId = "boot-after"
	o.PrivilegeMode = 2
	_, err = Observe(db, id, "wrong-identity", o)
	require.Error(t, err)
	o = observation(r)
	o.OperationId = "operation"
	applied, err := Observe(db, id, "daemon-applied", o)
	require.NoError(t, err)
	require.Equal(t, StateDelivered, applied.State)
	_, err = Observe(db, id, "daemon-applied", o)
	require.NoError(t, err)
	o.ConfigHash = "tamper"
	_, err = Observe(db, id, "daemon-applied", o)
	require.Error(t, err)
	allowed, err := clients.PrivilegedCapabilityAllowedWithDB(db, id, "webssh")
	require.NoError(t, err)
	require.True(t, allowed)
	allowed, err = clients.PrivilegedCapabilityAllowedWithDB(db, id, "execution")
	require.NoError(t, err)
	require.False(t, allowed)
	for n := uint64(1); n < 8; n++ {
		_, err = SaveWithDB(db, id, Settings{RequiredPrivilegeMode: 1}, n, "")
		require.NoError(t, err)
	}
	snap, err = GetStateWithDB(db, id)
	require.NoError(t, err)
	require.Equal(t, uint64(1), snap.State.AppliedRevision)
	require.NotNil(t, snap.Applied)
	allowed, err = clients.PrivilegedCapabilityAllowedWithDB(db, id, "webssh")
	require.NoError(t, err)
	require.False(t, allowed, "pending revocation blocks new sessions")
	_, err = ReportWithDB(db, id, 1, StateNeedsManualAuthorization, 2, "")
	require.NoError(t, err)
	snap, err = GetStateWithDB(db, id)
	require.NoError(t, err)
	require.Equal(t, StateDelivered, snap.Applied.State)
}
func TestV2SameIdentityApprovalExpiresAndCanBeReissued(t *testing.T) {
	db, id := fixtureV2(t)
	_, r := saveConfirm(t, db, id, Settings{RequiredPrivilegeMode: 2})
	require.Equal(t, StateAwaitingAgent, r.State)
	expired := time.Now().Add(-time.Minute)
	require.NoError(t, db.Model(&models.ClientPrivilegedRevision{}).Where("client = ?", id).Update("nonce_expires", expired).Error)
	_, err := Observe(db, id, "expired", observation(r))
	require.Error(t, err)
	renewed, err := ConfirmWithDB(db, id, 1, "admin")
	require.NoError(t, err)
	require.Equal(t, r.ApprovalGeneration+1, renewed.ApprovalGeneration)
	require.NotEqual(t, r.Nonce, renewed.Nonce)
	_, err = Observe(db, id, "old-generation", observation(r))
	require.Error(t, err)
	ack := observation(renewed)
	ack.ObservedAt = timestamppb.New(renewed.ConfirmedAt.Add(-time.Minute))
	_, err = Observe(db, id, "before-confirmation", ack)
	require.ErrorContains(t, err, "invalid observation time")
	ack.ObservedAt = timestamppb.New(renewed.ConfirmedAt.Add(-2 * time.Second))
	_, err = Observe(db, id, "renewed", ack)
	require.NoError(t, err)
}
func TestV2LeaseExpiryFailureAndReceiptConflict(t *testing.T) {
	db, id := fixtureV2(t)
	_, r := saveConfirm(t, db, id, Settings{RequiredPrivilegeMode: 1})
	prepare(t, db, id, r)
	require.NoError(t, db.Model(&models.ClientHostOperation{}).Where("client = ?", id).Update("lease_expires_at", time.Now().Add(-time.Minute)).Error)
	_, err := ReportOperation(db, &hostv1.ReportHostOperationRequest{AgentId: id, OperationId: "operation", ReceiptId: "late", Phase: 3, Operator: "admin", LocalAuthentication: "pam"})
	require.Error(t, err)
	fail := &hostv1.ReportHostOperationRequest{AgentId: id, OperationId: "operation", ReceiptId: "failure", Phase: 4, Error: "service restored"}
	_, err = ReportOperation(db, fail)
	require.NoError(t, err)
	_, err = ReportOperation(db, fail)
	require.NoError(t, err)
	fail.Error = "different"
	_, err = ReportOperation(db, fail)
	require.Error(t, err)
	snap, err := GetStateWithDB(db, id)
	require.NoError(t, err)
	require.Zero(t, snap.State.AppliedRevision)
	require.Equal(t, StateFailed, snap.Desired.State)
}
func TestV2UnnegotiatedSettingsCannotBeConfirmed(t *testing.T) {
	db, id := fixtureV2(t)
	require.NoError(t, db.Model(&models.ClientPrivilegedState{}).Where("client = ?", id).Update("protocol_version", 1).Error)
	r, err := SaveWithDB(db, id, Settings{}, 0, "")
	require.NoError(t, err)
	_, err = ConfirmWithDB(db, id, r.Revision, "admin")
	require.Error(t, err)
}
func TestV2HashVectors(t *testing.T) {
	path := filepath.Join("..", "..", "third_party", "komari-proto", "testdata", "privileged-settings-v1.json")
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	var vectors []struct {
		Booleans                 [5]int `json:"booleans"`
		Mode                     int32  `json:"required_privilege_mode"`
		RootExecutionAllowed     bool   `json:"root_execution_allowed"`
		TrafficMonitoringEnabled bool   `json:"traffic_monitoring_enabled"`
		QgaAuditEnabled          bool   `json:"qga_audit_enabled"`
		Hash                     string `json:"sha256"`
	}
	require.NoError(t, json.Unmarshal(data, &vectors))
	for _, v := range vectors {
		require.Equal(t, v.Hash, settingsHash(Settings{
			RemoteControlEnabled:     v.Booleans[0] != 0,
			WebSSHEnabled:            v.Booleans[1] != 0,
			ExecutionEnabled:         v.Booleans[2] != 0,
			EnableGPU:                v.Booleans[3] != 0,
			RescueHelperEnabled:      v.Booleans[4] != 0,
			RequiredPrivilegeMode:    v.Mode,
			RootExecutionAllowed:     v.RootExecutionAllowed,
			TrafficMonitoringEnabled: v.TrafficMonitoringEnabled,
			QgaAuditEnabled:          v.QgaAuditEnabled,
		}))
	}
}

func TestV2HashBindsRootExecutionPermission(t *testing.T) {
	settings := Settings{
		RemoteControlEnabled: true, WebSSHEnabled: true, ExecutionEnabled: true,
		RequiredPrivilegeMode: int32(reportv1.PrivilegeMode_PRIVILEGE_MODE_LINUX_ROOT),
	}
	require.Equal(t, "732d1dcb21b8c7f11ee60fb34e3fb182658abed2d5b0a2e8f7f535cb22d71be2", settingsHash(settings))
	settings.RootExecutionAllowed = true
	require.Equal(t, "905ed93eb53892e1f086adcd3c2cd46ad0cdcd913568879d0275c501790e01fa", settingsHash(settings))
}

func TestV2RootExecutionRequiresFreshLocalOperationForExistingRootAgent(t *testing.T) {
	db, id := fixtureV2(t)
	_, err := Negotiate(db, id, "custom.service", "boot-before", 1, []int32{1, 2, 3, 4})
	require.NoError(t, err)
	settings := Settings{RequiredPrivilegeMode: 1, RemoteControlEnabled: true, WebSSHEnabled: true, ExecutionEnabled: true, RescueHelperEnabled: true}
	_, ordinary := saveConfirm(t, db, id, settings)
	prepare(t, db, id, ordinary)
	localSuccess(t, db, id)
	withHelper := func(r Revision) *hostv1.DaemonObservation {
		o := observation(r)
		o.HelperInstalled, o.HelperRunning, o.HelperAuthorized, o.HelperLeaseReady = true, true, true, true
		o.EffectiveCapabilities.RescueHelper = &reportv1.CapabilityState{Available: true}
		return o
	}
	o := withHelper(ordinary)
	o.OperationId = "operation"
	_, err = Observe(db, id, "ordinary-ack", o)
	require.NoError(t, err)

	settings.RootExecutionAllowed = true
	_, root := saveConfirm(t, db, id, settings)
	require.Equal(t, StateNeedsManualAuthorization, root.State)
	auth, err := Authorization(root)
	require.NoError(t, err)
	require.Equal(t, []hostv1.HostAction{hostv1.HostAction_HOST_ACTION_ENABLE_ROOT_EXECUTION}, auth.Actions)
	o = withHelper(root)
	o.EffectiveCapabilities.RootExecution = &reportv1.CapabilityState{Available: true}
	_, err = Observe(db, id, "premature-root-ack", o)
	require.ErrorContains(t, err, "acknowledgement")
	allowed, err := clients.PrivilegedCapabilityAllowedWithDB(db, id, "root")
	require.NoError(t, err)
	require.False(t, allowed)

	// A previously deployed panel could have queued this setting without a local action.
	auth.Actions = nil
	legacyAuthorization, err := proto.Marshal(auth)
	require.NoError(t, err)
	require.NoError(t, db.Model(&models.ClientPrivilegedRevision{}).Where("client = ? AND revision = ?", id, root.Revision).
		Updates(map[string]any{"state": StateAwaitingAgent, "authorization": legacyAuthorization}).Error)
	_, err = Observe(db, id, "old-panel-root-ack", o)
	require.ErrorContains(t, err, "fresh panel confirmation and local authorization")
	expired, err := GetStateWithDB(db, id)
	require.NoError(t, err)
	require.Equal(t, StateExpired, expired.Desired.State)
	fresh, err := ConfirmWithDB(db, id, root.Revision, "admin")
	require.NoError(t, err)
	require.Equal(t, root.Revision, fresh.Revision)
	require.Equal(t, root.ApprovalGeneration+1, fresh.ApprovalGeneration)
	require.NotEqual(t, root.Nonce, fresh.Nonce)
	require.NoError(t, db.Model(&models.ClientPrivilegedRevision{}).Where("client = ? AND revision = ?", id, root.Revision).
		Update("nonce_expires", time.Now().Add(-time.Second)).Error)
	expired, err = GetStateWithDB(db, id)
	require.NoError(t, err)
	require.Equal(t, StateExpired, expired.Desired.State)
	fresh, err = ConfirmWithDB(db, id, root.Revision, "admin")
	require.NoError(t, err)
	require.Equal(t, root.ApprovalGeneration+2, fresh.ApprovalGeneration)
	_, err = PrepareOperation(db, &hostv1.PrepareHostOperationRequest{AgentId: id, OperationId: "old",
		Revision: root.Revision, ApprovalGeneration: root.ApprovalGeneration, ConfigHash: root.ConfigHash, Nonce: root.Nonce})
	require.Error(t, err)
	_, err = PrepareOperation(db, &hostv1.PrepareHostOperationRequest{AgentId: id, OperationId: "root-operation",
		Revision: fresh.Revision, ApprovalGeneration: fresh.ApprovalGeneration, ConfigHash: fresh.ConfigHash, Nonce: fresh.Nonce})
	require.NoError(t, err)
	_, err = ReportOperation(db, &hostv1.ReportHostOperationRequest{AgentId: id, OperationId: "root-operation",
		ReceiptId: "root-success", Phase: hostv1.HostOperationPhase_HOST_OPERATION_PHASE_LOCAL_APPLIED, LocalAuthentication: "pam", Operator: "admin"})
	require.NoError(t, err)
	o = withHelper(fresh)
	o.OperationId = "root-operation"
	o.StartupId = "boot-with-root"
	_, err = Observe(db, id, "without-root-capability", o)
	require.ErrorContains(t, err, "remote root capability")
	o.EffectiveCapabilities.RootExecution = &reportv1.CapabilityState{Available: true}
	_, err = Observe(db, id, "confirmed-root-ack", o)
	require.NoError(t, err)
	allowed, err = clients.PrivilegedCapabilityAllowedWithDB(db, id, "root")
	require.NoError(t, err)
	require.True(t, allowed)

	settings.RootExecutionAllowed = false
	_, restricted := saveConfirm(t, db, id, settings)
	require.Equal(t, StateAwaitingAgent, restricted.State)
}

func TestQGAOnDemandRequiresHostAndDaemonConsent(t *testing.T) {
	db, id := fixtureV2(t)
	_, err := Negotiate(db, id, "custom.service", "boot-before", 1, []int32{1, 2, 3})
	require.NoError(t, err)
	saved, err := SaveWithDB(db, id, Settings{QgaAuditEnabled: true, RequiredPrivilegeMode: 1}, 0, "")
	require.NoError(t, err)
	_, err = ConfirmWithDB(db, id, saved.Revision, "admin")
	require.ErrorContains(t, err, "does not support")
	_, err = Negotiate(db, id, "custom.service", "boot-before", 1, []int32{1, 2, 3, 5})
	require.NoError(t, err)
	r, err := ConfirmWithDB(db, id, saved.Revision, "admin")
	require.NoError(t, err)
	require.Equal(t, StateNeedsManualAuthorization, r.State)
	a, err := Authorization(r)
	require.NoError(t, err)
	require.Equal(t, []hostv1.HostAction{hostv1.HostAction_HOST_ACTION_INSTALL_QGA_AUDIT}, a.Actions)
	prepare(t, db, id, r)
	localSuccess(t, db, id)
	o := observation(r)
	o.OperationId = "operation"
	_, err = Observe(db, id, "premature", o)
	require.ErrorContains(t, err, "QGA installation requires consent")
	o.EffectiveCapabilities.QgaAuditAuthorized = true
	_, err = Observe(db, id, "installed", o)
	require.NoError(t, err)
}

func TestQGAPreparedNodeSkipsInstall(t *testing.T) {
	db, id := fixtureV2(t)
	_, err := Negotiate(db, id, "custom.service", "boot-before", 1, []int32{1, 2, 3})
	require.NoError(t, err)
	s, err := SaveWithDB(db, id, Settings{QgaAuditEnabled: true, RequiredPrivilegeMode: 1}, 0, "")
	require.NoError(t, err)
	r, err := ConfirmWithQGAConsent(db, id, s.Revision, "admin", true)
	require.NoError(t, err)
	require.Equal(t, StateAwaitingAgent, r.State)
	o := observation(r)
	_, err = Observe(db, id, "prepared-without-consent", o)
	require.ErrorContains(t, err, "QGA audit requires local consent")
	snapshot, err := GetStateWithDB(db, id)
	require.NoError(t, err)
	require.Zero(t, snapshot.State.AppliedRevision)
	o.EffectiveCapabilities.QgaAuditAuthorized = true
	got, err := Observe(db, id, "prepared-with-consent", o)
	require.NoError(t, err)
	require.Equal(t, StateDelivered, got.State)
	_, disabled := saveConfirm(t, db, id, Settings{RequiredPrivilegeMode: 1})
	got, err = Observe(db, id, "disable-without-consent", observation(disabled))
	require.NoError(t, err)
	require.Equal(t, StateDelivered, got.State)
}

func TestV2HelperInstallDoesNotPromoteOrdinaryAgent(t *testing.T) {
	db, id := fixtureV2(t)
	_, r := saveConfirm(t, db, id, Settings{RescueHelperEnabled: true, RequiredPrivilegeMode: 2})
	auth, err := Authorization(r)
	require.NoError(t, err)
	require.Equal(t, []hostv1.HostAction{hostv1.HostAction_HOST_ACTION_INSTALL_RESCUE_HELPER}, auth.Actions)
	require.Equal(t, int32(2), r.ToPrivilegeMode)
	prepare(t, db, id, r)
	localSuccess(t, db, id)
	o := observation(r)
	o.OperationId = "operation"
	o.HelperInstalled = true
	o.HelperRunning = true
	o.HelperAuthorized = true
	o.HelperLeaseReady = true
	o.EffectiveCapabilities.RescueHelper = &reportv1.CapabilityState{Available: true}
	_, err = Observe(db, id, "helper-ack", o)
	require.NoError(t, err)
	profile, _, err := clients.GetDeploymentProfileWithDB(db, id)
	require.NoError(t, err)
	require.True(t, profile.RescueEnabled)
	require.Equal(t, clients.AgentRuntimeIdentityServiceAccount, profile.RuntimeIdentity)
	allowed, err := clients.PrivilegedCapabilityAllowedWithDB(db, id, "rescue")
	require.NoError(t, err)
	require.True(t, allowed)
	_, err = SaveWithDB(db, id, Settings{RequiredPrivilegeMode: 2}, 1, "")
	require.NoError(t, err)
	approved, err := ConfirmWithDB(db, id, 2, "admin")
	require.NoError(t, err)
	auth, err = Authorization(approved)
	require.NoError(t, err)
	require.Equal(t, []hostv1.HostAction{hostv1.HostAction_HOST_ACTION_REMOVE_RESCUE_HELPER}, auth.Actions)
	allowed, err = clients.PrivilegedCapabilityAllowedWithDB(db, id, "rescue")
	require.NoError(t, err)
	require.False(t, allowed)
}
func TestV2ObservationRejectsTamperingAndDisabledCapabilities(t *testing.T) {
	db, id := fixtureV2(t)
	_, r := saveConfirm(t, db, id, Settings{RequiredPrivilegeMode: 2})
	mutations := map[string]func(*hostv1.DaemonObservation){
		"hash":       func(o *hostv1.DaemonObservation) { o.ConfigHash = "wrong" },
		"generation": func(o *hostv1.DaemonObservation) { o.ApprovalGeneration++ },
		"service":    func(o *hostv1.DaemonObservation) { o.ServiceId = "other.service" },
		"mode":       func(o *hostv1.DaemonObservation) { o.PrivilegeMode = 1 },
		"execution": func(o *hostv1.DaemonObservation) {
			o.EffectiveCapabilities.Execution = &reportv1.CapabilityState{Available: true}
		},
		"GPU": func(o *hostv1.DaemonObservation) {
			o.EffectiveCapabilities.Gpu = &reportv1.CapabilityState{Available: true}
		},
		"helper": func(o *hostv1.DaemonObservation) { o.HelperInstalled = true },
		"future": func(o *hostv1.DaemonObservation) { o.ObservedAt = timestamppb.New(time.Now().Add(time.Hour)) },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			o := observation(r)
			mutate(o)
			_, err := Observe(db, id, "bad-"+name, o)
			require.Error(t, err)
			snap, err := GetStateWithDB(db, id)
			require.NoError(t, err)
			require.Zero(t, snap.State.AppliedRevision)
		})
	}
	_, err := Observe(db, id, "", observation(r))
	require.Error(t, err)
}

func TestV2RescueReapprovalUsesInstallationAfterEnrollmentReset(t *testing.T) {
	db, id := fixtureV2(t)
	_, err := Negotiate(db, id, "custom.service", "old-agent", 2, []int32{1, 2})
	require.NoError(t, err)

	// The owner already has an invalid install authorization in production.
	_, stale := saveConfirm(t, db, id, Settings{RequiredPrivilegeMode: 2, RescueHelperEnabled: true})
	require.Equal(t, StateNeedsManualAuthorization, stale.State)
	installed := true
	_, err = NegotiateInstallation(db, id, "custom.service", "new-agent", 2, []int32{1, 2, 3}, &installed)
	require.NoError(t, err)
	state, err := GetStateWithDB(db, id)
	require.NoError(t, err)
	require.Equal(t, StateExpired, state.Desired.State)

	reauthorized, err := ConfirmWithDB(db, id, stale.Revision, "admin")
	require.NoError(t, err)
	require.Equal(t, StateAwaitingAgent, reauthorized.State)
	require.Greater(t, reauthorized.ApprovalGeneration, stale.ApprovalGeneration)
	auth, err := Authorization(reauthorized)
	require.NoError(t, err)
	require.Empty(t, auth.Actions)
	allowed, err := clients.PrivilegedCapabilityAllowedWithDB(db, id, "rescue")
	require.NoError(t, err)
	require.False(t, allowed)

	ack := observation(reauthorized)
	ack.HelperInstalled, ack.HelperAuthorized, ack.HelperRunning, ack.HelperLeaseReady = true, true, true, true
	ack.EffectiveCapabilities.RescueHelper = &reportv1.CapabilityState{Available: true}
	_, err = Observe(db, id, "existing-helper-ready", ack)
	require.NoError(t, err)
	allowed, err = clients.PrivilegedCapabilityAllowedWithDB(db, id, "rescue")
	require.NoError(t, err)
	require.True(t, allowed)
}
func TestV2MigrationRetainsLegacyHistoryWithoutInventingApproval(t *testing.T) {
	db, id := fixtureV2(t)
	require.NoError(t, db.Migrator().DropTable(&models.ClientPrivilegedRevision{}, &models.ClientPrivilegedState{}, &models.ClientHostOperation{}, &models.ClientPrivilegedReceipt{}))
	// Old shape intentionally has no v2 columns. Upgrade the actual SQLite schema.
	type legacyRevision struct {
		Client      string `gorm:"primaryKey"`
		Revision    uint64 `gorm:"primaryKey"`
		Config      string
		State       int32
		Nonce       string
		ConfirmedAt *time.Time
	}
	require.NoError(t, db.Table("client_privileged_revisions").AutoMigrate(&legacyRevision{}))
	require.NoError(t, db.Table("client_privileged_revisions").Create(&legacyRevision{Client: id, Revision: 1, Config: `{"remote_control_enabled":false}`, State: 2, Nonce: "old-fixture"}).Error)
	require.NoError(t, db.AutoMigrate(&models.ClientPrivilegedRevision{}, &models.ClientPrivilegedState{}, &models.ClientHostOperation{}, &models.ClientPrivilegedReceipt{}))
	snap, err := GetStateWithDB(db, id)
	require.NoError(t, err)
	require.Equal(t, uint64(1), snap.State.DesiredRevision)
	require.Zero(t, snap.State.AppliedRevision)
	require.Nil(t, snap.Desired.ConfirmedAt)
	require.Equal(t, uint32(1), snap.Desired.ProtocolVersion)
	_, err = ConfirmWithDB(db, id, 1, "admin")
	require.Error(t, err)
	next, err := SaveWithDB(db, id, Settings{}, 1, "")
	require.NoError(t, err)
	require.Equal(t, uint64(2), next.Revision)
	var old models.ClientPrivilegedRevision
	require.NoError(t, db.First(&old, "client = ? AND revision = ?", id, 1).Error)
	require.Nil(t, old.ConfirmedAt)
	require.Equal(t, StateSuperseded, old.State)
	require.Equal(t, `{"remote_control_enabled":false}`, old.Config)
}
func TestV2SuccessfulHostOperationAllowsDelayedDaemonReceipt(t *testing.T) {
	db, id := fixtureV2(t)
	_, r := saveConfirm(t, db, id, Settings{RequiredPrivilegeMode: 1})
	prepare(t, db, id, r)
	localSuccess(t, db, id)
	require.NoError(t, db.Model(&models.ClientPrivilegedRevision{}).Where("client = ?", id).Update("nonce_expires", time.Now().Add(-time.Minute)).Error)
	o := observation(r)
	o.OperationId = "operation"
	_, err := Observe(db, id, "delayed-daemon", o)
	require.NoError(t, err)
}

func TestV2SameIdentityRemoteGrantDoesNotRequireHostOperation(t *testing.T) {
	db, id := fixtureV2(t)
	_, r := saveConfirm(t, db, id, Settings{RemoteControlEnabled: true, WebSSHEnabled: true, RequiredPrivilegeMode: 2})
	require.Equal(t, StateAwaitingAgent, r.State)
	auth, err := Authorization(r)
	require.NoError(t, err)
	require.Empty(t, auth.Actions)
	_, err = Observe(db, id, "same-identity", observation(r))
	require.NoError(t, err)
	profile, _, err := clients.GetDeploymentProfileWithDB(db, id)
	require.NoError(t, err)
	require.True(t, profile.RemoteControlEnabled)
	require.Equal(t, clients.AgentRuntimeIdentityServiceAccount, profile.RuntimeIdentity)
	allowed, err := clients.PrivilegedCapabilityAllowedWithDB(db, id, "webssh")
	require.NoError(t, err)
	require.True(t, allowed)
	allowed, err = clients.PrivilegedCapabilityAllowedWithDB(db, id, "execution")
	require.NoError(t, err)
	require.False(t, allowed)
}

func TestV2TrafficMonitoringRequiresRoot(t *testing.T) {
	db, id := fixtureV2(t)
	_, err := SaveWithDB(db, id, Settings{TrafficMonitoringEnabled: true, RequiredPrivilegeMode: privilegeLinuxNonRoot}, 0, "")
	require.ErrorContains(t, err, "traffic monitoring requires the Linux root Agent identity")
}

func TestV2FailureDoesNotInventAppliedAndCannotRegressSuccess(t *testing.T) {
	db, id := fixtureV2(t)
	_, r := saveConfirm(t, db, id, Settings{RequiredPrivilegeMode: 2})
	_, err := FailApply(db, id, r.Revision, "wrong-failure", "wrong", r.ApprovalGeneration, "local policy blocked")
	require.Error(t, err)
	failed, err := FailApply(db, id, r.Revision, "failure", r.ConfigHash, r.ApprovalGeneration, "local policy blocked")
	require.NoError(t, err)
	require.Equal(t, StateFailed, failed.State)
	_, err = FailApply(db, id, r.Revision, "failure", r.ConfigHash, r.ApprovalGeneration, "local policy blocked")
	require.NoError(t, err)
	snap, err := GetStateWithDB(db, id)
	require.NoError(t, err)
	require.Zero(t, snap.State.AppliedRevision)
	_, err = Observe(db, id, "late-success", observation(r))
	require.Error(t, err)
	_, next := saveConfirm(t, db, id, Settings{RequiredPrivilegeMode: 2})
	_, err = Observe(db, id, "next-applied", observation(next))
	require.NoError(t, err)
	_, err = FailApply(db, id, next.Revision, "late-failure", next.ConfigHash, next.ApprovalGeneration, "stale error")
	require.Error(t, err)
	snap, err = GetStateWithDB(db, id)
	require.NoError(t, err)
	require.Equal(t, next.Revision, snap.State.AppliedRevision)
}

func TestV2UnspecifiedIdentityIsResolvedBeforeHashAndApproval(t *testing.T) {
	db, id := fixtureV2(t)
	saved, approved := saveConfirm(t, db, id, Settings{RemoteControlEnabled: true, WebSSHEnabled: true})
	require.Equal(t, int32(2), saved.Settings.RequiredPrivilegeMode)
	require.Equal(t, settingsHash(saved.Settings), saved.ConfigHash)
	authorization, err := Authorization(approved)
	require.NoError(t, err)
	require.Equal(t, saved.ConfigHash, authorization.ConfigHash)
	require.Equal(t, reportv1.PrivilegeMode_PRIVILEGE_MODE_LINUX_NON_ROOT, authorization.TargetPrivilegeMode)
	require.Equal(t, StateAwaitingAgent, approved.State)
	_, err = Observe(db, id, "explicit-same-identity", observation(approved))
	require.NoError(t, err)
}
