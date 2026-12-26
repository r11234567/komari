package rescueapp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/komari-monitor/komari/database/clients"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/enrollment"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/internal/credentialaction"
	"github.com/komari-monitor/komari/utils"
	deploymentapp "github.com/komari-monitor/komari/web/deployment"
	commonv1 "github.com/r11234567/komari-proto/gen/go/komari/common/v1"
	diagv1 "github.com/r11234567/komari-proto/gen/go/komari/diag/v1"
	rescuev1 "github.com/r11234567/komari-proto/gen/go/komari/rescue/v1"
	securityv1 "github.com/r11234567/komari-proto/gen/go/komari/security/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	defaultTimeout = 2 * time.Minute
	maxTimeout     = 10 * time.Minute
	// The helper normally reports every lease heartbeat, or after a running action.
	helperStatusLifetime = maxTimeout + 2*time.Minute
	defaultOutput        = 64 << 10
	maximumOutput        = 1 << 20
	maxArgumentCount     = 16
	maxArgumentBytes     = 4096
)

var signals = struct {
	sync.Mutex
	byKey map[string]*rescueSignal
}{byKey: make(map[string]*rescueSignal)}

type rescueSignal struct {
	changed  chan struct{}
	watchers int
}

var createMu sync.Mutex

var ErrIdempotencyConflict = errors.New("idempotency key already used with different rescue parameters")

type CreateSpec struct {
	Arguments      []string
	TimeoutSeconds int64
	MaxOutputBytes uint64
	SSHPort        uint32
	SSHWindow      *rescuev1.SSHWindowRequest
	SpecDigest     string
}

func ValidateTarget(agentID string) error {
	_, err := requireReadyHelper(dbcore.GetDBInstance(), agentID)
	return err
}

func loadFreshHelper(db *gorm.DB, agentID string) (models.ClientRescueHelper, error) {
	var helper models.ClientRescueHelper
	err := db.Where("client = ? AND updated_at > ?", agentID, time.Now().UTC().Add(-helperStatusLifetime)).First(&helper).Error
	return helper, err
}

func requireReadyHelper(db *gorm.DB, agentID string) (models.ClientRescueHelper, error) {
	var empty models.ClientRescueHelper
	profile, saved, err := clients.GetDeploymentProfileWithDB(db, agentID)
	if err != nil {
		return empty, err
	}
	allowed, err := clients.PrivilegedCapabilityAllowedWithDB(db, agentID, "rescue")
	if err != nil {
		return empty, err
	}
	if !saved || !allowed || !profile.RescueEnabled {
		return empty, errors.New("rescue helper requires an applied rescue authorization")
	}
	helper, err := loadFreshHelper(db, agentID)
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return empty, errors.New("no recent rescue helper status")
	}
	if err != nil {
		return empty, err
	}
	if !helper.Installed || !helper.GuardianRunning || !helper.HelperRunning {
		return empty, errors.New("rescue helper is not running")
	}
	return helper, nil
}

func NormalizeCreateSpec(action rescuev1.RescueAction, arguments []string, timeout *durationpb.Duration, maxOutput uint64, sshPort uint32, window *rescuev1.SSHWindowRequest) (CreateSpec, error) {
	if !allowedAction(action) {
		return CreateSpec{}, errors.New("unsupported rescue action")
	}
	resolvedPort, err := resolveSSHPort(action, sshPort)
	if err != nil {
		return CreateSpec{}, err
	}
	if err := validateSSHWindowSpec(action, window, sshPort); err != nil {
		return CreateSpec{}, err
	}
	if window != nil && len(arguments) != 0 {
		return CreateSpec{}, errors.New("temporary SSH accepts no extra arguments")
	}
	if len(arguments) > maxArgumentCount {
		return CreateSpec{}, errors.New("too many rescue arguments")
	}
	normalizedArgs := make([]string, len(arguments))
	total := 0
	for i := range arguments {
		normalizedArgs[i] = sanitize(arguments[i], maxArgumentBytes)
		total += len(normalizedArgs[i])
	}
	if total > maxArgumentBytes {
		return CreateSpec{}, errors.New("rescue arguments are too large")
	}
	duration := defaultTimeout
	if timeout != nil {
		if err := timeout.CheckValid(); err != nil {
			return CreateSpec{}, err
		}
		duration = timeout.AsDuration()
	}
	if duration <= 0 || duration > maxTimeout {
		return CreateSpec{}, fmt.Errorf("rescue timeout must be between 1s and %s", maxTimeout)
	}
	if maxOutput == 0 {
		maxOutput = defaultOutput
	}
	if maxOutput > maximumOutput {
		return CreateSpec{}, fmt.Errorf("rescue output exceeds %d bytes", maximumOutput)
	}
	timeoutSeconds := int64(duration / time.Second)
	return CreateSpec{
		Arguments:      normalizedArgs,
		TimeoutSeconds: timeoutSeconds,
		MaxOutputBytes: maxOutput,
		SSHPort:        resolvedPort,
		SSHWindow:      window,
		SpecDigest:     credentialaction.RescueSpecDigest(normalizedArgs, timeoutSeconds, maxOutput, resolvedPort, SSHWindowTarget(window)...),
	}, nil
}

func signalKey(key string) {
	signals.Lock()
	defer signals.Unlock()
	if signal := signals.byKey[key]; signal != nil {
		close(signal.changed)
		signal.changed = make(chan struct{})
	}
}

// SubscribeSignal keeps a notification key only while a stream uses it.
// Call changed before querying persisted state to avoid missing a commit.
func SubscribeSignal(key string) (changed func() <-chan struct{}, release func()) {
	signals.Lock()
	signal := signals.byKey[key]
	if signal == nil {
		signal = &rescueSignal{changed: make(chan struct{})}
		signals.byKey[key] = signal
	}
	signal.watchers++
	signals.Unlock()
	return func() <-chan struct{} {
			signals.Lock()
			defer signals.Unlock()
			return signal.changed
		}, sync.OnceFunc(func() {
			signals.Lock()
			defer signals.Unlock()
			signal.watchers--
			if signal.watchers == 0 {
				delete(signals.byKey, key)
			}
		})
}

func GetStatus(agentID string) (*rescuev1.RescueHelperStatus, error) {
	profile, _, err := clients.GetDeploymentProfile(agentID)
	if err != nil {
		return nil, err
	}
	status := &rescuev1.RescueHelperStatus{Requested: profile.RescueEnabled}
	stored, err := loadFreshHelper(dbcore.GetDBInstance(), agentID)
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			err = dbcore.GetDBInstance().Select("ssh_access", "ssh_enrollment_key").First(&stored, "client = ?", agentID).Error
			if err == nil {
				status.SshEnrollmentKeyId = stored.SSHEnrollmentKey
				return status, readSSHWindowStatus(dbcore.GetDBInstance(), agentID, &stored, status)
			}
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return status, nil
			}
		}
		return nil, err
	}
	status.Installed = stored.Installed
	status.GuardianRunning = stored.GuardianRunning
	status.HelperRunning = stored.HelperRunning
	status.NetworkIsolation = rescuev1.NetworkIsolationMode(stored.NetworkIsolation)
	if stored.BlockedInterfaces != "" {
		_ = json.Unmarshal([]byte(stored.BlockedInterfaces), &status.BlockedInterfaces)
	}
	status.Version = stored.Version
	status.HelperInstanceId = stored.HelperInstanceID
	status.ObservedAt = timestamppb.New(stored.ObservedAt)
	if stored.ErrorCode != "" || stored.ErrorMessage != "" {
		status.Error = &commonv1.ErrorDetail{Code: stored.ErrorCode, Message: stored.ErrorMessage}
	}
	status.SshWindowSupported = stored.SSHWindowSupported
	status.SshAccessPort = stored.SSHAccessPort
	status.SshEnrollmentKeyId = stored.SSHEnrollmentKey
	if stored.SSHWindowErrorCode != "" {
		status.SshWindowError = &commonv1.ErrorDetail{Code: stored.SSHWindowErrorCode, Message: stored.SSHWindowErrorText}
	}
	return status, readSSHWindowStatus(dbcore.GetDBInstance(), agentID, &stored, status)
}

func ReportStatus(agentID string, status *rescuev1.RescueHelperStatus) error {
	if status == nil {
		return errors.New("rescue helper status is required")
	}
	if _, _, err := clients.GetDeploymentProfile(agentID); err != nil {
		return err
	}
	status.HelperInstanceId = sanitize(status.HelperInstanceId, 128)
	if (status.Installed || status.GuardianRunning || status.HelperRunning) && status.HelperInstanceId == "" {
		return errors.New("helper instance ID is required for an installed rescue helper")
	}
	observedAt := time.Now().UTC()
	if status.ObservedAt != nil && status.ObservedAt.IsValid() {
		observedAt = status.ObservedAt.AsTime().UTC()
	}
	errorCode, errorMessage := "", ""
	if status.Error != nil {
		errorCode = sanitize(status.Error.Code, 64)
		errorMessage = sanitize(status.Error.Message, 512)
	}
	blockedInterfaces, _ := json.Marshal(sanitizeList(status.BlockedInterfaces, 128, 256))
	row := models.ClientRescueHelper{
		Client: agentID, Installed: status.Installed, GuardianRunning: status.GuardianRunning,
		HelperRunning: status.HelperRunning, NetworkIsolation: int32(status.NetworkIsolation), BlockedInterfaces: string(blockedInterfaces),
		Version: sanitize(status.Version, 100), HelperInstanceID: status.HelperInstanceId,
		ErrorCode: errorCode, ErrorMessage: errorMessage, ObservedAt: observedAt,
	}
	return dbcore.GetDBInstance().Transaction(func(tx *gorm.DB) error {
		if err := recordSSHWindowStatus(tx, agentID, status, &row); err != nil {
			return err
		}
		update := clause.OnConflict{Columns: []clause.Column{{Name: "client"}}, UpdateAll: true}
		if row.SSHAccess == nil {
			// A missing receipt means the helper could not read the current
			// rule. Preserve the last confirmed expiry while it is unknown.
			update.UpdateAll = false
			update.DoUpdates = append(clause.AssignmentColumns([]string{
				"installed", "guardian_running", "helper_running", "network_isolation", "blocked_interfaces",
				"version", "helper_instance_id", "error_code", "error_message", "observed_at", "updated_at",
				"ssh_window_supported", "ssh_access_port", "ssh_enrollment_key", "ssh_window_error_code", "ssh_window_error_text",
			}), clause.Assignment{Column: clause.Column{Name: "ssh_access"}, Value: gorm.Expr(
				"CASE WHEN client_rescue_helpers.ssh_enrollment_key = excluded.ssh_enrollment_key OR excluded.ssh_enrollment_key = '' THEN client_rescue_helpers.ssh_access ELSE NULL END",
			)})
		}
		return tx.Clauses(update).Create(&row).Error
	})
}

func ValidateHelper(agentID, helperInstanceID string) error {
	return validateHelper(dbcore.GetDBInstance(), agentID, helperInstanceID)
}

func validateHelper(db *gorm.DB, agentID, helperInstanceID string) error {
	helperInstanceID = sanitize(helperInstanceID, 128)
	if helperInstanceID == "" {
		return errors.New("helper instance ID is required")
	}
	stored, err := requireReadyHelper(db, agentID)
	if err != nil {
		return err
	}
	if stored.HelperInstanceID != helperInstanceID {
		return errors.New("rescue helper instance does not match the active helper")
	}
	return nil
}

// ClearConnectionError removes a stale transport error once the same helper
// successfully establishes a new lease stream.
func ClearConnectionError(agentID, helperInstanceID string) error {
	return dbcore.GetDBInstance().Model(&models.ClientRescueHelper{}).
		Where("client = ? AND helper_instance_id = ? AND error_code = ?", agentID, sanitize(helperInstanceID, 128), "HELPER_CONNECTION").
		Updates(map[string]any{
			"error_code": "", "error_message": "", "observed_at": time.Now().UTC(),
		}).Error
}

func Create(agentID string, action rescuev1.RescueAction, arguments []string, timeout *durationpb.Duration, maxOutput uint64, idempotencyKey string, sshPort uint32, windows ...*rescuev1.SSHWindowRequest) (*rescuev1.RescueSession, error) {
	createMu.Lock()
	defer createMu.Unlock()
	var window *rescuev1.SSHWindowRequest
	if len(windows) != 0 {
		window = windows[0]
	}
	spec, err := NormalizeCreateSpec(action, arguments, timeout, maxOutput, sshPort, window)
	if err != nil {
		return nil, err
	}
	idempotencyKey = sanitize(idempotencyKey, 128)
	if idempotencyKey != "" {
		var existing models.RescueSession
		if err := dbcore.GetDBInstance().Where("client = ? AND idempotency_key = ?", agentID, idempotencyKey).First(&existing).Error; err == nil {
			existingDigest := existing.SpecDigest
			if existingDigest == "" {
				var existingArgs []string
				_ = json.Unmarshal([]byte(existing.Arguments), &existingArgs)
				existingDigest = credentialaction.RescueSpecDigest(existingArgs, existing.TimeoutSeconds, existing.MaxOutputBytes, existing.SSHPort)
			}
			if existing.Action != int32(action) || existingDigest != spec.SpecDigest {
				return nil, ErrIdempotencyConflict
			}
			return sessionToProto(existing), nil
		} else if !errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, err
		}
	}
	encodedArguments, err := json.Marshal(spec.Arguments)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	row := models.RescueSession{
		ID: utils.GenerateRandomString(32), Client: agentID, Action: int32(action), Arguments: string(encodedArguments),
		State: int32(commonv1.OperationState_OPERATION_STATE_QUEUED), TimeoutSeconds: spec.TimeoutSeconds,
		MaxOutputBytes: spec.MaxOutputBytes, IdempotencyKey: idempotencyKey, SpecDigest: spec.SpecDigest, SSHPort: spec.SSHPort, CreatedAt: now,
	}
	if row.ID == "" {
		return nil, errors.New("failed to create rescue session ID")
	}
	if action == rescuev1.RescueAction_RESCUE_ACTION_ROLLBACK_ONLINE_CONFIG {
		if _, err := requireReadyHelper(dbcore.GetDBInstance(), agentID); err != nil {
			return nil, err
		}
		if _, err := deploymentapp.RollbackOnlineConfig(agentID); err != nil {
			return nil, fmt.Errorf("rollback online configuration: %w", err)
		}
	}
	if err := dbcore.GetDBInstance().Transaction(func(tx *gorm.DB) error {
		if window == nil {
			if _, err := requireReadyHelper(tx, agentID); err != nil {
				return err
			}
		} else {
			row.SSHSourceIP = window.GetSourceIp()
			row.SSHPreviousGrant = window.GetPreviousGrantId()
			row.SSHEnrollmentKey = window.GetEnrollmentKeyId()
			if err := authorizeSSHWindow(tx, row); err != nil {
				return err
			}
		}
		return tx.Create(&row).Error
	}); err != nil {
		return nil, err
	}
	signalKey("lease:" + agentID)
	return sessionToProto(row), nil
}

func allowedAction(action rescuev1.RescueAction) bool {
	switch action {
	case rescuev1.RescueAction_RESCUE_ACTION_DIAGNOSTICS,
		rescuev1.RescueAction_RESCUE_ACTION_DETAILED_CPU_METRICS,
		rescuev1.RescueAction_RESCUE_ACTION_DETAILED_MEMORY_METRICS,
		rescuev1.RescueAction_RESCUE_ACTION_TEMPORARY_SSH_ACCESS,
		rescuev1.RescueAction_RESCUE_ACTION_REVOKE_TEMPORARY_SSH_ACCESS,
		rescuev1.RescueAction_RESCUE_ACTION_SHUTDOWN,
		rescuev1.RescueAction_RESCUE_ACTION_REBOOT,
		rescuev1.RescueAction_RESCUE_ACTION_BLOCK_PUBLIC_INTERFACES,
		rescuev1.RescueAction_RESCUE_ACTION_BLOCK_TAILSCALE_INTERFACES,
		rescuev1.RescueAction_RESCUE_ACTION_ISOLATE_CONTROL_PLANE,
		rescuev1.RescueAction_RESCUE_ACTION_RESTORE_NETWORK,
		rescuev1.RescueAction_RESCUE_ACTION_ROLLBACK_ONLINE_CONFIG,
		rescuev1.RescueAction_RESCUE_ACTION_ROLLBACK_PRIVILEGED_CONFIG:
		return true
	default:
		return false
	}
}

// resolveSSHPort validates the requested port and normalizes it.
//
// A port is meaningful only for the grant action. Rejecting it elsewhere keeps
// a stored session from carrying a value that nothing will act on, which would
// otherwise read as an exposure that is not actually configured. Revocation
// deliberately takes no port because it identifies the exact grant by ID.
func resolveSSHPort(action rescuev1.RescueAction, requested uint32) (uint32, error) {
	if action != rescuev1.RescueAction_RESCUE_ACTION_TEMPORARY_SSH_ACCESS {
		if requested != 0 {
			return 0, errors.New("an SSH port applies only to temporary SSH access")
		}
		return 0, nil
	}
	if requested == 0 || requested > 65535 {
		return 0, errors.New("SSH port must be between 1 and 65535")
	}
	return requested, nil
}

// RequiresTwoFactor reports whether an action needs a fresh two-factor proof.
//
// The default branch requires one. That direction is deliberate: a new action
// added without being classified here inherits the strict treatment, so the
// failure mode of forgetting to update this function is an inconvenient
// prompt rather than an unauthenticated privileged operation.
//
// Read-only machine diagnostics and performance counters are exempt.
// Administrator authentication and rescue authorization still apply.
func RequiresTwoFactor(action rescuev1.RescueAction) bool {
	switch action {
	case rescuev1.RescueAction_RESCUE_ACTION_DIAGNOSTICS,
		rescuev1.RescueAction_RESCUE_ACTION_DETAILED_CPU_METRICS,
		rescuev1.RescueAction_RESCUE_ACTION_DETAILED_MEMORY_METRICS:
		return false
	default:
		return true
	}
}

func sanitizeList(values []string, maxCount, maxBytes int) []string {
	if len(values) > maxCount {
		values = values[:maxCount]
	}
	result := make([]string, 0, len(values))
	for _, value := range values {
		if value = sanitize(value, maxBytes); value != "" {
			result = append(result, value)
		}
	}
	return result
}

func GetSession(sessionID string) (*rescuev1.RescueSession, error) {
	var row models.RescueSession
	if err := dbcore.GetDBInstance().First(&row, "id = ?", sessionID).Error; err != nil {
		return nil, err
	}
	return sessionToProto(row), nil
}

func Cancel(sessionID, reason string) (*rescuev1.RescueSession, error) {
	reason = sanitize(reason, 512)
	agentID, helperInstanceID := "", ""
	err := dbcore.GetDBInstance().Transaction(func(tx *gorm.DB) error {
		var session models.RescueSession
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&session, "id = ?", sessionID).Error; err != nil {
			return err
		}
		state := commonv1.OperationState(session.State)
		agentID = session.Client
		helperInstanceID = session.HelperInstanceID
		if session.SSHEnrollmentKey != "" && rescuev1.RescueAction(session.Action) == revokeSSHAction {
			return errors.New("a requested temporary SSH revocation cannot be cancelled")
		}
		if terminal(state) || state == commonv1.OperationState_OPERATION_STATE_CANCEL_REQUESTED {
			return nil
		}
		now := time.Now().UTC()
		updates := map[string]any{
			"error_message": reason,
			"updated_at":    now,
		}
		if state == commonv1.OperationState_OPERATION_STATE_QUEUED {
			updates["state"] = int32(commonv1.OperationState_OPERATION_STATE_CANCELLED)
			updates["error_code"] = "CANCELLED"
			updates["finished_at"] = now
		} else {
			updates["state"] = int32(commonv1.OperationState_OPERATION_STATE_CANCEL_REQUESTED)
			updates["error_code"] = "CANCEL_REQUESTED"
		}
		if err := tx.Model(&models.RescueSession{}).Where("id = ? AND state = ?", sessionID, session.State).Updates(updates).Error; err != nil {
			return err
		}
		if state == commonv1.OperationState_OPERATION_STATE_RUNNING && session.SSHEnrollmentKey != "" && rescuev1.RescueAction(session.Action) == grantSSHAction {
			// A grant may already have committed when cancellation races its final
			// response. Keep a separate, exact revocation across that race.
			return tx.Create(&models.RescueSession{
				ID: utils.GenerateRandomString(32), Client: session.Client, Action: int32(revokeSSHAction), Arguments: "[]",
				State: int32(commonv1.OperationState_OPERATION_STATE_QUEUED), TimeoutSeconds: int64(defaultTimeout / time.Second),
				MaxOutputBytes: defaultOutput, SSHPreviousGrant: session.ID, SSHEnrollmentKey: session.SSHEnrollmentKey,
			}).Error
		}
		if state == commonv1.OperationState_OPERATION_STATE_QUEUED {
			return tx.Create(&models.RescueEvent{
				Session: sessionID, Sequence: 1, OccurredAt: now,
				State:     int32(commonv1.OperationState_OPERATION_STATE_CANCELLED),
				ErrorCode: "CANCELLED", ErrorMessage: reason,
			}).Error
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	signalKey("session:" + sessionID)
	if helperInstanceID != "" {
		signalKey("lease:" + agentID)
	}
	return GetSession(sessionID)
}

func NextAssignment(agentID, helperInstanceID, afterAssignmentID string) (*rescuev1.RescueAssignment, error) {
	if _, err := ReapOverdueSessionsForAgent(agentID); err != nil {
		return nil, err
	}
	if afterAssignmentID != "" {
		var previous models.RescueSession
		err := dbcore.GetDBInstance().Select("id", "state", "started_at", "timeout_seconds").
			First(&previous, "id = ? AND client = ? AND helper_instance_id = ?", afterAssignmentID, agentID, helperInstanceID).Error
		if err == nil && previous.StartedAt != nil && !terminal(commonv1.OperationState(previous.State)) &&
			!time.Now().Before(previous.StartedAt.Add(time.Duration(previous.TimeoutSeconds)*time.Second)) {
			if _, _, err := ExpireIfOverdue(previous.ID); err != nil {
				return nil, err
			}
		} else if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, err
		}
	}
	var row models.RescueSession
	err := dbcore.GetDBInstance().Transaction(func(tx *gorm.DB) error {
		helper, err := requireReadyHelper(tx, agentID)
		if err != nil {
			return err
		}
		if helper.HelperInstanceID != helperInstanceID {
			return errors.New("rescue helper instance does not match the active helper")
		}
		if afterAssignmentID != "" {
			var previous models.RescueSession
			if err := tx.First(&previous, "id = ? AND client = ? AND helper_instance_id = ?", afterAssignmentID, agentID, helperInstanceID).Error; err == nil {
				switch commonv1.OperationState(previous.State) {
				case commonv1.OperationState_OPERATION_STATE_CANCEL_REQUESTED:
					row = previous
					return nil
				case commonv1.OperationState_OPERATION_STATE_RUNNING:
					return gorm.ErrRecordNotFound
				}
			} else if !errors.Is(err, gorm.ErrRecordNotFound) {
				return err
			}
		}
		if err := findRescueAssignment(tx, agentID, helper, &row); err != nil {
			return err
		}
		now := time.Now().UTC()
		result := tx.Model(&models.RescueSession{}).Where("id = ? AND state = ?", row.ID, int32(commonv1.OperationState_OPERATION_STATE_QUEUED)).
			Updates(map[string]any{
				"state": int32(commonv1.OperationState_OPERATION_STATE_RUNNING), "helper_instance_id": helperInstanceID,
				"started_at": now, "updated_at": now,
			})
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected == 0 {
			return gorm.ErrRecordNotFound
		}
		row.State = int32(commonv1.OperationState_OPERATION_STATE_RUNNING)
		row.HelperInstanceID = helperInstanceID
		row.StartedAt = &now
		row.UpdatedAt = now
		return nil
	})
	if err != nil {
		return nil, err
	}
	expires := time.Now().UTC().Add(time.Duration(row.TimeoutSeconds) * time.Second)
	sessProto := sessionToProto(row)
	envelope, err := buildRescueEnvelope(agentID, sessProto, expires)
	if err != nil {
		return nil, fmt.Errorf("failed to sign rescue envelope: %w", err)
	}
	return &rescuev1.RescueAssignment{
		AssignmentId:   row.ID,
		Session:        sessProto,
		LeaseExpiresAt: timestamppb.New(expires),
		Envelope:       envelope,
	}, nil
}

func buildRescueEnvelope(agentID string, session *rescuev1.RescueSession, leaseExpires time.Time) (*securityv1.SignedEnvelope, error) {
	sessionBytes, err := proto.Marshal(session)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	kind := "rescue:v1"
	if session.GetSshWindow() != nil {
		kind = "rescue:ssh-window:v1"
	}
	instruction := &securityv1.SignedInstruction{
		AgentId:         agentID,
		Nonce:           uuid.NewString(),
		IssuedAt:        timestamppb.New(now),
		ExpiresAt:       timestamppb.New(leaseExpires),
		InstructionType: kind,
		Body:            sessionBytes,
	}
	payloadBytes, err := proto.Marshal(instruction)
	if err != nil {
		return nil, err
	}
	keyID, algo, sigValue, err := enrollment.SignForAgent(agentID, payloadBytes)
	if err != nil {
		return nil, err
	}
	return &securityv1.SignedEnvelope{
		Payload: payloadBytes,
		Signatures: []*securityv1.Signature{
			{
				Algorithm: securityv1.SignatureAlgorithm(algo),
				Value:     sigValue,
				KeyId:     keyID,
			},
		},
	}, nil
}

func EventsAfter(sessionID string, sequence uint64) ([]*rescuev1.RescueEvent, error) {
	var rows []models.RescueEvent
	if err := dbcore.GetDBInstance().Where("session = ? AND sequence > ?", sessionID, sequence).Order("sequence ASC").Limit(128).Find(&rows).Error; err != nil {
		return nil, err
	}
	result := make([]*rescuev1.RescueEvent, 0, len(rows))
	for _, row := range rows {
		result = append(result, eventToProto(row))
	}
	return result, nil
}

func overdueDeadline(session models.RescueSession) time.Time {
	if session.StartedAt != nil {
		timeout := time.Duration(session.TimeoutSeconds) * time.Second
		if timeout < defaultTimeout {
			timeout = defaultTimeout
		}
		return session.StartedAt.Add(timeout)
	}
	switch rescuev1.RescueAction(session.Action) {
	case grantSSHAction:
		return session.CreatedAt.Add(defaultTimeout)
	case revokeSSHAction:
		return session.CreatedAt.Add(sshWindowLifetime)
	default:
		return session.CreatedAt.Add(helperStatusLifetime)
	}
}

func reapOverdueQuery(query *gorm.DB) (int, error) {
	var sessions []models.RescueSession
	terminalStates := []int32{
		int32(commonv1.OperationState_OPERATION_STATE_SUCCEEDED),
		int32(commonv1.OperationState_OPERATION_STATE_FAILED),
		int32(commonv1.OperationState_OPERATION_STATE_CANCELLED),
		int32(commonv1.OperationState_OPERATION_STATE_DEADLINE_EXCEEDED),
	}
	if err := query.Select("id", "state", "action", "created_at", "started_at", "timeout_seconds").
		Where("state NOT IN ?", terminalStates).
		Find(&sessions).Error; err != nil {
		return 0, err
	}
	now := time.Now().UTC()
	reaped := 0
	for _, session := range sessions {
		deadline := overdueDeadline(session)
		if deadline.IsZero() || now.Before(deadline) {
			continue
		}
		if _, expired, err := ExpireIfOverdue(session.ID); err == nil && expired {
			reaped++
		}
	}
	return reaped, nil
}

func ReapOverdueSessions() (int, error) {
	return reapOverdueQuery(dbcore.GetDBInstance())
}

func ReapOverdueSessionsForAgent(agentID string) (int, error) {
	return reapOverdueQuery(dbcore.GetDBInstance().Where("client = ?", agentID))
}

var rescueReapInterval = 30 * time.Second

// StartReaper reconciles overdue rescue sessions immediately (covering crashes
// and restarts) and periodically thereafter until ctx is cancelled or stop runs.
func StartReaper(ctx context.Context) func() {
	if ctx == nil {
		ctx = context.Background()
	}
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	_, _ = ReapOverdueSessions()
	go func() {
		defer close(done)
		ticker := time.NewTicker(rescueReapInterval)
		defer ticker.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-ticker.C:
				_, _ = ReapOverdueSessions()
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			cancel()
			<-done
		})
	}
}

func ExpireIfOverdue(sessionID string) (*rescuev1.RescueSession, bool, error) {
	var expired bool
	err := dbcore.GetDBInstance().Transaction(func(tx *gorm.DB) error {
		var session models.RescueSession
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&session, "id = ?", sessionID).Error; err != nil {
			return err
		}
		state := commonv1.OperationState(session.State)
		if terminal(state) {
			return nil
		}
		now := time.Now().UTC()
		deadline := overdueDeadline(session)
		if deadline.IsZero() || now.Before(deadline) {
			return nil
		}
		var latest uint64
		if err := tx.Model(&models.RescueEvent{}).Where("session = ?", sessionID).Select("COALESCE(MAX(sequence), 0)").Scan(&latest).Error; err != nil {
			return err
		}
		if err := tx.Create(&models.RescueEvent{
			Session: sessionID, Sequence: latest + 1, OccurredAt: now,
			State:     int32(commonv1.OperationState_OPERATION_STATE_DEADLINE_EXCEEDED),
			ErrorCode: "DEADLINE_EXCEEDED", ErrorMessage: "rescue operation exceeded its deadline",
		}).Error; err != nil {
			return err
		}
		result := tx.Model(&models.RescueSession{}).Where("id = ? AND state = ?", sessionID, session.State).Updates(map[string]any{
			"state": int32(commonv1.OperationState_OPERATION_STATE_DEADLINE_EXCEEDED), "finished_at": now,
			"error_code": "DEADLINE_EXCEEDED", "error_message": "rescue operation exceeded its deadline", "updated_at": now,
		})
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected == 0 {
			return errors.New("rescue session state changed while expiring the operation")
		}
		expired = true
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	if expired {
		signalKey("session:" + sessionID)
	}
	session, err := GetSession(sessionID)
	return session, expired, err
}

func ReportEvent(agentID, helperInstanceID string, event *rescuev1.RescueEvent) (uint64, error) {
	if event == nil || event.SessionId == "" || event.Sequence == 0 {
		return 0, errors.New("session ID and sequence are required")
	}
	when := time.Now().UTC()
	if event.OccurredAt != nil && event.OccurredAt.IsValid() {
		when = event.OccurredAt.AsTime().UTC()
	}
	errorCode, errorMessage := "", ""
	if event.Error != nil {
		errorCode = sanitize(event.Error.Code, 64)
		errorMessage = sanitize(event.Error.Message, 512)
	}
	// Typed results are stored in wire format. Marshalling failures are not
	// fatal: losing the structured view of a diagnostic is far better than
	// rejecting the event that also carries its terminal state.
	var diagnostics, sshAccess []byte
	if event.Diagnostics != nil {
		if encoded, err := proto.Marshal(event.Diagnostics); err == nil {
			diagnostics = encoded
		}
	}
	if event.SshAccess != nil {
		if encoded, err := proto.Marshal(event.SshAccess); err == nil {
			sshAccess = encoded
		}
	}
	row := models.RescueEvent{
		Session: event.SessionId, Sequence: event.Sequence, OccurredAt: when, State: int32(event.State),
		Stream: int32(event.Stream), Output: append([]byte(nil), event.Output...), ErrorCode: errorCode, ErrorMessage: errorMessage,
		Diagnostics: diagnostics, SSHAccess: sshAccess,
	}
	acceptedSequence := uint64(0)
	err := dbcore.GetDBInstance().Transaction(func(tx *gorm.DB) error {
		var session models.RescueSession
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&session, "id = ? AND client = ?", event.SessionId, agentID).Error; err != nil {
			return err
		}
		if session.HelperInstanceID == "" || session.HelperInstanceID != helperInstanceID {
			return errors.New("rescue session is not assigned to this helper instance")
		}
		var latest uint64
		if err := tx.Model(&models.RescueEvent{}).Where("session = ?", event.SessionId).Select("COALESCE(MAX(sequence), 0)").Scan(&latest).Error; err != nil {
			return err
		}
		if event.Sequence <= latest {
			acceptedSequence = latest
			return nil
		}
		if event.Sequence != latest+1 {
			return errors.New("rescue event sequence has a gap")
		}
		if uint64(len(event.Output))+session.OutputBytes > session.MaxOutputBytes {
			if !terminal(event.State) {
				return errors.New("rescue output limit exceeded")
			}
			var remaining uint64
			if session.OutputBytes < session.MaxOutputBytes {
				remaining = session.MaxOutputBytes - session.OutputBytes
			}
			if remaining == 0 {
				row.Output = nil
			} else if uint64(len(row.Output)) > remaining {
				row.Output = row.Output[:remaining]
			}
			if event.State == commonv1.OperationState_OPERATION_STATE_SUCCEEDED {
				event.State = commonv1.OperationState_OPERATION_STATE_FAILED
				row.State = int32(event.State)
				if errorCode == "" {
					errorCode = "OUTPUT_LIMIT_EXCEEDED"
					errorMessage = "rescue output limit exceeded"
					row.ErrorCode = errorCode
					row.ErrorMessage = errorMessage
				}
			} else if errorCode == "" {
				errorCode = "OUTPUT_LIMIT_EXCEEDED"
				errorMessage = "rescue output limit exceeded"
				row.ErrorCode = errorCode
				row.ErrorMessage = errorMessage
			}
		}
		if terminal(commonv1.OperationState(session.State)) {
			return errors.New("rescue session is already terminal")
		}
		currentState := commonv1.OperationState(session.State)
		if event.State != commonv1.OperationState_OPERATION_STATE_RUNNING && !terminal(event.State) {
			return errors.New("rescue event must report running or a terminal state")
		}
		if currentState == commonv1.OperationState_OPERATION_STATE_CANCEL_REQUESTED && event.State == commonv1.OperationState_OPERATION_STATE_RUNNING {
			return errors.New("a cancelled rescue session cannot return to running")
		}
		if err := tx.Create(&row).Error; err != nil {
			return err
		}
		updates := map[string]any{"state": int32(event.State), "output_bytes": session.OutputBytes + uint64(len(row.Output)), "updated_at": when}
		if session.StartedAt == nil && event.State == commonv1.OperationState_OPERATION_STATE_RUNNING {
			updates["started_at"] = when
		}
		if terminal(event.State) {
			updates["finished_at"] = when
			updates["error_code"] = errorCode
			updates["error_message"] = errorMessage
		}
		result := tx.Model(&models.RescueSession{}).Where("id = ? AND state = ?", event.SessionId, session.State).Updates(updates)
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected == 0 {
			return errors.New("rescue session state changed while accepting the event")
		}
		acceptedSequence = event.Sequence
		return nil
	})
	if err != nil {
		return 0, err
	}
	signalKey("session:" + event.SessionId)
	return acceptedSequence, nil
}

func sessionToProto(row models.RescueSession) *rescuev1.RescueSession {
	arguments := []string{}
	_ = json.Unmarshal([]byte(row.Arguments), &arguments)
	result := &rescuev1.RescueSession{
		SessionId: row.ID, AgentId: row.Client, Action: rescuev1.RescueAction(row.Action), Arguments: arguments,
		State: commonv1.OperationState(row.State), CreatedAt: timestamppb.New(row.CreatedAt), OutputBytes: row.OutputBytes,
	}
	// Only set for the action that uses it, so a helper never sees a port on a
	// session that has nothing to do with SSH.
	if row.SSHPort != 0 {
		port := row.SSHPort
		result.SshPort = &port
	}
	if row.SSHEnrollmentKey != "" {
		result.SshWindow = &rescuev1.SSHWindowRequest{
			SourceIp: row.SSHSourceIP, PreviousGrantId: row.SSHPreviousGrant, EnrollmentKeyId: row.SSHEnrollmentKey,
		}
	}
	if row.StartedAt != nil {
		result.StartedAt = timestamppb.New(*row.StartedAt)
		result.DeadlineAt = timestamppb.New(row.StartedAt.Add(time.Duration(row.TimeoutSeconds) * time.Second))
	}
	if row.FinishedAt != nil {
		result.FinishedAt = timestamppb.New(*row.FinishedAt)
	}
	if row.ErrorCode != "" || row.ErrorMessage != "" {
		result.Error = &commonv1.ErrorDetail{Code: row.ErrorCode, Message: row.ErrorMessage}
	}
	return result
}

func eventToProto(row models.RescueEvent) *rescuev1.RescueEvent {
	result := &rescuev1.RescueEvent{
		SessionId: row.Session, Sequence: row.Sequence, OccurredAt: timestamppb.New(row.OccurredAt),
		State: commonv1.OperationState(row.State), Stream: rescuev1.RescueOutputStream(row.Stream), Output: append([]byte(nil), row.Output...),
	}
	// A stored payload that no longer decodes is dropped rather than failing
	// the replay: the event's state and text output remain useful on their own.
	if len(row.Diagnostics) > 0 {
		var diagnostics diagv1.DiagnosticsReport
		if err := proto.Unmarshal(row.Diagnostics, &diagnostics); err == nil {
			result.Diagnostics = &diagnostics
		}
	}
	if len(row.SSHAccess) > 0 {
		var access rescuev1.TemporarySSHAccess
		if err := proto.Unmarshal(row.SSHAccess, &access); err == nil {
			result.SshAccess = &access
		}
	}
	if row.ErrorCode != "" || row.ErrorMessage != "" {
		result.Error = &commonv1.ErrorDetail{Code: row.ErrorCode, Message: row.ErrorMessage}
	}
	return result
}

func terminal(state commonv1.OperationState) bool {
	return state == commonv1.OperationState_OPERATION_STATE_CANCELLED ||
		state == commonv1.OperationState_OPERATION_STATE_DEADLINE_EXCEEDED ||
		state == commonv1.OperationState_OPERATION_STATE_FAILED ||
		state == commonv1.OperationState_OPERATION_STATE_SUCCEEDED
}

func sanitize(value string, limit int) string {
	value = strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, value))
	for len(value) > limit {
		_, size := utf8.DecodeLastRuneInString(value)
		value = value[:len(value)-size]
	}
	return value
}
