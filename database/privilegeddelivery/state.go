package privilegeddelivery

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	hostv1 "github.com/r11234567/komari-proto/gen/go/komari/host/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// settingsHash uses privileged-settings-v1, specified in komari-proto/docs.
// Fixed positions normalize optional false and absent to the same setting.
func settingsHash(s Settings) string {
	b := []byte("komari.privileged-settings.v1\x00")
	for _, v := range []bool{s.RemoteControlEnabled, s.WebSSHEnabled, s.ExecutionEnabled, s.EnableGPU, s.RescueHelperEnabled} {
		if v {
			b = append(b, 1)
		} else {
			b = append(b, 0)
		}
	}
	b = binary.BigEndian.AppendUint32(b, uint32(s.RequiredPrivilegeMode))
	if s.RootExecutionAllowed {
		b = append(b, []byte("\x00root_execution_allowed\x01")...)
	}
	if s.TrafficMonitoringEnabled {
		b = append(b, "\x00traffic_monitoring_enabled\x01"...)
	}
	if s.QgaAuditEnabled {
		b = append(b, "\x00qga_audit_enabled\x01"...)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func lockState(tx *gorm.DB, id string) (models.ClientPrivilegedState, error) {
	if strings.TrimSpace(id) == "" {
		return models.ClientPrivilegedState{}, errors.New("agent ID is required")
	}
	var client models.Client
	if err := tx.Select("uuid").First(&client, "uuid = ?", id).Error; err != nil {
		return models.ClientPrivilegedState{}, err
	}
	var existing models.ClientPrivilegedState
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&existing, "client = ?", id).Error; err == nil {
		return existing, nil
	} else if !errors.Is(err, gorm.ErrRecordNotFound) {
		return existing, err
	}
	var latest models.ClientPrivilegedRevision
	err := tx.Where("client = ?", id).Order("revision DESC").First(&latest).Error
	if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
		return models.ClientPrivilegedState{}, err
	}
	initial := models.ClientPrivilegedState{Client: id, DesiredRevision: latest.Revision, ProtocolVersion: 1}
	if err := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&initial).Error; err != nil {
		return initial, err
	}
	var state models.ClientPrivilegedState
	err = tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&state, "client = ?", id).Error
	return state, err
}

func advance(tx *gorm.DB, state *models.ClientPrivilegedState, row *models.ClientPrivilegedRevision) error {
	state.UpdateSequence++
	state.UpdatedAt = time.Now().UTC()
	row.UpdateSequence = state.UpdateSequence
	row.UpdatedAt = state.UpdatedAt
	if err := tx.Save(row).Error; err != nil {
		return err
	}
	return tx.Save(state).Error
}

type Snapshot struct {
	Desired, Applied *Revision
	State            models.ClientPrivilegedState
	Operation        *hostv1.HostOperation
}

func GetState(id string) (Snapshot, error) { return GetStateWithDB(dbcore.GetDBInstance(), id) }

// GetStateWithDB uses optimistic, read-only snapshots for the steady state.
// UpdateSequence brackets every read; concurrent writes cause a bounded retry.
// Initialization and expired-approval transitions retain the original locked
// transaction, so reading can never silently renew or revive an authorization.
func GetStateWithDB(db *gorm.DB, id string) (Snapshot, error) {
	if strings.TrimSpace(id) == "" {
		return Snapshot{}, errors.New("agent ID is required")
	}
	for attempt := 0; attempt < 3; attempt++ {
		var client models.Client
		if err := db.Select("uuid").First(&client, "uuid = ?", id).Error; err != nil {
			return Snapshot{}, err
		}
		var state models.ClientPrivilegedState
		if err := db.First(&state, "client = ?", id).Error; errors.Is(err, gorm.ErrRecordNotFound) {
			defer Notify(id)
			return getStateTransactional(db, id)
		} else if err != nil {
			return Snapshot{}, err
		}
		out := Snapshot{State: state}
		rows := make(map[uint64]models.ClientPrivilegedRevision)
		for _, entry := range []struct {
			n      uint64
			target **Revision
		}{{state.DesiredRevision, &out.Desired}, {state.AppliedRevision, &out.Applied}} {
			if entry.n == 0 {
				continue
			}
			row, exists := rows[entry.n]
			if !exists {
				if err := db.First(&row, "client = ? AND revision = ?", id, entry.n).Error; err != nil {
					return Snapshot{}, err
				}
				rows[entry.n] = row
			}
			if entry.n == state.DesiredRevision {
				expired, err := pendingApprovalExpired(db, state, row, time.Now())
				if err != nil {
					return Snapshot{}, err
				}
				if expired {
					defer Notify(id)
					return getStateTransactional(db, id)
				}
			}
			value := toRevision(row)
			if entry.n == state.DesiredRevision {
				value.UpdateSequence = state.UpdateSequence
			}
			*entry.target = &value
		}
		var operation models.ClientHostOperation
		if err := db.Where("client = ? AND revision = ?", id, state.DesiredRevision).Order("created_at DESC").First(&operation).Error; err == nil {
			var err error
			out.Operation, err = operationMessage(operation)
			if err != nil {
				return Snapshot{}, err
			}
		} else if !errors.Is(err, gorm.ErrRecordNotFound) {
			return Snapshot{}, err
		}
		var current models.ClientPrivilegedState
		if err := db.First(&current, "client = ?", id).Error; err != nil {
			return Snapshot{}, err
		}
		if current.UpdateSequence == state.UpdateSequence && current.DesiredRevision == state.DesiredRevision && current.AppliedRevision == state.AppliedRevision {
			return out, nil
		}
	}
	return Snapshot{}, errors.New("privileged state changed repeatedly; retry the read")
}

func getStateTransactional(db *gorm.DB, id string) (Snapshot, error) {
	var out Snapshot
	err := db.Transaction(func(tx *gorm.DB) error {
		state, err := lockState(tx, id)
		if err != nil {
			return err
		}
		out.State = state
		for _, entry := range []struct {
			n      uint64
			target **Revision
		}{{state.DesiredRevision, &out.Desired}, {state.AppliedRevision, &out.Applied}} {
			if entry.n == 0 {
				continue
			}
			r, err := lockRevision(tx, id, entry.n)
			if err != nil {
				return err
			}
			var expired bool
			if entry.n == state.DesiredRevision {
				expired, err = pendingApprovalExpired(tx, state, r, time.Now())
				if err != nil {
					return err
				}
			}
			if expired {
				if r.EnrollmentReset {
					if err := approveEnrollmentReset(tx, &state, &r, time.Now().UTC()); err != nil {
						return err
					}
				} else {
					r.State = StateExpired
					if err := advance(tx, &state, &r); err != nil {
						return err
					}
				}
				out.State = state
			}
			v := toRevision(r)
			if entry.n == state.DesiredRevision {
				// Negotiation changes the node cursor without rewriting the
				// configuration row. Every current-delivery reader must expose
				// the same cursor, including unary approval revalidation.
				v.UpdateSequence = state.UpdateSequence
			}
			*entry.target = &v
		}
		var operation models.ClientHostOperation
		err = tx.Where("client = ? AND revision = ?", id, state.DesiredRevision).Order("created_at DESC").First(&operation).Error
		if err == nil {
			out.Operation, err = operationMessage(operation)
			if err != nil {
				return err
			}
		} else if !errors.Is(err, gorm.ErrRecordNotFound) {
			return err
		}
		return nil
	})
	return out, err
}

func Negotiate(db *gorm.DB, id, service, startup string, mode int32, actions []int32) (models.ClientPrivilegedState, error) {
	return NegotiateInstallation(db, id, service, startup, mode, actions, nil)
}

func NegotiateInstallation(db *gorm.DB, id, service, startup string, mode int32, actions []int32, rescueInstalled *bool) (models.ClientPrivilegedState, error) {
	defer Notify(id) // after the transaction commits or rolls back
	var out models.ClientPrivilegedState
	if strings.TrimSpace(service) == "" || len(service) > 255 || strings.TrimSpace(startup) == "" || len(startup) > 128 || mode < 1 || mode > 5 {
		return out, errors.New("valid service, startup ID and actual mode are required")
	}
	for _, a := range actions {
		if a < int32(hostv1.HostAction_HOST_ACTION_SET_SERVICE_IDENTITY) || a > int32(hostv1.HostAction_HOST_ACTION_INSTALL_QGA_AUDIT) {
			return out, errors.New("unsupported host action")
		}
	}
	err := db.Transaction(func(tx *gorm.DB) error {
		state, err := lockState(tx, id)
		if err != nil {
			return err
		}
		if state.ServiceID != "" && state.ServiceID != service {
			return errors.New("service identity binding cannot be changed by negotiation")
		}
		data, _ := json.Marshal(actions)
		state.ProtocolVersion = 2
		state.ServiceID = service
		state.PrivilegeMode = mode
		state.SupportedActions = string(data)
		if rescueInstalled != nil {
			state.RescueInstalled = rescueInstalled
		} else if state.StartupID != startup {
			state.RescueInstalled = nil
		}
		state.StartupID = startup
		state.UpdateSequence++
		state.UpdatedAt = time.Now().UTC()
		if state.DesiredRevision != 0 && state.AppliedRevision == 0 {
			row, err := lockRevision(tx, id, state.DesiredRevision)
			if err != nil {
				return err
			}
			if row.EnrollmentReset && (row.ConfirmedAt == nil || row.State == StateFailed || row.ToPrivilegeMode != mode) {
				if err := approveEnrollmentReset(tx, &state, &row, state.UpdatedAt); err != nil {
					return err
				}
			}
		}
		if err := tx.Save(&state).Error; err != nil {
			return err
		}
		out = state
		return nil
	})
	return out, err
}

func requiredActions(tx *gorm.DB, state models.ClientPrivilegedState, row models.ClientPrivilegedRevision, qgaAuthorized bool) ([]int32, error) {
	var actions []int32
	if row.ToPrivilegeMode != state.PrivilegeMode {
		actions = append(actions, 1)
	}
	settings := decodeSettings(row.Config)
	installed, err := rescueInstalled(state)
	if err != nil {
		return nil, err
	}
	if settings.RescueHelperEnabled && !installed {
		actions = append(actions, 2)
	}
	if !settings.RescueHelperEnabled && installed {
		actions = append(actions, 3)
	}
	if settings.RootExecutionAllowed && row.ToPrivilegeMode != privilegeLinuxRoot {
		return nil, errors.New("remote root execution requires the Linux root Agent identity")
	}
	increased, err := rootExecutionIncreased(tx, state, row)
	if err != nil {
		return nil, err
	}
	if increased {
		actions = append(actions, int32(hostv1.HostAction_HOST_ACTION_ENABLE_ROOT_EXECUTION))
	}
	if settings.QgaAuditEnabled && !qgaAuthorized {
		actions = append(actions, int32(hostv1.HostAction_HOST_ACTION_INSTALL_QGA_AUDIT))
	}
	return actions, nil
}

func rescueInstalled(state models.ClientPrivilegedState) (bool, error) {
	if state.RescueInstalled != nil {
		return *state.RescueInstalled, nil
	}
	if state.Observation == "" {
		return false, nil
	}
	var observation hostv1.DaemonObservation
	if err := protojson.Unmarshal([]byte(state.Observation), &observation); err != nil {
		return false, err
	}
	return observation.HelperInstalled, nil
}

func SupportsQGAInstall(state models.ClientPrivilegedState) bool {
	return supportsActions(state, []int32{int32(hostv1.HostAction_HOST_ACTION_INSTALL_QGA_AUDIT)})
}

func rootExecutionIncreased(db *gorm.DB, state models.ClientPrivilegedState, row models.ClientPrivilegedRevision) (bool, error) {
	settings := decodeSettings(row.Config)
	if !settings.RootExecutionAllowed || row.Revision == state.AppliedRevision {
		return false, nil
	}
	var previous Settings
	if state.AppliedRevision != 0 {
		var applied models.ClientPrivilegedRevision
		if err := db.First(&applied, "client = ? AND revision = ?", row.Client, state.AppliedRevision).Error; err != nil {
			return false, err
		}
		previous = decodeSettings(applied.Config)
	}
	return !previous.RootExecutionAllowed || (settings.WebSSHEnabled && !previous.WebSSHEnabled) ||
		(settings.ExecutionEnabled && !previous.ExecutionEnabled), nil
}

func missingRootApproval(db *gorm.DB, state models.ClientPrivilegedState, row models.ClientPrivilegedRevision, a *hostv1.HostAuthorization) (bool, error) {
	for _, action := range a.GetActions() {
		if action == hostv1.HostAction_HOST_ACTION_ENABLE_ROOT_EXECUTION {
			return false, nil
		}
	}
	return rootExecutionIncreased(db, state, row)
}

func pendingApprovalExpired(db *gorm.DB, state models.ClientPrivilegedState, row models.ClientPrivilegedRevision, now time.Time) (bool, error) {
	if row.ConfirmedAt == nil || (row.State != StateNeedsManualAuthorization && row.State != StateAwaitingAgent) {
		return false, nil
	}
	if row.NonceExpires != nil && !now.Before(*row.NonceExpires) {
		return true, nil
	}
	settings := decodeSettings(row.Config)
	if !settings.RootExecutionAllowed && state.RescueInstalled == nil {
		return false, nil
	}
	a, err := Authorization(toRevision(row))
	if err != nil {
		return false, err
	}
	if !row.EnrollmentReset && state.RescueInstalled != nil {
		installed := *state.RescueInstalled
		if slices.Contains(a.GetActions(), hostv1.HostAction_HOST_ACTION_INSTALL_RESCUE_HELPER) != (settings.RescueHelperEnabled && !installed) ||
			slices.Contains(a.GetActions(), hostv1.HostAction_HOST_ACTION_REMOVE_RESCUE_HELPER) != (!settings.RescueHelperEnabled && installed) {
			return true, nil
		}
	}
	if !settings.RootExecutionAllowed {
		return false, nil
	}
	return missingRootApproval(db, state, row, a)
}
func supportsActions(state models.ClientPrivilegedState, required []int32) bool {
	var supported []int32
	if json.Unmarshal([]byte(state.SupportedActions), &supported) != nil {
		return len(required) == 0
	}
	for _, r := range required {
		found := false
		for _, a := range supported {
			if a == r {
				found = true
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func receipt(tx *gorm.DB, id, key string, payload proto.Message) (bool, error) {
	if strings.TrimSpace(key) == "" || len(key) > 128 {
		return false, errors.New("receipt ID is required (max 128 bytes)")
	}
	data, err := proto.MarshalOptions{Deterministic: true}.Marshal(payload)
	if err != nil {
		return false, err
	}
	sum := sha256.Sum256(append([]byte(string(payload.ProtoReflect().Descriptor().FullName())+"\x00"), data...))
	hash := hex.EncodeToString(sum[:])
	var old models.ClientPrivilegedReceipt
	err = tx.First(&old, "client = ? AND receipt_id = ?", id, key).Error
	if err == nil {
		if old.PayloadHash != hash {
			return false, errors.New("receipt ID reused with different content")
		}
		return true, nil
	}
	if !errors.Is(err, gorm.ErrRecordNotFound) {
		return false, err
	}
	return false, tx.Create(&models.ClientPrivilegedReceipt{Client: id, ReceiptID: key, PayloadHash: hash, CreatedAt: time.Now().UTC()}).Error
}

// ErrPanelTwoFactorRequired is returned when a direct-apply revision widens
// remote-control or execution capabilities without a fresh panel 2FA proof.
var ErrPanelTwoFactorRequired = errors.New("panel 2FA verification is required for this privileged configuration change")

func requiresPanelTwoFactor(db *gorm.DB, state models.ClientPrivilegedState, row models.ClientPrivilegedRevision, actions []int32) (bool, error) {
	if len(actions) > 0 {
		return false, nil
	}
	settings := decodeSettings(row.Config)
	var previous Settings
	if state.AppliedRevision != 0 {
		var applied models.ClientPrivilegedRevision
		if err := db.First(&applied, "client = ? AND revision = ?", row.Client, state.AppliedRevision).Error; err != nil {
			return false, err
		}
		previous = decodeSettings(applied.Config)
	}
	return (settings.RemoteControlEnabled && !previous.RemoteControlEnabled) ||
		(settings.WebSSHEnabled && !previous.WebSSHEnabled) ||
		(settings.ExecutionEnabled && !previous.ExecutionEnabled) ||
		(settings.RootExecutionAllowed && !previous.RootExecutionAllowed), nil
}

// RequiresPanelTwoFactorWithDB reports whether confirming revision requires a
// fresh panel 2FA proof. Changes gated by host PAM, low-risk monitoring toggles,
// and privilege reductions return false.
func RequiresPanelTwoFactorWithDB(db *gorm.DB, clientUUID string, revision uint64, qgaAuthorized bool) (bool, error) {
	var state models.ClientPrivilegedState
	if err := db.First(&state, "client = ?", clientUUID).Error; err != nil {
		return false, err
	}
	var row models.ClientPrivilegedRevision
	if err := db.Where("client = ? AND revision = ?", clientUUID, revision).First(&row).Error; err != nil {
		return false, fmt.Errorf("privileged revision %d was not found for this machine", revision)
	}
	if state.DesiredRevision != revision || row.SupersededAt != nil {
		return false, errors.New("revision has been superseded")
	}
	if row.ProtocolVersion != 2 || state.ProtocolVersion != 2 || state.ServiceID == "" {
		return false, errors.New("agent must negotiate privileged_delivery_v2 before approval")
	}
	actions, err := requiredActions(db, state, row, qgaAuthorized)
	if err != nil {
		return false, err
	}
	return requiresPanelTwoFactor(db, state, row, actions)
}

func validateCurrent(state models.ClientPrivilegedState, row models.ClientPrivilegedRevision) error {
	if row.ProtocolVersion != 2 || state.ProtocolVersion != 2 {
		return errors.New("privileged_delivery_v2 is required")
	}
	if state.DesiredRevision != row.Revision || row.SupersededAt != nil || row.State == StateSuperseded {
		return errors.New("revision has been superseded")
	}
	if row.ConfirmedAt == nil || row.ApprovalGeneration == 0 {
		return errors.New("revision is awaiting panel confirmation")
	}
	return nil
}
