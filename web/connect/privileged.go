package connectapi

// Privileged delivery service.
//
// This is the second delivery track. The ordinary one is a convergence loop:
// the panel names a desired state and the Agent reaches it unattended. These
// settings cannot work that way, because adopting one widens what the Agent is
// permitted to do, and an Agent that could widen its own privileges on the
// panel's word alone would make the panel a single point from which every host
// is escalated.
//
// So nothing here applies anything. The service records an intention, tracks a
// human decision, and issues a single-use nonce that only an upgrade actually
// run on the host can redeem.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/komari-monitor/komari/database/auditlog"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/enrollment"
	"github.com/komari-monitor/komari/database/privilegeddelivery"
	"github.com/komari-monitor/komari/pkg/rpc"
	"github.com/komari-monitor/komari/utils"
	"github.com/komari-monitor/komari/web/agent"
	commonv1 "github.com/r11234567/komari-proto/gen/go/komari/common/v1"
	configv1 "github.com/r11234567/komari-proto/gen/go/komari/config/v1"
	configv1connect "github.com/r11234567/komari-proto/gen/go/komari/config/v1/configv1connect"
	hostv1 "github.com/r11234567/komari-proto/gen/go/komari/host/v1"
	reportv1 "github.com/r11234567/komari-proto/gen/go/komari/report/v1"
	securityv1 "github.com/r11234567/komari-proto/gen/go/komari/security/v1"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type privilegedDeliveryService struct {
	configv1connect.UnimplementedPrivilegedDeliveryServiceHandler
}

const privilegedWatchHeartbeat = 20 * time.Second
const rescueWatchHeartbeat = time.Second
const rescueWatchHeader = "X-Komari-Rescue-Watch"

func (s *privilegedDeliveryService) GetPrivilegedDelivery(ctx context.Context, req *connect.Request[configv1.GetPrivilegedDeliveryRequest]) (*connect.Response[configv1.GetPrivilegedDeliveryResponse], error) {
	agentID, err := requireAgent(rpc.MetaFromContext(ctx), req.Msg.GetAgentId())
	if err != nil {
		return nil, err
	}
	snapshot, err := privilegeddelivery.GetState(agentID)
	if err != nil {
		return nil, connectError(connect.CodeInternal, err)
	}
	response := &configv1.GetPrivilegedDeliveryResponse{}
	if snapshot.Desired != nil && snapshot.Desired.Revision > req.Msg.GetAppliedRevision() {
		signed, err := signedPrivilegedRevision(*snapshot.Desired)
		if err != nil {
			return nil, connectError(connect.CodeInternal, err)
		}
		response.Revision = signed
	}
	return connect.NewResponse(response), nil
}

func (s *privilegedDeliveryService) WatchPrivilegedDelivery(ctx context.Context, req *connect.Request[configv1.WatchPrivilegedDeliveryRequest], stream *connect.ServerStream[configv1.WatchPrivilegedDeliveryResponse]) error {
	agentID, err := requireAgent(rpc.MetaFromContext(ctx), req.Msg.GetAgentId())
	if err != nil {
		return err
	}
	// Heartbeats must reach the helper immediately, including deployments
	// registering this service without the shared streaming interceptor.
	stream.ResponseHeader().Set("X-Accel-Buffering", "no")
	stream.ResponseHeader().Set("Cache-Control", "no-store, no-transform")
	rescue := req.Header().Get(rescueWatchHeader) == "v1"
	if rescue {
		stream.ResponseHeader().Set(rescueWatchHeader, "v1")
	}
	heartbeat := streamHeartbeatInterval
	if rescue {
		heartbeat = rescueWatchHeartbeat
	}
	after := req.Msg.GetAfterRevision()
	sequence := req.Msg.GetAfterSequence()
	token := extractAuthSchemeToken(req.Header().Get("Authorization"))
	var windowEnrollmentKey string
	if rescue && req.Header().Get("X-Komari-Rescue-SSH-Window") == "v1" {
		windowEnrollmentKey, err = enrollment.RescueWatchEnrollmentKey(ctx, agentID, token)
		if err != nil {
			if enrollment.IsStorageError(err) {
				return connectError(connect.CodeUnavailable, errors.New("authentication storage temporarily unavailable"))
			}
			return connectError(connect.CodeUnauthenticated, err)
		}
	}
	for {
		changed, unsubscribe := privilegeddelivery.Subscribe(agentID)
		var revision privilegeddelivery.Revision
		var found bool
		if rescue {
			// A live stream must not outlive revocation or replacement of the
			// credential that opened it. Reauthentication uses current DB state.
			id, e := enrollment.ResolveAccessToken(token)
			if e != nil && enrollment.IsStorageError(e) {
				unsubscribe()
				return connectError(connect.CodeUnavailable, errors.New("authentication storage temporarily unavailable"))
			}
			if e != nil || id != agentID {
				unsubscribe()
				if windowEnrollmentKey != "" {
					withdrawn, checkErr := enrollment.RescueWatchEnrollmentWithdrawn(ctx, agentID, windowEnrollmentKey)
					if checkErr != nil {
						if enrollment.IsStorageError(checkErr) {
							return connectError(connect.CodeUnavailable, errors.New("authentication storage temporarily unavailable"))
						}
						return connectError(connect.CodeInternal, checkErr)
					}
					if withdrawn {
						return sendRescueEnrollmentWithdrawal(stream, agentID, windowEnrollmentKey)
					}
				}
				return connectError(connect.CodeUnauthenticated, errors.New("rescue stream credential expired or revoked"))
			}
		}
		if req.Msg.GetProtocolVersion() == 2 {
			snapshot, e := privilegeddelivery.GetStateWithDB(dbcore.GetDBInstance().WithContext(ctx), agentID)
			err = e
			found = e == nil && snapshot.Desired != nil && (rescue || snapshot.State.UpdateSequence > sequence)
			if found {
				revision = *snapshot.Desired
			}
		} else {
			revision, found, err = privilegeddelivery.Latest(agentID, after)
		}
		if err != nil {
			unsubscribe()
			return connectError(connect.CodeInternal, err)
		}
		if found {
			signed, e := signedPrivilegedRevision(revision)
			if e != nil {
				unsubscribe()
				return connectError(connect.CodeInternal, e)
			}
			if e = stream.Send(&configv1.WatchPrivilegedDeliveryResponse{Revision: signed, UpdateSequence: revision.UpdateSequence}); e != nil {
				unsubscribe()
				return e
			}
			after, sequence = revision.Revision, revision.UpdateSequence
		} else if rescue {
			unsubscribe()
			return connectError(connect.CodeFailedPrecondition, errors.New("no signed rescue revision available"))
		}
		timer := time.NewTimer(heartbeat)
		select {
		case <-ctx.Done():
			timer.Stop()
			unsubscribe()
			return connectError(connect.CodeCanceled, ctx.Err())
		case <-changed:
			timer.Stop()
		case <-timer.C:
			if !rescue {
				if sendErr := stream.Send(&configv1.WatchPrivilegedDeliveryResponse{Heartbeat: true}); sendErr != nil {
					unsubscribe()
					return sendErr
				}
			}
		}
		unsubscribe()
	}
}

func sendRescueEnrollmentWithdrawal(stream *connect.ServerStream[configv1.WatchPrivilegedDeliveryResponse], agentID, key string) error {
	now := time.Now().UTC()
	payload, err := proto.Marshal(&securityv1.SignedInstruction{
		AgentId: agentID, Nonce: utils.GenerateRandomString(32), IssuedAt: timestamppb.New(now),
		ExpiresAt:       timestamppb.New(now.Add(30 * time.Second)),
		InstructionType: "rescue:ssh-enrollment-revoked:v1", Body: []byte(key),
	})
	if err != nil {
		return connectError(connect.CodeInternal, err)
	}
	keyID, algorithm, signature, err := enrollment.SignForAgent(agentID, payload)
	if err != nil {
		return connectError(connect.CodeInternal, err)
	}
	return stream.Send(&configv1.WatchPrivilegedDeliveryResponse{RescueEnrollmentRevoked: &securityv1.SignedEnvelope{
		Payload: payload, Signatures: []*securityv1.Signature{{KeyId: keyID, Algorithm: securityv1.SignatureAlgorithm(algorithm), Value: signature}},
	}})
}

func (s *privilegedDeliveryService) UpdatePrivilegedDelivery(ctx context.Context, req *connect.Request[configv1.UpdatePrivilegedDeliveryRequest]) (*connect.Response[configv1.UpdatePrivilegedDeliveryResponse], error) {
	meta := rpc.MetaFromContext(ctx)
	if err := requireRescueAdministrator(meta); err != nil {
		return nil, err
	}
	agentID := strings.TrimSpace(req.Msg.GetAgentId())
	if agentID == "" {
		return nil, connectError(connect.CodeInvalidArgument, errors.New("an agent ID is required"))
	}
	settings := req.Msg.GetPrivileged()
	if settings == nil {
		return nil, connectError(connect.CodeInvalidArgument, errors.New("privileged settings are required"))
	}

	if req.Msg.GetProtocolVersion() != 2 {
		return nil, connectError(connect.CodeFailedPrecondition, errors.New("privileged_delivery_v2 is required; upgrade the panel and agent"))
	}
	snapshot, err := privilegeddelivery.GetState(agentID)
	if err != nil {
		return nil, connectError(connect.CodeNotFound, err)
	}
	if snapshot.State.ProtocolVersion != 2 {
		return nil, connectError(connect.CodeFailedPrecondition, errors.New("agent must negotiate privileged_delivery_v2"))
	}
	qga := settings.GetQgaAuditEnabled()
	if settings.QgaAuditEnabled == nil && snapshot.Desired != nil {
		qga = snapshot.Desired.Settings.QgaAuditEnabled
	}
	if qga && (snapshot.Desired == nil || !snapshot.Desired.Settings.QgaAuditEnabled) && !agent.GetConnectCapabilities(agentID).GetQgaAuditAuthorized() && !privilegeddelivery.SupportsQGAInstall(snapshot.State) {
		return nil, connectError(connect.CodeFailedPrecondition, errors.New("compatible Agent and local QGA audit consent required"))
	}
	monitoring := settings.GetTrafficMonitoringEnabled()
	if settings.TrafficMonitoringEnabled == nil && snapshot.Desired != nil {
		monitoring = snapshot.Desired.Settings.TrafficMonitoringEnabled
	}
	if monitoring && (snapshot.Desired == nil || !snapshot.Desired.Settings.TrafficMonitoringEnabled) && !supportsTrafficMonitoring(agentID) {
		return nil, connectError(connect.CodeFailedPrecondition, errors.New("managed traffic monitoring requires a compatible Linux Agent without the manual upload override"))
	}
	revision, err := privilegeddelivery.Save(agentID, privilegeddelivery.Settings{
		RemoteControlEnabled:     settings.GetRemoteControlEnabled(),
		WebSSHEnabled:            settings.GetWebsshEnabled(),
		ExecutionEnabled:         settings.GetExecutionEnabled(),
		RootExecutionAllowed:     settings.GetRootExecutionAllowed(),
		TrafficMonitoringEnabled: monitoring,
		QgaAuditEnabled:          qga,
		EnableGPU:                settings.GetEnableGpu(),
		RescueHelperEnabled:      settings.GetRescueHelperEnabled(),
		RequiredPrivilegeMode:    int32(settings.GetRequiredPrivilegeMode()),
	}, req.Msg.GetExpectedRevision(), req.Msg.GetReason())
	if err != nil {
		return nil, connectError(connect.CodeFailedPrecondition, err)
	}

	auditlog.Log(meta.RemoteIP, meta.Principal.UserUUID,
		fmt.Sprintf("privileged configuration delivered: client=%s revision=%d class=%s reason=%s",
			agentID, revision.Revision, configv1.UpgradeClass(revision.UpgradeClass), req.Msg.GetReason()), "warn")

	return connect.NewResponse(&configv1.UpdatePrivilegedDeliveryResponse{
		Revision: privilegedRevisionToProto(revision),
	}), nil
}

func (s *privilegedDeliveryService) ConfirmPrivilegedDelivery(ctx context.Context, req *connect.Request[configv1.ConfirmPrivilegedDeliveryRequest]) (*connect.Response[configv1.ConfirmPrivilegedDeliveryResponse], error) {
	meta := rpc.MetaFromContext(ctx)
	if err := requireRescueAdministrator(meta); err != nil {
		return nil, err
	}
	// Reading an existing approval is an idempotent retry, not another grant.
	// It must not consume a second single-use OTP or extend any deadline.
	snapshot, err := privilegeddelivery.GetState(req.Msg.GetAgentId())
	if err != nil {
		return nil, connectError(connect.CodeInternal, err)
	}
	if current := snapshot.Desired; current != nil && current.Revision == req.Msg.GetRevision() && current.ProtocolVersion == 2 && current.ConfirmedAt != nil {
		active := current.NonceExpires != nil && time.Now().Before(*current.NonceExpires) && (current.State == privilegeddelivery.StateNeedsManualAuthorization || current.State == privilegeddelivery.StateAwaitingAgent || current.State == privilegeddelivery.StateApplying)
		if active || current.State == privilegeddelivery.StateDelivered {
			return connect.NewResponse(&configv1.ConfirmPrivilegedDeliveryResponse{Revision: privilegedRevisionToProto(*current)}), nil
		}
	}
	qgaAuthorized := agent.GetConnectCapabilities(req.Msg.GetAgentId()).GetQgaAuditAuthorized()
	needs2FA, err := privilegeddelivery.RequiresPanelTwoFactorWithDB(dbcore.GetDBInstance(), req.Msg.GetAgentId(), req.Msg.GetRevision(), qgaAuthorized)
	if err != nil {
		failure := connect.NewError(connect.CodeFailedPrecondition, err)
		if snap, e := privilegeddelivery.GetState(req.Msg.GetAgentId()); e == nil && snap.Desired != nil {
			if detail, e := connect.NewErrorDetail(&configv1.ConfirmPrivilegedDeliveryResponse{Revision: privilegedRevisionToProto(*snap.Desired)}); e == nil {
				failure.AddDetail(detail)
			}
		}
		return nil, failure
	}
	if needs2FA {
		// Direct-apply risk widening requires a fresh second factor.
		// Changes gated by host PAM, low-risk monitoring toggles, and
		// privilege reductions do not require panel 2FA.
		if err := verifyConnectCredential(ctx, req.Msg.GetTwoFactor(), "privileged:confirm", req.Msg.GetAgentId(), fmt.Sprint(req.Msg.GetRevision())); err != nil {
			return nil, err
		}
	}
	revision, err := privilegeddelivery.ConfirmWithPolicy(dbcore.GetDBInstance(), req.Msg.GetAgentId(), req.Msg.GetRevision(), meta.Principal.UserUUID, qgaAuthorized, needs2FA)
	if err != nil {
		code := connect.CodeFailedPrecondition
		if errors.Is(err, privilegeddelivery.ErrPanelTwoFactorRequired) {
			code = connect.CodePermissionDenied
		}
		failure := connect.NewError(code, err)
		if snap, e := privilegeddelivery.GetState(req.Msg.GetAgentId()); e == nil && snap.Desired != nil {
			if detail, e := connect.NewErrorDetail(&configv1.ConfirmPrivilegedDeliveryResponse{Revision: privilegedRevisionToProto(*snap.Desired)}); e == nil {
				failure.AddDetail(detail)
			}
		}
		return nil, failure
	}
	auditlog.Log(meta.RemoteIP, meta.Principal.UserUUID,
		fmt.Sprintf("privileged configuration confirmed: client=%s revision=%d state=%s",
			req.Msg.GetAgentId(), revision.Revision, configv1.PrivilegedDeliveryState(revision.State)), "warn")
	return connect.NewResponse(&configv1.ConfirmPrivilegedDeliveryResponse{
		Revision: privilegedRevisionToProto(revision),
	}), nil
}

func (s *privilegedDeliveryService) ReportPrivilegedDelivery(ctx context.Context, req *connect.Request[configv1.ReportPrivilegedDeliveryRequest]) (*connect.Response[configv1.ReportPrivilegedDeliveryResponse], error) {
	agentID, err := requireAgent(rpc.MetaFromContext(ctx), req.Msg.GetAgentId())
	if err != nil {
		return nil, err
	}
	detail := ""
	if errs := req.Msg.GetErrors(); len(errs) > 0 {
		detail = errs[0].GetMessage()
	}
	var revision privilegeddelivery.Revision
	if req.Msg.GetProtocolVersion() == 2 && req.Msg.GetState() == configv1.PrivilegedDeliveryState_PRIVILEGED_DELIVERY_STATE_FAILED {
		revision, err = privilegeddelivery.FailApply(dbcore.GetDBInstance(), agentID, req.Msg.GetRevision(), req.Msg.GetReceiptId(), req.Msg.GetConfigHash(), req.Msg.GetApprovalGeneration(), detail)
	} else if req.Msg.GetProtocolVersion() == 2 && req.Msg.GetObservation() != nil {
		if req.Msg.GetState() != configv1.PrivilegedDeliveryState_PRIVILEGED_DELIVERY_STATE_DELIVERED || req.Msg.GetRevision() != req.Msg.GetObservation().GetRevision() {
			return nil, connectError(connect.CodeInvalidArgument, errors.New("observation must match delivered revision"))
		}
		revision, err = privilegeddelivery.Observe(dbcore.GetDBInstance(), agentID, req.Msg.GetReceiptId(), req.Msg.GetObservation())
	} else {
		revision, err = privilegeddelivery.Report(agentID, req.Msg.GetRevision(), int32(req.Msg.GetState()), int32(req.Msg.GetActivePrivilegeMode()), detail)
	}
	if err != nil {
		return nil, connectError(connect.CodeFailedPrecondition, err)
	}
	// A rollback is reported by the host after the fact, not requested, so it
	// is recorded at a severity an operator will actually notice.
	severity := "info"
	switch req.Msg.GetState() {
	case configv1.PrivilegedDeliveryState_PRIVILEGED_DELIVERY_STATE_ROLLED_BACK,
		configv1.PrivilegedDeliveryState_PRIVILEGED_DELIVERY_STATE_FAILED:
		severity = "warn"
	}
	auditlog.Log("", "", fmt.Sprintf("privileged configuration reported: client=%s revision=%d state=%s mode=%s %s",
		agentID, req.Msg.GetRevision(), req.Msg.GetState(), req.Msg.GetActivePrivilegeMode(), detail), severity)
	return connect.NewResponse(&configv1.ReportPrivilegedDeliveryResponse{
		Accepted: true, Revision: privilegedRevisionToProto(revision),
	}), nil
}

func (s *privilegedDeliveryService) CompleteManualUpgrade(ctx context.Context, req *connect.Request[configv1.CompleteManualUpgradeRequest]) (*connect.Response[configv1.CompleteManualUpgradeResponse], error) {
	agentID, err := requireAgent(rpc.MetaFromContext(ctx), req.Msg.GetAgentId())
	if err != nil {
		return nil, err
	}
	revision, err := privilegeddelivery.RedeemNonce(agentID, req.Msg.GetNonce(),
		req.Msg.GetOperator(), req.Msg.GetLocalAuthentication(), int32(req.Msg.GetResultingPrivilegeMode()))
	if err != nil {
		return nil, connectError(connect.CodeFailedPrecondition, err)
	}
	auditlog.Log("", "", fmt.Sprintf(
		"privileged upgrade completed on host: client=%s revision=%d operator=%s verified_by=%s mode=%s",
		agentID, revision.Revision, req.Msg.GetOperator(), req.Msg.GetLocalAuthentication(),
		req.Msg.GetResultingPrivilegeMode()), "warn")
	return connect.NewResponse(&configv1.CompleteManualUpgradeResponse{
		Accepted: true, Revision: privilegedRevisionToProto(revision),
	}), nil
}

func (s *privilegedDeliveryService) ListPrivilegedRevisions(ctx context.Context, req *connect.Request[configv1.ListPrivilegedRevisionsRequest]) (*connect.Response[configv1.ListPrivilegedRevisionsResponse], error) {
	if err := requireRescueAdministrator(rpc.MetaFromContext(ctx)); err != nil {
		return nil, err
	}
	agentID := strings.TrimSpace(req.Msg.GetAgentId())
	if agentID == "" {
		return nil, connectError(connect.CodeInvalidArgument, errors.New("an agent ID is required"))
	}
	history, err := privilegeddelivery.History(agentID, int(req.Msg.GetLimit()))
	if err != nil {
		return nil, connectError(connect.CodeInternal, err)
	}
	response := &configv1.ListPrivilegedRevisionsResponse{
		InstalledPrivilegeMode: reportv1.PrivilegeMode(privilegeddelivery.InstalledPrivilegeMode(agentID)),
	}
	snapshot, err := privilegeddelivery.GetState(agentID)
	if err != nil {
		return nil, connectError(connect.CodeInternal, err)
	}
	response.AppliedRevision = snapshot.State.AppliedRevision
	response.UpdateSequence = snapshot.State.UpdateSequence
	if snapshot.Applied != nil {
		response.Applied = privilegedRevisionToProto(*snapshot.Applied)
	}
	for _, revision := range history {
		response.Revisions = append(response.Revisions, privilegedRevisionToProto(revision))
	}

	return connect.NewResponse(response), nil
}

// privilegedInstructionType must match what the Agent expects the signature to
// cover; a signature over any other instruction type is refused.
const privilegedInstructionType = "komari.config.v1.PrivilegedRevision"

// privilegedSignatureLifetime bounds how long a delivered revision's signature
// stays usable. The Agent records each nonce, so this only limits how long a
// captured copy is worth anything before it would be refused as expired.
const privilegedSignatureLifetime = 10 * time.Minute

// signedPrivilegedRevision attaches an end-to-end signature to a revision
// before it is sent to an Agent.
//
// The signed body is the deterministic encoding of exactly the fields the
// Agent re-derives and compares, so any change to the settings, the plan or
// the revision number under a valid signature is detected. A fresh nonce per
// send means a watch that resends a revision never trips replay protection,
// while a captured copy still cannot be replayed.
func signedPrivilegedRevision(revision privilegeddelivery.Revision) (*configv1.PrivilegedRevision, error) {
	message := privilegedRevisionToProto(revision)
	body, err := proto.MarshalOptions{Deterministic: true}.Marshal(message)
	if err != nil {
		return nil, fmt.Errorf("encode privileged revision for signing: %w", err)
	}
	now := time.Now().UTC()
	instruction, err := proto.Marshal(&securityv1.SignedInstruction{
		AgentId:         message.GetAgentId(),
		Nonce:           utils.GenerateRandomString(32),
		IssuedAt:        timestamppb.New(now),
		ExpiresAt:       timestamppb.New(now.Add(privilegedSignatureLifetime)),
		InstructionType: "komari.config.v2.PrivilegedRevision",
		Body:            body,
	})
	if err != nil {
		return nil, fmt.Errorf("encode signed instruction: %w", err)
	}
	keyID, algorithm, signature, err := enrollment.SignForAgent(revision.Client, instruction)
	if err != nil {
		return nil, fmt.Errorf("sign privileged revision: %w", err)
	}
	message.Signature = &securityv1.SignedEnvelope{
		Payload: instruction,
		Signatures: []*securityv1.Signature{{
			Algorithm: securityv1.SignatureAlgorithm(algorithm),
			Value:     signature,
			KeyId:     keyID,
		}},
	}
	return message, nil
}

func privilegedRevisionToProto(revision privilegeddelivery.Revision) *configv1.PrivilegedRevision {
	result := &configv1.PrivilegedRevision{
		InstallationBaseline: revision.InstallationBaseline,
		AgentId:              revision.Client,
		ConfigHash:           revision.ConfigHash, ApprovalGeneration: revision.ApprovalGeneration, UpdateSequence: revision.UpdateSequence, ConfirmedBy: revision.ConfirmedBy, ProtocolVersion: revision.ProtocolVersion,
		Revision: revision.Revision,
		Privileged: &configv1.PrivilegedConfig{
			RemoteControlEnabled:  &revision.Settings.RemoteControlEnabled,
			WebsshEnabled:         &revision.Settings.WebSSHEnabled,
			ExecutionEnabled:      &revision.Settings.ExecutionEnabled,
			RootExecutionAllowed:  &revision.Settings.RootExecutionAllowed,
			EnableGpu:             &revision.Settings.EnableGPU,
			RescueHelperEnabled:   &revision.Settings.RescueHelperEnabled,
			RequiredPrivilegeMode: reportv1.PrivilegeMode(revision.Settings.RequiredPrivilegeMode),
		},
		Plan: &configv1.UpgradePlan{
			UpgradeClass:      configv1.UpgradeClass(revision.UpgradeClass),
			Reasons:           revision.Reasons,
			FromPrivilegeMode: reportv1.PrivilegeMode(revision.FromPrivilegeMode),
			ToPrivilegeMode:   reportv1.PrivilegeMode(revision.ToPrivilegeMode),
		},
		State:   configv1.PrivilegedDeliveryState(revision.State),
		SavedAt: timestamppb.New(revision.SavedAt),
	}
	if revision.Settings.TrafficMonitoringEnabled {
		result.Privileged.TrafficMonitoringEnabled = &revision.Settings.TrafficMonitoringEnabled
	}
	if revision.Settings.QgaAuditEnabled {
		result.Privileged.QgaAuditEnabled = &revision.Settings.QgaAuditEnabled
	}
	// The manual task travels only while it can still be redeemed. Sending a
	// spent or expired nonce would invite an Agent to attempt an upgrade that
	// cannot succeed.
	if revision.ConfirmedAt != nil && revision.State == privilegeddelivery.StateNeedsManualAuthorization && revision.Nonce != "" && revision.NonceUsedAt == nil && revision.NonceExpires != nil && time.Now().Before(*revision.NonceExpires) {
		task := &configv1.ManualUpgradeTask{
			TaskId:               revision.TaskID,
			Nonce:                revision.Nonce,
			Command:              revision.UpgradeCommand,
			RequireLocalPassword: true,
			AuditFacility:        "authpriv",
		}
		if revision.NonceExpires != nil {
			task.ExpiresAt = timestamppb.New(*revision.NonceExpires)
		}
		result.Plan.ManualTask = task
	}
	if revision.ConfirmedAt != nil {
		result.ConfirmedAt = timestamppb.New(*revision.ConfirmedAt)
	}
	if revision.FinishedAt != nil {
		result.FinishedAt = timestamppb.New(*revision.FinishedAt)
	}
	if revision.PreviousRevision != 0 {
		previous := revision.PreviousRevision
		result.PreviousRevision = &previous
	}
	if revision.ErrorDetail != "" {
		result.Errors = []*commonv1.ErrorDetail{{Code: "PRIVILEGED_DELIVERY", Message: revision.ErrorDetail}}
	}
	if revision.ReceivedAt != nil {
		result.ReceivedAt = timestamppb.New(*revision.ReceivedAt)
	}
	if a, err := privilegeddelivery.Authorization(revision); err == nil {
		result.Authorization = a
	}
	return result
}

func (s *privilegedDeliveryService) GetNodeConfigState(ctx context.Context, req *connect.Request[configv1.GetNodeConfigStateRequest]) (*connect.Response[configv1.GetNodeConfigStateResponse], error) {
	if err := requireRescueAdministrator(rpc.MetaFromContext(ctx)); err != nil {
		return nil, err
	}
	snapshot, err := privilegeddelivery.GetState(strings.TrimSpace(req.Msg.GetAgentId()))
	if err != nil {
		return nil, connectError(connect.CodeNotFound, err)
	}
	out := &configv1.GetNodeConfigStateResponse{AppliedRevision: snapshot.State.AppliedRevision, UpdateSequence: snapshot.State.UpdateSequence, ProtocolVersion: snapshot.State.ProtocolVersion, RescueInstalled: snapshot.State.RescueInstalled}
	out.QgaAuditAuthorized = agent.GetConnectCapabilities(req.Msg.GetAgentId()).GetQgaAuditAuthorized()
	out.TrafficMonitoringSupported = supportsTrafficMonitoring(req.Msg.GetAgentId())
	out.HostOperation = snapshot.Operation
	var actions []int32
	if err = json.Unmarshal([]byte(snapshot.State.SupportedActions), &actions); err == nil {
		for _, a := range actions {
			out.SupportedHostActions = append(out.SupportedHostActions, hostv1.HostAction(a))
		}
	}
	if snapshot.Desired != nil {
		out.Desired = privilegedRevisionToProto(*snapshot.Desired)
	}
	if snapshot.Applied != nil {
		out.Applied = privilegedRevisionToProto(*snapshot.Applied)
	}
	if snapshot.State.Observation != "" {
		var observation hostv1.DaemonObservation
		if err := protojson.Unmarshal([]byte(snapshot.State.Observation), &observation); err != nil {
			return nil, connectError(connect.CodeInternal, err)
		}
		out.Observation = &observation
	}
	return connect.NewResponse(out), nil
}

func supportsTrafficMonitoring(agentID string) bool {
	status := agent.GetConnectCapabilities(agentID).GetTrafficMonitoring()
	return status != nil && status.GetState() != reportv1.TrafficMonitoringState_TRAFFIC_MONITORING_STATE_MANUAL
}
