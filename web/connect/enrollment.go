package connectapi

// Enrollment service.
//
// Two procedures here are reachable without credentials, which is unavoidable:
// an Agent that has never enrolled has nothing to authenticate with. They are
// safe to expose because neither one grants anything on its own. Beginning an
// attempt only records a request that a human must still approve, and polling
// requires a device code the server generated and handed to exactly one
// caller. The decision that matters happens in the panel, behind a session.

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/google/uuid"
	"github.com/komari-monitor/komari/cmd/flags"
	"github.com/komari-monitor/komari/database/auditlog"
	"github.com/komari-monitor/komari/database/clients"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/enrollment"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/internal/agentsetup"
	"github.com/komari-monitor/komari/pkg/requestmeta"
	"github.com/komari-monitor/komari/pkg/rpc"
	"github.com/komari-monitor/komari/utils"
	agentRuntime "github.com/komari-monitor/komari/web/agent"
	clientapi "github.com/komari-monitor/komari/web/api/client"
	commonv1 "github.com/r11234567/komari-proto/gen/go/komari/common/v1"
	enrollmentv1 "github.com/r11234567/komari-proto/gen/go/komari/enrollment/v1"
	"github.com/r11234567/komari-proto/gen/go/komari/enrollment/v1/enrollmentv1connect"
	securityv1 "github.com/r11234567/komari-proto/gen/go/komari/security/v1"
	"github.com/r11234567/komari-proto/signatures"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"
	"gorm.io/gorm"
)

type enrollmentService struct {
	enrollmentv1connect.UnimplementedEnrollmentServiceHandler
}

// verificationPath is where an operator approves a machine. It is rendered by
// the panel UI, which is also what forces a panel login before approving.
const verificationPath = "/bind"

func refreshCredentialRejected(err error) error {
	ce := connect.NewError(connect.CodeUnauthenticated, err)
	if detail, derr := connect.NewErrorDetail(&commonv1.ErrorDetail{
		Code:    "REFRESH_CREDENTIAL_REJECTED",
		Message: err.Error(),
	}); derr == nil {
		ce.AddDetail(detail)
	}
	return ce
}

func (s *enrollmentService) BeginEnrollment(ctx context.Context, req *connect.Request[enrollmentv1.BeginEnrollmentRequest]) (*connect.Response[enrollmentv1.BeginEnrollmentResponse], error) {
	key := req.Msg.GetAgentPublicKey()
	if key == nil || len(key.GetValue()) == 0 {
		return nil, connectError(connect.CodeInvalidArgument, errors.New("an agent public key is required"))
	}
	// Only algorithms the server can actually verify a proof with are
	// accepted. Recording a key that cannot be checked would produce
	// credentials whose binding to the host is decorative.
	if key.GetAlgorithm() != agentPlaneAlgorithm(ctx) || (!onAgentPlane(ctx) && !enrollment.AllowsLegacyAgentPlane()) {
		return nil, connectError(connect.CodeInvalidArgument,
			fmt.Errorf("unsupported agent key algorithm %s", key.GetAlgorithm()))
	}
	if signatures.PublicAlgorithm(key.GetValue()) != key.GetAlgorithm() {
		return nil, connectError(connect.CodeInvalidArgument, errors.New("agent public key has an unexpected size"))
	}

	var base string
	var err error
	if onAgentPlane(ctx) {
		base = agentsetup.HTTPSOrigin()
		if base == "" {
			base, _ = ctx.Value(sameOriginKey{}).(string)
		}
		if base == "" {
			base = flags.EffectivePanelOrigin()
		}
	} else {
		base, err = utils.PublicPanelURL(ctx)
	}
	if err != nil {
		return nil, connectError(connect.CodeFailedPrecondition, err)
	}

	device := req.Msg.GetDevice()
	var requestedClient string
	if onAgentPlane(ctx) && req.Msg.GetExistingAgentId() != "" {
		target, err := uuid.Parse(req.Msg.GetExistingAgentId())
		if err != nil {
			return nil, connectError(connect.CodeInvalidArgument, errors.New("invalid existing node ID"))
		}
		requestedClient = target.String()
	}
	meta := rpc.MetaFromContext(ctx)
	remoteIP := ""
	if meta != nil {
		remoteIP = meta.RemoteIP
	}
	preauthToken := strings.TrimSpace(req.Header().Get("X-Komari-Preauth-Token"))
	preauthAdmin := ""
	if preauthToken != "" {
		adminUUID, ok := enrollment.ValidatePreauth(preauthToken, dbcore.CurrentSecurityEpoch())
		if !ok {
			return nil, connectError(connect.CodeUnauthenticated, errors.New("pre-authorization token is invalid or expired"))
		}
		preauthAdmin = adminUUID
	}
	attempt, err := enrollment.Begin(key.GetValue(), key.GetKeyId(), int32(key.GetAlgorithm()), enrollment.Attempt{
		Hostname:        device.GetHostname(),
		OperatingSystem: device.GetOperatingSystem(),
		Architecture:    device.GetArchitecture(),
		AgentVersion:    device.GetAgentVersion(),
		HostFingerprint: device.GetFingerprint(),
		RequestedScopes: req.Msg.GetRequestedScopes(),
		RequestedClient: requestedClient,
		RemoteIP:        remoteIP,
	})
	if err != nil {
		if errors.Is(err, enrollment.ErrEnrollmentCapacity) {
			return nil, connectError(connect.CodeResourceExhausted, err)
		}
		return nil, connectError(connect.CodeInternal, err)
	}

	pollInterval := enrollment.PollInterval
	if preauthAdmin != "" && requestedClient == "" {
		consumedAdmin, ok := enrollment.ConsumePreauth(preauthToken, dbcore.CurrentSecurityEpoch())
		if !ok {
			return nil, connectError(connect.CodeUnauthenticated, errors.New("pre-authorization token is invalid or expired"))
		}
		preauthAdmin = consumedAdmin
		name := strings.TrimSpace(attempt.Hostname)
		if name == "" {
			name = "agent-" + strings.ReplaceAll(attempt.UserCode, "-", "")
		}
		newUUID, _, createErr := clients.CreateClientWithName(name)
		if createErr != nil {
			enrollment.RefundPreauth(preauthToken)
			return nil, connectError(connect.CodeInternal, createErr)
		}
		if _, approveErr := enrollment.Approve(attempt.UserCode, newUUID, preauthAdmin, true); approveErr != nil {
			clientapi.ForgetAgentPresence(newUUID)
			_ = clients.DeleteClient(newUUID)
			enrollment.RefundPreauth(preauthToken)
			return nil, connectError(connect.CodeFailedPrecondition, approveErr)
		}
		enrollment.RecordPreauthNode(preauthToken, newUUID, name)
		pollInterval = time.Second
		auditlog.Log(remoteIP, preauthAdmin, fmt.Sprintf("agent enrollment auto-approved via preauth token: host=%s agent=%s", attempt.Hostname, newUUID), "warn")
	} else {
		// The attempt is logged before anyone approves it, so an unexpected
		// enrollment request is visible even if it is never granted.
		auditlog.Log(remoteIP, "", fmt.Sprintf("agent enrollment requested: host=%s code=%s",
			attempt.Hostname, attempt.UserCode), "info")
	}

	return connect.NewResponse(&enrollmentv1.BeginEnrollmentResponse{
		DeviceCode:              attempt.DeviceCode,
		UserCode:                attempt.UserCode,
		VerificationUri:         base + verificationPath,
		VerificationUriComplete: base + verificationPath + "?code=" + attempt.UserCode,
		ExpiresAt:               timestamppb.New(attempt.ExpiresAt),
		PollInterval:            durationpb.New(pollInterval),
	}), nil
}

func (s *enrollmentService) PollEnrollment(ctx context.Context, req *connect.Request[enrollmentv1.PollEnrollmentRequest]) (*connect.Response[enrollmentv1.PollEnrollmentResponse], error) {
	if !onAgentPlane(ctx) && !enrollment.AllowsLegacyAgentPlane() {
		return nil, connectError(connect.CodePermissionDenied, errors.New("Agent enrollment requires the dedicated transport"))
	}
	attempt, issued, err := enrollment.PollWithKeyProof(req.Msg.GetDeviceCode(), req.Msg.GetKeyProof(), agentPlaneAlgorithm(ctx))
	if errors.Is(err, enrollment.ErrSlowDown) {
		return connect.NewResponse(&enrollmentv1.PollEnrollmentResponse{
			State:        enrollmentv1.EnrollmentState_ENROLLMENT_STATE_SLOW_DOWN,
			PollInterval: durationpb.New(enrollment.PollInterval * 2),
		}), nil
	}
	if err != nil {
		// A device code that does not resolve is reported as expired rather
		// than not-found, so polling cannot be used to learn which codes exist.
		return connect.NewResponse(&enrollmentv1.PollEnrollmentResponse{
			State:        enrollmentv1.EnrollmentState_ENROLLMENT_STATE_EXPIRED,
			PollInterval: durationpb.New(enrollment.PollInterval),
		}), nil
	}

	if attempt.Reenrolled {
		agentRuntime.SetConnectInstallation(attempt.Client, 0, nil)
		agentRuntime.SetConnectCapabilities(attempt.Client, nil)
	}
	response := &enrollmentv1.PollEnrollmentResponse{
		State:        enrollmentStateToProto(attempt.State),
		PollInterval: durationpb.New(enrollment.PollInterval),
	}
	if issued != nil {
		response.Credentials = &enrollmentv1.AgentCredentials{
			AgentId:               issued.AgentID,
			AccessToken:           issued.AccessToken,
			AccessTokenExpiresAt:  timestamppb.New(issued.AccessTokenExpiresAt),
			RefreshToken:          issued.RefreshToken,
			RefreshTokenExpiresAt: timestamppb.New(issued.RefreshTokenExpiresAt),
			Scopes:                issued.Scopes,
		}
		if issued.PreviousTokenExpires != nil {
			response.Credentials.PreviousTokenExpiresAt = timestamppb.New(*issued.PreviousTokenExpires)
		}
		auditlog.Log(attempt.RemoteIP, attempt.ApprovedBy,
			fmt.Sprintf("agent enrollment completed: client=%s host=%s", issued.AgentID, attempt.Hostname), "warn")
	}
	if attempt.State == enrollment.StateDenied {
		response.Error = &commonv1.ErrorDetail{Code: "ENROLLMENT_DENIED", Message: "the request was denied in the panel"}
	}
	return connect.NewResponse(response), nil
}

func (s *enrollmentService) RefreshCredentials(ctx context.Context, req *connect.Request[enrollmentv1.RefreshCredentialsRequest]) (*connect.Response[enrollmentv1.RefreshCredentialsResponse], error) {
	if !onAgentPlane(ctx) && !enrollment.AllowsLegacyAgentPlane() {
		return nil, refreshCredentialRejected(errors.New("refresh requires the dedicated Agent transport"))
	}
	refreshToken := req.Msg.GetRefreshToken()
	protocol := 1
	requestID := "legacy:" + refreshToken
	var expected *uint64
	var record models.AgentCredential
	var lookupErr error
	version, versionErr := refreshProtocolVersion(req.Msg.GetProof())
	if versionErr != nil {
		return nil, connectError(connect.CodeUnauthenticated, errors.New("unsupported refresh proof protocol"))
	}
	if version == 2 {
		protocol = 2
		record, lookupErr = enrollment.LookupRefresh(ctx, refreshToken)
	} else {
		record, lookupErr = enrollment.ValidateRefreshToken(refreshToken)
	}
	if lookupErr != nil {
		if errors.Is(lookupErr, enrollment.ErrCredentialRejected) || errors.Is(lookupErr, gorm.ErrRecordNotFound) {
			return nil, refreshCredentialRejected(errors.New("refresh credential rejected"))
		}
		return nil, connectError(connect.CodeUnavailable, errors.New("credential lookup unavailable"))
	}
	if (record.KeyAlgorithm == int32(signatures.MLDSA65)) != onAgentPlane(ctx) ||
		(onAgentPlane(ctx) && protocol != 2) {
		return nil, refreshCredentialRejected(errors.New("refresh credential rejected by Agent transport policy"))
	}
	// Resolve the active signing key before verifying the proof or opening the
	// rotation DB transaction so unavailable signing keys never consume replay
	// cache slots or contend on SQLite's single-conn pool.
	signingKey, signKeyErr := enrollment.ActiveSigningKeyFor(agentPlaneAlgorithm(ctx))
	if signKeyErr != nil {
		return nil, connectError(connect.CodeUnavailable, enrollment.ErrRefreshSigningUnavailable)
	}
	var err error
	if protocol == 2 {
		requestID, expected, err = verifyRefreshV2(req.Msg.Proof, record, refreshToken)
	} else {
		err = verifyRefreshProof(req.Msg.GetProof(), record.AgentPublicKey, record.Client, refreshToken)
	}
	if err != nil {
		if errors.Is(err, errReplayCacheCapacityExceeded) {
			return nil, connectError(connect.CodeResourceExhausted, errors.New("refresh replay protection capacity temporarily exceeded"))
		}
		return nil, connectError(connect.CodeUnauthenticated, errors.New("invalid refresh proof"))
	}
	buildSignedResponse := func(issued enrollment.Issued) (*enrollmentv1.RefreshCredentialsResponse, error) {
		creds := &enrollmentv1.AgentCredentials{
			AgentId:               issued.AgentID,
			AccessToken:           issued.AccessToken,
			AccessTokenExpiresAt:  timestamppb.New(issued.AccessTokenExpiresAt),
			RefreshToken:          issued.RefreshToken,
			RefreshTokenExpiresAt: timestamppb.New(issued.RefreshTokenExpiresAt),
			Scopes:                issued.Scopes,
		}
		// V2 signs the complete deterministic credential message and binds it to
		// the request ID and generation. Legacy Agents retain their existing payload.
		response := &enrollmentv1.RefreshCredentialsResponse{Credentials: creds}
		payload := []byte(issued.AgentID + "\n" + issued.AccessToken)
		if protocol == 2 {
			body, err := proto.MarshalOptions{Deterministic: true}.Marshal(creds)
			if err != nil {
				return nil, errors.New("credential response encoding failed")
			}
			digest := sha256.Sum256(body)
			payload, err = json.Marshal(refreshV2Response{Protocol: 2, AgentID: issued.AgentID, RequestID: issued.RequestID, Generation: issued.Generation, CredentialsSHA256: hex.EncodeToString(digest[:])})
			if err != nil {
				return nil, err
			}
		}
		proof, err := signingKey.Envelope(payload)
		response.Proof = proof
		return response, err
	}

	issued, sealedResponseBytes, err := enrollment.RotateVerifiedWithSeal(ctx, record, refreshToken, requestID, expected, protocol, func(candidate enrollment.Issued) ([]byte, error) {
		resp, err := buildSignedResponse(candidate)
		if err != nil {
			return nil, err
		}
		return proto.MarshalOptions{Deterministic: true}.Marshal(resp)
	})
	if err != nil {
		if errors.Is(err, enrollment.ErrRefreshConflict) {
			return nil, connectError(connect.CodeAborted, err)
		}
		if errors.Is(err, enrollment.ErrRefreshRecoveryRequired) {
			rpcErr := connect.NewError(connect.CodeFailedPrecondition, err)
			if detail, detailErr := connect.NewErrorDetail(&commonv1.ErrorDetail{Code: "REFRESH_RECOVERY_REQUIRED"}); detailErr == nil {
				rpcErr.AddDetail(detail)
			}
			return nil, rpcErr
		}
		if errors.Is(err, enrollment.ErrRefreshSigningUnavailable) {
			return nil, connectError(connect.CodeUnavailable, enrollment.ErrRefreshSigningUnavailable)
		}
		if errors.Is(err, enrollment.ErrRefreshReuse) {
			auditlog.Log("", "", "agent credential chain revoked after authenticated refresh reuse: client="+record.Client, "warn")
		}
		if errors.Is(err, enrollment.ErrCredentialRejected) || errors.Is(err, enrollment.ErrRefreshReuse) {
			return nil, refreshCredentialRejected(err)
		}
		return nil, connectError(connect.CodeInternal, errors.New("credential rotation failed"))
	}

	if len(sealedResponseBytes) > 0 {
		var response enrollmentv1.RefreshCredentialsResponse
		if err := proto.Unmarshal(sealedResponseBytes, &response); err != nil {
			return nil, connectError(connect.CodeInternal, errors.New("stored credential response invalid"))
		}
		return connect.NewResponse(&response), nil
	}

	response, err := buildSignedResponse(issued)
	if err != nil {
		return nil, connectError(connect.CodeInternal, err)
	}
	return connect.NewResponse(response), nil
}

func (s *enrollmentService) RevokeCredentials(ctx context.Context, req *connect.Request[enrollmentv1.RevokeCredentialsRequest]) (*connect.Response[enrollmentv1.RevokeCredentialsResponse], error) {
	meta := rpc.MetaFromContext(ctx)
	if strings.TrimSpace(req.Msg.GetAgentId()) == "" {
		return nil, connectError(connect.CodeInvalidArgument, errors.New("an agent ID is required"))
	}
	if err := verifyConnectCredential(ctx, req.Msg.GetTwoFactor(), "enrollment:revoke", req.Msg.GetAgentId()); err != nil {
		return nil, err
	}
	if err := enrollment.Revoke(req.Msg.GetAgentId(), req.Msg.GetReason()); err != nil {
		return nil, connectError(connect.CodeInternal, err)
	}
	auditlog.Log(meta.RemoteIP, meta.Principal.UserUUID,
		fmt.Sprintf("agent credentials revoked: client=%s reason=%s", req.Msg.GetAgentId(), req.Msg.GetReason()), "warn")
	return connect.NewResponse(&enrollmentv1.RevokeCredentialsResponse{Accepted: true}), nil
}

func (s *enrollmentService) GetTrustBundle(ctx context.Context, req *connect.Request[enrollmentv1.GetTrustBundleRequest]) (*connect.Response[enrollmentv1.GetTrustBundleResponse], error) {
	challenge := req.Msg.GetChallenge()
	algorithm := agentPlaneAlgorithm(ctx)
	publishLegacy := false
	bindOrigin := ""
	if enrollment.ControlSigningAlgorithm() == signatures.MLDSA65 && !onAgentPlane(ctx) {
		meta := rpc.MetaFromContext(ctx)
		if len(challenge) == 0 && meta != nil && meta.Principal != nil && meta.Principal.Type == rpc.PrincipalUser &&
			meta.Principal.HasRole(rpc.RoleAdmin) && meta.SessionToken != "" {
			algorithm = signatures.MLDSA65
			publishLegacy = enrollment.AllowsLegacyAgentPlane()
			if _, err := verifyBindTicket(req.Header(), meta); err == nil {
				if peer := requestmeta.UntrustedHTTPSProxy(ctx); peer != "" && agentsetup.DedicatedAddress() == "" {
					return nil, connectError(connect.CodeFailedPrecondition, fmt.Errorf(
						"HTTPS termination at %s is not trusted. Add that proxy in Settings → Network access and restart Komari", peer))
				}
				origin, originErr := requestmeta.OriginFromContext(ctx)
				origins := req.Header().Values("Origin")
				if len(origins) == 1 && (req.Header().Get("Sec-Fetch-Site") == "" || req.Header().Get("Sec-Fetch-Site") == "same-origin") {
					claimed, err := agentsetup.NormalizeHTTPSOrigin(origins[0])
					if err == nil && agentsetup.DedicatedAddress() == "" && (originErr != nil || !strings.HasPrefix(origin, "https://")) {
						return nil, connectError(connect.CodeFailedPrecondition, errors.New("Komari could not verify the browser's HTTPS origin. Check the reverse proxy and its forwarded HTTPS settings"))
					}
					if err == nil && originErr == nil && claimed == origin {
						if err := agentsetup.RecordBindOrigin(origin); err != nil {
							return nil, connectError(connect.CodeInternal, err)
						}
						if agentsetup.DedicatedAddress() == "" {
							bindOrigin = agentsetup.HTTPSOrigin()
						}
					}
				}
			}
		} else if !enrollment.AllowsLegacyAgentPlane() {
			return nil, connectError(connect.CodePermissionDenied, errors.New("an administrator session is required for public signing keys"))
		}
	}
	if len(challenge) != 0 && (len(challenge) != 32 || len(req.Msg.GetAgentId()) > 128 || strings.TrimSpace(req.Msg.GetAgentId()) == "") {
		return nil, connectError(connect.CodeInvalidArgument, errors.New("signed bundle requires a 32-byte challenge and agent ID"))
	}
	active, keys, err := enrollment.TrustSigningState(algorithm)
	if err != nil {
		return nil, connectError(connect.CodeInternal, err)
	}
	defer clear(active.PrivateKey)
	accepted := []securityv1.SignatureAlgorithm{algorithm}
	if publishLegacy {
		legacyActive, legacy, err := enrollment.TrustSigningState(signatures.Ed25519)
		if err != nil {
			return nil, connectError(connect.CodeInternal, err)
		}
		clear(legacyActive.PrivateKey)
		keys = append(keys, legacy...)
		accepted = append(accepted, signatures.Ed25519)
	}
	published := make([]*securityv1.PublicKey, 0, len(keys))
	for _, key := range keys {
		raw, decodeErr := base64.StdEncoding.DecodeString(key.PublicKey)
		if decodeErr != nil {
			continue
		}
		entry := &securityv1.PublicKey{
			Algorithm: securityv1.SignatureAlgorithm(key.Algorithm),
			Value:     raw,
			KeyId:     key.KeyID,
			NotBefore: timestamppb.New(key.NotBefore),
		}
		if key.NotAfter != nil {
			entry.NotAfter = timestamppb.New(*key.NotAfter)
		}
		published = append(published, entry)
	}
	response := &enrollmentv1.GetTrustBundleResponse{
		SigningKeys: published,
		Policy: &securityv1.VerificationPolicy{
			AcceptedAlgorithms: accepted,
			// One verifying signature is sufficient today. Requiring all would
			// break the moment a second algorithm is introduced, which is
			// exactly when dual-signing needs to work.
			RequireAll:        false,
			MinimumSignatures: 1,
		},
		RefreshAfter: durationpb.New(15 * time.Minute),
	}
	if len(challenge) != 0 {
		bundle := &enrollmentv1.TrustBundle{
			Revision: active.Revision, Challenge: challenge, SigningKeys: published,
			Policy: response.Policy, RefreshAfter: response.RefreshAfter,
		}
		for index := len(keys) - 1; index >= 0; index-- {
			if keys[index].TrustRevision > active.Revision || len(keys[index].RotationProof) == 0 {
				continue
			}
			proof := &securityv1.SignedEnvelope{}
			if err := proto.Unmarshal(keys[index].RotationProof, proof); err != nil {
				return nil, connectError(connect.CodeInternal, err)
			}
			bundle.Rotations = append(bundle.Rotations, proof)
		}
		response.Envelope, err = signControlWithKey(active, req.Msg.GetAgentId(), base64.RawURLEncoding.EncodeToString(challenge), time.Now().Add(time.Minute), bundle)
		if err != nil {
			return nil, connectError(connect.CodeInternal, err)
		}
	}
	result := connect.NewResponse(response)
	result.Header().Set("Cache-Control", "no-store")
	if bindOrigin != "" {
		result.Header().Set("X-Komari-Agent-Origin", bindOrigin)
	}
	return result, nil
}

// verifyRefreshProof checks the signature and bound payload an Agent makes over its refresh.
func verifyRefreshProof(envelope *securityv1.SignedEnvelope, storedKey, clientUUID, expectedRefreshToken string) error {
	if envelope == nil || len(envelope.GetSignatures()) == 0 {
		return errors.New("a signed refresh proof is required")
	}
	raw, err := base64.StdEncoding.DecodeString(storedKey)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return errors.New("the stored agent key cannot verify this proof")
	}
	payload := envelope.GetPayload()
	if len(payload) == 0 {
		return errors.New("the refresh proof has no payload")
	}

	var matchedSig []byte
	for _, signature := range envelope.GetSignatures() {
		if signature.GetAlgorithm() != securityv1.SignatureAlgorithm_SIGNATURE_ALGORITHM_ED25519 {
			continue
		}
		if ed25519.Verify(ed25519.PublicKey(raw), payload, signature.GetValue()) {
			matchedSig = signature.GetValue()
			break
		}
	}
	if len(matchedSig) == 0 {
		return errors.New("the refresh proof signature is not valid")
	}

	// Only accept the canonical komari-refresh-v1 4-line format.
	// lines[0]: "komari-refresh-v1"
	// lines[1]: AgentID
	// lines[2]: RefreshToken
	// lines[3]: RFC3339 Timestamp
	lines := strings.Split(string(payload), "\n")
	if len(lines) != 4 || lines[0] != "komari-refresh-v1" {
		return errors.New("unsupported or malformed refresh proof payload")
	}
	agentID := lines[1]
	token := lines[2]
	tsStr := lines[3]

	if agentID != clientUUID {
		return errors.New("the refresh proof agent ID does not match this agent")
	}
	if token != expectedRefreshToken {
		return errors.New("the refresh proof token does not match the presented refresh token")
	}
	t, err := time.Parse(time.RFC3339, tsStr)
	if err != nil {
		return errors.New("invalid timestamp in refresh proof")
	}
	if math.Abs(time.Since(t).Seconds()) > 120 {
		return errors.New("the refresh proof timestamp drift exceeds allowed window (120s)")
	}
	// Consume signature replay entry only after full validation succeeds, and
	// retain it at least until the signed timestamp window expires.
	sigDigest := sha256.Sum256(matchedSig)
	sigHash := hex.EncodeToString(sigDigest[:])
	replayTTL := time.Until(t.Add(125 * time.Second))
	if replayTTL < 5*time.Second {
		replayTTL = 5 * time.Second
	}
	switch refreshReplayCache.checkAndRecord(clientUUID, "refresh-sig:"+sigHash, replayTTL) {
	case replayDuplicate:
		return errors.New("the refresh proof signature was already used (replay rejected)")
	case replayCapacityExceeded:
		return errReplayCacheCapacityExceeded
	}
	return nil
}

func enrollmentStateToProto(state int32) enrollmentv1.EnrollmentState {
	switch state {
	case enrollment.StatePending:
		return enrollmentv1.EnrollmentState_ENROLLMENT_STATE_PENDING
	case enrollment.StateApproved:
		return enrollmentv1.EnrollmentState_ENROLLMENT_STATE_APPROVED
	case enrollment.StateDenied:
		return enrollmentv1.EnrollmentState_ENROLLMENT_STATE_DENIED
	case enrollment.StateExpired:
		return enrollmentv1.EnrollmentState_ENROLLMENT_STATE_EXPIRED
	default:
		return enrollmentv1.EnrollmentState_ENROLLMENT_STATE_UNSPECIFIED
	}
}
