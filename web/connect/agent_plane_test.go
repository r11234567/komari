package connectapi

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/komari-monitor/komari/database/clients"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/enrollment"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/database/privilegeddelivery"
	"github.com/komari-monitor/komari/internal/testagenttls"
	"github.com/komari-monitor/komari/pkg/requestmeta"
	"github.com/komari-monitor/komari/pkg/rpc"
	"github.com/komari-monitor/komari/web/api"
	"github.com/komari-monitor/komari/web/filemanager"
	"github.com/komari-monitor/komari/web/workspace"
	"github.com/r11234567/komari-proto/agenttransport"
	"github.com/r11234567/komari-proto/diagnostics"
	configv1 "github.com/r11234567/komari-proto/gen/go/komari/config/v1"
	configconnect "github.com/r11234567/komari-proto/gen/go/komari/config/v1/configv1connect"
	enrollmentv1 "github.com/r11234567/komari-proto/gen/go/komari/enrollment/v1"
	enrollmentconnect "github.com/r11234567/komari-proto/gen/go/komari/enrollment/v1/enrollmentv1connect"
	filev1 "github.com/r11234567/komari-proto/gen/go/komari/file/v1"
	fileconnect "github.com/r11234567/komari-proto/gen/go/komari/file/v1/filev1connect"
	hostv1 "github.com/r11234567/komari-proto/gen/go/komari/host/v1"
	hostconnect "github.com/r11234567/komari-proto/gen/go/komari/host/v1/hostv1connect"
	metricsv1 "github.com/r11234567/komari-proto/gen/go/komari/metrics/v1"
	metricsconnect "github.com/r11234567/komari-proto/gen/go/komari/metrics/v1/metricsv1connect"
	reportv1 "github.com/r11234567/komari-proto/gen/go/komari/report/v1"
	reportconnect "github.com/r11234567/komari-proto/gen/go/komari/report/v1/reportv1connect"
	securityv1 "github.com/r11234567/komari-proto/gen/go/komari/security/v1"
	"github.com/r11234567/komari-proto/signatures"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/timestamppb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func TestPostQuantumEnrollmentTransportBoundary(t *testing.T) {
	testPostQuantumEnrollmentTransportBoundary(t, false)
}

func TestSameOriginPostQuantumEnrollmentTransportBoundary(t *testing.T) {
	testPostQuantumEnrollmentTransportBoundary(t, true)
}

func TestSameOriginFingerprintBehindReverseProxy(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	server, _ := newPQBoundaryServer(t, handler, true)
	key, err := enrollment.ActiveSigningKeyFor(signatures.MLDSA65)
	require.NoError(t, err)
	clear(key.PrivateKey)
	fingerprint := sha256.Sum256(key.PublicKey)
	pin, err := agenttransport.FetchPanelKey(t.Context(), server.Client(), server.URL, hex.EncodeToString(fingerprint[:]), nil)
	require.NoError(t, err)
	client, err := agenttransport.NewSameOriginClientWithKey(server.Client(), server.URL, pin, nil)
	require.NoError(t, err)
	reply, err := client.Get(server.URL + "/ping")
	require.NoError(t, err)
	defer reply.Body.Close()
	_, err = io.Copy(io.Discard, reply.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusNoContent, reply.StatusCode)
	fingerprint[0] ^= 1
	_, err = agenttransport.FetchPanelKey(t.Context(), server.Client(), server.URL, hex.EncodeToString(fingerprint[:]), nil)
	require.Error(t, err)
}
func TestSameOriginTransportSigningKeyRotationGrace(t *testing.T) {
	t.Setenv("KOMARI_AGENT_PQ_SAME_ORIGIN", "1")
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	old, err := enrollment.ActiveSigningKeyFor(signatures.MLDSA65)
	require.NoError(t, err)
	clear(old.PrivateKey)
	current, err := enrollment.RotateSigningKey(time.Minute)
	require.NoError(t, err)
	clear(current.PrivateKey)
	t.Cleanup(func() {
		db := dbcore.GetDBInstance()
		require.NoError(t, db.Where("key_id = ?", current.KeyID).Delete(&models.ControlPlanePrivateKey{}).Error)
		require.NoError(t, db.Where("key_id = ?", current.KeyID).Delete(&models.ControlPlaneKey{}).Error)
		require.NoError(t, db.Model(&models.ControlPlaneKey{}).Where("key_id = ?", old.KeyID).Update("not_after", nil).Error)
	})
	server, _ := newPQBoundaryServer(t, handler, true)
	oldPin := filepath.Join(t.TempDir(), "old-panel.pub")
	require.NoError(t, os.WriteFile(oldPin, []byte(base64.StdEncoding.EncodeToString(old.PublicKey)), 0600))
	oldClient, err := agenttransport.NewSameOriginClient(server.Client(), server.URL, oldPin, nil)
	require.NoError(t, err)
	response, err := oldClient.Get(server.URL + "/ping")
	require.NoError(t, err)
	_, err = io.Copy(io.Discard, response.Body)
	require.NoError(t, err)
	require.NoError(t, response.Body.Close())
	require.Equal(t, http.StatusNoContent, response.StatusCode)

	require.NoError(t, dbcore.GetDBInstance().Model(&models.ControlPlaneKey{}).Where("key_id = ?", old.KeyID).Update("not_after", time.Now().UTC().Add(-time.Minute)).Error)
	replacement, _ := newPQBoundaryServer(t, handler, true)
	oldClient, err = agenttransport.NewSameOriginClient(replacement.Client(), replacement.URL, oldPin, nil)
	require.NoError(t, err)
	_, err = oldClient.Get(replacement.URL + "/ping")
	require.ErrorIs(t, err, agenttransport.ErrAuthentication)
}

func TestSameOriginAgentPlaneRespectsTrustedProxyOverride(t *testing.T) {
	t.Setenv("KOMARI_TRUSTED_PROXIES", "")
	origOverride := requestmeta.TrustedProxyOverride
	t.Cleanup(func() { requestmeta.TrustedProxyOverride = origOverride })
	requestmeta.TrustedProxyOverride = "10.20.30.40"

	plain := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	plane, err := SameOriginAgentPlane(t.Context(), plain, "https://panel.example")
	require.NoError(t, err)

	// Trusted proxy peer with X-Forwarded-Proto: https resolves origin and proceeds past origin gate.
	req := httptest.NewRequest(http.MethodGet, "http://panel.example"+agenttransport.PanelKeyPath+"?sha256=invalid", nil)
	req.Host = "panel.example"
	req.RemoteAddr = "10.20.30.40:5555"
	req.Header.Set("X-Forwarded-Proto", "https")
	rec := httptest.NewRecorder()
	plane.ServeHTTP(rec, req)
	require.Equal(t, http.StatusNotFound, rec.Code) // Reached digest check, not rejected earlier as proxy error

	// Also confirm direct discovery returns 404 for unknown digest (no panic) and untrusted proxy stays blocked.
	untrusted := httptest.NewRequest(http.MethodGet, "http://panel.example"+agenttransport.HandshakePath, nil)
	untrusted.Host = "panel.example"
	untrusted.RemoteAddr = "203.0.113.99:5555"
	untrusted.Header.Set("X-Forwarded-Proto", "https")
	untrustedRec := httptest.NewRecorder()
	plane.ServeHTTP(untrustedRec, untrusted)
	require.Equal(t, http.StatusNotFound, untrustedRec.Code)
}

func testPostQuantumEnrollmentTransportBoundary(t *testing.T, sameOrigin bool) {
	t.Setenv("KOMARI_PANEL_ORIGIN", "https://panel.example")
	node, _, err := clients.CreateClientWithName("preserve this node")
	require.NoError(t, err)
	otherNode, _, err := clients.CreateClientWithName("do not overwrite this node")
	require.NoError(t, err)
	oldKey, oldPrivate, err := signatures.Generate(signatures.Ed25519)
	require.NoError(t, err)
	legacy, err := enrollment.Begin(oldKey, "fixture-legacy-key", int32(signatures.Ed25519), enrollment.Attempt{})
	require.NoError(t, err)
	_, err = enrollment.Approve(legacy.UserCode, node, "test-admin", false)
	require.NoError(t, err)
	_, legacyIdentity, err := enrollment.Poll(legacy.DeviceCode)
	require.NoError(t, err)
	require.NotNil(t, legacyIdentity)

	if sameOrigin {
		t.Setenv("KOMARI_AGENT_PQ_SAME_ORIGIN", "1")
	} else {
		t.Setenv("KOMARI_AGENT_PQ_LISTEN", "127.0.0.1:0")
	}

	router := gin.New()
	router.Use(api.APIAuthenticationMiddleware(), api.IdentityMiddleware(), RequireAgentPlane)
	Register(router)
	router.GET("/api/clients/report", func(c *gin.Context) { t.Error("legacy route received an Agent"); c.Status(http.StatusOK) })
	router.POST(api.AgentTransferRoute, GuardAgentTransfer, func(c *gin.Context) {
		body, err := io.ReadAll(c.Request.Body)
		if err != nil {
			c.Status(http.StatusBadRequest)
			return
		}
		c.Data(http.StatusOK, "application/octet-stream", body)
	})
	server, client := newPQBoundaryServer(t, router, sameOrigin)
	require.NoError(t, err)
	regular := httptest.NewServer(WithoutAgentPlane(router))
	defer regular.Close()
	service := enrollmentconnect.NewEnrollmentServiceClient(client, server.URL)
	regularService := enrollmentconnect.NewEnrollmentServiceClient(regular.Client(), regular.URL)
	ctx := t.Context()

	classic := connect.NewRequest(&enrollmentv1.BeginEnrollmentRequest{
		AgentPublicKey: &securityv1.PublicKey{Algorithm: signatures.Ed25519, Value: oldKey},
	})
	_, err = service.BeginEnrollment(ctx, classic)
	require.Equal(t, connect.CodeInvalidArgument, connect.CodeOf(err))
	_, err = regularService.BeginEnrollment(ctx, classic)
	require.Error(t, err)

	public, private, err := signatures.Generate(signatures.MLDSA65)
	require.NoError(t, err)
	begun, err := service.BeginEnrollment(ctx, connect.NewRequest(&enrollmentv1.BeginEnrollmentRequest{
		ExistingAgentId: &node,
		AgentPublicKey:  &securityv1.PublicKey{Algorithm: signatures.MLDSA65, Value: public, KeyId: "fixture-pq-key"},
	}))
	require.NoError(t, err)
	require.Contains(t, begun.Msg.GetVerificationUriComplete(), "https://panel.example/bind?")
	pending, err := enrollment.GetByUserCode(begun.Msg.GetUserCode())
	require.NoError(t, err)
	candidates, err := enrollment.Candidates(pending)
	require.NoError(t, err)
	require.Len(t, candidates, 1)
	view := pendingEnrollmentToProto(pending)
	require.Equal(t, node, view.GetRequestedAgentId())
	require.Equal(t, signatures.MLDSA65, view.GetAgentKeyAlgorithm())
	_, err = enrollment.Approve(begun.Msg.GetUserCode(), otherNode, "test-admin", false)
	require.ErrorContains(t, err, "originally enrolled")
	_, err = enrollment.Approve(begun.Msg.GetUserCode(), node, "test-admin", false)
	require.NoError(t, err)
	poll := func(signature []byte) *enrollmentv1.PollEnrollmentResponse {
		t.Helper()
		result, err := service.PollEnrollment(ctx, connect.NewRequest(&enrollmentv1.PollEnrollmentRequest{
			DeviceCode: begun.Msg.GetDeviceCode(), KeyProof: signature,
		}))
		require.NoError(t, err)
		return result.Msg
	}
	require.Nil(t, poll(nil).GetCredentials())
	proof, err := signatures.Sign(signatures.MLDSA65, private, signatures.EnrollmentPollMessage(begun.Msg.GetDeviceCode()))
	require.NoError(t, err)
	t.Setenv("KOMARI_AGENT_PQ_ALLOW_LEGACY", "1")
	transition := httptest.NewServer(WithoutAgentPlane(router))
	t.Cleanup(transition.Close)
	classicService := enrollmentconnect.NewEnrollmentServiceClient(transition.Client(), transition.URL)
	classicTrust, err := classicService.GetTrustBundle(ctx, connect.NewRequest(&enrollmentv1.GetTrustBundleRequest{}))
	require.NoError(t, err)
	require.Equal(t, signatures.Ed25519, classicTrust.Msg.SigningKeys[0].GetAlgorithm())
	classicSigner, err := enrollment.ActiveSigningKeyForAgent(node)
	require.NoError(t, err)
	require.EqualValues(t, signatures.Ed25519, classicSigner.Algorithm)
	legacyReport := &reportv1.SubmitReportRequest{Report: &reportv1.AgentReport{
		AgentId: node, System: &reportv1.SystemInfo{Hostname: "legacy-fixture", Os: "linux"},
	}}
	legacyPayload, err := protojson.Marshal(legacyReport)
	require.NoError(t, err)
	legacyTarget := transition.URL + reportconnect.AgentReportServiceSubmitReportProcedure
	legacyRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, legacyTarget, bytes.NewReader(legacyPayload))
	require.NoError(t, err)
	legacyRequest.Header.Set("Content-Type", "application/json")
	legacyRequest.Header.Set("Connect-Protocol-Version", "1")
	legacyRequest.Header.Set("Authorization", "DPoP "+legacyIdentity.AccessToken)
	legacyRequest.Header.Set("DPoP", testAgentJWT(t, signatures.Ed25519, node, legacyIdentity.AccessToken, legacyTarget, oldKey, oldPrivate, legacyPayload))
	legacyResponse, err := transition.Client().Do(legacyRequest)
	require.NoError(t, err)
	legacyBody, err := io.ReadAll(legacyResponse.Body)
	legacyResponse.Body.Close()
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, legacyResponse.StatusCode, "%s", legacyBody)
	cross, err := classicService.PollEnrollment(ctx, connect.NewRequest(&enrollmentv1.PollEnrollmentRequest{
		DeviceCode: begun.Msg.GetDeviceCode(), KeyProof: proof,
	}))
	require.NoError(t, err)
	require.Nil(t, cross.Msg.GetCredentials(), "only dedicated transport can return reissued credentials")
	identity := poll(proof).GetCredentials()
	require.NotNil(t, identity)
	require.Equal(t, node, identity.GetAgentId())
	pqSigner, err := enrollment.ActiveSigningKeyForAgent(node)
	require.NoError(t, err)
	require.EqualValues(t, signatures.MLDSA65, pqSigner.Algorithm)
	require.Nil(t, poll(nil).GetCredentials(), "retry cache must require possession too")
	require.Equal(t, identity.GetAccessToken(), poll(proof).GetCredentials().GetAccessToken())
	_, _, err = enrollment.LookupAccessToken(legacyIdentity.AccessToken)
	require.Error(t, err, "re-enrollment must invalidate the previous access token")
	downgrade, err := enrollment.Begin(oldKey, "fixture-legacy-retry", int32(signatures.Ed25519), enrollment.Attempt{})
	require.NoError(t, err)
	_, err = enrollment.Approve(downgrade.UserCode, node, "test-admin", false)
	require.NoError(t, err)
	_, _, err = enrollment.Poll(downgrade.DeviceCode)
	require.ErrorContains(t, err, "cannot downgrade")

	trust, err := service.GetTrustBundle(ctx, connect.NewRequest(&enrollmentv1.GetTrustBundleRequest{
		Challenge: bytes.Repeat([]byte{3}, 32), AgentId: node,
	}))
	require.NoError(t, err)
	require.Len(t, trust.Msg.SigningKeys, 1)
	controlKey := trust.Msg.SigningKeys[0]
	require.Equal(t, signatures.MLDSA65, controlKey.GetAlgorithm())
	signed := trust.Msg.GetEnvelope()
	require.True(t, signatures.Verify(signatures.MLDSA65, controlKey.GetValue(), signed.GetPayload(), signed.GetSignatures()[0].GetValue()))

	report := &reportv1.SubmitReportRequest{Report: &reportv1.AgentReport{
		AgentId: node, System: &reportv1.SystemInfo{Hostname: "pq-fixture", Os: "linux"},
	}}
	payload, err := protojson.Marshal(report)
	require.NoError(t, err)
	request := func(base, path, contentType string, payload []byte, jwt string) *http.Response {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(payload))
		require.NoError(t, err)
		req.Header.Set("Content-Type", contentType)
		req.Header.Set("Connect-Protocol-Version", "1")
		req.Header.Set("X-Forwarded-Proto", "http")
		req.Header.Set("X-Forwarded-Host", "untrusted.example")
		req.Header.Set("Authorization", "DPoP "+identity.GetAccessToken())
		req.Header.Set("DPoP", jwt)
		transport := client
		if base == regular.URL {
			transport = regular.Client()
		}
		reply, err := transport.Do(req)
		require.NoError(t, err)
		t.Cleanup(func() { reply.Body.Close() })
		return reply
	}
	reportPath := reportconnect.AgentReportServiceSubmitReportProcedure
	reportJWT := pqTestJWT(t, node, identity.GetAccessToken(), server.URL+reportPath, public, private, payload)
	res := request(server.URL, reportPath, "application/json", payload, reportJWT)
	errorBody, err := io.ReadAll(res.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, res.StatusCode, "%s", errorBody)
	require.Equal(t, tls.X25519MLKEM768, res.TLS.CurveID)
	require.Equal(t, 2, res.ProtoMajor)
	require.Equal(t, http.StatusUnauthorized, request(server.URL, reportPath, "application/json", payload, reportJWT).StatusCode, "DPoP replay")
	require.Equal(t, http.StatusNotFound, request(regular.URL, reportPath, "application/json", payload, reportJWT).StatusCode)
	if sameOrigin {
		response, err := client.Post(server.URL+"/api/login", "application/json", strings.NewReader("{}"))
		require.ErrorIs(t, err, agenttransport.ErrAuthentication)
		require.Nil(t, response)
	} else {
		require.Equal(t, http.StatusNotFound, request(server.URL, "/api/login", "application/json", []byte("{}"), reportJWT).StatusCode)
	}

	transferPath := "/api/clients/transfer/fixture"
	data := bytes.Repeat([]byte("test data"), 10000)
	transferJWT := pqTestJWT(t, node, identity.GetAccessToken(), server.URL+transferPath, public, private, data)
	transfer := request(server.URL, transferPath, "application/octet-stream", data, transferJWT)
	received, err := io.ReadAll(transfer.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, transfer.StatusCode, "%s", received)
	require.Equal(t, data, received)
	require.Equal(t, http.StatusNotFound, request(regular.URL, transferPath, "application/octet-stream", data, transferJWT).StatusCode)
	downgradePath := transition.URL + reportPath
	downgradeRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, downgradePath, bytes.NewReader(payload))
	require.NoError(t, err)
	downgradeRequest.Header.Set("Authorization", "DPoP "+identity.GetAccessToken())
	downgradeRequest.Header.Set("DPoP", pqTestJWT(t, node, identity.GetAccessToken(), downgradePath, public, private, payload))
	downgradeResponse, err := transition.Client().Do(downgradeRequest)
	require.NoError(t, err)
	require.Equal(t, http.StatusNotFound, downgradeResponse.StatusCode)
	downgradeResponse.Body.Close()

	streamCtx, stop := context.WithTimeout(ctx, 8*time.Second)
	defer stop()
	authenticatedClient := *client
	authenticatedClient.Transport = pqTestRoundTripper(func(req *http.Request) (*http.Response, error) {
		var body []byte
		if !isClientStreamingProcedure(req.URL.Path) && req.Body != nil {
			var err error
			body, err = io.ReadAll(req.Body)
			req.Body.Close()
			if err != nil {
				return nil, err
			}
			req.Body = io.NopCloser(bytes.NewReader(body))
		}
		req.Header.Set("Authorization", "DPoP "+identity.GetAccessToken())
		req.Header.Set("DPoP", pqTestJWT(t, node, identity.GetAccessToken(), req.URL.String(), public, private, body))
		return client.Transport.RoundTrip(req)
	})
	metricService := metricsconnect.NewMetricsServiceClient(&authenticatedClient, server.URL, connect.WithGRPC())
	for sequence := uint64(1); sequence <= 2; sequence++ {
		stream := metricService.StreamMetrics(streamCtx)
		require.NoError(t, stream.Send(&metricsv1.StreamMetricsRequest{Batch: &metricsv1.SubmitMetricsRequest{
			AgentId: node, Sequence: sequence, Points: completeMetricPoints(),
		}}))
		acknowledged, err := stream.Receive()
		require.NoError(t, err)
		require.Equal(t, sequence, acknowledged.GetAcceptedSequence())
		require.NoError(t, stream.CloseRequest())
		_, err = stream.Receive()
		require.ErrorIs(t, err, io.EOF)
		require.NoError(t, stream.CloseResponse())
	}

	refreshProof, err := json.Marshal(refreshV2Request{
		Protocol: 2, AgentID: node, RefreshToken: identity.GetRefreshToken(),
		RequestID: uuid.NewString(), Timestamp: time.Now().UTC().Format(time.RFC3339Nano), Nonce: uuid.NewString(),
	})
	require.NoError(t, err)
	refreshSign, err := signatures.Sign(signatures.MLDSA65, private, refreshProof)
	require.NoError(t, err)
	refreshRequest := connect.NewRequest(&enrollmentv1.RefreshCredentialsRequest{
		RefreshToken: identity.GetRefreshToken(),
		Proof: &securityv1.SignedEnvelope{Payload: refreshProof, Signatures: []*securityv1.Signature{
			{Algorithm: signatures.MLDSA65, Value: refreshSign, KeyId: "fixture-pq-key"},
		}},
	})
	_, err = regularService.RefreshCredentials(ctx, refreshRequest)
	require.Error(t, err)
	refreshed, err := service.RefreshCredentials(ctx, refreshRequest)
	require.NoError(t, err)
	require.NotEqual(t, identity.GetRefreshToken(), refreshed.Msg.GetCredentials().GetRefreshToken())
	responseProof := refreshed.Msg.GetProof()
	require.True(t, signatures.Verify(signatures.MLDSA65, controlKey.GetValue(), responseProof.GetPayload(), responseProof.GetSignatures()[0].GetValue()))
	identity = refreshed.Msg.GetCredentials()
	testPostQuantumEvidenceUpload(t, ctx, node, &authenticatedClient, server.URL)
	hostService := hostconnect.NewHostServiceClient(&authenticatedClient, server.URL)
	negotiated, err := hostService.NegotiateHostProtocol(streamCtx, connect.NewRequest(&hostv1.NegotiateHostProtocolRequest{
		AgentId: node, ServiceId: "test.service", StartupId: "boot", PrivilegeMode: 2, ProtocolVersion: 2,
		SupportedActions: []hostv1.HostAction{1, 2, 3},
	}))
	require.NoError(t, err)
	require.EqualValues(t, 2, negotiated.Msg.GetProtocolVersion())
	hostOperation := &hostv1.HostOperation{
		OperationId: "pq-test", Authorization: &hostv1.HostAuthorization{AgentId: node},
		LeaseExpiresAt: timestamppb.New(time.Now().Add(time.Minute)),
	}
	require.NoError(t, signHostOperation(hostOperation))
	hostProof := hostOperation.GetSignature()
	require.True(t, signatures.Verify(signatures.MLDSA65, controlKey.GetValue(), hostProof.GetPayload(), hostProof.GetSignatures()[0].GetValue()))
	snapshot, err := privilegeddelivery.GetState(node)
	require.NoError(t, err)
	saved, err := privilegeddelivery.Save(node, privilegeddelivery.Settings{RequiredPrivilegeMode: 2, RescueHelperEnabled: true}, snapshot.State.DesiredRevision, "")
	require.NoError(t, err)
	configService := configconnect.NewPrivilegedDeliveryServiceClient(&authenticatedClient, server.URL)
	watch := connect.NewRequest(&configv1.WatchPrivilegedDeliveryRequest{AgentId: node, ProtocolVersion: 2})
	watch.Header().Set(rescueWatchHeader, "v1")
	heartbeats, err := configService.WatchPrivilegedDelivery(streamCtx, watch)
	require.NoError(t, err)
	defer heartbeats.Close()
	require.True(t, heartbeats.Receive(), "%v", heartbeats.Err())
	require.Equal(t, saved.Revision, heartbeats.Msg().GetRevision().GetRevision())
	heartbeat := heartbeats.Msg().GetRevision().GetSignature()
	require.Len(t, heartbeat.GetSignatures(), 1)
	require.True(t, signatures.Verify(signatures.MLDSA65, controlKey.GetValue(), heartbeat.GetPayload(), heartbeat.GetSignatures()[0].GetValue()))
	require.NoError(t, enrollment.Revoke(node, "post-quantum test"))
	require.False(t, heartbeats.Receive())
	require.Error(t, heartbeats.Err())
	revokedJWT := pqTestJWT(t, node, identity.GetAccessToken(), server.URL+reportPath, public, private, payload)
	require.Equal(t, http.StatusUnauthorized, request(server.URL, reportPath, "application/json", payload, revokedJWT).StatusCode)
}

func newPQBoundaryServer(t *testing.T, router http.Handler, sameOrigin bool) (*httptest.Server, *http.Client) {
	t.Helper()
	if !sameOrigin {
		server := httptest.NewUnstartedServer(AgentPlane(router))
		cfg, caFile := pqAgentTestCertificate(t)
		server.TLS, server.EnableHTTP2 = cfg, true
		server.StartTLS()
		t.Cleanup(server.Close)
		client, err := agenttransport.NewClient(nil, server.URL, caFile)
		require.NoError(t, err)
		return server, client
	}
	key, err := enrollment.ActiveSigningKeyFor(signatures.MLDSA65)
	require.NoError(t, err)
	clear(key.PrivateKey)
	pin := filepath.Join(t.TempDir(), "panel.pub")
	require.NoError(t, os.WriteFile(pin, []byte(base64.StdEncoding.EncodeToString(key.PublicKey)), 0600))
	var handler http.Handler
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(w, r)
	}))
	origin.EnableHTTP2 = true
	origin.StartTLS()
	t.Cleanup(origin.Close)
	upstream, err := url.Parse(origin.URL)
	require.NoError(t, err)
	proxy := &httputil.ReverseProxy{Transport: origin.Client().Transport, FlushInterval: -1, Rewrite: func(r *httputil.ProxyRequest) {
		r.SetURL(upstream)
		r.Out.Host = r.In.Host
		r.SetXForwarded()
	}}
	server := httptest.NewUnstartedServer(proxy)
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)
	handler, err = SameOriginAgentPlane(t.Context(), router, server.URL)
	require.NoError(t, err)
	client, err := agenttransport.NewSameOriginClient(server.Client(), server.URL, pin, nil)
	require.NoError(t, err)
	return server, client
}

func TestPostQuantumListenerFiltersBrowserAndTransferRequests(t *testing.T) {
	cfg, ca := pqAgentTestCertificate(t)
	server := httptest.NewUnstartedServer(AgentPlane(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !onAgentPlane(r.Context()) {
			t.Error("Agent request reached handler without a transport binding")
		}
		w.WriteHeader(http.StatusNoContent)
	})))
	server.TLS, server.EnableHTTP2 = cfg, true
	server.StartTLS()
	t.Cleanup(server.Close)
	client, err := agenttransport.NewClient(nil, server.URL, ca)
	require.NoError(t, err)
	t.Cleanup(client.CloseIdleConnections)
	for _, tc := range []struct {
		method, path string
		origin       bool
		status       int
	}{
		{http.MethodGet, "/ping", false, http.StatusNoContent},
		{http.MethodGet, "/ping", true, http.StatusNotFound},
		{http.MethodOptions, "/ping", false, http.StatusNotFound},
		{http.MethodGet, "/api/clients/transfer/synthetic", false, http.StatusNoContent},
		{http.MethodPost, "/api/clients/transfer/synthetic", false, http.StatusNoContent},
		{http.MethodPost, "/api/clients/transfer/synthetic/extra", false, http.StatusNotFound},
		{http.MethodPatch, "/api/clients/transfer/synthetic", false, http.StatusNotFound},
		{http.MethodGet, "/api/agent-upgrade/intent?agent_id=node-1", false, http.StatusNoContent},
		{http.MethodPost, "/api/agent-upgrade/intent", false, http.StatusNotFound},
		{http.MethodPost, "/api/agent-upgrade/status", false, http.StatusNoContent},
		{http.MethodGet, "/api/agent-upgrade/status", false, http.StatusNotFound},
		{http.MethodPost, "/api/agent-upgrade/status", true, http.StatusNotFound},
	} {
		req, err := http.NewRequestWithContext(t.Context(), tc.method, server.URL+tc.path, nil)
		require.NoError(t, err)
		if tc.origin {
			req.Header.Set("Origin", "")
		}
		resp, err := client.Do(req)
		require.NoError(t, err)
		resp.Body.Close()
		require.Equal(t, tc.status, resp.StatusCode, "%s %s", tc.method, tc.path)
	}
}

func testPostQuantumEvidenceUpload(t *testing.T, ctx context.Context, node string, client *http.Client, origin string) {
	t.Helper()
	receipts, signingKey, err := signatures.Generate(signatures.MLDSA65)
	require.NoError(t, err)
	dir := t.TempDir()
	keyPath, archivePath := filepath.Join(dir, "receipt-key"), filepath.Join(dir, "archive")
	require.NoError(t, os.WriteFile(keyPath, signingKey, 0o600))
	require.NoError(t, os.Mkdir(archivePath, 0o700))
	t.Setenv("KOMARI_PANEL_DIAGNOSTIC_PQ_SIGNING_KEY", keyPath)
	t.Setenv("KOMARI_PANEL_DIAGNOSTIC_ARCHIVE", archivePath)
	t.Setenv("KOMARI_PANEL_DIAGNOSTIC_NODE", node)
	t.Setenv("KOMARI_PANEL_DIAGNOSTIC_LEGACY_RECEIPT_PUBLIC_KEY", "")

	recipient, decryptionKey, err := diagnostics.GenerateKeyV2()
	require.NoError(t, err)
	header := diagnostics.Header{Node: uuid.MustParse(node), Stream: uuid.New(), Sequence: 1}
	evidence := []byte("post-quantum evidence fixture")
	envelope, err := diagnostics.SealV2(recipient, header, evidence)
	require.NoError(t, err)
	submitter := connect.NewClient[wrapperspb.BytesValue, wrapperspb.BytesValue](client, origin+sealedRecordProcedure)
	response, err := submitter.CallUnary(ctx, connect.NewRequest(wrapperspb.Bytes(envelope)))
	require.NoError(t, err)
	var receipt diagnostics.Receipt
	require.NoError(t, json.Unmarshal(response.Msg.GetValue(), &receipt))
	require.NoError(t, receipt.Verify(receipts, envelope))
	_, recovered, err := diagnostics.Open(decryptionKey, envelope)
	require.NoError(t, err)
	require.Equal(t, evidence, recovered)

	legacyRecipient, _, err := diagnostics.GenerateKey()
	require.NoError(t, err)
	legacy, err := diagnostics.Seal(legacyRecipient, header, evidence)
	require.NoError(t, err)
	_, err = submitter.CallUnary(ctx, connect.NewRequest(wrapperspb.Bytes(legacy)))
	require.Equal(t, connect.CodeInvalidArgument, connect.CodeOf(err))
}

func TestPostQuantumFileAttachment(t *testing.T) {
	t.Setenv("KOMARI_AGENT_PQ_LISTEN", "127.0.0.1:0")
	_, user, login := actionFixture(t)
	node, _, err := clients.CreateClient()
	require.NoError(t, err)
	db := dbcore.GetDBInstance()
	require.NoError(t, db.Create(&models.ClientPrivilegedRevision{
		Client: node, Revision: 1, Config: `{"remote_control_enabled":true,"webssh_enabled":true}`,
	}).Error)
	require.NoError(t, db.Create(&models.ClientPrivilegedState{
		Client: node, ProtocolVersion: 2, AppliedRevision: 1, DesiredRevision: 1,
	}).Error)
	workspaceToken, grant, err := workspace.Default.Create(workspace.Binding{UserID: user, Session: login, AgentID: node, SystemUser: "alice"})
	require.NoError(t, err)
	t.Cleanup(func() { _ = workspace.Default.Lock(workspaceToken, user, login) })

	store := &fileStore{agents: make(map[string]chan *filev1.FileAssignment), assignments: make(map[string]*fileAssignment)}
	store.registerAgent(node, make(chan *filev1.FileAssignment, 1))
	assignment := &filev1.FileAssignment{
		AssignmentId: "pq-stat", RequestId: "pq-stat-request", WorkspaceId: grant.Grant.ID, SystemUser: "alice",
		LeaseExpiresAt: timestamppb.New(time.Now().Add(time.Minute)),
	}
	require.True(t, store.dispatch(node, assignment))
	_, handler := fileconnect.NewFileServiceHandler(&fileService{store: store}, connect.WithInterceptors(newPolicyInterceptor()))
	server := httptest.NewUnstartedServer(AgentPlane(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		meta := &rpc.ContextMeta{Principal: rpc.NewAgentPrincipal(node), ClientUUID: node}
		handler.ServeHTTP(w, r.WithContext(rpc.NewContextWithMeta(r.Context(), meta)))
	})))
	cfg, ca := pqAgentTestCertificate(t)
	server.TLS = cfg
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	httpClient, err := agenttransport.NewClient(nil, server.URL, ca)
	require.NoError(t, err)
	client := fileconnect.NewFileServiceClient(httpClient, server.URL, connect.WithGRPC())
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	stream := client.AttachFileOperations(ctx)
	defer stream.CloseResponse()
	stream.RequestHeader().Set(workspace.IdentityHeader, "v1")
	stream.RequestHeader().Set(filemanager.TypedPayloadHeader, "1")
	require.NoError(t, stream.Send(&filev1.AttachFileOperationsRequest{Message: &filev1.AttachFileOperationsRequest_Attach{
		Attach: &filev1.AgentFileAttach{AgentId: node, AssignmentId: assignment.AssignmentId, RequestId: assignment.RequestId},
	}}))
	response, err := stream.Receive()
	require.NoError(t, err)
	wireAssignment := response.GetAssignment()
	require.Equal(t, assignment.AssignmentId, wireAssignment.GetAssignmentId())
	key, err := enrollment.ActiveSigningKey()
	require.NoError(t, err)
	envelope := wireAssignment.GetEnvelope()
	require.Len(t, envelope.GetSignatures(), 1)
	require.Equal(t, signatures.MLDSA65, envelope.GetSignatures()[0].GetAlgorithm())
	require.True(t, signatures.Verify(signatures.MLDSA65, key.PublicKey, envelope.GetPayload(), envelope.GetSignatures()[0].GetValue()))
	require.NoError(t, stream.Send(&filev1.AttachFileOperationsRequest{Message: &filev1.AttachFileOperationsRequest_Event{
		Event: &filev1.AgentFileEvent{RequestId: assignment.RequestId, Success: true},
	}}))
	require.NoError(t, stream.CloseRequest())
	_, err = stream.Receive()
	require.ErrorIs(t, err, io.EOF)
	require.Nil(t, store.takeAssignment(node, assignment.AssignmentId))
}

type pqTestRoundTripper func(*http.Request) (*http.Response, error)

func (f pqTestRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func pqAgentTestCertificate(t *testing.T) (*tls.Config, string) {
	t.Helper()
	cert, key, ca := testagenttls.Make(t)
	cfg, err := agenttransport.LoadServerConfig(cert, key)
	require.NoError(t, err)
	return cfg, ca
}

func pqTestJWT(t *testing.T, agentID, token, target string, public, private, body []byte) string {
	t.Helper()
	return testAgentJWT(t, signatures.MLDSA65, agentID, token, target, public, private, body)
}

func testAgentJWT(t *testing.T, algorithm securityv1.SignatureAlgorithm, agentID, token, target string, public, private, body []byte) string {
	t.Helper()
	encode := base64.RawURLEncoding.EncodeToString
	proofHeader := dpopJWTHeader{
		Typ: "dpop+jwt", Alg: "ML-DSA-65",
		JWK: dpopJWTJWK{Kty: "AKP", Alg: "ML-DSA-65", Pub: encode(public)},
	}
	if algorithm == signatures.Ed25519 {
		proofHeader.Alg = "EdDSA"
		proofHeader.JWK = dpopJWTJWK{Kty: "OKP", Crv: "Ed25519", X: encode(public)}
	}
	header, err := json.Marshal(proofHeader)
	require.NoError(t, err)
	now := time.Now()
	tokenDigest, bodyDigest := sha256.Sum256([]byte(token)), sha256.Sum256(body)
	var bodyMode string
	u, err := url.Parse(target)
	require.NoError(t, err)
	if body == nil && isClientStreamingProcedure(u.Path) {
		bodyMode = "stream"
	}
	claims, err := json.Marshal(dpopJWTClaims{
		JTI: uuid.NewString(), HTM: http.MethodPost, HTU: target, IAT: now.Unix(),
		ATH: encode(tokenDigest[:]), BH: encode(bodyDigest[:]), BM: bodyMode, Nonce: currentDPoPNonce(agentID, now),
	})
	require.NoError(t, err)
	input := encode(header) + "." + encode(claims)
	signature, err := signatures.Sign(algorithm, private, []byte(input))
	require.NoError(t, err)
	return input + "." + encode(signature)
}
