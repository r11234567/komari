package connectapi

import (
	"context"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/komari-monitor/komari/database/clients"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/enrollment"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/pkg/rpc"
	"github.com/komari-monitor/komari/web/remotemanagement"
	"github.com/komari-monitor/komari/web/workspace"
	"github.com/r11234567/komari-proto/agenttransport"
	securityv1 "github.com/r11234567/komari-proto/gen/go/komari/security/v1"
	websshv1 "github.com/r11234567/komari-proto/gen/go/komari/webssh/v1"
	websshv1connect "github.com/r11234567/komari-proto/gen/go/komari/webssh/v1/websshv1connect"
	"github.com/r11234567/komari-proto/signatures"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

// Real HTTP/2 and production Connect handler/store, with an isolated account
// and a synthetic Agent wire peer. Real PTY preservation is tested in Agent.
func TestWebSSHTransportResumesCheckpointsOverHTTP2(t *testing.T) {
	testWebSSHTransportResume(t, false)
}

func TestPostQuantumWebSSHTransportResumesCheckpoints(t *testing.T) {
	testWebSSHTransportResume(t, true)
}

func testWebSSHTransportResume(t *testing.T, postQuantum bool) {
	_, user, login := actionFixture(t)
	agent, _, err := clients.CreateClient()
	require.NoError(t, err)
	db := dbcore.GetDBInstance()
	require.NoError(t, db.Create(&models.ClientPrivilegedRevision{Client: agent, Revision: 1, Config: `{"remote_control_enabled":true,"webssh_enabled":true}`}).Error)
	require.NoError(t, db.Create(&models.ClientPrivilegedState{Client: agent, ProtocolVersion: 2, AppliedRevision: 1, DesiredRevision: 1}).Error)
	token, grant, err := workspace.Default.Create(workspace.Binding{UserID: user, Session: login, AgentID: agent, SystemUser: "alice"})
	require.NoError(t, err)
	t.Cleanup(func() { _ = workspace.Default.Lock(token, user, login) })
	session, err := remotemanagement.Create(agent, user, "", "", nil, grant.Grant)
	require.NoError(t, err)
	t.Cleanup(func() { session.Close(websshv1.CloseReason_CLOSE_REASON_CANCELLED) })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	assignment, err := remotemanagement.Lease(ctx, agent)
	require.NoError(t, err)
	_, handler := websshv1connect.NewWebSSHServiceHandler(&webSSHService{}, connect.WithInterceptors(newPolicyInterceptor()))
	var agentHandler http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		meta := &rpc.ContextMeta{Principal: rpc.NewAgentPrincipal(agent), ClientUUID: agent}
		handler.ServeHTTP(w, r.WithContext(rpc.NewContextWithMeta(r.Context(), meta)))
	})
	algorithm := signatures.Ed25519
	if postQuantum {
		algorithm = signatures.MLDSA65
		agentHandler = AgentPlane(agentHandler)
	}
	server := httptest.NewUnstartedServer(agentHandler)
	var caFile string
	if postQuantum {
		server.TLS, caFile = pqAgentTestCertificate(t)
	}
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	httpClient := server.Client()
	if postQuantum {
		httpClient, err = agenttransport.NewClient(nil, server.URL, caFile)
		require.NoError(t, err)
	}
	client := websshv1connect.NewWebSSHServiceClient(httpClient, server.URL)
	key, err := enrollment.ActiveSigningKeyFor(algorithm)
	require.NoError(t, err)
	attach := func(after uint64) (*connect.BidiStreamForClient[websshv1.AttachSessionRequest, websshv1.AttachSessionResponse], context.CancelFunc, func() (*websshv1.AttachSessionResponse, error)) {
		connectionCtx, stop := context.WithCancel(ctx)
		stream := client.AttachSession(connectionCtx)
		stream.RequestHeader().Set(workspace.IdentityHeader, "v1")
		challenge := make([]byte, 32)
		_, err := rand.Read(challenge)
		require.NoError(t, err)
		require.NoError(t, stream.Send(&websshv1.AttachSessionRequest{Message: &websshv1.AttachSessionRequest_Attach{Attach: &websshv1.AgentSessionAttach{
			AgentId: agent, AssignmentId: assignment.AssignmentId, SessionId: session.ID, AfterCommandSequence: after, Resumable: true,
			Challenge: challenge,
		}}}))
		var frameNumber uint64
		return stream, stop, func() (*websshv1.AttachSessionResponse, error) {
			frame, err := stream.Receive()
			if err != nil {
				return nil, err
			}
			frameNumber++
			envelope := frame.GetEnvelope()
			require.Len(t, envelope.GetSignatures(), 1)
			require.Equal(t, algorithm, envelope.GetSignatures()[0].GetAlgorithm())
			require.True(t, signatures.Verify(algorithm, key.PublicKey, envelope.GetPayload(), envelope.GetSignatures()[0].GetValue()))
			var instruction securityv1.SignedInstruction
			require.NoError(t, proto.Unmarshal(envelope.GetPayload(), &instruction))
			require.Equal(t, agent, instruction.GetAgentId())
			require.Equal(t, "komari.webssh.v1.SessionControlFrame", instruction.GetInstructionType())
			var body websshv1.SessionControlFrame
			require.NoError(t, proto.Unmarshal(instruction.GetBody(), &body))
			require.Equal(t, session.ID, body.GetSessionId())
			require.Equal(t, assignment.GetAssignmentId(), body.GetAssignmentId())
			require.Equal(t, challenge, body.GetChallenge())
			require.Equal(t, frameNumber, body.GetFrameNumber())
			frame.Envelope = nil
			require.True(t, proto.Equal(frame, body.GetFrame()))
			return frame, nil
		}
	}
	first, stop, receiveFirst := attach(0)
	defer stop()
	frame, err := receiveFirst()
	require.NoError(t, err)
	require.EqualValues(t, 0, frame.AcceptedEventSequence)
	require.False(t, frame.ResumeUntil.AsTime().After(grant.IdleExpiresAt))
	output := func(sequence uint64, text string) *websshv1.AttachSessionRequest {
		return &websshv1.AttachSessionRequest{Message: &websshv1.AttachSessionRequest_Event{Event: &websshv1.AgentSessionEvent{
			Sequence: sequence, AcceptedCommandSequence: sequence - 1, Event: &websshv1.AgentSessionEvent_Output{Output: []byte(text)},
		}}}
	}
	require.NoError(t, first.Send(output(1, "before")))
	frame, err = receiveFirst()
	require.NoError(t, err)
	require.EqualValues(t, 1, frame.AcceptedEventSequence)
	_, err = session.EnqueueCommand(1, remotemanagement.Input("once\n"))
	require.NoError(t, err)
	frame, err = receiveFirst()
	require.NoError(t, err)
	require.EqualValues(t, 1, frame.Sequence)
	require.Equal(t, "once\n", string(frame.GetInput()))
	// Lose the command ACK and interrupt this exact HTTP/2 request.
	stop()
	_ = first.CloseResponse()
	_ = first.CloseRequest()
	require.Eventually(t, func() bool { return !session.AgentAttached() }, time.Second, time.Millisecond)
	second, stopSecond, receiveSecond := attach(1)
	defer stopSecond()
	frame, err = receiveSecond()
	require.NoError(t, err)
	require.EqualValues(t, 1, frame.AcceptedEventSequence, "backend lost accepted output")
	require.Nil(t, frame.Command)
	// Ambiguous output can be replayed safely. Only the new output is appended.
	replayed := output(1, "before")
	replayed.GetEvent().AcceptedCommandSequence = 1
	require.NoError(t, second.Send(replayed))
	require.NoError(t, second.Send(output(2, "after")))
	for {
		frame, err = receiveSecond()
		require.NoError(t, err)
		require.Nil(t, frame.Command, "already-applied input was replayed")
		if frame.AcceptedEventSequence == 2 {
			break
		}
	}
	before, err := session.NextEvent(ctx, 0)
	require.NoError(t, err)
	after, err := session.NextEvent(ctx, before.Sequence)
	require.NoError(t, err)
	require.Equal(t, "before", string(before.GetOutput()))
	require.Equal(t, "after", string(after.GetOutput()))
	require.EqualValues(t, 2, after.Sequence)
	require.NoError(t, workspace.Default.Lock(token, user, login))
	for {
		frame, err = receiveSecond()
		if err != nil || frame.GetCloseReason() != "" {
			break
		}
	}
	require.NoError(t, ctx.Err(), "revocation waited for the outer request timeout")
}

func TestWebSSHNonResumableAttachStopsWhenWorkspaceLocked(t *testing.T) {
	prevInterval := terminalHeartbeatInterval
	terminalHeartbeatInterval = 25 * time.Millisecond
	t.Cleanup(func() { terminalHeartbeatInterval = prevInterval })

	_, user, login := actionFixture(t)
	agent, _, err := clients.CreateClient()
	require.NoError(t, err)
	db := dbcore.GetDBInstance()
	require.NoError(t, db.Create(&models.ClientPrivilegedRevision{Client: agent, Revision: 1, Config: `{"remote_control_enabled":true,"webssh_enabled":true}`}).Error)
	require.NoError(t, db.Create(&models.ClientPrivilegedState{Client: agent, ProtocolVersion: 2, AppliedRevision: 1, DesiredRevision: 1}).Error)
	token, grant, err := workspace.Default.Create(workspace.Binding{UserID: user, Session: login, AgentID: agent, SystemUser: "alice"})
	require.NoError(t, err)
	t.Cleanup(func() { _ = workspace.Default.Lock(token, user, login) })
	session, err := remotemanagement.Create(agent, user, "", "", nil, grant.Grant)
	require.NoError(t, err)
	t.Cleanup(func() { session.Close(websshv1.CloseReason_CLOSE_REASON_CANCELLED) })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	assignment, err := remotemanagement.Lease(ctx, agent)
	require.NoError(t, err)
	_, handler := websshv1connect.NewWebSSHServiceHandler(&webSSHService{}, connect.WithInterceptors(newPolicyInterceptor()))
	agentHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		meta := &rpc.ContextMeta{Principal: rpc.NewAgentPrincipal(agent), ClientUUID: agent}
		handler.ServeHTTP(w, r.WithContext(rpc.NewContextWithMeta(r.Context(), meta)))
	})
	server := httptest.NewUnstartedServer(agentHandler)
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()

	client := websshv1connect.NewWebSSHServiceClient(server.Client(), server.URL)
	stream := client.AttachSession(ctx)
	stream.RequestHeader().Set(workspace.IdentityHeader, "v1")
	require.NoError(t, stream.Send(&websshv1.AttachSessionRequest{Message: &websshv1.AttachSessionRequest_Attach{Attach: &websshv1.AgentSessionAttach{
		AgentId: agent, AssignmentId: assignment.AssignmentId, SessionId: session.ID, AfterCommandSequence: 0, Resumable: false,
	}}}))
	require.Eventually(t, func() bool { return session.AgentAttached() }, time.Second, 5*time.Millisecond)

	require.NoError(t, workspace.Default.Lock(token, user, login))
	frame, err := stream.Receive()
	if err != nil {
		require.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err))
	} else {
		require.Equal(t, websshv1.CloseReason_CLOSE_REASON_DEADLINE_EXCEEDED.String(), frame.GetCloseReason())
	}
	require.Eventually(t, func() bool { return !session.AgentAttached() }, time.Second, 5*time.Millisecond)
}
