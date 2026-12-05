package connectapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/komari-monitor/komari/database/accounts"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/internal/agentsetup"
	"github.com/komari-monitor/komari/pkg/bindticket"
	"github.com/komari-monitor/komari/pkg/config"
	"github.com/komari-monitor/komari/pkg/requestmeta"
	"github.com/komari-monitor/komari/pkg/rpc"
	"github.com/komari-monitor/komari/web/security"
	"github.com/r11234567/komari-proto/agenttransport"
	enrollmentv1 "github.com/r11234567/komari-proto/gen/go/komari/enrollment/v1"
	"github.com/r11234567/komari-proto/signatures"
	"github.com/stretchr/testify/require"
)

func TestAuthenticatedBindEnablesDefaultPQFingerprint(t *testing.T) {
	if os.Getenv("KOMARI_TEST_DEFAULT_PQ_BIND") != "1" {
		ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
		defer cancel()
		command := exec.CommandContext(ctx, os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
		command.Dir = t.TempDir()
		command.Env = append(os.Environ(), "KOMARI_TEST_DEFAULT_PQ_BIND=1")
		output, err := command.CombinedOutput()
		require.NoError(t, err, "%s", output)
		return
	}
	t.Setenv("KOMARI_PUBLIC_ORIGIN", "")
	t.Setenv("KOMARI_PANEL_ORIGIN", "")
	t.Setenv("KOMARI_AGENT_PQ_LISTEN", "")
	t.Setenv("KOMARI_AGENT_PQ_SAME_ORIGIN", "")
	t.Setenv("KOMARI_AGENT_PQ_ALLOW_LEGACY", "")
	ctx, user, session := actionFixture(t)
	require.NoError(t, config.Delete(config.AgentHTTPSOriginKey))
	require.NoError(t, config.Delete(config.AgentLegacyTransportKey))
	require.NoError(t, agentsetup.Load())
	require.True(t, agentsetup.AllowsLegacy(), "existing classic nodes must retain compatibility on upgrade")
	require.Empty(t, agentsetup.HTTPSOrigin())
	panelHandler, err := ConfiguredAgentPlane(t.Context(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if onAgentPlane(r.Context()) {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	require.NoError(t, err)
	server := httptest.NewTLSServer(panelHandler)
	t.Cleanup(server.Close)
	policy, err := requestmeta.NewPolicy("none", "")
	require.NoError(t, err)
	ctx = policy.BindRequest(httptest.NewRequestWithContext(ctx, http.MethodPost, server.URL, nil)).Context()
	ceremony := connect.NewRequest(&enrollmentv1.GetTrustBundleRequest{})
	service := &enrollmentService{}
	ceremony.Header().Set("Origin", "https://other.example")
	key := bindticket.SessionKey(accounts.SessionDigestKey(), session)
	ticket, _, err := bindticket.IssueWithDurationAndEpoch(user, key, bindticket.TicketDuration, dbcore.CurrentSecurityEpoch())
	require.NoError(t, err)
	(&http.Request{Header: ceremony.Header()}).AddCookie(&http.Cookie{Name: security.BindTicketCookieName, Value: ticket})
	_, err = service.GetTrustBundle(ctx, ceremony)
	require.NoError(t, err)
	require.Empty(t, agentsetup.HTTPSOrigin())
	ceremony.Header().Set("Origin", server.URL)
	bundle, err := service.GetTrustBundle(ctx, ceremony)
	require.NoError(t, err)
	require.Equal(t, server.URL, agentsetup.HTTPSOrigin())
	require.Equal(t, server.URL, bundle.Header().Get("X-Komari-Agent-Origin"))
	require.NoError(t, agentsetup.SetHTTPSOrigin("https://other.example"))
	require.Equal(t, "https://other.example", agentsetup.HTTPSOrigin())
	require.NoError(t, agentsetup.SetHTTPSOrigin(""))
	require.Empty(t, agentsetup.HTTPSOrigin())
	bundle, err = service.GetTrustBundle(ctx, ceremony)
	require.NoError(t, err)
	require.Equal(t, server.URL, bundle.Header().Get("X-Komari-Agent-Origin"))
	var activeKey []byte
	for _, published := range bundle.Msg.GetSigningKeys() {
		if published.GetAlgorithm() == signatures.MLDSA65 && published.GetNotAfter() == nil {
			activeKey = published.GetValue()
			break
		}
	}
	require.NotEmpty(t, activeKey)
	digest := sha256.Sum256(activeKey)
	verified, err := agenttransport.FetchPanelKey(t.Context(), server.Client(), server.URL, hex.EncodeToString(digest[:]), nil)
	require.NoError(t, err)
	client, err := agenttransport.NewSameOriginClientWithKey(server.Client(), server.URL, verified, nil)
	require.NoError(t, err)
	response, err := client.Get(server.URL + "/ping")
	require.NoError(t, err)
	t.Cleanup(func() { _ = response.Body.Close() })
	require.Equal(t, http.StatusNoContent, response.StatusCode)
	require.NoError(t, config.Set(config.AgentLegacyTransportKey, false))
	require.NoError(t, agentsetup.Load())
	response, err = server.Client().Post(server.URL+"/komari.enrollment.v1.EnrollmentService/BeginEnrollment", "application/json", nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = response.Body.Close() })
	require.Equal(t, http.StatusNotFound, response.StatusCode)
}

func TestVerifyBindTicketIsReusableAndSubjectBound(t *testing.T) {
	const userUUID = "bind-ticket-test-user"
	key := bindticket.SessionKey(accounts.SessionDigestKey(), "test-console-session")
	ticket, _, err := bindticket.Issue(userUUID, key)
	if err != nil {
		t.Fatalf("Issue failed: %v", err)
	}

	header := http.Header{}
	(&http.Request{Header: header}).AddCookie(&http.Cookie{Name: security.BindTicketCookieName, Value: ticket})
	meta := &rpc.ContextMeta{Principal: rpc.NewUserPrincipal(userUUID), SessionToken: "test-console-session"}

	claims, err := verifyBindTicket(header, meta)
	if err != nil {
		t.Fatalf("first verification failed: %v", err)
	}
	if claims.Sub != userUUID {
		t.Fatalf("claims.Sub = %q, want %q", claims.Sub, userUUID)
	}

	claimsAgain, err := verifyBindTicket(header, meta)
	if err != nil {
		t.Fatalf("ticket must remain reusable within its lifetime: %v", err)
	}
	if claimsAgain.Jti != claims.Jti {
		t.Fatalf("repeated verification changed Jti")
	}

	if _, err := verifyBindTicket(header, &rpc.ContextMeta{Principal: meta.Principal, SessionToken: "another-session"}); err == nil {
		t.Fatal("another session of the same administrator accepted the ticket")
	}

	_, err = verifyBindTicket(header, &rpc.ContextMeta{Principal: rpc.NewUserPrincipal("someone-else"), SessionToken: meta.SessionToken})
	if err == nil {
		t.Fatal("subject mismatch was accepted")
	}
	connectErr := bindTicketConnectError(err)
	var detailed *connect.Error
	if !errors.As(connectErr, &detailed) {
		t.Fatalf("expected connect error, got %T", connectErr)
	}
	if detailed.Code() != connect.CodePermissionDenied {
		t.Fatalf("code = %v, want permission denied", detailed.Code())
	}
	if got := detailed.Meta().Get(bindTicketReasonHeader); got != "bind_ticket_subject_mismatch" {
		t.Fatalf("reason = %q, want bind_ticket_subject_mismatch", got)
	}
}

func TestVerifyBindTicketRequiresCookieAndAdminSession(t *testing.T) {
	if _, err := verifyBindTicket(http.Header{}, &rpc.ContextMeta{Principal: rpc.NewUserPrincipal("user"), SessionToken: "test-console-session"}); err == nil {
		t.Fatal("missing ticket was accepted")
	}

	key := bindticket.SessionKey(accounts.SessionDigestKey(), "test-console-session")
	ticket, _, err := bindticket.Issue("user", key)
	if err != nil {
		t.Fatalf("Issue failed: %v", err)
	}
	header := http.Header{}
	(&http.Request{Header: header}).AddCookie(&http.Cookie{Name: security.BindTicketCookieName, Value: ticket})
	if _, err := verifyBindTicket(header, &rpc.ContextMeta{Principal: rpc.NewAnonymousPrincipal()}); err == nil {
		t.Fatal("anonymous principal was accepted")
	}
}
