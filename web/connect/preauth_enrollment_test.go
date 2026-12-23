package connectapi

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/komari-monitor/komari/database/clients"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/enrollment"
	"github.com/komari-monitor/komari/database/models"
	"github.com/r11234567/komari-proto/agenttransport"
	enrollmentv1 "github.com/r11234567/komari-proto/gen/go/komari/enrollment/v1"
	securityv1 "github.com/r11234567/komari-proto/gen/go/komari/security/v1"
	"github.com/r11234567/komari-proto/signatures"
	"github.com/stretchr/testify/require"
)

func TestSameOriginUnpinnedPublicKeyDiscovery(t *testing.T) {
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	server, _ := newPQBoundaryServer(t, handler, true)

	key, err := enrollment.ActiveSigningKeyFor(signatures.MLDSA65)
	require.NoError(t, err)
	clear(key.PrivateKey)
	expectedBase64 := base64.StdEncoding.EncodeToString(key.PublicKey)

	resp, err := server.Client().Get(server.URL + agenttransport.PanelKeyPath)
	require.NoError(t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, expectedBase64, strings.TrimSpace(string(body)))

	badCases := []string{
		"?sha256=invalid",
		"?sha256=" + strings.Repeat("0", 64),
		"?other=value",
	}
	for _, query := range badCases {
		badResp, err := server.Client().Get(server.URL + agenttransport.PanelKeyPath + query)
		require.NoError(t, err)
		_, _ = io.Copy(io.Discard, badResp.Body)
		_ = badResp.Body.Close()
		require.Equal(t, http.StatusNotFound, badResp.StatusCode, "query %s should return 404", query)
	}
}

func TestBeginEnrollmentWithPreauthToken(t *testing.T) {
	t.Setenv("KOMARI_PANEL_ORIGIN", "https://panel.example")
	t.Setenv("KOMARI_AGENT_PQ_SAME_ORIGIN", "1")

	ctx := context.WithValue(t.Context(), agentPlaneKey{}, true)
	ctx = context.WithValue(ctx, sameOriginKey{}, "https://panel.example")
	service := &enrollmentService{}

	pub, _, err := signatures.Generate(signatures.MLDSA65)
	require.NoError(t, err)

	db := dbcore.GetDBInstance()
	var beforeClients, beforeAttempts int64
	require.NoError(t, db.Model(&models.Client{}).Count(&beforeClients).Error)
	require.NoError(t, db.Model(&models.AgentEnrollment{}).Count(&beforeAttempts).Error)

	// Invalid token must fail before creating any client or enrollment attempt.
	badReq := connect.NewRequest(&enrollmentv1.BeginEnrollmentRequest{
		AgentPublicKey: &securityv1.PublicKey{
			Algorithm: signatures.MLDSA65,
			KeyId:     "preauth-bad-key",
			Value:     pub,
		},
		Device: &enrollmentv1.DeviceIdentity{
			Hostname: "should-not-exist",
		},
	})
	badReq.Header().Set("X-Komari-Preauth-Token", "not-a-valid-token")
	_, err = service.BeginEnrollment(ctx, badReq)
	require.Error(t, err)
	require.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err))

	var afterBadClients, afterBadAttempts int64
	require.NoError(t, db.Model(&models.Client{}).Count(&afterBadClients).Error)
	require.NoError(t, db.Model(&models.AgentEnrollment{}).Count(&afterBadAttempts).Error)
	require.Equal(t, beforeClients, afterBadClients)
	require.Equal(t, beforeAttempts, afterBadAttempts)

	// Valid preauth token auto-creates client, approves attempt, and returns 1s poll interval.
	const adminUUID = "preauth-test-admin"
	t.Cleanup(func() { enrollment.RevokePreauthByAdmin(adminUUID) })
	token, _, err := enrollment.IssuePreauth(adminUUID, dbcore.CurrentSecurityEpoch())
	require.NoError(t, err)

	goodReq := connect.NewRequest(&enrollmentv1.BeginEnrollmentRequest{
		AgentPublicKey: &securityv1.PublicKey{
			Algorithm: signatures.MLDSA65,
			KeyId:     "preauth-good-key",
			Value:     pub,
		},
		Device: &enrollmentv1.DeviceIdentity{
			Hostname: "preauth-node-1",
		},
	})
	goodReq.Header().Set("X-Komari-Preauth-Token", token)
	resp, err := service.BeginEnrollment(ctx, goodReq)
	require.NoError(t, err)
	require.Equal(t, time.Second, resp.Msg.GetPollInterval().AsDuration())

	attempt, err := enrollment.GetByUserCode(resp.Msg.GetUserCode())
	require.NoError(t, err)
	require.Equal(t, enrollment.StateApproved, attempt.State)
	require.NotEmpty(t, attempt.Client)
	t.Cleanup(func() {
		_ = clients.DeleteClient(attempt.Client)
		_ = db.Where("user_code = ?", resp.Msg.GetUserCode()).Delete(&models.AgentEnrollment{}).Error
	})

	var afterGoodClients int64
	require.NoError(t, db.Model(&models.Client{}).Count(&afterGoodClients).Error)
	require.Equal(t, beforeClients+1, afterGoodClients)

	status, ok := enrollment.GetActivePreauthStatus(adminUUID, dbcore.CurrentSecurityEpoch())
	require.True(t, ok)
	require.Equal(t, 1, status.UsedCount)
	require.Equal(t, enrollment.MaxPreauthUses-1, status.RemainingUses)
	require.Len(t, status.EnrolledNodes, 1)
	require.Equal(t, "preauth-node-1", status.EnrolledNodes[0].Name)
	require.Equal(t, attempt.Client, status.EnrolledNodes[0].AgentID)

	// Revoked token must also fail with CodeUnauthenticated and create nothing.
	enrollment.RevokePreauthByAdmin(adminUUID)
	revokedReq := connect.NewRequest(&enrollmentv1.BeginEnrollmentRequest{
		AgentPublicKey: &securityv1.PublicKey{
			Algorithm: signatures.MLDSA65,
			KeyId:     "preauth-revoked-key",
			Value:     pub,
		},
		Device: &enrollmentv1.DeviceIdentity{
			Hostname: "should-not-exist-revoked",
		},
	})
	revokedReq.Header().Set("X-Komari-Preauth-Token", token)
	_, err = service.BeginEnrollment(ctx, revokedReq)
	require.Error(t, err)
	require.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err))

	var afterRevokedClients int64
	require.NoError(t, db.Model(&models.Client{}).Count(&afterRevokedClients).Error)
	require.Equal(t, afterGoodClients, afterRevokedClients)
}
