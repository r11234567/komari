package connectapi

import (
	"connectrpc.com/connect"
	"context"
	"github.com/google/uuid"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/pkg/rpc"
	agent "github.com/r11234567/komari-proto/gen/go/komari/agent/v1"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"
	"testing"
)

func TestQGAEventRequiresMatchingIdentityAndEnabledSnapshot(t *testing.T) {
	node := uuid.NewString()
	db := dbcore.GetDBInstance()
	require.NoError(t, db.Create(&models.Client{UUID: node, Token: uuid.NewString()}).Error)
	t.Cleanup(func() {
		db.Where("client = ?", node).Delete(&models.ClientPrivilegedState{})
		db.Where("uuid = ?", node).Delete(&models.Client{})
	})
	ctx := rpc.NewContextWithMeta(context.Background(), &rpc.ContextMeta{Principal: &rpc.Principal{Type: rpc.PrincipalAgent, ClientUUID: node}})
	event := &agent.AgentEvent{Type: agent.AgentEventType_AGENT_EVENT_TYPE_QGA_OPERATION, AgentId: uuid.NewString(), OccurredAt: timestamppb.Now(), EventId: uuid.NewString(), Message: "exec_requested"}
	req := connect.NewRequest(&agent.PublishEventRequest{Event: event})
	h := agentEventService{}
	_, e := h.PublishEvent(ctx, req)
	require.Equal(t, connect.CodePermissionDenied, connect.CodeOf(e))
	event.AgentId = node
	event.Metadata = map[string]string{"extra": "not accepted"}
	_, e = h.PublishEvent(ctx, req)
	require.Equal(t, connect.CodeInvalidArgument, connect.CodeOf(e))
	event.Metadata = nil
	_, e = h.PublishEvent(ctx, req)
	require.Equal(t, connect.CodePermissionDenied, connect.CodeOf(e))
	var count int64
	require.NoError(t, db.Model(&models.QGAOperation{}).Where("node = ?", node).Count(&count).Error)
	require.Zero(t, count)
}
