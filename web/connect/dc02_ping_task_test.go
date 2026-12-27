package connectapi

import (
	"context"
	"testing"

	"connectrpc.com/connect"
	adminv1 "github.com/r11234567/komari-proto/gen/go/komari/admin/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPingTaskServiceValidatesCreateAndUpdate(t *testing.T) {
	svc := &pingTaskService{}

	_, err := svc.CreatePingTask(context.Background(), connect.NewRequest(&adminv1.CreatePingTaskRequest{
		Name:            "neg",
		Target:          "1.1.1.1",
		Type:            "icmp",
		IntervalSeconds: -5,
		Clients:         []string{"node-1"},
	}))
	require.Error(t, err)
	assert.Equal(t, connect.CodeInvalidArgument, connect.CodeOf(err))

	for name, task := range map[string]*adminv1.PingTask{
		"missing id":        {Name: "a", Target: "1.1.1.1", Type: "icmp", IntervalSeconds: 10, Clients: []string{"n1"}},
		"negative interval": {Id: 1, Name: "a", Target: "1.1.1.1", Type: "icmp", IntervalSeconds: -1, Clients: []string{"n1"}},
		"blank target":      {Id: 1, Name: "a", Target: "   ", Type: "icmp", IntervalSeconds: 10, Clients: []string{"n1"}},
		"no clients manual": {Id: 1, Name: "a", Target: "1.1.1.1", Type: "icmp", IntervalSeconds: 10, DefaultOn: false},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := svc.UpdatePingTasks(context.Background(), connect.NewRequest(&adminv1.UpdatePingTasksRequest{
				Tasks: []*adminv1.PingTask{task},
			}))
			require.Error(t, err)
			assert.Equal(t, connect.CodeInvalidArgument, connect.CodeOf(err))
		})
	}
}
