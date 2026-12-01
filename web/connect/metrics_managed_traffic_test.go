package connectapi

import (
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/google/uuid"
	"github.com/komari-monitor/komari/database/clients"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	metrics "github.com/r11234567/komari-proto/gen/go/komari/metrics/v1"
	metricsconnect "github.com/r11234567/komari-proto/gen/go/komari/metrics/v1/metricsv1connect"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestQueryMetricsWithManagedTrafficPolicy(t *testing.T) {
	db := dbcore.GetDBInstance()
	id := uuid.NewString()
	now := time.Now().UTC()
	future := now.Add(24 * time.Hour)
	const memory = 8 << 30
	require.NoError(t, db.Create(&models.Client{UUID: id, Token: uuid.NewString(),
		MemTotal: memory, TrafficPolicyManaged: true}).Error)
	t.Cleanup(func() {
		require.NoError(t, db.Where("client = ?", id).Delete(&models.TrafficPolicyVersion{}).Error)
		require.NoError(t, db.Where("uuid = ?", id).Delete(&models.Client{}).Error)
	})
	policies := []models.TrafficPolicyVersion{
		{Client: id, Day: 1, Clock: "00:00:00", Timezone: "UTC"},
		{Client: id, Effective: future.UnixNano(), Day: 1, Clock: "08:00:00", Timezone: "UTC"},
	}
	require.NoError(t, db.Create(&policies).Error)

	metricsClient := metricsconnect.NewMetricsServiceClient(testServer.Client(), testServer.URL)
	response, err := metricsClient.QueryMetrics(t.Context(), connect.NewRequest(&metrics.QueryMetricsRequest{
		AgentIds: []string{id}, Metrics: []string{connectMetricMemoryTotal},
		StartTime: timestamppb.New(now.Add(-time.Minute)), EndTime: timestamppb.New(now),
	}))
	require.NoError(t, err)
	require.Len(t, response.Msg.Series, 1)
	series := response.Msg.Series[0]
	require.Equal(t, id, series.AgentId)
	require.Len(t, series.QueryPoints, 2)
	for _, point := range series.QueryPoints {
		require.Equal(t, float64(memory), point.GetValue())
	}

	nodes, err := clients.GetClientBasicInfoByUUIDs([]string{id})
	require.NoError(t, err)
	require.Len(t, nodes, 1)
	require.True(t, nodes[0].TrafficPolicyManaged)
	require.Equal(t, "00:00:00", nodes[0].TrafficResetTime)
	require.NotNil(t, nodes[0].TrafficPolicyEnd)
	require.True(t, nodes[0].TrafficPolicyEnd.Equal(future))
	var stored []models.TrafficPolicyVersion
	require.NoError(t, db.Where("client = ?", id).Order("effective").Find(&stored).Error)
	require.Equal(t, policies, stored)
}
