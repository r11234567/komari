package jsonrpc

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/metricstore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/database/trafficledger"
	"github.com/komari-monitor/komari/pkg/rpc"
	"github.com/stretchr/testify/require"
)

func TestClientDailyTrafficRPCReadsQuotaAndRule(t *testing.T) {
	db := dbcore.GetDBInstance()
	require.NoError(t, metricstore.InitializeStoreContext(t.Context()))
	now := time.Now().UTC()
	yesterday := trafficledger.BeijingDay(now).AddDate(0, 0, -1).Format(time.DateOnly)
	for _, tc := range []struct {
		name  string
		limit int64
		rule  string
		price float64
		want  int64
	}{
		{name: "legacy default without quota", price: 10, rule: "max"},
		{name: "quota without rule", price: 10, limit: 100},
		{name: "quota and rule without price", limit: 100, rule: "down", want: 70},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := uuid.NewString()
			client := models.Client{UUID: id, Token: id, Price: tc.price, TrafficLimit: tc.limit, TrafficLimitType: tc.rule}
			require.NoError(t, db.Create(&client).Error)
			t.Cleanup(func() {
				require.NoError(t, db.Delete(&models.TrafficDailyLedger{}, "client = ?", id).Error)
				require.NoError(t, db.Delete(&models.Client{}, "uuid = ?", id).Error)
			})
			require.NoError(t, db.Create(&models.TrafficDailyLedger{Client: id, Day: yesterday, UpBytes: 30, DownBytes: 70}).Error)
			response, rpcErr := adminGetClientDailyTraffic(t.Context(), rpc.NewRequest(1, "admin:getClientDailyTraffic", map[string]any{"uuid": id}))
			require.Nil(t, rpcErr)
			points := response.(map[string]any)["days"].([]clientDailyTrafficPoint)
			require.Contains(t, points, clientDailyTrafficPoint{Day: yesterday, Up: 30, Down: 70, Billable: tc.want})
		})
	}
}
