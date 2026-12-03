package admin

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/stretchr/testify/require"
)

func TestTrafficCalibrationRequiresOneCompleteInputMode(t *testing.T) {
	for _, body := range []string{`{"target_total":0}`, `{"target_total":50720000000}`, `{"target_up":0,"target_down":0}`} {
		var request trafficCalibrationRequest
		require.NoError(t, json.Unmarshal([]byte(body), &request))
		require.NoError(t, validateCalibrationRequest(request), body)
	}
	for _, body := range []string{`{}`, `{"target_up":0}`, `{"target_down":0}`, `{"target_total":-1}`, `{"target_up":-1,"target_down":0}`, `{"target_total":0,"target_up":0,"target_down":0}`} {
		var request trafficCalibrationRequest
		require.NoError(t, json.Unmarshal([]byte(body), &request))
		require.Error(t, validateCalibrationRequest(request), body)
	}
}

func TestTotalTrafficCalibrationRequiresQuotaAndRule(t *testing.T) {
	db := dbcore.GetDBInstance()
	r := gin.New()
	r.POST("/:uuid/traffic-calibration", UpdateTrafficCalibration)
	day := 1
	for _, client := range []models.Client{
		{TrafficLimitType: "max"},
		{TrafficLimit: 100},
	} {
		client.UUID = uuid.NewString()
		client.Token = client.UUID
		client.TrafficResetDay = &day
		require.NoError(t, db.Create(&client).Error)
		t.Cleanup(func() { require.NoError(t, db.Delete(&client).Error) })
		req := httptest.NewRequest(http.MethodPost, "/"+client.UUID+"/traffic-calibration", strings.NewReader(`{"target_total":100}`))
		req.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		r.ServeHTTP(response, req)
		require.Equal(t, http.StatusConflict, response.Code, response.Body.String())
		require.Contains(t, response.Body.String(), "请先设置正数月度流量限额和计费规则")
	}
}
