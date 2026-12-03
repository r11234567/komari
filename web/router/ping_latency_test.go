package router

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestPingLatencyRoutesRequireAdmin(t *testing.T) {
	gin.SetMode(gin.TestMode)
	engine := gin.New()
	Register(engine)
	for _, endpoint := range []struct{ method, path string }{
		{http.MethodGet, "/api/admin/notification/ping-latency/"},
		{http.MethodPost, "/api/admin/notification/ping-latency/batch"},
		{http.MethodPost, "/api/admin/notification/ping-latency/delete"},
	} {
		response := httptest.NewRecorder()
		engine.ServeHTTP(response, httptest.NewRequest(endpoint.method, endpoint.path, nil))
		if response.Code != http.StatusUnauthorized && response.Code != http.StatusForbidden {
			t.Errorf("%s %s returned %d: %s", endpoint.method, endpoint.path, response.Code, response.Body)
		}
	}
}
