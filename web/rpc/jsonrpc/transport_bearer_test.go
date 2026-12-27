package jsonrpc

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/pkg/rpc"
	"github.com/komari-monitor/komari/web/api"
)

func TestBuildContextMetaRequiresBearerPrefix(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, tc := range []struct {
		header string
		want   string
	}{
		{"Bearer abc123", "abc123"},
		{"bearer xyz789", "xyz789"},
		{"Basic dXNlcjpwYXNz", ""},
		{"Token abcdefgh", ""},
	} {
		req := httptest.NewRequest(http.MethodPost, "/api/rpc2", nil)
		req.Header.Set("Authorization", tc.header)
		c, _ := gin.CreateTestContext(httptest.NewRecorder())
		c.Request = req
		api.SetPrincipal(c, rpc.NewAgentPrincipal("node-1"))
		meta := buildContextMeta(c)
		if meta.ClientToken != tc.want {
			t.Fatalf("Authorization=%q -> ClientToken=%q, want %q", tc.header, meta.ClientToken, tc.want)
		}
	}
}
