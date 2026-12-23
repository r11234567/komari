package security

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/pkg/requestmeta"
)

func TestReloadTrustedProxiesUpdatesBoundEngineAndPolicy(t *testing.T) {
	orig := requestmeta.StoredTrustedProxies
	t.Cleanup(func() {
		_ = ReloadTrustedProxies(orig)
		boundProxyMu.Lock()
		boundProxyTargets = nil
		boundProxyMu.Unlock()
	})
	requestmeta.StoredTrustedProxies = "127.0.0.1"
	gin.SetMode(gin.TestMode)
	r := gin.New()
	if err := ConfigureRequestMetadataForOrigin(r, ""); err != nil {
		t.Fatalf("configure metadata: %v", err)
	}
	r.GET("/ip", func(c *gin.Context) {
		c.String(http.StatusOK, "%s|%v", requestmeta.ClientIP(c.Request), requestmeta.ForwardedHTTPS(c.Request))
	})

	makeReq := func() string {
		req := httptest.NewRequest(http.MethodGet, "/ip", nil)
		req.RemoteAddr = "10.0.0.5:4321"
		req.Header.Set("X-Forwarded-For", "203.0.113.9")
		req.Header.Set("X-Forwarded-Proto", "https")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		return rec.Body.String()
	}

	if got := makeReq(); got != "10.0.0.5|false" {
		t.Fatalf("before reload got %q, want 10.0.0.5|false", got)
	}
	if err := ReloadTrustedProxies("10.0.0.0/24"); err != nil {
		t.Fatalf("reload proxies: %v", err)
	}
	if got := makeReq(); got != "203.0.113.9|true" {
		t.Fatalf("after reload got %q, want 203.0.113.9|true", got)
	}
}
