package security

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/pkg/requestmeta"
)

func TestSecurityHeadersMiddleware(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(SecurityHeadersMiddleware())
	r.GET("/plain", func(c *gin.Context) { c.Status(http.StatusOK) })
	r.GET("/iframe", func(c *gin.Context) {
		c.Header("X-Frame-Options", "SAMEORIGIN")
		c.Status(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodGet, "http://example.test/plain", nil)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q, want nosniff", got)
	}
	if got := rec.Header().Get("Referrer-Policy"); got != "strict-origin-when-cross-origin" {
		t.Fatalf("Referrer-Policy = %q, want strict-origin-when-cross-origin", got)
	}
	if got := rec.Header().Get("X-Frame-Options"); got != "DENY" {
		t.Fatalf("X-Frame-Options = %q, want DENY", got)
	}
	if got := rec.Header().Get("Strict-Transport-Security"); got != "" {
		t.Fatalf("unexpected HSTS header on plain HTTP: %q", got)
	}

	tlsReq := httptest.NewRequest(http.MethodGet, "https://example.test/plain", nil)
	tlsReq.TLS = &tls.ConnectionState{}
	tlsRec := httptest.NewRecorder()
	r.ServeHTTP(tlsRec, tlsReq)
	if got := tlsRec.Header().Get("Strict-Transport-Security"); got != "max-age=31536000; includeSubDomains" {
		t.Fatalf("Strict-Transport-Security = %q, want max-age=31536000; includeSubDomains", got)
	}

	iframeReq := httptest.NewRequest(http.MethodGet, "http://example.test/iframe", nil)
	iframeRec := httptest.NewRecorder()
	r.ServeHTTP(iframeRec, iframeReq)
	if got := iframeRec.Header().Get("X-Frame-Options"); got != "SAMEORIGIN" {
		t.Fatalf("iframe X-Frame-Options = %q, want SAMEORIGIN", got)
	}
}

func TestSecurityHeadersHSTSRespectsTrustedProxyPolicy(t *testing.T) {
	gin.SetMode(gin.TestMode)
	origOverride := requestmeta.TrustedProxyOverride
	t.Cleanup(func() { requestmeta.TrustedProxyOverride = origOverride })
	requestmeta.TrustedProxyOverride = "10.0.0.1"

	r := gin.New()
	if err := ConfigureRequestMetadataForOrigin(r, "https://panel.example"); err != nil {
		t.Fatalf("ConfigureRequestMetadataForOrigin: %v", err)
	}
	r.Use(SecurityHeadersMiddleware())
	r.GET("/plain", func(c *gin.Context) { c.Status(http.StatusOK) })

	trustedReq := httptest.NewRequest(http.MethodGet, "http://panel.example/plain", nil)
	trustedReq.RemoteAddr = "10.0.0.1:43000"
	trustedReq.Header.Set("X-Forwarded-Proto", "https")
	trustedRec := httptest.NewRecorder()
	r.ServeHTTP(trustedRec, trustedReq)
	if got := trustedRec.Header().Get("Strict-Transport-Security"); got != "max-age=31536000; includeSubDomains" {
		t.Fatalf("trusted proxy HSTS = %q, want max-age=31536000; includeSubDomains", got)
	}

	untrustedReq := httptest.NewRequest(http.MethodGet, "http://panel.example/plain", nil)
	untrustedReq.RemoteAddr = "203.0.113.10:43000"
	untrustedReq.Header.Set("X-Forwarded-Proto", "https")
	untrustedRec := httptest.NewRecorder()
	r.ServeHTTP(untrustedRec, untrustedReq)
	if got := untrustedRec.Header().Get("Strict-Transport-Security"); got != "" {
		t.Fatalf("untrusted proxy unexpectedly received HSTS: %q", got)
	}
}
