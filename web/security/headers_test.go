package security

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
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
