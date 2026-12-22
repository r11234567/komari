package security

import (
	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/pkg/requestmeta"
)

// SecurityHeadersMiddleware applies baseline browser security response headers.
// Handlers that intentionally embed sandboxed iframes on the same origin
// (e.g., plugin pages) may override X-Frame-Options to SAMEORIGIN afterwards.
func SecurityHeadersMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Header("X-Content-Type-Options", "nosniff")
		c.Header("Referrer-Policy", "strict-origin-when-cross-origin")
		c.Header("X-Frame-Options", "DENY")
		if c.Request.TLS != nil || requestmeta.ForwardedHTTPS(c.Request) {
			c.Header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		c.Next()
	}
}
