package plugin

import (
	"github.com/komari-monitor/komari/pkg/requestmeta"
	"net"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/pkg/rpc"
)

// principalContextKey stays in sync with web/api/principal.go:
// IdentityMiddleware stores the resolved principal under this gin key.
const principalContextKey = "principal"

// routeRequestContext builds the JS request context with the caller identity
// resolved by IdentityMiddleware. Raw credentials (session/client tokens) are
// intentionally not exposed.
func routeRequestContext(c *gin.Context) map[string]any {
	p := map[string]any{}
	if principal := rpcPrincipalFromGin(c); principal != nil {
		p["type"] = principalTypeString(principal.Type)
		p["roles"] = append([]string(nil), principal.Roles...)
		p["user_uuid"] = principal.UserUUID
		p["client_uuid"] = principal.ClientUUID
		p["is_api_key"] = principal.IsAPIKey
	}
	ctx := map[string]any{
		"principal":  p,
		"remote_ip":  requestmeta.ClientIP(c.Request),
		"user_agent": c.GetHeader("User-Agent"),
	}
	if role, ok := c.Get("role"); ok {
		if s, ok := role.(string); ok {
			ctx["role"] = s
		}
	}
	if uuid, ok := c.Get("uuid"); ok {
		ctx["user_uuid"] = uuid
	}
	if clientUUID, ok := c.Get("client_uuid"); ok {
		ctx["client_uuid"] = clientUUID
	}
	return ctx
}

func rpcPrincipalFromGin(c *gin.Context) *rpc.Principal {
	value, ok := c.Get(principalContextKey)
	if !ok {
		return nil
	}
	principal, _ := value.(*rpc.Principal)
	return principal
}

func principalTypeString(t rpc.PrincipalType) string {
	switch t {
	case rpc.PrincipalAgent:
		return "agent"
	case rpc.PrincipalUser:
		return "user"
	case rpc.PrincipalAPIKey:
		return "api_key"
	default:
		return "anonymous"
	}
}

// remoteIP mirrors gin's ClientIP for the raw request layer: first
// X-Forwarded-For entry, then X-Real-IP, then the RemoteAddr host.
func remoteIP(r *http.Request) string {
	if forwarded := r.Header.Get("X-Forwarded-For"); forwarded != "" {
		if first, _, ok := strings.Cut(forwarded, ","); ok {
			return strings.TrimSpace(first)
		}
		return strings.TrimSpace(forwarded)
	}
	if real := r.Header.Get("X-Real-IP"); real != "" {
		return strings.TrimSpace(real)
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
