package connectapi

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
	dbenrollment "github.com/komari-monitor/komari/database/enrollment"
	"github.com/komari-monitor/komari/pkg/requestmeta"
	"github.com/komari-monitor/komari/pkg/rpc"
	"github.com/komari-monitor/komari/web/api"
	"github.com/r11234567/komari-proto/agenttransport"
	enrollment "github.com/r11234567/komari-proto/gen/go/komari/enrollment/v1/enrollmentv1connect"
	securityv1 "github.com/r11234567/komari-proto/gen/go/komari/security/v1"
	"github.com/r11234567/komari-proto/signatures"
	"gorm.io/gorm"
)

type agentPlaneKey struct{}

func onAgentPlane(ctx context.Context) bool {
	isAgentPlane, _ := ctx.Value(agentPlaneKey{}).(bool)
	return isAgentPlane
}

func agentPlaneAlgorithm(ctx context.Context) securityv1.SignatureAlgorithm {
	if onAgentPlane(ctx) {
		return signatures.MLDSA65
	}
	return signatures.Ed25519
}

func agentProcedure(path string, policies map[string]procedurePolicy) bool {
	switch path {
	case enrollment.EnrollmentServiceBeginEnrollmentProcedure, enrollment.EnrollmentServicePollEnrollmentProcedure,
		enrollment.EnrollmentServiceRefreshCredentialsProcedure, enrollment.EnrollmentServiceGetTrustBundleProcedure:
		return true
	}
	return policies[path].role == rpc.RoleClient
}

// SameOriginAgentPlane unwraps protected Agent traffic before the same
// routing and authorization middleware used for ordinary Agent traffic.
func SameOriginAgentPlane(ctx context.Context, handler http.Handler, origin string) (http.Handler, error) {
	policy, err := requestmeta.FromEnvironment()
	if err != nil {
		return nil, err
	}
	origin, err = requestmeta.NormalizeOrigin(origin)
	if err != nil {
		return nil, err
	}
	exchange, err := agenttransport.NewExchangeServer(origin, requestmeta.ClientIP)
	if err != nil {
		return nil, err
	}
	if err := startTransportDelegations(ctx, exchange); err != nil {
		return nil, err
	}
	policies := newPolicyInterceptor().policies
	plain := WithoutAgentPlane(handler)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handshake := r.URL.Path == agenttransport.HandshakePath
		if !handshake && r.Header.Get(agenttransport.ProtectedHeader) == "" {
			plain.ServeHTTP(w, r)
			return
		}
		r = policy.BindRequest(r)
		actual, err := requestmeta.Origin(r)
		if agenttransport.HasOrigin(r.Header) || err != nil || actual != origin {
			http.NotFound(w, r)
			return
		}
		switch {
		case handshake:
			exchange.Handshake(w, r)
		case agentRequest(r, policies):
			r = r.WithContext(context.WithValue(r.Context(), agentPlaneKey{}, true))
			path := r.URL.Path
			exchange.ServeProtected(w, r, handler, agenttransport.RequestPolicy{
				Bootstrap: path == "/ping" || agentBootstrapProcedure(path),
				Streaming: isClientStreamingProcedure(path) || strings.HasPrefix(path, "/api/clients/transfer/"),
			})
		default:
			http.NotFound(w, r)
		}
	}), nil
}

func agentBootstrapProcedure(path string) bool {
	switch path {
	case enrollment.EnrollmentServiceBeginEnrollmentProcedure, enrollment.EnrollmentServicePollEnrollmentProcedure,
		enrollment.EnrollmentServiceRefreshCredentialsProcedure, enrollment.EnrollmentServiceGetTrustBundleProcedure:
		return true
	}
	return false
}

func agentRequest(r *http.Request, policies map[string]procedurePolicy) bool {
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		return false
	}
	if r.URL.Path == "/ping" {
		return r.Method == http.MethodGet
	}
	transferID, isTransfer := strings.CutPrefix(r.URL.Path, "/api/clients/transfer/")
	if isTransfer {
		return transferID != "" && !strings.Contains(transferID, "/") && (r.Method == http.MethodGet || r.Method == http.MethodPost)
	}
	return r.Method == http.MethodPost && agentProcedure(r.URL.Path, policies)
}

// AgentPlane exposes only node-facing procedures over the dedicated TLS server.
func AgentPlane(handler http.Handler) http.Handler {
	policies := newPolicyInterceptor().policies
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions {
			http.NotFound(w, r)
			return
		}
		if agenttransport.HasOrigin(r.Header) {
			http.NotFound(w, r)
			return
		}
		transferID, transfer := strings.CutPrefix(r.URL.Path, "/api/clients/transfer/")
		isTransfer := transfer && transferID != "" && !strings.Contains(transferID, "/") &&
			(r.Method == http.MethodGet || r.Method == http.MethodPost)
		if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || r.TLS.CurveID != tls.X25519MLKEM768 ||
			r.TLS.NegotiatedProtocol != "h2" || r.TLS.DidResume || (!isTransfer && r.URL.Path != "/ping" && !agentProcedure(r.URL.Path, policies)) {
			http.NotFound(w, r)
			return
		}
		// This listener accepts direct TLS or layer-4 forwarding. Forwarding
		// headers from nodes must never change DPoP's canonical request origin.
		r = r.Clone(context.WithValue(r.Context(), agentPlaneKey{}, true))
		for name := range r.Header {
			if strings.HasPrefix(strings.ToLower(name), "x-forwarded-") ||
				strings.EqualFold(name, "Forwarded") || strings.EqualFold(name, "X-Real-IP") {
				delete(r.Header, name)
			}
		}
		handler.ServeHTTP(w, r)
	})
}

// WithoutAgentPlane closes the legacy and Connect node routes on the regular
// HTTP(S) listeners when the dedicated port is enabled.
func WithoutAgentPlane(handler http.Handler) http.Handler {
	if dbenrollment.AllowsLegacyAgentPlane() {
		return handler
	}
	policies := newPolicyInterceptor().policies
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/clients/") ||
			(agentProcedure(r.URL.Path, policies) && r.URL.Path != enrollment.EnrollmentServiceGetTrustBundleProcedure) {
			http.NotFound(w, r)
			return
		}
		handler.ServeHTTP(w, r)
	})
}

func RequireAgentPlane(c *gin.Context) {
	if p := api.GetPrincipal(c); p != nil && p.Type == rpc.PrincipalAgent && !onAgentPlane(c.Request.Context()) {
		if !dbenrollment.AllowsLegacyAgentPlane() {
			c.AbortWithStatus(http.StatusNotFound)
			return
		}
		credential, err := dbenrollment.GetCredential(p.ClientUUID)
		if credential.KeyAlgorithm == int32(signatures.MLDSA65) || (err != nil && !errors.Is(err, gorm.ErrRecordNotFound)) {
			c.AbortWithStatus(http.StatusNotFound)
			return
		}
	}
	c.Next()
}
