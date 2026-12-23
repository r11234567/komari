package connectapi

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
	dbenrollment "github.com/komari-monitor/komari/database/enrollment"
	"github.com/komari-monitor/komari/internal/agentsetup"
	"github.com/komari-monitor/komari/pkg/requestmeta"
	"github.com/komari-monitor/komari/pkg/rpc"
	"github.com/komari-monitor/komari/web/api"
	"github.com/komari-monitor/komari/web/security"
	"github.com/r11234567/komari-proto/agenttransport"
	enrollment "github.com/r11234567/komari-proto/gen/go/komari/enrollment/v1/enrollmentv1connect"
	securityv1 "github.com/r11234567/komari-proto/gen/go/komari/security/v1"
	"github.com/r11234567/komari-proto/signatures"
	"gorm.io/gorm"
)

type agentPlaneKey struct{}
type sameOriginKey struct{}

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
	origin, err := requestmeta.NormalizeOrigin(origin)
	if err != nil {
		return nil, err
	}
	policy, err := requestmeta.NewPolicy(requestmeta.ConfiguredTrustedProxies(), origin)
	if err != nil {
		return nil, err
	}
	exchange, err := agenttransport.NewExchangeServer(origin, requestmeta.ClientIP)
	if err != nil {
		return nil, err
	}
	var publicKeys atomic.Pointer[map[string]transportPanelKey]
	if err := startTransportDelegations(ctx, exchange, func(keys map[string]transportPanelKey) { publicKeys.Store(&keys) }); err != nil {
		return nil, err
	}
	policies := newPolicyInterceptor().policies
	discoveryBudget := security.NewRateLimitController(true)
	plain := WithoutAgentPlane(handler)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handshake := r.URL.Path == agenttransport.HandshakePath
		discovery := r.URL.Path == agenttransport.PanelKeyPath
		if !handshake && !discovery && r.Header.Get(agenttransport.ProtectedHeader) == "" {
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
		case discovery:
			if !discoveryBudget.AllowAgentKeyDiscovery(w, r) {
				return
			}
			if r.Method != http.MethodGet {
				http.NotFound(w, r)
				return
			}
			keys := publicKeys.Load()
			if keys == nil {
				http.NotFound(w, r)
				return
			}
			now := time.Now()
			var key transportPanelKey
			var ok bool
			if r.URL.RawQuery == "" {
				var latest time.Time
				for _, candidate := range *keys {
					if now.Before(candidate.expires) && (!ok || candidate.expires.After(latest)) {
						key, latest, ok = candidate, candidate.expires, true
					}
				}
			} else if digest, matched := strings.CutPrefix(r.URL.RawQuery, "sha256="); matched && len(digest) == 64 {
				key, ok = (*keys)[digest]
				ok = ok && now.Before(key.expires)
			}
			if !ok {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Cache-Control", "no-store, no-transform")
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = w.Write([]byte(key.base64))
		case handshake:
			exchange.Handshake(w, r)
		case agentRequest(r, policies):
			reqCtx := context.WithValue(r.Context(), agentPlaneKey{}, true)
			r = r.WithContext(context.WithValue(reqCtx, sameOriginKey{}, origin))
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

// ConfiguredAgentPlane uses a single exchange server for the authenticated
// panel origin. An unset origin never allocates state based on a request Host.
func ConfiguredAgentPlane(ctx context.Context, handler http.Handler) (http.Handler, error) {
	plain := WithoutAgentPlane(handler)
	var lock sync.Mutex
	var current http.Handler
	var origin string
	var stop context.CancelFunc
	activate := func(next string) error {
		planeCtx, cancel := context.WithCancel(ctx)
		plane, err := SameOriginAgentPlane(planeCtx, handler, next)
		if err != nil {
			cancel()
			return err
		}
		if stop != nil {
			stop()
		}
		current, origin, stop = plane, next, cancel
		return nil
	}
	if next := agentsetup.HTTPSOrigin(); next != "" {
		if err := activate(next); err != nil {
			return nil, err
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != agenttransport.HandshakePath && r.URL.Path != agenttransport.PanelKeyPath &&
			r.Header.Get(agenttransport.ProtectedHeader) == "" {
			plain.ServeHTTP(w, r)
			return
		}
		lock.Lock()
		next := agentsetup.HTTPSOrigin()
		if next == "" {
			lock.Unlock()
			http.NotFound(w, r)
			return
		}
		if next != origin {
			if err := activate(next); err != nil {
				lock.Unlock()
				http.Error(w, "Agent transport temporarily unavailable", http.StatusServiceUnavailable)
				return
			}
		}
		plane := current
		lock.Unlock()
		plane.ServeHTTP(w, r)
	}), nil
}

func agentBootstrapProcedure(path string) bool {
	switch path {
	case enrollment.EnrollmentServiceBeginEnrollmentProcedure, enrollment.EnrollmentServicePollEnrollmentProcedure,
		enrollment.EnrollmentServiceRefreshCredentialsProcedure, enrollment.EnrollmentServiceGetTrustBundleProcedure,
		"/api/agent-upgrade/intent", "/api/agent-upgrade/status":
		return true
	}
	return false
}

func agentRequest(r *http.Request, policies map[string]procedurePolicy) bool {
	if r.URL.Path == "/api/agent-upgrade/intent" && r.Method == http.MethodGet {
		return true
	}
	if r.URL.Path == "/api/agent-upgrade/status" && r.Method == http.MethodPost {
		return true
	}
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
	policies := newPolicyInterceptor().policies
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !dbenrollment.AllowsLegacyAgentPlane() && (strings.HasPrefix(r.URL.Path, "/api/clients/") ||
			(agentProcedure(r.URL.Path, policies) && r.URL.Path != enrollment.EnrollmentServiceGetTrustBundleProcedure && r.URL.Path != "/api/agent-upgrade/intent" && r.URL.Path != "/api/agent-upgrade/status")) {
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
