package security

import (
	"sync"

	"github.com/gin-gonic/gin"
	"github.com/komari-monitor/komari/pkg/requestmeta"
)

type boundProxyTarget struct {
	policy *requestmeta.Policy
}

var (
	boundProxyMu      sync.Mutex
	boundProxyTargets []boundProxyTarget
)

// TrustedProxyEnv names the environment variable that declares which peers may
// set X-Forwarded-For / X-Real-Ip on this deployment.
const TrustedProxyEnv = requestmeta.TrustedProxyEnv

// LoopbackProxies is the value to use for the common single-host deployment
// where a reverse proxy runs beside Komari and connects over loopback.
const LoopbackProxies = requestmeta.LoopbackProxies

// ConfigureRequestMetadata is shared by normal, install and upgrade listeners.
func ConfigureRequestMetadata(engine *gin.Engine) error {
	policy, err := requestmeta.FromEnvironment()
	if err != nil {
		return err
	}
	return bindMetadataPolicy(engine, policy)
}

// ConfigureRequestMetadataForOrigin binds a listener-specific canonical origin
// (such as EffectivePanelOrigin on the Panel listener or EffectivePublicOrigin
// on the Public listener) without cross-contaminating split listeners.
func ConfigureRequestMetadataForOrigin(engine *gin.Engine, canonicalOrigin string) error {
	policy, err := requestmeta.NewPolicy(requestmeta.ConfiguredTrustedProxies(), canonicalOrigin)
	if err != nil {
		return err
	}
	return bindMetadataPolicy(engine, policy)
}

func bindMetadataPolicy(engine *gin.Engine, policy *requestmeta.Policy) error {
	// Configure Gin's initial trusted proxy list once at startup before serving
	// traffic. Runtime reloads update only the lock-free requestmeta.Policy to
	// avoid racing with Gin's unsynchronized engine.trustedCIDRs reads.
	if err := engine.SetTrustedProxies(policy.ProxyAddresses()); err != nil {
		return err
	}
	boundProxyMu.Lock()
	boundProxyTargets = append(boundProxyTargets, boundProxyTarget{policy: policy})
	boundProxyMu.Unlock()
	engine.Use(func(c *gin.Context) {
		c.Request = policy.BindRequest(c.Request)
		c.Next()
	})
	return nil
}

// ReloadTrustedProxies updates every bound requestmeta Policy atomically in
// place so reverse-proxy edits take effect without restarting or mutating Gin's
// unsynchronized engine.trustedCIDRs during live traffic.
func ReloadTrustedProxies(value string) error {
	if _, err := requestmeta.TrustedProxies(value); err != nil {
		return err
	}
	requestmeta.SetStoredTrustedProxies(value)
	boundProxyMu.Lock()
	targets := append([]boundProxyTarget(nil), boundProxyTargets...)
	boundProxyMu.Unlock()
	for _, target := range targets {
		if err := target.policy.UpdateProxies(value); err != nil {
			return err
		}
	}
	return nil
}

// ConfigureTrustedProxies tells gin which peers are allowed to declare the
// real client address.
//
// The default trusts only local loopback proxies, preserving a same-host Nginx
// deployment. Containers/private networks require the actual peer addresses.
//
//	unset or empty  trust 127.0.0.1 and ::1
//	"none"          trust no proxy; the peer address is always the client
//	comma list      trust exactly these hosts or CIDRs
//
// Returns an error only for a malformed list, so a typo surfaces at startup
// rather than silently reverting to trusting everything.
func ConfigureTrustedProxies(engine *gin.Engine, value string) error {
	proxies, err := requestmeta.TrustedProxies(value)
	if err != nil {
		return err
	}
	return engine.SetTrustedProxies(proxies)
}
