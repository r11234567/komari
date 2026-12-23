// Package credentialgateway is the common interactive authentication boundary
// for Connect and internal RPC. A role-only plugin principal is not a session.
package credentialgateway

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"sync"
	"time"

	"github.com/komari-monitor/komari/database/accounts"
	"github.com/komari-monitor/komari/database/dbcore"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/internal/notificationotp"
	"github.com/komari-monitor/komari/internal/passkeycredential"
	credential "github.com/komari-monitor/komari/internal/trustedcredential"
	"github.com/komari-monitor/komari/pkg/rpc"
)

const (
	SudoGraceWindow = 3 * time.Minute
	maxSudoEntries  = 1024
)

type Gateway struct {
	core       *credential.Service
	otp        *notificationotp.Engine
	password   *passwordLogins
	sudoMu     sync.Mutex
	sudoGrants map[credential.Binding]time.Time
	now        func() time.Time
}

func (g *Gateway) DiagnosticCounts() map[string]int { return g.core.DiagnosticCounts() }

var Default = New()

// This is a process-local invalidation fingerprint, not password storage or
// password verification. Keying it also avoids an offline comparison oracle.
var securityVersionKey = func() []byte {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		panic("credential fingerprint entropy unavailable")
	}
	return key
}()

func New() *Gateway {
	return newGateway(notificationotp.New(notificationotp.Options{}))
}

func newGateway(engine *notificationotp.Engine) *Gateway {
	g := &Gateway{
		core:       credential.New(credential.Options{ValidateBinding: validateBinding}),
		otp:        engine,
		password:   newPasswordLogins(),
		sudoGrants: make(map[credential.Binding]time.Time),
		now:        time.Now,
	}
	if err := g.core.Register(totpProvider{}); err != nil {
		panic("invalid native credential provider")
	}
	if err := g.core.Register(passkeycredential.Provider{}); err != nil {
		panic("invalid trusted Passkey adapter")
	}
	for _, kind := range []string{"email", "telegram"} {
		contactKind := kind
		if err := g.core.Register(&notificationotp.Provider{Kind: kind, Engine: g.otp, Resolve: func(ctx context.Context, b credential.Binding) (notificationotp.Destination, error) {
			return resolveContact(ctx, b, contactKind)
		}}); err != nil {
			panic("invalid native OTP provider")
		}
		if err := g.core.Register(&contactBindingProvider{gateway: g, kind: kind}); err != nil {
			panic("invalid contact binding provider")
		}
	}
	return g
}

func identity(ctx context.Context) (credential.Binding, models.User, error) {
	if ctx == nil || ctx.Err() != nil {
		return credential.Binding{}, models.User{}, credential.ErrUnauthenticated
	}
	if preauth, ok := ctx.Value(passwordContextKey{}).(passwordContext); ok {
		return preauth.gateway.passwordIdentity(ctx, preauth.token)
	}
	m := rpc.MetaFromContext(ctx)
	if m == nil || m.Principal == nil || m.Principal.Type != rpc.PrincipalUser || m.Principal.IsAPIKey || !m.Principal.HasRole(rpc.RoleAdmin) || m.Principal.UserUUID == "" || m.UserUUID != m.Principal.UserUUID || m.SessionToken == "" {
		return credential.Binding{}, models.User{}, credential.ErrUnauthenticated
	}
	id, created, err := accounts.GetSessionIdentity(m.SessionToken)
	if err != nil || id != m.UserUUID {
		return credential.Binding{}, models.User{}, credential.ErrUnauthenticated
	}
	user, err := accounts.GetUserByUUID(id)
	if err != nil {
		return credential.Binding{}, models.User{}, credential.ErrUnauthenticated
	}
	binding, err := deriveBinding(ctx, user, m.SessionToken, created)
	return binding, user, err
}

func deriveBinding(ctx context.Context, user models.User, token string, created time.Time) (credential.Binding, error) {
	// Length-delimited encoding prevents ambiguous concatenation. Secret inputs
	// are hashed, remain server-side and invalidate pending work after changes.
	passkey, err := passkeycredential.Read(ctx, user.UUID)
	if err != nil {
		return credential.Binding{}, credential.ErrProviderUnavailable
	}
	version, _ := json.Marshal([]string{user.Passwd, user.TwoFactor, user.CredentialVersion, created.UTC().Format(time.RFC3339Nano), passkey.Revision, strconv.FormatUint(dbcore.CurrentSecurityEpoch(), 10)})
	sessionHash := opaqueDigest("session", token)
	mac := hmac.New(sha256.New, securityVersionKey)
	_, _ = mac.Write(version)
	return credential.Binding{UserID: user.UUID, SessionDigest: hex.EncodeToString(sessionHash[:]), SecurityVersion: hex.EncodeToString(mac.Sum(nil))}, nil
}

// opaqueDigest indexes random capabilities and rate-limit identities. This is
// not password verification/storage; actual passwords are checked with bcrypt.
func opaqueDigest(namespace, value string) [32]byte {
	mac := hmac.New(sha256.New, securityVersionKey)
	raw, _ := json.Marshal([]string{namespace, value})
	_, _ = mac.Write(raw)
	var digest [32]byte
	copy(digest[:], mac.Sum(nil))
	return digest
}

func validateBinding(ctx context.Context, binding credential.Binding) error {
	current, _, err := identity(ctx)
	if err != nil || current != binding {
		return credential.ErrUnauthenticated
	}
	return nil
}

func (g *Gateway) List(ctx context.Context, purpose credential.Purpose) ([]credential.Descriptor, error) {
	b, _, err := identity(ctx)
	if err != nil {
		return nil, err
	}
	return g.core.List(ctx, b, purpose)
}

func (g *Gateway) Begin(ctx context.Context, request credential.Request) (credential.Challenge, error) {
	b, _, err := identity(ctx)
	if err != nil {
		return credential.Challenge{}, err
	}
	return g.core.Begin(ctx, b, request)
}

func (g *Gateway) Complete(ctx context.Context, id string, proof json.RawMessage) (credential.Authorization, error) {
	b, _, err := identity(ctx)
	if err != nil {
		return credential.Authorization{}, err
	}
	auth, err := g.core.Complete(ctx, b, id, proof)
	if err == nil {
		switch auth.Purpose {
		case credential.SensitiveOperation, credential.UnlockWorkspace, credential.LoginSettings:
			g.grantSudoBinding(b)
		}
	}
	return auth, err
}

func (g *Gateway) currentTime() time.Time {
	if g.now != nil {
		return g.now()
	}
	return time.Now()
}

func (g *Gateway) grantSudoBinding(b credential.Binding) time.Time {
	now := g.currentTime()
	expires := now.Add(SudoGraceWindow)
	g.sudoMu.Lock()
	defer g.sudoMu.Unlock()
	if g.sudoGrants == nil {
		g.sudoGrants = make(map[credential.Binding]time.Time)
	}
	for k, exp := range g.sudoGrants {
		if !exp.After(now) {
			delete(g.sudoGrants, k)
		}
	}
	if _, exists := g.sudoGrants[b]; !exists && len(g.sudoGrants) >= maxSudoEntries {
		var oldestKey credential.Binding
		var oldestExp time.Time
		first := true
		for k, exp := range g.sudoGrants {
			if first || exp.Before(oldestExp) {
				oldestKey, oldestExp, first = k, exp, false
			}
		}
		if !first {
			delete(g.sudoGrants, oldestKey)
		}
	}
	g.sudoGrants[b] = expires
	return expires
}

func (g *Gateway) SudoActive(ctx context.Context) (time.Time, bool) {
	b, _, err := identity(ctx)
	if err != nil {
		return time.Time{}, false
	}
	now := g.currentTime()
	g.sudoMu.Lock()
	defer g.sudoMu.Unlock()
	exp, ok := g.sudoGrants[b]
	if !ok || !exp.After(now) {
		if ok {
			delete(g.sudoGrants, b)
		}
		return time.Time{}, false
	}
	return exp, true
}

func (g *Gateway) GrantSudo(ctx context.Context) time.Time {
	b, _, err := identity(ctx)
	if err != nil {
		return time.Time{}
	}
	return g.grantSudoBinding(b)
}

func (g *Gateway) Cancel(ctx context.Context, id string) (bool, error) {
	b, _, err := identity(ctx)
	if err != nil {
		return false, err
	}
	return g.core.Cancel(ctx, b, id)
}

// Consume is Go-only. Consumers provide the purpose and authoritative target;
// the public verification service cannot register providers or consume grants.
func (g *Gateway) Consume(ctx context.Context, token string, purpose credential.Purpose, resource string) (credential.Authorization, error) {
	b, _, err := identity(ctx)
	if err != nil {
		return credential.Authorization{}, err
	}
	return g.core.Consume(ctx, b, token, purpose, resource)
}

func (g *Gateway) RegisterProvider(provider credential.Provider) error {
	return g.core.Register(provider)
}
func (g *Gateway) UnregisterProvider(id string) { g.core.Unregister(id) }
func (g *Gateway) RevokeUser(id string) {
	g.core.RevokeUser(id)
	g.sudoMu.Lock()
	for b := range g.sudoGrants {
		if b.UserID == id {
			delete(g.sudoGrants, b)
		}
	}
	g.sudoMu.Unlock()
}
