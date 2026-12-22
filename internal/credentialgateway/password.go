package credentialgateway

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/komari-monitor/komari/database/accounts"
	"github.com/komari-monitor/komari/database/models"
	"github.com/komari-monitor/komari/internal/passkeycredential"
	credential "github.com/komari-monitor/komari/internal/trustedcredential"
	"github.com/komari-monitor/komari/pkg/config"
)

const PasswordLoginLifetime = 3 * time.Minute
const LoginSessionLifetime = 86400
const passwordLoginResource = "login:password"

type passwordContextKey struct{}
type passwordContext struct {
	gateway *Gateway
	token   string
}
type passwordVerification struct {
	mu        sync.Mutex
	challenge credential.Challenge
}

type passwordPending struct {
	verification     *passwordVerification
	binding          credential.Binding
	created, expires time.Time
}
type passwordBudget struct {
	count   int
	expires time.Time
}
type passwordLogins struct {
	mu      sync.Mutex
	pending map[[32]byte]passwordPending
	budgets map[[32]byte]passwordBudget
}

func newPasswordLogins() *passwordLogins {
	return &passwordLogins{pending: map[[32]byte]passwordPending{}, budgets: map[[32]byte]passwordBudget{}}
}

type PasswordStart struct {
	// Tokens are Go-only transport values. Never serialize them in response JSON.
	Preauthentication string `json:"-"`
	Session           string `json:"-"`
	UserID            string `json:"-"`
	Providers         []credential.Descriptor
	ExpiresAt         time.Time
}

func passwordLoginEnabled() bool {
	disabled, err := config.GetAs[bool](config.DisablePasswordLoginKey, false)
	return err == nil && !disabled
}

func (g *Gateway) passwordIdentity(ctx context.Context, token string) (credential.Binding, models.User, error) {
	if len(token) != 64 || !passwordLoginEnabled() {
		return credential.Binding{}, models.User{}, credential.ErrUnauthenticated
	}
	key := opaqueDigest("password-preauth", token)
	g.password.mu.Lock()
	state, ok := g.password.pending[key]
	g.password.mu.Unlock()
	if !ok || !time.Now().Before(state.expires) {
		return credential.Binding{}, models.User{}, credential.ErrUnauthenticated
	}
	user, err := accounts.GetUserByUUID(state.binding.UserID)
	if err != nil {
		return credential.Binding{}, models.User{}, credential.ErrUnauthenticated
	}
	b, err := deriveBinding(ctx, user, "password-login:"+token, state.created)
	if err != nil || b != state.binding {
		return credential.Binding{}, models.User{}, credential.ErrUnauthenticated
	}
	return b, user, nil
}

func (g *Gateway) passwordContext(ctx context.Context, token string) context.Context {
	return context.WithValue(ctx, passwordContextKey{}, passwordContext{g, token})
}

// BeginPassword requires the password before disclosing factors or sending any
// notification. No live session exists while a second factor is pending.
func (g *Gateway) BeginPassword(ctx context.Context, username, password, remoteIP, userAgent string) (PasswordStart, error) {
	if ctx.Err() != nil {
		return PasswordStart{}, ctx.Err()
	}
	if !passwordLoginEnabled() {
		return PasswordStart{}, credential.ErrUnauthenticated
	}
	if len(username) == 0 || len(username) > 256 || len(password) == 0 || len(password) > 1024 {
		return PasswordStart{}, credential.ErrInvalidArgument
	}
	if !g.reservePasswordAttempt(username, remoteIP) {
		return PasswordStart{}, credential.ErrLimit
	}
	id, ok := accounts.CheckPassword(username, password)
	if !ok {
		return PasswordStart{}, credential.ErrVerificationFailed
	}
	user, err := accounts.GetUserByUUID(id)
	if err != nil {
		return PasswordStart{}, credential.ErrUnauthenticated
	}
	contacts, err := accounts.ListCredentialContacts(ctx, id)
	if err != nil {
		return PasswordStart{}, credential.ErrProviderUnavailable
	}
	passkey, err := passkeycredential.Read(ctx, id)
	if err != nil {
		return PasswordStart{}, err
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return PasswordStart{}, credential.ErrProviderUnavailable
	}
	token := hex.EncodeToString(raw[:])
	now := time.Now().UTC()
	b, err := deriveBinding(ctx, user, "password-login:"+token, now)
	if err != nil {
		return PasswordStart{}, err
	}
	confirmedPasskey, err := passkeycredential.Read(ctx, id)
	if err != nil || confirmedPasskey.Revision != passkey.Revision {
		return PasswordStart{}, credential.ErrUnauthenticated
	}
	key := opaqueDigest("password-preauth", token)
	g.password.mu.Lock()
	count := 0
	for k, state := range g.password.pending {
		if !now.Before(state.expires) {
			delete(g.password.pending, k)
			g.core.RevokeBinding(state.binding)
		} else if state.binding.UserID == id {
			count++
		}
	}
	if len(g.password.pending) >= 256 || count >= 4 {
		g.password.mu.Unlock()
		return PasswordStart{}, credential.ErrLimit
	}
	g.password.pending[key] = passwordPending{binding: b, created: now, expires: now.Add(PasswordLoginLifetime), verification: &passwordVerification{}}
	g.password.mu.Unlock()
	pctx := g.passwordContext(ctx, token)
	result := PasswordStart{Preauthentication: token, UserID: id, ExpiresAt: now.Add(PasswordLoginLifetime)}
	if user.TwoFactor == "" && len(contacts) == 0 && len(passkey.Records) == 0 {
		result.Session, result.UserID, err = g.finishPassword(pctx, token, userAgent, remoteIP, "password")
		result.Preauthentication = ""
		return result, err
	}
	result.Providers, err = g.passwordProviders(pctx, b)
	if err != nil || len(result.Providers) == 0 {
		g.CancelPassword(token)
		return PasswordStart{}, credential.ErrProviderUnavailable
	}
	return result, nil
}

// Preserve existing password recovery choices when an account gains a native passkey.
func (g *Gateway) passwordProviders(ctx context.Context, b credential.Binding) ([]credential.Descriptor, error) {
	providers, err := g.core.List(ctx, b, credential.PasswordLogin)
	priority := func(id string) int {
		switch id {
		case "native:email_otp":
			return -1
		case "native:passkey":
			return 1
		default:
			return 0
		}
	}
	slices.SortStableFunc(providers, func(a, b credential.Descriptor) int { return priority(a.ID) - priority(b.ID) })
	return providers, err
}

func (g *Gateway) BeginPasswordVerification(ctx context.Context, token, provider string) (credential.Challenge, error) {
	ctx = g.passwordContext(ctx, token)
	b, _, err := identity(ctx)
	if err != nil {
		return credential.Challenge{}, err
	}
	key := opaqueDigest("password-preauth", token)
	g.password.mu.Lock()
	state, ok := g.password.pending[key]
	g.password.mu.Unlock()
	if !ok || state.verification == nil {
		return credential.Challenge{}, credential.ErrUnauthenticated
	}
	// Serialize within this ceremony only, including provider delivery. A page
	// refresh or duplicate request must not revoke an OTP or send another one.
	v := state.verification
	v.mu.Lock()
	defer v.mu.Unlock()
	if _, _, err := identity(ctx); err != nil {
		return credential.Challenge{}, err
	}
	if provider == "" {
		if v.challenge.ID != "" && time.Now().Before(v.challenge.ExpiresAt) {
			return v.challenge, nil
		}
		providers, err := g.passwordProviders(ctx, b)
		if err != nil {
			return credential.Challenge{}, err
		}
		if len(providers) == 0 {
			return credential.Challenge{}, credential.ErrProviderUnavailable
		}
		provider = providers[0].ID
	}
	// Explicit factor switching retains its previous semantics and budgets.
	g.core.RevokeBinding(b)
	v.challenge = credential.Challenge{}
	challenge, err := g.core.Begin(ctx, b, credential.Request{ProviderID: provider, Purpose: credential.PasswordLogin, Resource: passwordLoginResource})
	if err == nil {
		v.challenge = challenge
	}
	return challenge, err
}

func (g *Gateway) CompletePassword(ctx context.Context, token, id string, proof json.RawMessage, remoteIP, userAgent string) (string, string, error) {
	ctx = g.passwordContext(ctx, token)
	b, _, err := identity(ctx)
	if err != nil {
		return "", "", err
	}
	a, err := g.core.Complete(ctx, b, id, proof)
	if err != nil {
		return "", "", err
	}
	if _, err := g.core.Consume(ctx, b, a.Token, credential.PasswordLogin, passwordLoginResource); err != nil {
		return "", "", err
	}
	return g.finishPassword(ctx, token, userAgent, remoteIP, "password+"+a.ProviderID)
}

func (g *Gateway) finishPassword(ctx context.Context, token, userAgent, remoteIP, method string) (string, string, error) {
	b, _, err := identity(ctx)
	if err != nil {
		return "", "", err
	}
	key := opaqueDigest("password-preauth", token)
	g.password.mu.Lock()
	state, ok := g.password.pending[key]
	if ok && state.binding == b && time.Now().Before(state.expires) {
		delete(g.password.pending, key)
	} else {
		ok = false
	}
	g.password.mu.Unlock()
	if !ok {
		return "", "", credential.ErrUnauthenticated
	}
	g.core.RevokeBinding(b)
	session, err := accounts.CreateSession(b.UserID, LoginSessionLifetime, userAgent, remoteIP, method)
	if err != nil {
		return "", "", credential.ErrProviderUnavailable
	}
	return session, b.UserID, nil
}

func (g *Gateway) CancelPassword(token string) bool {
	key := opaqueDigest("password-preauth", token)
	g.password.mu.Lock()
	state, ok := g.password.pending[key]
	delete(g.password.pending, key)
	g.password.mu.Unlock()
	if ok {
		g.core.RevokeBinding(state.binding)
	}
	return ok
}

// ReservePasswordAttempt enforces account and IP attempt budgets for password login.
func (g *Gateway) ReservePasswordAttempt(username, remoteIP string) bool {
	return g.reservePasswordAttempt(username, remoteIP)
}

func (g *Gateway) reservePasswordAttempt(username, remoteIP string) bool {
	keys := [][32]byte{opaqueDigest("password-account-budget", strings.ToLower(username)), opaqueDigest("password-ip-budget", remoteIP)}
	now := time.Now()
	g.password.mu.Lock()
	defer g.password.mu.Unlock()
	for key, b := range g.password.budgets {
		if !now.Before(b.expires) {
			delete(g.password.budgets, key)
		}
	}
	missing := 0
	for i, key := range keys {
		b, ok := g.password.budgets[key]
		limit := 10
		if i == 1 {
			limit = 20
		}
		if b.count >= limit {
			return false
		}
		if !ok {
			missing++
		}
	}
	if len(g.password.budgets)+missing > 2048 {
		return false
	}
	for _, key := range keys {
		b, ok := g.password.budgets[key]
		if !ok {
			b.expires = now.Add(credential.AttemptWindow)
		}
		b.count++
		g.password.budgets[key] = b
	}
	return true
}
