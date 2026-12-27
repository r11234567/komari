// Package signonauth isolates login-settings authorization from plugin RPC,
// API keys and workspace grants. Only a fresh interactive 2FA check mints it.
package signonauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sync"
	"time"

	"github.com/komari-monitor/komari/database/accounts"
	"github.com/komari-monitor/komari/internal/credentialaction"
	"github.com/komari-monitor/komari/pkg/rpc"
)

const (
	CookieName       = "__Host-komari_sign_on_grant"
	LegacyCookieName = "komari_sign_on_grant"
)
const Lifetime = 10 * time.Minute

var ErrLocked = errors.New("login settings locked: fresh interactive 2FA is required")

type binding struct {
	user, session string
	secret        [32]byte
	state         string
}
type grant struct {
	binding
	expires time.Time
}
type store struct {
	mu     sync.Mutex
	grants map[[32]byte]grant
	now    func() time.Time
	valid  func(binding) bool
}

var grants = newStore(time.Now, func(b binding) bool {
	if b.state != "" {
		state, err := credentialaction.SessionState(context.Background(), b.user, b.session)
		return err == nil && state == b.state
	}
	id, _, err := accounts.GetSessionIdentity(b.session)
	if err != nil || id != b.user {
		return false
	}
	user, err := accounts.GetUserByUUID(id)
	return err == nil && user.TwoFactor != "" && sha256.Sum256([]byte(user.TwoFactor)) == b.secret
})

func newStore(now func() time.Time, valid func(binding) bool) *store {
	return &store{grants: make(map[[32]byte]grant), now: now, valid: valid}
}

func (s *store) create(b binding) (string, error) {
	if b.user == "" || b.session == "" || !s.valid(b) {
		return "", ErrLocked
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	token := hex.EncodeToString(raw[:])
	s.mu.Lock()
	defer s.mu.Unlock()
	for key, g := range s.grants {
		if !s.now().Before(g.expires) || g.session == b.session {
			delete(s.grants, key)
		}
	}
	if len(s.grants) >= 512 {
		return "", errors.New("too many login-settings grants")
	}
	s.grants[sha256.Sum256([]byte(token))] = grant{binding: b, expires: s.now().Add(Lifetime)}
	return token, nil
}

func (s *store) check(token, user, session string) error {
	key := sha256.Sum256([]byte(token))
	s.mu.Lock()
	g, ok := s.grants[key]
	if !ok || g.user != user || g.session != session {
		s.mu.Unlock()
		return ErrLocked
	}
	if !s.now().Before(g.expires) {
		delete(s.grants, key)
		s.mu.Unlock()
		return ErrLocked
	}
	s.mu.Unlock()
	if !s.valid(g.binding) {
		s.mu.Lock()
		if cur, exists := s.grants[key]; exists && cur.binding == g.binding {
			delete(s.grants, key)
		}
		s.mu.Unlock()
		return ErrLocked
	}
	return nil
}

// Create must only be called after RequireSensitive2FA has consumed a fresh code.
func Create(p *rpc.Principal, session string) (string, error) {
	if p == nil || p.Type != rpc.PrincipalUser || p.IsAPIKey || !p.HasRole(rpc.RoleAdmin) {
		return "", ErrLocked
	}
	user, err := accounts.GetUserByUUID(p.UserUUID)
	if err != nil {
		return "", ErrLocked
	}
	return grants.create(binding{user: p.UserUUID, session: session, secret: sha256.Sum256([]byte(user.TwoFactor))})
}

// CreateVerified is Go-only and is called after consuming a login-settings
// authorization. Revalidate the exact security state captured before consume.
func CreateVerified(p *rpc.Principal, session, state string) (string, error) {
	if p == nil || p.Type != rpc.PrincipalUser || p.IsAPIKey || !p.HasRole(rpc.RoleAdmin) || state == "" {
		return "", ErrLocked
	}
	return grants.create(binding{user: p.UserUUID, session: session, state: state})
}

type tokenKey struct{}

func WithToken(ctx context.Context, token string) context.Context {
	return context.WithValue(ctx, tokenKey{}, token)
}

func Require(ctx context.Context) error {
	meta := rpc.MetaFromContext(ctx)
	if meta == nil || meta.Principal == nil || meta.Principal.Type != rpc.PrincipalUser || meta.Principal.IsAPIKey || !meta.Principal.HasRole(rpc.RoleAdmin) {
		return ErrLocked
	}
	token, _ := ctx.Value(tokenKey{}).(string)
	return grants.check(token, meta.Principal.UserUUID, meta.SessionToken)
}
