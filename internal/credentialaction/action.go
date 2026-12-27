// Package credentialaction is the Go-only consumer boundary for scoped proofs.
// It keeps REST handlers independent of gateway/provider implementations.
package credentialaction

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	credential "github.com/komari-monitor/komari/internal/trustedcredential"
)

const Header = "X-Komari-Credential-Authorization"
const AccountEntry = "account:entry"
const LoginSettings = "login-settings:unlock"

type Verifier interface {
	Consume(context.Context, string, credential.Purpose, string) (credential.Authorization, error)
	SessionState(context.Context, string, string) (string, error)
	HasSecondFactor(context.Context, string) (bool, error)
	SudoActive(context.Context) (time.Time, bool)
	GrantSudo(context.Context) time.Time
}

type installed struct{ verifier Verifier }

var active atomic.Pointer[installed]

// Install is called once by trusted server initialization; never by JS or RPC.
func Install(v Verifier) {
	if v == nil || !active.CompareAndSwap(nil, &installed{v}) {
		panic("credential action verifier already installed or nil")
	}
}

func Consume(ctx context.Context, token string, purpose credential.Purpose, resource string) (credential.Authorization, error) {
	if v := active.Load(); v != nil {
		return v.verifier.Consume(ctx, token, purpose, resource)
	}
	return credential.Authorization{}, credential.ErrProviderUnavailable
}

type tokenContextKey struct{}

func WithToken(ctx context.Context, token string) context.Context {
	return context.WithValue(ctx, tokenContextKey{}, token)
}

type ResourcePattern struct {
	Prefix string `json:"prefix"`
	Suffix string `json:"suffix"`
}

type StrictFreshPolicy struct {
	Actions          []string          `json:"actions"`
	Resources        []string          `json:"resources"`
	ResourcePrefixes []string          `json:"resource_prefixes"`
	ResourcePatterns []ResourcePattern `json:"resource_patterns"`
}

var (
	strictFreshActions = []string{
		"privileged:confirm",
		"api-token:create",
		"rescue:create",
		"enrollment:revoke",
		"execution:create",
		"plugin-package:activate",
	}
	strictFreshResources = []string{
		"rest:POST:/api/admin/2fa/disable",
		"rest:POST:/api/admin/2fa/enable",
		"rest:POST:/api/admin/2fa/generate",
		"rest:POST:/api/admin/oauth2/bind",
		"rest:POST:/api/admin/oauth2/unbind",
		"rest:POST:/api/admin/upload/backup",
		"rest:POST:/api/admin/upload/init",
		"rest:POST:/api/admin/agent-credentials/policy",
	}
	strictFreshResourcePrefixes = []string{
		"account:password:",
	}
	strictFreshResourcePatterns = []ResourcePattern{
		{Prefix: "rest:POST:/api/admin/agent-credentials/", Suffix: "/reapprove"},
	}
)

// StrictFreshPolicyMetadata returns a deep copy of the authoritative strict-fresh
// policy for serialization to the browser UI (via /api/me).
func StrictFreshPolicyMetadata() StrictFreshPolicy {
	actions := append([]string(nil), strictFreshActions...)
	resources := append([]string(nil), strictFreshResources...)
	prefixes := append([]string(nil), strictFreshResourcePrefixes...)
	patterns := append([]ResourcePattern(nil), strictFreshResourcePatterns...)
	return StrictFreshPolicy{
		Actions:          actions,
		Resources:        resources,
		ResourcePrefixes: prefixes,
		ResourcePatterns: patterns,
	}
}

// IsStrictFreshAction reports whether a Connect/scoped action must always
// consume a fresh verification proof instead of reusing the 3-minute sudo window.
func IsStrictFreshAction(action string) bool {
	for _, item := range strictFreshActions {
		if action == item {
			return true
		}
	}
	return false
}

// IsStrictFreshResource reports whether a REST/credential resource must always
// consume a fresh verification proof instead of reusing the 3-minute sudo window.
func IsStrictFreshResource(resource string) bool {
	for _, prefix := range strictFreshResourcePrefixes {
		if strings.HasPrefix(resource, prefix) {
			return true
		}
	}
	for _, item := range strictFreshResources {
		if resource == item {
			return true
		}
	}
	for _, pattern := range strictFreshResourcePatterns {
		if len(resource) > len(pattern.Prefix)+len(pattern.Suffix) &&
			strings.HasPrefix(resource, pattern.Prefix) &&
			strings.HasSuffix(resource, pattern.Suffix) {
			return true
		}
	}
	return false
}

func SudoActive(ctx context.Context) (time.Time, bool) {
	if v := active.Load(); v != nil {
		return v.verifier.SudoActive(ctx)
	}
	return time.Time{}, false
}

func GrantSudo(ctx context.Context) time.Time {
	if v := active.Load(); v != nil {
		return v.verifier.GrantSudo(ctx)
	}
	return time.Time{}
}

func RequireAction(ctx context.Context, action string, targets ...string) error {
	token, _ := ctx.Value(tokenContextKey{}).(string)
	if token == "" {
		if _, ok := SudoActive(ctx); ok {
			if !IsStrictFreshAction(action) {
				return nil
			}
			return errors.New("fresh step-up verification is required for this action")
		}
		return errors.New("verify this administrative action before continuing")
	}
	_, err := Consume(ctx, token, credential.SensitiveOperation, ScopedResource(action, targets...))
	return err
}

func SessionState(ctx context.Context, user, session string) (string, error) {
	if v := active.Load(); v != nil {
		return v.verifier.SessionState(ctx, user, session)
	}
	return "", credential.ErrProviderUnavailable
}

func HasSecondFactor(ctx context.Context, user string) (bool, error) {
	if v := active.Load(); v != nil {
		return v.verifier.HasSecondFactor(ctx, user)
	}
	return true, credential.ErrProviderUnavailable
}

func RESTResource(method, path string) string { return "rest:" + strings.ToUpper(method) + ":" + path }
func PasswordResource(user string) string     { return "account:password:" + user }

// ScopedResource hashes public target identifiers only, not passwords/proofs.
// Fixed-size resources also support large execution target batches.
func ScopedResource(action string, targets ...string) string {
	if targets == nil {
		targets = []string{}
	}
	var b bytes.Buffer
	encoder := json.NewEncoder(&b)
	encoder.SetEscapeHTML(false)
	_ = encoder.Encode(targets)
	digest := sha256.Sum256(bytes.TrimSuffix(b.Bytes(), []byte("\n")))
	return "action:" + action + ":" + hex.EncodeToString(digest[:])
}

func WorkspaceResource(agent, user string) string {
	var b bytes.Buffer
	encoder := json.NewEncoder(&b)
	encoder.SetEscapeHTML(false)
	_ = encoder.Encode([]string{agent, user})
	return "workspace:" + strings.TrimSuffix(b.String(), "\n")
}

// ExecutionSpecDigest computes the canonical SHA-256 hex digest of an execution
// specification using a positional JSON tuple identical to komari-web.
func ExecutionSpecDigest(command string, arguments []string, environment map[string]string, workingDirectory string, timeoutSeconds int64, maxOutputBytes uint64, runAsRoot bool) string {
	args := arguments
	if args == nil {
		args = []string{}
	}
	envKeys := make([]string, 0, len(environment))
	for k := range environment {
		envKeys = append(envKeys, k)
	}
	sort.Strings(envKeys)
	envPairs := make([][2]string, 0, len(envKeys))
	for _, k := range envKeys {
		envPairs = append(envPairs, [2]string{k, environment[k]})
	}
	tuple := []any{
		"v1",
		command,
		args,
		envPairs,
		workingDirectory,
		timeoutSeconds,
		maxOutputBytes,
		runAsRoot,
	}
	var b bytes.Buffer
	encoder := json.NewEncoder(&b)
	encoder.SetEscapeHTML(false)
	_ = encoder.Encode(tuple)
	digest := sha256.Sum256(bytes.TrimSuffix(b.Bytes(), []byte("\n")))
	return hex.EncodeToString(digest[:])
}

// ExecutionTargets binds the execution step-up authorization proof to target
// agents, root selection, and the full canonical execution specification.
func ExecutionTargets(agentIDs []string, command string, arguments []string, environment map[string]string, workingDirectory string, timeoutSeconds int64, maxOutputBytes uint64, runAsRoot bool) []string {
	targets := append([]string(nil), agentIDs...)
	if runAsRoot {
		targets = append(targets, "run-as:root")
	}
	targets = append(targets, "spec:"+ExecutionSpecDigest(command, arguments, environment, workingDirectory, timeoutSeconds, maxOutputBytes, runAsRoot))
	return targets
}

// RescueSpecDigest computes the canonical SHA-256 hex digest of a rescue
// session specification using a positional JSON tuple identical to komari-web.
func RescueSpecDigest(arguments []string, timeoutSeconds int64, maxOutputBytes uint64, sshPort uint32, sshWindow ...string) string {
	args := arguments
	if args == nil {
		args = []string{}
	}
	tuple := []any{
		"v1",
		args,
		timeoutSeconds,
		maxOutputBytes,
		sshPort,
	}
	if len(sshWindow) != 0 {
		tuple[0] = "v2"
		tuple = append(tuple, sshWindow)
	}
	var b bytes.Buffer
	encoder := json.NewEncoder(&b)
	encoder.SetEscapeHTML(false)
	_ = encoder.Encode(tuple)
	digest := sha256.Sum256(bytes.TrimSuffix(b.Bytes(), []byte("\n")))
	return hex.EncodeToString(digest[:])
}

// RescueTargets binds the rescue step-up authorization proof to target agent,
// action, resolved SSH port, and the full canonical rescue specification.
func RescueTargets(agentID string, action int32, arguments []string, timeoutSeconds int64, maxOutputBytes uint64, sshPort uint32, sshWindow ...string) []string {
	return []string{
		agentID,
		strconv.Itoa(int(action)),
		strconv.Itoa(int(sshPort)),
		"spec:" + RescueSpecDigest(arguments, timeoutSeconds, maxOutputBytes, sshPort, sshWindow...),
	}
}
