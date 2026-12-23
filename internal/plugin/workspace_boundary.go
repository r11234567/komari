package plugin

import (
	"net/http"
	"path"
	"strings"
)

const legacyPasskeyPluginShort = "komari-passkey"

// IsRetiredPlugin reports whether an installed or catalog name is retired.
func IsRetiredPlugin(names ...string) bool {
	for _, name := range names {
		if strings.EqualFold(strings.TrimSpace(name), legacyPasskeyPluginShort) {
			return true
		}
	}
	return false
}

func isSensitivePluginHeader(name string, values []string, allowForeignAuth bool) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch lower {
	case "cookie", "proxy-authorization", "dpop",
		"x-csrf-token", "x-bind-ticket", "x-two-factor-code":
		return true
	case "authorization":
		if !allowForeignAuth {
			return true
		}
		for _, v := range values {
			lv := strings.ToLower(strings.TrimSpace(v))
			if strings.Contains(lv, "komari_pat_") || strings.Contains(lv, "komari-") {
				return true
			}
		}
		return false
	}
	return strings.HasPrefix(lower, "x-2fa-") ||
		strings.HasPrefix(lower, "x-two-factor-") ||
		isReservedKomariHeader(lower)
}

func isReservedKomariHeader(lower string) bool {
	if !strings.HasPrefix(lower, "x-komari-") {
		return false
	}
	switch lower {
	case "x-komari-step-up", "x-komari-principal", "x-komari-signature",
		"x-komari-timestamp", "x-komari-nonce", "x-komari-body-mode",
		"x-komari-session":
		return true
	}
	for _, prefix := range []string{
		"x-komari-workspace-",
		"x-komari-credential-",
		"x-komari-agent-",
		"x-komari-remote-",
		"x-komari-terminal-",
		"x-komari-transfer-",
		"x-komari-upload-",
		"x-komari-plugin-",
		"x-komari-session-",
		"x-komari-file-",
		"x-komari-rescue-",
		"x-komari-ssh-",
		"x-komari-storage-",
		"x-komari-auth",
		"x-komari-token",
		"x-komari-api-key",
		"x-komari-secret",
		"x-komari-csrf",
		"x-komari-2fa",
	} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

// sanitizedPluginHeaders removes session cookies, DPoP/step-up/workspace
// headers, and Komari/hook credentials before a host request enters the
// plugin JavaScript runtime. Plugin-owned HTTP routes may still receive foreign
// third-party Bearer credentials when allowForeignAuth is true and the request
// was not authenticated as a Komari API token or Agent.
func sanitizedPluginHeaders(src http.Header, allowForeignAuth bool) http.Header {
	if len(src) == 0 {
		return nil
	}
	dst := make(http.Header, len(src))
	for name, values := range src {
		if isSensitivePluginHeader(name, values, allowForeignAuth) {
			continue
		}
		dst[name] = append([]string(nil), values...)
	}
	return dst
}

func isReservedSessionCookieName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch lower {
	case "session_token", "oauth_state", "oauth_return_to", "binding_external_account", "2fa_secret", "temp_key", "komari_sign_on_grant":
		return true
	}
	return strings.HasPrefix(lower, "komari_") ||
		strings.HasPrefix(lower, "__host-komari_") ||
		strings.HasPrefix(lower, "__secure-komari_")
}

func isRestrictedHookMutationHeader(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch lower {
	case "authorization", "proxy-authorization", "cookie", "host", "origin", "referer",
		"forwarded", "x-real-ip", "dpop", "x-bind-ticket", "x-install-token":
		return true
	}
	for _, prefix := range []string{
		"cf-", "sec-fetch-", "x-forwarded-", "x-original-",
		"x-2fa-", "x-two-factor-", "x-otp", "x-csrf-", "x-xsrf-", "x-komari-",
	} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return isSensitivePluginHeader(lower, nil, false)
}

func isImmutableResponseSecurityHeader(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	switch lower {
	case "content-security-policy", "content-security-policy-report-only",
		"x-frame-options", "x-content-type-options",
		"strict-transport-security", "referrer-policy",
		"cross-origin-resource-policy", "cross-origin-opener-policy",
		"cross-origin-embedder-policy", "access-control-expose-headers",
		"access-control-max-age":
		return true
	}
	return strings.HasPrefix(lower, "access-control-allow-")
}

func isPublicPluginPagePath(p string) bool {
	normalized := normalizeBoundaryPath(p)
	return normalized == "/api/plugin" || strings.HasPrefix(normalized, "/api/plugin/")
}

// stripReservedSetCookies prevents plugin response hooks from issuing or
// overwriting Komari session, bind, or security cookies.
func stripReservedSetCookies(header http.Header) {
	if len(header) == 0 {
		return
	}
	for key, values := range header {
		if !strings.EqualFold(key, "Set-Cookie") {
			continue
		}
		kept := make([]string, 0, len(values))
		for _, raw := range values {
			cookieName, _, _ := strings.Cut(raw, "=")
			if isReservedSessionCookieName(cookieName) {
				continue
			}
			kept = append(kept, raw)
		}
		delete(header, key)
		for _, v := range kept {
			header.Add("Set-Cookie", v)
		}
	}
}

func normalizeBoundaryPath(raw string) string {
	raw = strings.ToLower(strings.TrimSpace(raw))
	if raw == "" {
		return ""
	}
	if idx := strings.IndexByte(raw, '?'); idx >= 0 {
		raw = raw[:idx]
	}
	if raw == "" {
		return ""
	}
	if !strings.HasPrefix(raw, "/") {
		raw = "/" + raw
	}
	cleaned := path.Clean(raw)
	if cleaned != "/" {
		cleaned = strings.TrimRight(cleaned, "/")
	}
	return cleaned
}

// Sensitive control-plane, authentication, login, admin UI, workspace, Connect
// RPC, agent control, and file transfer routes must never enter generic plugin
// HTTP/WS hooks, HTML injection, or plugin-owned HTTP/static routes. Public
// storefront pages, custom plugin routes, and legacy public RPC2 paths keep
// their previous scopes.
func protectedWorkspacePath(p string) bool {
	p = normalizeBoundaryPath(p)
	if p == "" {
		return false
	}
	for _, exact := range []string{
		"/login",
		"/admin",
		"/terminal",
		"/bind",
		"/bind-login",
		"/enroll",
		"/install",
		"/manage",
		"/database-recovery",
		"/api/login",
		"/api/logout",
		"/api/me",
		"/api/oauth",
		"/api/oauth_callback",
		"/api/bind/ticket",
		"/api/public/bind/ticket",
	} {
		if p == exact || strings.HasPrefix(p, exact+"/") {
			return true
		}
	}
	for _, prefix := range []string{
		"/komari.",
		"/api/admin",
		"/api/clients/transfer",
	} {
		if p == prefix || strings.HasPrefix(p, prefix+"/") || (strings.HasSuffix(prefix, ".") && strings.HasPrefix(p, prefix)) {
			return true
		}
	}
	if strings.HasPrefix(p, "/api/clients/") {
		return true
	}
	return strings.HasPrefix(p, "/api/preview/client/") && strings.Contains(p, "/file/")
}

// pluginAllowedOnPath enforces the unconditional control-plane and login
// boundary for all plugins.
func pluginAllowedOnPath(p, _ string) bool {
	return !protectedWorkspacePath(p)
}

// isScopedAdminPluginRoute returns true only for routes strictly inside a
// plugin's own /api/admin/plugins/<short>/* namespace. These routes are never
// mounted on the unauthenticated public router and are reachable only via
// authenticated admin page bridges.
func isScopedAdminPluginRoute(short, rawPath string) bool {
	if !validShort(short) {
		return false
	}
	p := normalizeBoundaryPath(rawPath)
	prefix := "/api/admin/plugins/" + short + "/"
	return strings.HasPrefix(p, prefix) && len(p) > len(prefix)
}
