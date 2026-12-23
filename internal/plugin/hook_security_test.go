package plugin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestRestrictedHookMutationHeadersAndPluginPageExclusion(t *testing.T) {
	for _, header := range []string{
		"CF-Connecting-IP",
		"CF-IPCountry",
		"Sec-Fetch-Site",
		"X-2FA-Code",
		"X-Two-Factor-Code",
		"X-OTP",
		"X-CSRF-Token",
		"X-XSRF-Token",
		"X-Komari-PQ-Get",
		"X-Komari-Session",
		"Proxy-Authorization",
		"X-Bind-Ticket",
		"X-Install-Token",
	} {
		if !isRestrictedHookMutationHeader(header) {
			t.Fatalf("expected %s to be restricted from request hook mutation", header)
		}
	}
	if isRestrictedHookMutationHeader("X-Custom-Plugin-Header") {
		t.Fatal("ordinary custom header should remain mutable")
	}

	if !isPublicPluginPagePath("/api/plugin/demo/index.html") {
		t.Fatal("expected /api/plugin/demo/index.html to be excluded from response hooks")
	}
	if isPublicPluginPagePath("/api/public") {
		t.Fatal("expected /api/public not to be classified as plugin page path")
	}
}

func TestResponseHookProtectsSecurityHeadersAndBlocksCORSInjection(t *testing.T) {
	m := &Manager{}
	req := httptest.NewRequest(http.MethodGet, "/custom", nil)
	rec := httptest.NewRecorder()
	bw := newBufferedResponseWriter(rec)
	bw.Header().Set("Content-Security-Policy", "sandbox")
	bw.Header().Set("X-Frame-Options", "DENY")
	bw.Header().Set("X-Content-Type-Options", "nosniff")
	bw.Header().Set("Strict-Transport-Security", "max-age=31536000")
	bw.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	bw.WriteHeader(http.StatusOK)
	_, _ = bw.Write([]byte("ok"))

	hook := &hookEntry{
		short: "demo",
		kind:  hookResponse,
		ctx:   context.Background(),
		handler: func(context.Context, hookInvocation) (hookResult, error) {
			return hookResult{
				Headers: http.Header{
					"Content-Security-Policy":          {"default-src *"},
					"Access-Control-Allow-Origin":      {"https://evil.example"},
					"Access-Control-Allow-Credentials": {"true"},
					"X-Demo-Header":                    {"kept"},
				},
			}, nil
		},
	}

	if err := m.runResponseHook(req, bw, hook); err != nil {
		t.Fatalf("runResponseHook failed: %v", err)
	}
	bw.flushTo(rec)

	if got := rec.Header().Get("Content-Security-Policy"); got != "sandbox" {
		t.Fatalf("CSP = %q, want sandbox", got)
	}
	if got := rec.Header().Get("X-Frame-Options"); got != "DENY" {
		t.Fatalf("X-Frame-Options = %q, want DENY", got)
	}
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q, want nosniff", got)
	}
	if got := rec.Header().Get("Strict-Transport-Security"); got != "max-age=31536000" {
		t.Fatalf("HSTS = %q, want max-age=31536000", got)
	}
	if got := rec.Header().Get("Cross-Origin-Resource-Policy"); got != "same-origin" {
		t.Fatalf("CORP = %q, want same-origin", got)
	}
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("ACAO should be stripped, got %q", got)
	}
	if got := rec.Header().Get("Access-Control-Allow-Credentials"); got != "" {
		t.Fatalf("ACAC should be stripped, got %q", got)
	}
	if got := rec.Header().Get("X-Demo-Header"); got != "kept" {
		t.Fatalf("X-Demo-Header = %q, want kept", got)
	}
}
