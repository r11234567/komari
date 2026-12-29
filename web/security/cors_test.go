package security

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestCorsMiddlewareValidatesAPIOrigins(t *testing.T) {
	router := setupCORSRouter(true, "https://allowed.example")

	tests := []struct {
		name            string
		url             string
		origin          string
		wantStatus      int
		wantAllowOrigin string
	}{
		{
			name:       "allows API requests without Origin",
			url:        "https://api.example/api/ping",
			wantStatus: http.StatusOK,
		},
		{
			name:            "allows same scheme and host Origin",
			url:             "https://api.example/api/ping",
			origin:          "https://api.example",
			wantStatus:      http.StatusOK,
			wantAllowOrigin: "https://api.example",
		},
		{
			name:       "rejects scheme downgrade Origin",
			url:        "http://api.example/api/ping",
			origin:     "https://api.example",
			wantStatus: http.StatusForbidden,
		},
		{
			name:            "allows configured Origin",
			url:             "https://api.example/api/ping",
			origin:          "https://allowed.example",
			wantStatus:      http.StatusOK,
			wantAllowOrigin: "https://allowed.example",
		},
		{
			name:       "rejects unlisted Origin",
			url:        "https://api.example/api/ping",
			origin:     "https://evil.example",
			wantStatus: http.StatusForbidden,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			response := performCORSRequest(router, http.MethodGet, tt.url, "api.example", tt.origin)

			if response.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d", response.Code, tt.wantStatus)
			}
			if got := response.Header().Get("Access-Control-Allow-Origin"); got != tt.wantAllowOrigin {
				t.Fatalf("Access-Control-Allow-Origin = %q, want %q", got, tt.wantAllowOrigin)
			}
		})
	}
}

func TestCorsMiddlewareRejectsUnverifiedBearerFromForeignOrigin(t *testing.T) {
	router := setupCORSRouter(true, "")

	request := httptest.NewRequest(http.MethodGet, "/api/ping", nil)
	request.Host = "api.example"
	request.Header.Set("Origin", "https://evil.example")
	request.Header.Set("Authorization", "Bearer 123456789012")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)

	if response.Code != http.StatusForbidden || response.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("retired key gained cross-origin access: %d", response.Code)
	}
}

func TestCorsMiddlewareHandlesAPIPreflight(t *testing.T) {
	router := setupCORSRouter(true, "https://allowed.example")

	allowedReq := httptest.NewRequest(http.MethodOptions, "https://api.example/api/ping", nil)
	allowedReq.Host = "api.example"
	allowedReq.Header.Set("Origin", "https://allowed.example")
	allowedReq.Header.Set("Access-Control-Request-Method", http.MethodPost)
	allowed := httptest.NewRecorder()
	router.ServeHTTP(allowed, allowedReq)
	if allowed.Code != http.StatusNoContent {
		t.Fatalf("allowed preflight status = %d, want %d", allowed.Code, http.StatusNoContent)
	}
	if got := allowed.Header().Get("Access-Control-Allow-Origin"); got != "https://allowed.example" {
		t.Fatalf("allowed preflight Access-Control-Allow-Origin = %q", got)
	}

	rejected := performCORSRequest(router, http.MethodOptions, "https://api.example/api/ping", "api.example", "https://evil.example")
	if rejected.Code != http.StatusForbidden {
		t.Fatalf("rejected preflight status = %d, want %d", rejected.Code, http.StatusForbidden)
	}
}

func TestCorsMiddlewareProtectsConnectProcedures(t *testing.T) {
	router := setupCORSRouter(true, "https://allowed.example")
	router.POST("/komari.browser.v1.BrowserService/GetPublicInfo", func(c *gin.Context) {
		c.Status(http.StatusOK)
	})

	rejected := performCORSRequest(router, http.MethodPost, "/komari.browser.v1.BrowserService/GetPublicInfo", "api.example", "https://evil.example")
	if rejected.Code != http.StatusForbidden {
		t.Fatalf("Connect origin status = %d, want %d", rejected.Code, http.StatusForbidden)
	}
}

func TestCorsMiddlewareRejectsForeignAuthorizationPreflight(t *testing.T) {
	router := setupCORSRouter(true, "")

	request := httptest.NewRequest(http.MethodOptions, "https://api.example/api/ping", nil)
	request.Host = "api.example"
	request.Header.Set("Origin", "https://evil.example")
	request.Header.Set("Access-Control-Request-Method", http.MethodGet)
	request.Header.Set("Access-Control-Request-Headers", "authorization")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)

	if response.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusForbidden)
	}
	if got := response.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("Access-Control-Allow-Origin = %q, want empty", got)
	}
	if got := response.Header().Get("Vary"); got == "" {
		t.Fatal("expected Vary headers even when rejecting preflight")
	}
}

func TestCorsMiddlewareAllowsAuthorizationPreflightFromAllowedOrigin(t *testing.T) {
	router := setupCORSRouter(true, "https://allowed.example")

	request := httptest.NewRequest(http.MethodOptions, "https://api.example/api/ping", nil)
	request.Host = "api.example"
	request.Header.Set("Origin", "https://allowed.example")
	request.Header.Set("Access-Control-Request-Method", http.MethodGet)
	request.Header.Set("Access-Control-Request-Headers", "authorization")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)

	if response.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusNoContent)
	}
	if got := response.Header().Get("Access-Control-Allow-Origin"); got != "https://allowed.example" {
		t.Fatalf("Access-Control-Allow-Origin = %q, want %q", got, "https://allowed.example")
	}
	if got := response.Header().Get("Access-Control-Allow-Credentials"); got != "true" {
		t.Fatalf("Access-Control-Allow-Credentials = %q, want true", got)
	}
}

func TestCorsMiddlewareDisabledSkipsAPIValidation(t *testing.T) {
	router := setupCORSRouter(false, "")

	response := performCORSRequest(router, http.MethodGet, "/api/ping", "api.example", "https://evil.example")
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusOK)
	}
	if got := response.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("Access-Control-Allow-Origin = %q, want empty", got)
	}
}

func TestCorsMiddlewareSkipsNonAPIPaths(t *testing.T) {
	router := setupCORSRouter(true, "")

	response := performCORSRequest(router, http.MethodGet, "/public", "api.example", "https://evil.example")
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusOK)
	}
	if got := response.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("Access-Control-Allow-Origin = %q, want empty", got)
	}
}

func TestCorsMiddlewareLegacyWildcardNeverSendsCredentials(t *testing.T) {
	router := setupCORSRouter(true, "*")

	foreign := performCORSRequest(router, http.MethodGet, "https://api.example/api/ping", "api.example", "https://foreign.example")
	if foreign.Code != http.StatusOK {
		t.Fatalf("foreign status = %d, want %d", foreign.Code, http.StatusOK)
	}
	if got := foreign.Header().Get("Access-Control-Allow-Origin"); got != "*" {
		t.Fatalf("foreign Access-Control-Allow-Origin = %q, want *", got)
	}
	if got := foreign.Header().Get("Access-Control-Allow-Credentials"); got != "" {
		t.Fatalf("wildcard match leaked Access-Control-Allow-Credentials = %q", got)
	}

	sameOrigin := performCORSRequest(router, http.MethodGet, "https://api.example/api/ping", "api.example", "https://api.example")
	if sameOrigin.Code != http.StatusOK {
		t.Fatalf("same-origin status = %d, want %d", sameOrigin.Code, http.StatusOK)
	}
	if got := sameOrigin.Header().Get("Access-Control-Allow-Origin"); got != "https://api.example" {
		t.Fatalf("same-origin Access-Control-Allow-Origin = %q", got)
	}
	if got := sameOrigin.Header().Get("Access-Control-Allow-Credentials"); got != "true" {
		t.Fatalf("same-origin Access-Control-Allow-Credentials = %q, want true", got)
	}
}

func setupCORSRouter(enabled bool, allowlist string) *gin.Engine {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(NewCorsController(enabled, allowlist).Middleware())
	router.GET("/api/ping", func(c *gin.Context) {
		c.String(http.StatusOK, "ok")
	})
	router.GET("/public", func(c *gin.Context) {
		c.String(http.StatusOK, "ok")
	})
	return router
}

func performCORSRequest(handler http.Handler, method, path, host, origin string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, path, nil)
	request.Host = host
	if origin != "" {
		request.Header.Set("Origin", origin)
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func TestPrivilegedCORSSeparation(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	panelCors := NewCorsController(true, "").WithTrustedOrigins("https://panel.example")
	publicCors := NewCorsController(false, "https://evil.example").WithTrustedOrigins("https://panel.example")
	r.Use(panelCors.MiddlewareFor(IsPrivilegedAPIPath))
	r.Use(publicCors.MiddlewareFor(func(path string) bool {
		return IsAPIPath(path) && !IsPrivilegedAPIPath(path)
	}))
	privilegedPaths := []string{
		"/api/admin/settings",
		"/api/mcp",
		"/api/mcp/stream",
		"/komari.browser.v1.BrowserService/GetPublicInfo",
		"/api/me",
		"/api/login",
		"/api/bind/ticket",
		"/api/public/bind/ticket",
		"/api/clients/report",
		"/api/clients/transfer/1",
		"/api/agent-pq/handshake",
		"/api/agent-pq/public-key",
	}
	publicPaths := []string{"/api/public/info", "/api/clients"}
	for _, path := range append(append([]string{}, privilegedPaths...), publicPaths...) {
		r.GET(path, func(c *gin.Context) { c.Status(http.StatusOK) })
	}

	for _, path := range privilegedPaths {
		if !IsPrivilegedAPIPath(path) {
			t.Fatalf("expected %s to be privileged", path)
		}
		if rec := performCORSRequest(r, http.MethodGet, "https://panel.example"+path, "panel.example", "https://evil.example"); rec.Code != http.StatusForbidden {
			t.Fatalf("privileged %s from evil origin = %d, want 403", path, rec.Code)
		}
		if rec := performCORSRequest(r, http.MethodGet, "https://panel.example"+path, "panel.example", "https://panel.example"); rec.Code != http.StatusOK {
			t.Fatalf("privileged %s from same origin = %d, want 200", path, rec.Code)
		}
	}

	for _, path := range publicPaths {
		if IsPrivilegedAPIPath(path) {
			t.Fatalf("expected %s to be non-privileged", path)
		}
		if rec := performCORSRequest(r, http.MethodGet, "https://panel.example"+path, "panel.example", "https://evil.example"); rec.Code != http.StatusOK {
			t.Fatalf("public path %s with CorsOriginCheckEnabled=false = %d, want 200", path, rec.Code)
		}
	}

	// Verify /api/mcp POST stays isolated from mutable publicCors allowlists.
	mcpRouter := gin.New()
	mcpPanelCors := NewCorsController(true, "").WithTrustedOrigins("https://panel.example")
	mcpPublicCors := NewCorsController(true, "https://evil.example").WithTrustedOrigins("https://panel.example")
	mcpRouter.Use(mcpPanelCors.MiddlewareFor(IsPrivilegedAPIPath))
	mcpRouter.Use(mcpPublicCors.MiddlewareFor(func(path string) bool {
		return IsAPIPath(path) && !IsPrivilegedAPIPath(path)
	}))
	mcpRouter.POST("/api/mcp", func(c *gin.Context) { c.Status(http.StatusOK) })

	if rec := performCORSRequest(mcpRouter, http.MethodPost, "https://panel.example/api/mcp", "panel.example", "https://evil.example"); rec.Code != http.StatusForbidden || rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("POST /api/mcp from allowlisted publicCors origin = %d (ACAO=%q), want 403 empty", rec.Code, rec.Header().Get("Access-Control-Allow-Origin"))
	}
	if rec := performCORSRequest(mcpRouter, http.MethodPost, "https://panel.example/api/mcp", "panel.example", ""); rec.Code != http.StatusOK {
		t.Fatalf("POST /api/mcp without Origin = %d, want 200", rec.Code)
	}
}

func TestCorsMiddlewareBlocksCrossSiteFetchMetadataOnStateChangingRequests(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.Use(NewCorsController(true, "").Middleware())
	for _, m := range []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
		r.Handle(m, "/api/admin/action", func(c *gin.Context) { c.Status(http.StatusOK) })
	}

	for _, tc := range []struct {
		name      string
		method    string
		fetchSite string
		want      int
	}{
		{"POST cross-site without Origin", http.MethodPost, "cross-site", http.StatusForbidden},
		{"PUT cross-site without Origin", http.MethodPut, "cross-site", http.StatusForbidden},
		{"PATCH cross-site without Origin", http.MethodPatch, "cross-site", http.StatusForbidden},
		{"DELETE cross-site without Origin", http.MethodDelete, "cross-site", http.StatusForbidden},
		{"GET cross-site without Origin allowed", http.MethodGet, "cross-site", http.StatusOK},
		{"POST same-origin without Origin allowed", http.MethodPost, "same-origin", http.StatusOK},
		{"POST non-browser without Sec-Fetch-Site allowed", http.MethodPost, "", http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, "https://panel.example/api/admin/action", nil)
			req.Host = "panel.example"
			if tc.fetchSite != "" {
				req.Header.Set("Sec-Fetch-Site", tc.fetchSite)
			}
			rec := httptest.NewRecorder()
			r.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("got %d, want %d", rec.Code, tc.want)
			}
		})
	}
}
