package admin

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestPprofEndpointsRequireExplicitEnvToggle(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	RegisterPprofRoutes(r.Group("/api/admin"))

	t.Setenv("KOMARI_PPROF_ENABLED", "")
	for _, path := range []string{"/api/admin/pprof/summary", "/api/admin/pprof/goroutine?format=text"} {
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusForbidden {
			t.Fatalf("disabled %s status = %d, want 403", path, rec.Code)
		}
	}

	t.Setenv("KOMARI_PPROF_ENABLED", "true")
	for _, path := range []string{"/api/admin/pprof/summary", "/api/admin/pprof/goroutine?format=text"} {
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("enabled %s status = %d, want 200: %s", path, rec.Code, rec.Body.String())
		}
	}
}
